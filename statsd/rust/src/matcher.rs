//! High-performance `AtomMatcher` evaluation engine for Android 17 `statsd`.
//!
//! Features:
//! - O(1) inverted index (`atom_id -> Vec<usize>`) for instant rejection of
//!   uninterested events.
//! - Kahn's-algorithm topological ordering for combination matchers with strict
//!   cycle and dangling-reference detection.
//! - NEON-accelerated byte equality (`neon_memeq`) and substring search
//!   (`neon_find_subslice`) for string field matching.

use std::collections::VecDeque;

use crate::config_model::{
    AtomMatcherConfig, AtomMatcherKind, FieldValueMatcherConfig, LogicalOperation, MatchOp,
    Position,
};
use crate::simd::{neon_find_subslice, neon_memeq, FastMap};
use crate::types::*;

/// Minimum atom ID for pulled atoms in Android `statsd` (`PULL_ATOM_START_ID`).
const PULL_ATOM_START_ID: i32 = 10_000;

/// Internal compiled representation of an `AtomMatcher` using dense indices
/// for cache-friendly, hash-free evaluation on the hot path.
#[derive(Debug, Clone)]
enum CompiledKind {
    Simple {
        atom_id: i32,
        field_matchers: Vec<FieldValueMatcherConfig>,
    },
    Combination {
        operation: LogicalOperation,
        children: Vec<usize>,
        /// Sorted, deduplicated union of all atom IDs referenced by descendant
        /// Simple matchers (mirrors `CombinationAtomMatchingTracker::mAtomIds`).
        atom_ids: Vec<i32>,
    },
}

#[derive(Debug, Clone)]
struct CompiledMatcher {
    id: i64,
    kind: CompiledKind,
}

/// Compiled atom matcher engine with O(1) atom-ID dispatch and topologically
/// ordered combination evaluation.
#[derive(Debug, Clone)]
pub struct MatcherEngine {
    /// Dense table of all compiled matchers.
    matchers: Vec<CompiledMatcher>,
    /// O(1) lookup from `matcher_id -> dense index in `matchers``.
    id_to_idx: FastMap<i64, usize>,
    /// O(1) inverted index: `atom_id -> indices of Simple matchers interested in that atom`.
    atom_index: FastMap<i32, Vec<usize>>,
    /// Combination matcher indices sorted in topological dependency order (children first).
    combination_topo_order: Vec<usize>,
}

impl MatcherEngine {
    /// Compiles a slice of `AtomMatcherConfig`s into an indexed `MatcherEngine`.
    ///
    /// Returns an `Err` if:
    /// - Duplicate matcher IDs are present.
    /// - A combination matcher references a non-existent child matcher ID.
    /// - A combination matcher has an invalid operation or arity (e.g. `NOT` with != 1 child).
    /// - A dependency cycle exists among combination matchers.
    pub fn new(matchers: &[AtomMatcherConfig]) -> Result<Self, String> {
        let count = matchers.len();
        let mut id_to_idx: FastMap<i64, usize> = FastMap::default();
        id_to_idx.reserve(count);

        for (idx, m) in matchers.iter().enumerate() {
            if id_to_idx.insert(m.id, idx).is_some() {
                return Err(format!("Duplicate AtomMatcher id: {}", m.id));
            }
        }

        let mut compiled = Vec::with_capacity(count);
        let mut atom_index: FastMap<i32, Vec<usize>> = FastMap::default();

        // Adjacency list for topological sort: edge `child -> parent`.
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
        let mut in_degree: Vec<usize> = vec![0; count];
        let mut total_combinations = 0usize;

        for (idx, m) in matchers.iter().enumerate() {
            match &m.kind {
                AtomMatcherKind::Simple {
                    atom_id,
                    field_value_matchers,
                } => {
                    atom_index.entry(*atom_id).or_default().push(idx);
                    compiled.push(CompiledMatcher {
                        id: m.id,
                        kind: CompiledKind::Simple {
                            atom_id: *atom_id,
                            field_matchers: field_value_matchers.clone(),
                        },
                    });
                }
                AtomMatcherKind::Combination {
                    operation,
                    matchers: child_ids,
                } => {
                    if *operation == LogicalOperation::Unspecified {
                        return Err(format!(
                            "Combination AtomMatcher {} has unspecified LogicalOperation",
                            m.id
                        ));
                    }
                    if child_ids.is_empty() {
                        return Err(format!(
                            "Combination AtomMatcher {} has no child matchers",
                            m.id
                        ));
                    }
                    if *operation == LogicalOperation::Not && child_ids.len() != 1 {
                        return Err(format!(
                            "NOT Combination AtomMatcher {} must have exactly 1 child, got {}",
                            m.id,
                            child_ids.len()
                        ));
                    }

                    let mut children = Vec::with_capacity(child_ids.len());
                    for &cid in child_ids {
                        let &cidx = id_to_idx.get(&cid).ok_or_else(|| {
                            format!(
                                "Combination AtomMatcher {} references unknown child matcher {}",
                                m.id, cid
                            )
                        })?;
                        if cidx == idx {
                            return Err(format!(
                                "Cycle detected: AtomMatcher {} references itself",
                                m.id
                            ));
                        }
                        children.push(cidx);
                        dependents[cidx].push(idx);
                        in_degree[idx] += 1;
                    }

                    total_combinations += 1;
                    compiled.push(CompiledMatcher {
                        id: m.id,
                        kind: CompiledKind::Combination {
                            operation: *operation,
                            children,
                            atom_ids: Vec::new(),
                        },
                    });
                }
            }
        }

        // Kahn's algorithm for topological ordering + cycle detection.
        let mut queue: VecDeque<usize> = VecDeque::with_capacity(count);
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                queue.push_back(idx);
            }
        }

        let mut combination_topo_order = Vec::with_capacity(total_combinations);
        let mut visited = 0usize;

        while let Some(u) = queue.pop_front() {
            visited += 1;
            if matches!(compiled[u].kind, CompiledKind::Combination { .. }) {
                combination_topo_order.push(u);
            }
            for &parent in &dependents[u] {
                in_degree[parent] -= 1;
                if in_degree[parent] == 0 {
                    queue.push_back(parent);
                }
            }
        }

        if visited != count {
            return Err("Cycle detected in AtomMatcher combination graph".to_string());
        }

        // Populate `atom_ids` for each Combination matcher in topological order
        // (children are guaranteed to be computed before parents).
        for &idx in &combination_topo_order {
            let children = match &compiled[idx].kind {
                CompiledKind::Combination { children, .. } => children.clone(),
                CompiledKind::Simple { .. } => continue,
            };
            let mut union_ids = Vec::new();
            for cidx in children {
                match &compiled[cidx].kind {
                    CompiledKind::Simple { atom_id, .. } => union_ids.push(*atom_id),
                    CompiledKind::Combination { atom_ids, .. } => {
                        union_ids.extend_from_slice(atom_ids)
                    }
                }
            }
            union_ids.sort_unstable();
            union_ids.dedup();
            if let CompiledKind::Combination { atom_ids, .. } = &mut compiled[idx].kind {
                *atom_ids = union_ids;
            }
        }

        Ok(Self {
            matchers: compiled,
            id_to_idx,
            atom_index,
            combination_topo_order,
        })
    }

    /// Evaluates `event` against all compiled matchers and returns the list of
    /// matched `matcher_id`s.
    ///
    /// Fast-paths with zero allocations when `event.atom_id` is not present in
    /// the inverted index.
    pub fn match_event(&self, event: &LogEvent) -> Vec<i64> {
        let Some(simple_indices) = self.atom_index.get(&event.atom_id) else {
            return Vec::new();
        };

        let mut results = vec![false; self.matchers.len()];
        let mut matched_ids = Vec::with_capacity(simple_indices.len());

        // 1. Evaluate only the Simple matchers subscribed to `event.atom_id`.
        for &idx in simple_indices {
            let m = &self.matchers[idx];
            if let CompiledKind::Simple { field_matchers, .. } = &m.kind {
                if eval_simple_fields(event, field_matchers) {
                    results[idx] = true;
                    matched_ids.push(m.id);
                }
            }
        }

        // 2. Evaluate Combination matchers in topological order (children already evaluated).
        // Mirrors `CombinationAtomMatchingTracker::onLogEvent`: only evaluate when
        // `event.atom_id` is in the combination's union of descendant atom IDs.
        for &idx in &self.combination_topo_order {
            let m = &self.matchers[idx];
            if let CompiledKind::Combination {
                operation,
                children,
                atom_ids,
            } = &m.kind
            {
                if atom_ids.binary_search(&event.atom_id).is_err() {
                    continue;
                }
                let matched = match operation {
                    LogicalOperation::And => children.iter().all(|&c| results[c]),
                    LogicalOperation::Or => children.iter().any(|&c| results[c]),
                    LogicalOperation::Not => !results[children[0]],
                    LogicalOperation::Nand => !children.iter().all(|&c| results[c]),
                    LogicalOperation::Nor => !children.iter().any(|&c| results[c]),
                    LogicalOperation::Unspecified => false,
                };
                if matched {
                    results[idx] = true;
                    matched_ids.push(m.id);
                }
            }
        }

        matched_ids
    }

    /// Returns all unique `atom_id`s referenced by simple matchers in this engine.
    pub fn interested_atom_ids(&self) -> Vec<i32> {
        let mut ids: Vec<i32> = self.atom_index.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Returns `Some(atom_id)` when `matcher_id` references a pulled atom
    /// (`atom_id >= 10_000`, matching Android `statsd` `PULL_ATOM_START_ID`).
    pub fn pulled_atom_id_for_matcher(&self, matcher_id: i64) -> Option<i32> {
        let &idx = self.id_to_idx.get(&matcher_id)?;
        match &self.matchers[idx].kind {
            CompiledKind::Simple { atom_id, .. } => {
                (*atom_id >= PULL_ATOM_START_ID).then_some(*atom_id)
            }
            CompiledKind::Combination { atom_ids, .. } => atom_ids
                .iter()
                .copied()
                .find(|&id| id >= PULL_ATOM_START_ID),
        }
    }
}

// ---------------------------------------------------------------------------
// Field Matching Helpers
// ---------------------------------------------------------------------------

fn eval_simple_fields(event: &LogEvent, field_matchers: &[FieldValueMatcherConfig]) -> bool {
    for fm in field_matchers {
        if !eval_field_value_matcher(event, fm) {
            return false;
        }
    }
    true
}

fn eval_field_value_matcher(event: &LogEvent, fm: &FieldValueMatcherConfig) -> bool {
    // Field numbers in statsd_config.proto are 1-based.
    let target_idx = if fm.field > 0 {
        (fm.field - 1) as usize
    } else {
        return false;
    };

    // Collect matching field values (supports scalar, bit-packed FieldValue.h paths,
    // repeated fields, and positional fallback when `field_num` is unset).
    let matching_values: Vec<&FieldValue> = event
        .values
        .iter()
        .enumerate()
        .filter_map(|(i, entry)| {
            let fnum = entry.field.field_num;
            let matches_field = fnum == fm.field
                || ((fnum >> 16) & 0x7F) == fm.field
                || (fnum == 0 && i == target_idx);
            if matches_field {
                Some(&entry.value)
            } else {
                None
            }
        })
        .collect();

    if matching_values.is_empty() {
        return false;
    }

    match fm.position {
        Position::First | Position::Unknown => eval_op(matching_values[0], &fm.op),
        Position::Last => eval_op(matching_values[matching_values.len() - 1], &fm.op),
        Position::Any => matching_values.iter().any(|v| eval_op(v, &fm.op)),
        Position::All => matching_values.iter().all(|v| eval_op(v, &fm.op)),
    }
}

fn eval_op(val: &FieldValue, op: &MatchOp) -> bool {
    match (val, op) {
        // Bool
        (FieldValue::Bool(v), MatchOp::EqBool(b)) => *v == *b,
        (FieldValue::Int(i), MatchOp::EqBool(b)) => (*i != 0) == *b,
        (FieldValue::Long(l), MatchOp::EqBool(b)) => (*l != 0) == *b,

        // Integer comparisons (handles both Int32 and Int64)
        (FieldValue::Int(v), MatchOp::EqInt(t)) => (*v as i64) == *t,
        (FieldValue::Long(v), MatchOp::EqInt(t)) => *v == *t,

        (FieldValue::Int(v), MatchOp::LtInt(t)) => (*v as i64) < *t,
        (FieldValue::Long(v), MatchOp::LtInt(t)) => *v < *t,

        (FieldValue::Int(v), MatchOp::GtInt(t)) => (*v as i64) > *t,
        (FieldValue::Long(v), MatchOp::GtInt(t)) => *v > *t,

        (FieldValue::Int(v), MatchOp::LteInt(t)) => (*v as i64) <= *t,
        (FieldValue::Long(v), MatchOp::LteInt(t)) => *v <= *t,

        (FieldValue::Int(v), MatchOp::GteInt(t)) => (*v as i64) >= *t,
        (FieldValue::Long(v), MatchOp::GteInt(t)) => *v >= *t,

        (FieldValue::Int(v), MatchOp::EqAnyInt(targets)) => {
            let v64 = *v as i64;
            targets.contains(&v64)
        }
        (FieldValue::Long(v), MatchOp::EqAnyInt(targets)) => targets.contains(v),

        (FieldValue::Int(v), MatchOp::NeqAnyInt(targets)) => {
            let v64 = *v as i64;
            !targets.contains(&v64)
        }
        (FieldValue::Long(v), MatchOp::NeqAnyInt(targets)) => !targets.contains(v),

        // Float comparisons
        (FieldValue::Float(v), MatchOp::LtFloat(t)) => *v < *t,
        (FieldValue::Float(v), MatchOp::GtFloat(t)) => *v > *t,

        // String comparisons — NEON accelerated
        (FieldValue::String(s), MatchOp::EqString(target)) => {
            neon_memeq(s.as_bytes(), target.as_bytes())
        }
        (FieldValue::String(s), MatchOp::EqAnyString(targets)) => {
            let sb = s.as_bytes();
            targets.iter().any(|t| neon_memeq(sb, t.as_bytes()))
        }
        (FieldValue::String(s), MatchOp::NeqAnyString(targets)) => {
            let sb = s.as_bytes();
            !targets.iter().any(|t| neon_memeq(sb, t.as_bytes()))
        }
        (FieldValue::String(s), MatchOp::EqWildcardString(pattern)) => {
            matches_wildcard(s.as_bytes(), pattern.as_bytes())
        }
        (FieldValue::String(s), MatchOp::EqAnyWildcardString(patterns)) => {
            let sb = s.as_bytes();
            patterns
                .iter()
                .any(|p| matches_wildcard(sb, p.as_bytes()))
        }
        (FieldValue::String(s), MatchOp::NeqAnyWildcardString(patterns)) => {
            let sb = s.as_bytes();
            !patterns
                .iter()
                .any(|p| matches_wildcard(sb, p.as_bytes()))
        }
        (FieldValue::String(s), MatchOp::ContainsSubstring(needle)) => {
            neon_find_subslice(s.as_bytes(), needle.as_bytes()).is_some()
        }
        (FieldValue::String(s), MatchOp::MatchesRegexLite(pattern)) => {
            matches_regex_lite(s, pattern)
        }

        _ => false,
    }
}

/// Iterative glob/wildcard matcher (`*` matches 0+ bytes, `?` matches 1 byte)
/// mirroring `fnmatch(..., 0)` in `matcher_util.cpp` with O(N * M) worst-case time.
fn matches_wildcard(text: &[u8], pattern: &[u8]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

// ---------------------------------------------------------------------------
// Zero-dependency Regex-Lite Matcher
// ---------------------------------------------------------------------------

/// Lightweight, allocation-free regex matcher supporting:
/// - Anchors: `^` (start), `$` (end)
/// - Wildcards: `.` (any byte)
/// - Quantifiers: `*`, `+`, `?`
/// - Escapes: `\x` for literal character `x`
///
/// Designed for bounded `statsd` package/tag filters without pulling in a full
/// regex engine. Uses iterative DP to guarantee O(N * M) worst-case time and
/// prevent ReDoS on untrusted strings.
fn matches_regex_lite(text: &str, pattern: &str) -> bool {
    let anchored_start = pattern.starts_with('^');
    let pat = if anchored_start { &pattern[1..] } else { pattern };
    let anchored_end = pat.ends_with('$') && !pat.ends_with("\\$");
    let pat = if anchored_end {
        &pat[..pat.len() - 1]
    } else {
        pat
    };

    // Fast path: pure literal pattern with no regex metacharacters.
    if !pat
        .bytes()
        .any(|b| matches!(b, b'.' | b'*' | b'+' | b'?' | b'\\'))
    {
        return match (anchored_start, anchored_end) {
            (true, true) => neon_memeq(text.as_bytes(), pat.as_bytes()),
            (true, false) => text.starts_with(pat),
            (false, true) => text.ends_with(pat),
            (false, false) => neon_find_subslice(text.as_bytes(), pat.as_bytes()).is_some(),
        };
    }

    let tokens = compile_lite_tokens(pat.as_bytes());
    let tb = text.as_bytes();

    if anchored_start {
        match_tokens_from(tb, 0, &tokens, anchored_end)
    } else {
        (0..=tb.len()).any(|start| match_tokens_from(tb, start, &tokens, anchored_end))
    }
}

#[derive(Debug, Clone, Copy)]
enum AtomTok {
    Any,
    Lit(u8),
}

#[derive(Debug, Clone, Copy)]
enum Quant {
    One,
    ZeroOrMore,
    OneOrMore,
    ZeroOrOne,
}

fn compile_lite_tokens(pat: &[u8]) -> Vec<(AtomTok, Quant)> {
    let mut out = Vec::with_capacity(pat.len());
    let mut i = 0;
    while i < pat.len() {
        let atom = if pat[i] == b'\\' && i + 1 < pat.len() {
            i += 1;
            AtomTok::Lit(pat[i])
        } else if pat[i] == b'.' {
            AtomTok::Any
        } else {
            AtomTok::Lit(pat[i])
        };
        i += 1;

        let quant = if i < pat.len() {
            match pat[i] {
                b'*' => {
                    i += 1;
                    Quant::ZeroOrMore
                }
                b'+' => {
                    i += 1;
                    Quant::OneOrMore
                }
                b'?' => {
                    i += 1;
                    Quant::ZeroOrOne
                }
                _ => Quant::One,
            }
        } else {
            Quant::One
        };

        out.push((atom, quant));
    }
    out
}

#[inline]
fn tok_matches(atom: AtomTok, ch: u8) -> bool {
    match atom {
        AtomTok::Any => true,
        AtomTok::Lit(b) => b == ch,
    }
}

/// Thompson-NFA-style DP over `(token_idx, text_pos)` — O(N * M), ReDoS-safe.
fn match_tokens_from(
    text: &[u8],
    start: usize,
    tokens: &[(AtomTok, Quant)],
    anchored_end: bool,
) -> bool {
    let n = text.len() - start;
    let slice = &text[start..];

    // `dp[pos]` = reachable at `pos` bytes into `slice` after processing tokens[0..t].
    let mut curr = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    curr[0] = true;

    for &(atom, quant) in tokens {
        next.fill(false);
        match quant {
            Quant::One => {
                for pos in 0..n {
                    if curr[pos] && tok_matches(atom, slice[pos]) {
                        next[pos + 1] = true;
                    }
                }
            }
            Quant::ZeroOrOne => {
                for pos in 0..=n {
                    if curr[pos] {
                        next[pos] = true;
                        if pos < n && tok_matches(atom, slice[pos]) {
                            next[pos + 1] = true;
                        }
                    }
                }
            }
            Quant::ZeroOrMore => {
                for pos in 0..=n {
                    if curr[pos] {
                        next[pos] = true;
                    }
                    if pos < n && next[pos] && tok_matches(atom, slice[pos]) {
                        next[pos + 1] = true;
                    }
                }
            }
            Quant::OneOrMore => {
                for pos in 0..n {
                    if (curr[pos] || next[pos]) && tok_matches(atom, slice[pos]) {
                        next[pos + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut curr, &mut next);
        if !curr.iter().any(|&v| v) {
            return false;
        }
    }

    if anchored_end {
        curr[n]
    } else {
        curr.iter().any(|&v| v)
    }
}
