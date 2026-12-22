//! Condition tracker engine for Android 17 `statsd` (Pure Rust rewrite).
//!
//! Implements `SimplePredicate` (start/stop/stop_all matchers with optional nesting count,
//! initial value, and dimension slicing) and `CombinationPredicate` (acyclic DAG of
//! `AND`, `OR`, `NOT`, `NAND`, `NOR` operations) with strict per-tracker key bounds.

use std::collections::VecDeque;

use crate::config_model::{
    FieldMatcherConfig, InitialValue, LogicalOperation, PredicateConfig, PredicateKind,
};
use crate::simd::FastMap;
use crate::types::{HashableDimensionKey, HashableValue, LogEvent};

/// Strict upper bound on tracked dimension keys per condition tracker to prevent memory leaks.
pub const MAX_CONDITION_KEYS: usize = 4096;

/// Three-valued condition state matching Android `statsd` semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionState {
    Unknown,
    False,
    True,
}

impl From<InitialValue> for ConditionState {
    #[inline]
    fn from(value: InitialValue) -> Self {
        match value {
            InitialValue::Unknown => ConditionState::Unknown,
            InitialValue::False => ConditionState::False,
        }
    }
}

impl ConditionState {
    #[inline]
    pub fn is_true(self) -> bool {
        matches!(self, ConditionState::True)
    }

    /// Kleene logical negation (`NOT`).
    #[inline]
    pub fn not(self) -> Self {
        match self {
            ConditionState::True => ConditionState::False,
            ConditionState::False => ConditionState::True,
            ConditionState::Unknown => ConditionState::Unknown,
        }
    }

    /// Evaluates a `LogicalOperation` over a slice of child `ConditionState` values.
    pub fn combine(op: LogicalOperation, children: &[ConditionState]) -> Self {
        if children.is_empty() {
            return ConditionState::Unknown;
        }
        match op {
            LogicalOperation::Not => children[0].not(),
            LogicalOperation::And => Self::eval_and(children),
            LogicalOperation::Or => Self::eval_or(children),
            LogicalOperation::Nand => Self::eval_and(children).not(),
            LogicalOperation::Nor => Self::eval_or(children).not(),
            LogicalOperation::Unspecified => ConditionState::Unknown,
        }
    }

    #[inline]
    fn eval_and(children: &[ConditionState]) -> Self {
        let mut has_unknown = false;
        for &state in children {
            match state {
                ConditionState::False => return ConditionState::False,
                ConditionState::Unknown => has_unknown = true,
                ConditionState::True => {}
            }
        }
        if has_unknown {
            ConditionState::Unknown
        } else {
            ConditionState::True
        }
    }

    #[inline]
    fn eval_or(children: &[ConditionState]) -> Self {
        let mut has_unknown = false;
        for &state in children {
            match state {
                ConditionState::True => return ConditionState::True,
                ConditionState::Unknown => has_unknown = true,
                ConditionState::False => {}
            }
        }
        if has_unknown {
            ConditionState::Unknown
        } else {
            ConditionState::False
        }
    }
}

/// Returns whether a `FieldMatcherConfig` specifies at least one output dimension field.
fn matcher_has_dimensions(matcher: &FieldMatcherConfig) -> bool {
    if matcher.children.is_empty() {
        matcher.field > 0
    } else {
        matcher.children.iter().any(|c| c.field > 0)
    }
}

/// Extracts a `HashableDimensionKey` from `event` using a `FieldMatcherConfig`.
fn extract_dim_key_from_matcher(
    event: &LogEvent,
    matcher: &FieldMatcherConfig,
) -> HashableDimensionKey {
    let mut values: Vec<(i32, HashableValue)> = Vec::new();
    let has_explicit_field_nums = event.values.iter().any(|e| e.field.field_num > 0);

    let push_field = |field_num: i32, out: &mut Vec<(i32, HashableValue)>| {
        if field_num <= 0 {
            return;
        }
        let entry = if has_explicit_field_nums {
            event.values.iter().find(|e| e.field.field_num == field_num)
        } else {
            event.values.get((field_num - 1) as usize)
        };
        if let Some(entry) = entry {
            out.push((field_num, entry.value.to_hashable()));
        }
    };

    if matcher.children.is_empty() {
        push_field(matcher.field, &mut values);
    } else {
        values.reserve(matcher.children.len());
        for child in &matcher.children {
            push_field(child.field, &mut values);
        }
    }

    HashableDimensionKey { values }
}

#[derive(Clone, Copy, Debug)]
struct SimpleEntry {
    count: u32,
    state: ConditionState,
}

#[derive(Debug)]
struct SimpleTracker {
    id: i64,
    start_matcher: Option<i64>,
    stop_matcher: Option<i64>,
    stop_all_matcher: Option<i64>,
    count_nesting: bool,
    initial_value: ConditionState,
    dimensions: Option<FieldMatcherConfig>,
    sliced: bool,
    states: FastMap<HashableDimensionKey, SimpleEntry>,
}

impl SimpleTracker {
    fn get_state(&self, dim_key: &HashableDimensionKey) -> ConditionState {
        if !self.sliced {
            // Unsliced trackers always store state under the default empty key.
            return self
                .states
                .get(&HashableDimensionKey::default())
                .map(|e| e.state)
                .unwrap_or(self.initial_value);
        }
        if let Some(entry) = self.states.get(dim_key) {
            return entry.state;
        }
        if dim_key.values.is_empty() {
            // Mirror C++ SimpleConditionTracker: unsliced query against a sliced predicate
            // is True if any tracked dimension is currently True.
            if self.states.values().any(|e| e.state == ConditionState::True) {
                return ConditionState::True;
            }
        }
        self.initial_value
    }

    fn extract_dim_key(&self, event: &LogEvent) -> HashableDimensionKey {
        if let Some(ref matcher) = self.dimensions {
            if self.sliced {
                return extract_dim_key_from_matcher(event, matcher);
            }
        }
        HashableDimensionKey::default()
    }

    /// Processes a single matched event for this simple predicate and appends any state transitions.
    ///
    /// Mirrors C++ `SimpleConditionTracker::evaluateCondition` priority: `stop_all > stop > start`.
    fn on_matched(
        &mut self,
        event: &LogEvent,
        matched_ids: &[i64],
        out_transitions: &mut Vec<(i64, HashableDimensionKey, ConditionState)>,
    ) {
        let is_stop_all = self
            .stop_all_matcher
            .is_some_and(|m| matched_ids.contains(&m));
        let is_stop = self
            .stop_matcher
            .is_some_and(|m| matched_ids.contains(&m));
        let is_start = self
            .start_matcher
            .is_some_and(|m| matched_ids.contains(&m));

        // 1. Highest priority: stop_all transitions every active key to False, clears all
        //    tracked entries (zero leaks), and sets default initial_value to False.
        if is_stop_all {
            let default_key = HashableDimensionKey::default();
            let mut emitted_default = false;
            for (key, entry) in self.states.drain() {
                if entry.state != ConditionState::False {
                    if key == default_key {
                        emitted_default = true;
                    }
                    out_transitions.push((self.id, key, ConditionState::False));
                }
            }
            let prev_initial = self.initial_value;
            self.initial_value = ConditionState::False;
            if prev_initial != ConditionState::False && !emitted_default {
                out_transitions.push((self.id, default_key, ConditionState::False));
            }
            return;
        }

        if !is_stop && !is_start {
            return;
        }

        let dim_key = self.extract_dim_key(event);

        // 2. Second priority: stop matcher (takes precedence over start on the same event).
        if is_stop {
            let mut should_remove = false;
            if let Some(entry) = self.states.get_mut(&dim_key) {
                let prev = entry.state;
                if entry.count > 0 {
                    if self.count_nesting {
                        entry.count -= 1;
                    } else {
                        entry.count = 0;
                    }
                    if entry.count == 0 {
                        entry.state = ConditionState::False;
                    }
                }
                if entry.state != prev {
                    out_transitions.push((self.id, dim_key.clone(), entry.state));
                }
                if entry.count == 0 && entry.state == self.initial_value {
                    should_remove = true;
                }
            } else if self.initial_value != ConditionState::False
                && self.states.len() < MAX_CONDITION_KEYS
            {
                self.states.insert(
                    dim_key.clone(),
                    SimpleEntry {
                        count: 0,
                        state: ConditionState::False,
                    },
                );
                out_transitions.push((self.id, dim_key.clone(), ConditionState::False));
            }

            if should_remove {
                self.states.remove(&dim_key);
            }
            return;
        }

        // 3. Third priority: start matcher.
        if is_start {
            if let Some(entry) = self.states.get_mut(&dim_key) {
                let prev = entry.state;
                if self.count_nesting {
                    entry.count = entry.count.saturating_add(1);
                } else {
                    entry.count = 1;
                }
                entry.state = ConditionState::True;
                if prev != ConditionState::True {
                    out_transitions.push((self.id, dim_key, ConditionState::True));
                }
            } else if self.states.len() < MAX_CONDITION_KEYS {
                let prev = self.initial_value;
                self.states.insert(
                    dim_key.clone(),
                    SimpleEntry {
                        count: 1,
                        state: ConditionState::True,
                    },
                );
                if prev != ConditionState::True {
                    out_transitions.push((self.id, dim_key, ConditionState::True));
                }
            }
        }
    }
}

#[derive(Debug)]
struct CombinationTracker {
    id: i64,
    operation: LogicalOperation,
    children: Vec<i64>,
    sliced: bool,
    default_state: ConditionState,
    states: FastMap<HashableDimensionKey, ConditionState>,
}

#[derive(Debug)]
enum TrackerNode {
    Simple(SimpleTracker),
    Combination(CombinationTracker),
}

impl TrackerNode {
    #[inline]
    fn default_state(&self) -> ConditionState {
        match self {
            TrackerNode::Simple(s) => s.initial_value,
            TrackerNode::Combination(c) => c.default_state,
        }
    }
}

/// Manages all simple and combination condition trackers for a statsd configuration.
#[derive(Debug)]
pub struct ConditionTrackerEngine {
    trackers: FastMap<i64, TrackerNode>,
    /// Maps each matcher ID to the simple predicate IDs that reference it.
    matcher_to_predicates: FastMap<i64, Vec<i64>>,
    /// Reverse DAG edges: child predicate ID -> parent combination predicate IDs.
    dependents: FastMap<i64, Vec<i64>>,
    /// Topological index of each predicate ID (children strictly before parents).
    topo_rank: FastMap<i64, usize>,
}

impl ConditionTrackerEngine {
    /// Builds a `ConditionTrackerEngine` from predicate configs and validates that the
    /// combination graph is an acyclic DAG with all child references present.
    pub fn new(predicates: &[PredicateConfig]) -> Result<Self, String> {
        let mut trackers: FastMap<i64, TrackerNode> = FastMap::default();
        let mut matcher_to_predicates: FastMap<i64, Vec<i64>> = FastMap::default();
        let mut dependents: FastMap<i64, Vec<i64>> = FastMap::default();
        let mut in_degree: FastMap<i64, usize> = FastMap::default();

        // Pass 1: register all predicates and verify uniqueness.
        for pred in predicates {
            if trackers.contains_key(&pred.id) {
                return Err(format!("Duplicate predicate id: {}", pred.id));
            }
            in_degree.insert(pred.id, 0);

            match &pred.kind {
                PredicateKind::Simple {
                    start,
                    stop,
                    stop_all,
                    count_nesting,
                    initial_value,
                    dimensions,
                } => {
                    let start_matcher = (*start != 0).then_some(*start);
                    let stop_matcher = (*stop != 0).then_some(*stop);
                    let stop_all_matcher = (*stop_all != 0).then_some(*stop_all);
                    let initial_state = ConditionState::from(*initial_value);
                    let sliced = dimensions
                        .as_ref()
                        .is_some_and(matcher_has_dimensions);

                    for matcher_id in [start_matcher, stop_matcher, stop_all_matcher]
                        .into_iter()
                        .flatten()
                    {
                        let list = matcher_to_predicates.entry(matcher_id).or_default();
                        if !list.contains(&pred.id) {
                            list.push(pred.id);
                        }
                    }

                    trackers.insert(
                        pred.id,
                        TrackerNode::Simple(SimpleTracker {
                            id: pred.id,
                            start_matcher,
                            stop_matcher,
                            stop_all_matcher,
                            count_nesting: *count_nesting,
                            initial_value: initial_state,
                            dimensions: dimensions.clone(),
                            sliced,
                            states: FastMap::default(),
                        }),
                    );
                }
                PredicateKind::Combination {
                    operation,
                    predicates: children,
                } => {
                    if children.is_empty() {
                        return Err(format!(
                            "Combination predicate {} has no child predicates",
                            pred.id
                        ));
                    }
                    if *operation == LogicalOperation::Not && children.len() != 1 {
                        return Err(format!(
                            "NOT combination predicate {} must have exactly 1 child, found {}",
                            pred.id,
                            children.len()
                        ));
                    }

                    trackers.insert(
                        pred.id,
                        TrackerNode::Combination(CombinationTracker {
                            id: pred.id,
                            operation: *operation,
                            children: children.clone(),
                            sliced: false,
                            default_state: ConditionState::Unknown,
                            states: FastMap::default(),
                        }),
                    );
                }
            }
        }

        // Pass 2: validate child references and construct dependency edges.
        for pred in predicates {
            if let PredicateKind::Combination {
                predicates: children,
                ..
            } = &pred.kind
            {
                for &child_id in children {
                    if !trackers.contains_key(&child_id) {
                        return Err(format!(
                            "Combination predicate {} references missing child predicate {}",
                            pred.id, child_id
                        ));
                    }
                    dependents.entry(child_id).or_default().push(pred.id);
                    *in_degree.entry(pred.id).or_insert(0) += 1;
                }
            }
        }

        // Pass 3: Kahn's algorithm for topological sort & cycle detection.
        let mut queue = VecDeque::new();
        for (&id, &deg) in &in_degree {
            if deg == 0 {
                queue.push_back(id);
            }
        }

        let mut topo_order = Vec::with_capacity(predicates.len());
        while let Some(id) = queue.pop_front() {
            topo_order.push(id);
            if let Some(parents) = dependents.get(&id) {
                for &parent_id in parents {
                    if let Some(deg) = in_degree.get_mut(&parent_id) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(parent_id);
                        }
                    }
                }
            }
        }

        if topo_order.len() != predicates.len() {
            return Err("Cycle detected in predicate combination DAG".to_string());
        }

        let mut topo_rank: FastMap<i64, usize> = FastMap::default();
        for (idx, &id) in topo_order.iter().enumerate() {
            topo_rank.insert(id, idx);
        }

        // Pass 4: compute `sliced` and `default_state` bottom-up in topological order.
        for &id in &topo_order {
            let (op, children) = match trackers.get(&id) {
                Some(TrackerNode::Combination(c)) => (c.operation, c.children.clone()),
                _ => continue,
            };

            let mut any_sliced = false;
            let mut child_defaults = Vec::with_capacity(children.len());
            for &child_id in &children {
                match trackers.get(&child_id) {
                    Some(TrackerNode::Simple(s)) => {
                        any_sliced |= s.sliced;
                        child_defaults.push(s.initial_value);
                    }
                    Some(TrackerNode::Combination(c)) => {
                        any_sliced |= c.sliced;
                        child_defaults.push(c.default_state);
                    }
                    None => {}
                }
            }

            let default_state = ConditionState::combine(op, &child_defaults);
            if let Some(TrackerNode::Combination(c)) = trackers.get_mut(&id) {
                c.sliced = any_sliced;
                c.default_state = default_state;
            }
        }

        Ok(Self {
            trackers,
            matcher_to_predicates,
            dependents,
            topo_rank,
        })
    }

    /// Processes an incoming `LogEvent` along with the IDs of all matchers that matched it.
    ///
    /// Returns all `(predicate_id, dim_key, new_state)` transitions triggered by this event
    /// across both simple and combination predicates, ordered topologically.
    pub fn on_matched_event(
        &mut self,
        event: &LogEvent,
        matched_ids: &[i64],
    ) -> Vec<(i64, HashableDimensionKey, ConditionState)> {
        if matched_ids.is_empty() {
            return Vec::new();
        }

        // Collect unique affected simple predicates.
        let mut candidate_simples: Vec<i64> = Vec::new();
        for &matcher_id in matched_ids {
            if let Some(preds) = self.matcher_to_predicates.get(&matcher_id) {
                for &pred_id in preds {
                    if !candidate_simples.contains(&pred_id) {
                        candidate_simples.push(pred_id);
                    }
                }
            }
        }

        if candidate_simples.is_empty() {
            return Vec::new();
        }

        let mut transitions: Vec<(i64, HashableDimensionKey, ConditionState)> = Vec::new();
        let mut dirty_combos: FastMap<i64, Vec<HashableDimensionKey>> = FastMap::default();

        // Step 1: update affected simple trackers.
        for pred_id in candidate_simples {
            let start_len = transitions.len();
            if let Some(TrackerNode::Simple(simple)) = self.trackers.get_mut(&pred_id) {
                simple.on_matched(event, matched_ids, &mut transitions);
            }

            if transitions.len() > start_len {
                if let Some(parents) = self.dependents.get(&pred_id) {
                    for &parent_id in parents {
                        let keys = dirty_combos.entry(parent_id).or_default();
                        for (_, dim_key, _) in &transitions[start_len..] {
                            if !keys.contains(dim_key) {
                                keys.push(dim_key.clone());
                            }
                        }
                    }
                }
            }
        }

        // Step 2: propagate transitions through combination predicates in topological order.
        while !dirty_combos.is_empty() {
            // Pick the dirty combination predicate with the smallest topological rank.
            let next_id = *dirty_combos
                .keys()
                .min_by_key(|id| self.topo_rank.get(id).copied().unwrap_or(usize::MAX))
                .expect("dirty_combos is non-empty");
            let changed_keys = dirty_combos.remove(&next_id).unwrap_or_default();

            let combo_transitions = self.reevaluate_combination(next_id, &changed_keys);
            if !combo_transitions.is_empty() {
                if let Some(parents) = self.dependents.get(&next_id) {
                    for &parent_id in parents {
                        let keys = dirty_combos.entry(parent_id).or_default();
                        for (_, dim_key, _) in &combo_transitions {
                            if !keys.contains(dim_key) {
                                keys.push(dim_key.clone());
                            }
                        }
                    }
                }
                transitions.extend(combo_transitions);
            }
        }

        transitions
    }

    /// Re-evaluates a combination predicate for the given set of affected dimension keys.
    fn reevaluate_combination(
        &mut self,
        combo_id: i64,
        changed_keys: &[HashableDimensionKey],
    ) -> Vec<(i64, HashableDimensionKey, ConditionState)> {
        let (op, children, sliced, prev_default_state) = match self.trackers.get(&combo_id) {
            Some(TrackerNode::Combination(c)) => {
                (c.operation, c.children.clone(), c.sliced, c.default_state)
            }
            _ => return Vec::new(),
        };

        // Recompute default_state from children in case a child SimpleTracker executed stop_all.
        let child_defaults: Vec<ConditionState> = children
            .iter()
            .map(|cid| {
                self.trackers
                    .get(cid)
                    .map(TrackerNode::default_state)
                    .unwrap_or(ConditionState::Unknown)
            })
            .collect();
        let new_default_state = ConditionState::combine(op, &child_defaults);

        // Determine all dimension keys to re-evaluate:
        // If an unsliced child changed (default key) and this combo is sliced, also re-evaluate
        // all currently tracked dimension keys in this combo.
        let mut eval_keys: Vec<HashableDimensionKey> = Vec::new();
        let default_key = HashableDimensionKey::default();

        if !sliced {
            eval_keys.push(default_key);
        } else {
            let mut include_existing = new_default_state != prev_default_state;
            for key in changed_keys {
                if key == &default_key {
                    include_existing = true;
                }
                if !eval_keys.contains(key) {
                    eval_keys.push(key.clone());
                }
            }
            if include_existing {
                if let Some(TrackerNode::Combination(c)) = self.trackers.get(&combo_id) {
                    for existing_key in c.states.keys() {
                        if !eval_keys.contains(existing_key) {
                            eval_keys.push(existing_key.clone());
                        }
                    }
                }
            }
        }

        let mut child_states = Vec::with_capacity(children.len());
        let mut updates: Vec<(HashableDimensionKey, ConditionState)> = Vec::new();

        for key in &eval_keys {
            child_states.clear();
            for &child_id in &children {
                child_states.push(self.get_condition_state(child_id, key));
            }
            let new_state = ConditionState::combine(op, &child_states);
            updates.push((key.clone(), new_state));
        }

        let mut emitted = Vec::new();
        if let Some(TrackerNode::Combination(combo)) = self.trackers.get_mut(&combo_id) {
            combo.default_state = new_default_state;
            for (key, new_state) in updates {
                let prev_state = combo
                    .states
                    .get(&key)
                    .copied()
                    .unwrap_or(prev_default_state);
                if new_state == prev_state {
                    if new_state == new_default_state {
                        combo.states.remove(&key);
                    }
                    continue;
                }

                if new_state == new_default_state {
                    combo.states.remove(&key);
                    emitted.push((combo.id, key, new_state));
                } else if combo.states.contains_key(&key) || combo.states.len() < MAX_CONDITION_KEYS
                {
                    combo.states.insert(key.clone(), new_state);
                    emitted.push((combo.id, key, new_state));
                }
            }
        }

        emitted
    }

    /// Returns the current `ConditionState` for `(predicate_id, dim_key)`.
    pub fn get_condition_state(
        &self,
        predicate_id: i64,
        dim_key: &HashableDimensionKey,
    ) -> ConditionState {
        match self.trackers.get(&predicate_id) {
            Some(TrackerNode::Simple(simple)) => simple.get_state(dim_key),
            Some(TrackerNode::Combination(combo)) => {
                let lookup_key = if combo.sliced {
                    dim_key
                } else {
                    return combo
                        .states
                        .get(&HashableDimensionKey::default())
                        .copied()
                        .unwrap_or(combo.default_state);
                };
                if let Some(&state) = combo.states.get(lookup_key) {
                    return state;
                }
                // Compute on demand when the key hasn't been cached yet (e.g., an unsliced child
                // transitioned while a sliced sibling hasn't materialized this key).
                let child_states: Vec<ConditionState> = combo
                    .children
                    .iter()
                    .map(|&cid| self.get_condition_state(cid, dim_key))
                    .collect();
                ConditionState::combine(combo.operation, &child_states)
            }
            None => ConditionState::Unknown,
        }
    }

    /// Convenience helper returning `true` iff the condition state is `ConditionState::True`.
    #[inline]
    pub fn is_condition_true(&self, predicate_id: i64, dim_key: &HashableDimensionKey) -> bool {
        self.get_condition_state(predicate_id, dim_key).is_true()
    }
}
