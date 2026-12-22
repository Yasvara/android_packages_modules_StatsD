//! Metrics Engine for Pure Rust Android 17 `statsd`.
//!
//! Implements `MetricManager` and all six statsd metric producers:
//! - `EventMetricProducer` (bounded ring buffer of matched events)
//! - `CountMetricProducer` (time-bucketed per-dimension counters)
//! - `DurationMetricProducer` (SUM / MAX duration aggregation across bucket & condition boundaries)
//! - `ValueMetricProducer` (min/max/sum/count with NEON SIMD batch aggregation & pulled-atom diffing)
//! - `GaugeMetricProducer` (`FIRST_N_SAMPLES`, `RANDOM_ONE_SAMPLE`, `ALL_CONDITION_CHANGES`)
//! - `KllMetricProducer` (compact quantile sketch with NEON SIMD stats & histogram binning)

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;

use crate::condition::{ConditionState, ConditionTrackerEngine};
use crate::config_model::*;
use crate::matcher::MatcherEngine;
use crate::proto_wire::ProtoWriter;
use crate::simd::{neon_histogram_bin_f32, neon_stats_i64, neon_sum_f64, FastMap};
use crate::state_tracker::StateManager;
use crate::types::{ConfigKey, FieldValue, HashableDimensionKey, LogEvent};
use crate::uid_map::UidMap;

pub const MAX_EVENTS: usize = 4096;
pub const MAX_DIMENSIONS_PER_METRIC: usize = 800;
pub const MAX_PAST_BUCKETS: usize = 100;
pub const MAX_GAUGE_SAMPLES_PER_BUCKET: usize = 100;
pub const MAX_VALUE_SAMPLES_PER_BUCKET: usize = 1024;
pub const MAX_KLL_SAMPLES_PER_BUCKET: usize = 4096;
pub const KLL_HISTOGRAM_BINS: usize = 64;
pub const DEFAULT_BUCKET_SIZE_NS: i64 = 5 * 60 * 1_000_000_000;
pub const SOFT_MEMORY_LIMIT_BYTES: usize = 100 * 1024;
pub const HARD_MEMORY_LIMIT_BYTES: usize = 500 * 1024;

mod wire {
    pub const REPORT_LIST_CONFIG_KEY: u32 = 1;
    pub const REPORT_LIST_REPORTS: u32 = 2;
    pub const CONFIG_KEY_UID: u32 = 1;
    pub const CONFIG_KEY_ID: u32 = 2;

    pub const REPORT_METRICS: u32 = 1;
    pub const REPORT_UID_MAP: u32 = 2;
    pub const REPORT_LAST_REPORT_ELAPSED_NANOS: u32 = 3;
    pub const REPORT_CURRENT_REPORT_ELAPSED_NANOS: u32 = 4;
    pub const REPORT_LAST_REPORT_WALL_CLOCK_NANOS: u32 = 5;
    pub const REPORT_CURRENT_REPORT_WALL_CLOCK_NANOS: u32 = 6;

    pub const LOG_REPORT_METRIC_ID: u32 = 1;
    pub const LOG_REPORT_EVENT_METRICS: u32 = 4;
    pub const LOG_REPORT_COUNT_METRICS: u32 = 5;
    pub const LOG_REPORT_DURATION_METRICS: u32 = 6;
    pub const LOG_REPORT_VALUE_METRICS: u32 = 7;
    pub const LOG_REPORT_GAUGE_METRICS: u32 = 8;
    pub const LOG_REPORT_TIME_BASE_NANOS: u32 = 9;
    pub const LOG_REPORT_BUCKET_SIZE_NANOS: u32 = 10;
    pub const LOG_REPORT_IS_ACTIVE: u32 = 14;
    pub const LOG_REPORT_KLL_METRICS: u32 = 16;
    pub const LOG_REPORT_DIMENSION_GUARDRAIL_HIT: u32 = 17;
    pub const LOG_REPORT_ESTIMATED_MEMORY_BYTES: u32 = 18;

    pub const WRAPPER_DATA: u32 = 1;

    pub const EVENT_ELAPSED_NANOS: u32 = 1;
    pub const EVENT_ATOM: u32 = 2;

    pub const DATA_DIMENSIONS_IN_WHAT: u32 = 1;
    pub const DATA_BUCKET_INFO: u32 = 3;
    pub const DATA_SLICE_BY_STATES: u32 = 6;

    pub const BUCKET_START_NANOS: u32 = 1;
    pub const BUCKET_END_NANOS: u32 = 2;
    pub const COUNT_BUCKET_COUNT: u32 = 3;
    pub const DURATION_BUCKET_NANOS: u32 = 3;
    pub const VALUE_BUCKET_VALUES: u32 = 9;
    pub const GAUGE_BUCKET_ATOM: u32 = 3;
    pub const GAUGE_BUCKET_ELAPSED_NANOS: u32 = 4;
    pub const KLL_BUCKET_SKETCHES: u32 = 3;

    pub const VALUE_INDEX: u32 = 1;
    pub const VALUE_LONG: u32 = 2;
    pub const VALUE_DOUBLE: u32 = 3;

    pub const KLL_METRIC_INDEX: u32 = 1;
    pub const KLL_SKETCH_BYTES: u32 = 2;

    pub const DIM_FIELD: u32 = 1;
    pub const DIM_VALUE_STR: u32 = 2;
    pub const DIM_VALUE_INT: u32 = 3;
    pub const DIM_VALUE_LONG: u32 = 4;
    pub const DIM_VALUE_BOOL: u32 = 5;
    pub const DIM_VALUE_FLOAT: u32 = 6;
    pub const DIM_VALUE_TUPLE: u32 = 7;

    pub const ATTRIBUTION_NODE_UID: u32 = 1;
    pub const ATTRIBUTION_NODE_TAG: u32 = 2;

    pub const STATE_ATOM_ID: u32 = 1;
    pub const STATE_VALUE_INT: u32 = 2;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DimensionValue {
    Int(i32),
    Long(i64),
    FloatBits(u32),
    DoubleBits(u64),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    AttributionChain(Vec<(i32, String)>),
}

impl DimensionValue {
    pub fn from_field_value(fv: &FieldValue) -> Self {
        match fv {
            FieldValue::Int(v) => Self::Int(*v),
            FieldValue::Long(v) => Self::Long(*v),
            FieldValue::Float(v) => Self::FloatBits(v.to_bits()),
            FieldValue::Double(v) => Self::DoubleBits(v.to_bits()),
            FieldValue::String(s) => Self::String(s.clone()),
            FieldValue::Bytes(b) => Self::Bytes(b.clone()),
            FieldValue::Bool(b) => Self::Bool(*b),
            FieldValue::AttributionChain(chain) => Self::AttributionChain(chain.clone()),
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::String(s) => s.capacity(),
                Self::Bytes(b) => b.capacity(),
                Self::AttributionChain(chain) => {
                    chain.capacity() * std::mem::size_of::<(i32, String)>()
                        + chain.iter().map(|(_, tag)| tag.capacity()).sum::<usize>()
                }
                _ => 0,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MetricDimensionKey {
    pub what_values: Vec<(i32, DimensionValue)>,
    pub state_values: Vec<(i32, i32)>,
}

impl MetricDimensionKey {
    pub fn estimated_bytes(&self) -> usize {
        let what_bytes: usize = self
            .what_values
            .iter()
            .map(|(_, v)| std::mem::size_of::<i32>() + v.estimated_bytes())
            .sum();
        std::mem::size_of::<Self>()
            + what_bytes
            + self.state_values.capacity() * std::mem::size_of::<(i32, i32)>()
    }
}

#[derive(Debug, Clone)]
pub struct EventRecord {
    pub elapsed_timestamp_ns: i64,
    pub atom_id: i32,
    pub encoded_atom: Vec<u8>,
}

impl EventRecord {
    pub fn from_log_event(event: &LogEvent) -> Self {
        let encoded_atom = encode_log_event_atom(event);
        Self {
            elapsed_timestamp_ns: event.elapsed_timestamp_ns,
            atom_id: event.atom_id,
            encoded_atom,
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.encoded_atom.capacity()
    }
}

#[derive(Debug, Clone)]
struct FastRng {
    state: u64,
}

impl FastRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[inline]
    fn gen_range(&mut self, upper: u64) -> u64 {
        if upper <= 1 {
            0
        } else {
            self.next_u64() % upper
        }
    }
}

#[inline]
fn bucket_start_for(time_base_ns: i64, bucket_size_ns: i64, ts_ns: i64) -> i64 {
    if bucket_size_ns <= 0 || ts_ns <= time_base_ns {
        return time_base_ns;
    }
    let idx = (ts_ns - time_base_ns) / bucket_size_ns;
    time_base_ns.saturating_add(idx.saturating_mul(bucket_size_ns))
}

fn resolve_bucket_size_ns(bucket_size_ns: i64) -> i64 {
    if bucket_size_ns > 0 {
        bucket_size_ns
    } else {
        DEFAULT_BUCKET_SIZE_NS
    }
}

fn collect_field_matcher_fields(fm: &Option<FieldMatcherConfig>) -> Vec<i32> {
    let Some(root) = fm else {
        return Vec::new();
    };
    if root.children.is_empty() {
        if root.field > 0 {
            vec![root.field]
        } else {
            Vec::new()
        }
    } else {
        root.children
            .iter()
            .filter_map(|c| if c.field > 0 { Some(c.field) } else { None })
            .collect()
    }
}

fn first_field_from_matcher(fm: &Option<FieldMatcherConfig>) -> i32 {
    let Some(root) = fm else {
        return 1;
    };
    if let Some(child) = root.children.first() {
        if child.field > 0 {
            return child.field;
        }
    }
    if root.field > 0 {
        root.field
    } else {
        1
    }
}

fn encode_log_event_atom(event: &LogEvent) -> Vec<u8> {
    let mut atom_writer = ProtoWriter::new();
    let mut inner = ProtoWriter::new();
    for (idx, field) in event.values.iter().enumerate() {
        let tag = (idx as u32) + 1;
        match &field.value {
            FieldValue::Int(v) => inner.write_i32(tag, *v),
            FieldValue::Long(v) => inner.write_i64(tag, *v),
            FieldValue::Float(v) => inner.write_f32(tag, *v),
            FieldValue::Double(v) => inner.write_f64(tag, *v),
            FieldValue::String(s) => inner.write_str(tag, s),
            FieldValue::Bytes(b) => inner.write_bytes(tag, b),
            FieldValue::Bool(b) => inner.write_bool(tag, *b),
            FieldValue::AttributionChain(chain) => {
                for (uid, node_tag) in chain {
                    let mut node = ProtoWriter::new();
                    node.write_i32(wire::ATTRIBUTION_NODE_UID, *uid);
                    if !node_tag.is_empty() {
                        node.write_str(wire::ATTRIBUTION_NODE_TAG, node_tag);
                    }
                    inner.write_bytes(tag, &node.into_bytes());
                }
            }
        }
    }
    let inner_bytes = inner.into_bytes();
    if event.atom_id > 0 {
        atom_writer.write_bytes(event.atom_id as u32, &inner_bytes);
    }
    atom_writer.into_bytes()
}

fn encode_dimension_key(writer: &mut ProtoWriter, key: &MetricDimensionKey) {
    if !key.what_values.is_empty() {
        let mut dim_buf = ProtoWriter::new();
        for (field_num, val) in &key.what_values {
            let mut leaf = ProtoWriter::new();
            leaf.write_i32(wire::DIM_FIELD, *field_num);
            match val {
                DimensionValue::Int(v) => leaf.write_i32(wire::DIM_VALUE_INT, *v),
                DimensionValue::Long(v) => leaf.write_i64(wire::DIM_VALUE_LONG, *v),
                DimensionValue::FloatBits(bits) => {
                    leaf.write_f32(wire::DIM_VALUE_FLOAT, f32::from_bits(*bits))
                }
                DimensionValue::DoubleBits(bits) => {
                    leaf.write_f32(wire::DIM_VALUE_FLOAT, f64::from_bits(*bits) as f32)
                }
                DimensionValue::String(s) => leaf.write_str(wire::DIM_VALUE_STR, s),
                DimensionValue::Bytes(b) => leaf.write_bytes(wire::DIM_VALUE_STR, b),
                DimensionValue::Bool(b) => leaf.write_bool(wire::DIM_VALUE_BOOL, *b),
                DimensionValue::AttributionChain(chain) => {
                    let mut tuple = ProtoWriter::new();
                    for (uid, node_tag) in chain {
                        let mut node_tuple = ProtoWriter::new();
                        let mut uid_leaf = ProtoWriter::new();
                        uid_leaf.write_i32(wire::DIM_FIELD, wire::ATTRIBUTION_NODE_UID as i32);
                        uid_leaf.write_i32(wire::DIM_VALUE_INT, *uid);
                        node_tuple.write_bytes(wire::DIM_VALUE_TUPLE, &uid_leaf.into_bytes());
                        if !node_tag.is_empty() {
                            let mut tag_leaf = ProtoWriter::new();
                            tag_leaf.write_i32(wire::DIM_FIELD, wire::ATTRIBUTION_NODE_TAG as i32);
                            tag_leaf.write_str(wire::DIM_VALUE_STR, node_tag);
                            node_tuple.write_bytes(wire::DIM_VALUE_TUPLE, &tag_leaf.into_bytes());
                        }
                        tuple.write_bytes(wire::DIM_VALUE_TUPLE, &node_tuple.into_bytes());
                    }
                    leaf.write_bytes(wire::DIM_VALUE_TUPLE, &tuple.into_bytes());
                }
            }
            dim_buf.write_bytes(wire::DIM_VALUE_TUPLE, &leaf.into_bytes());
        }
        writer.write_bytes(wire::DATA_DIMENSIONS_IN_WHAT, &dim_buf.into_bytes());
    }

    for (atom_id, state_val) in &key.state_values {
        let mut st = ProtoWriter::new();
        st.write_i32(wire::STATE_ATOM_ID, *atom_id);
        st.write_i32(wire::STATE_VALUE_INT, *state_val);
        writer.write_bytes(wire::DATA_SLICE_BY_STATES, &st.into_bytes());
    }
}

fn extract_primary_key(event: &LogEvent) -> HashableDimensionKey {
    let mut values = Vec::new();
    for f in &event.values {
        if f.is_primary {
            values.push((f.field.field_num, f.value.to_hashable()));
        }
    }
    HashableDimensionKey { values }
}

fn extract_dimension_key(
    event: &LogEvent,
    what_fields: &[i32],
    slice_state_ids: &[i64],
    state_manager: &StateManager,
    state_atom_ids: &FastMap<i64, i32>,
) -> MetricDimensionKey {
    let mut what_values = Vec::with_capacity(what_fields.len());
    for &field_num in what_fields {
        if field_num > 0 {
            if let Some(fv) = event.values.get((field_num - 1) as usize) {
                what_values.push((field_num, DimensionValue::from_field_value(&fv.value)));
            }
        }
    }

    let mut state_values = Vec::with_capacity(slice_state_ids.len());
    if !slice_state_ids.is_empty() {
        let primary_key = extract_primary_key(event);
        let empty_key = HashableDimensionKey::default();
        for &state_id in slice_state_ids {
            let state_val = state_manager
                .get_state(state_id, &primary_key)
                .or_else(|| state_manager.get_state(state_id, &empty_key))
                .and_then(|fv| fv.as_i64())
                .map(|v| v as i32);
            if let Some(val) = state_val {
                let atom_id = state_atom_ids.get(&state_id).copied().unwrap_or(0);
                state_values.push((atom_id, val));
            }
        }
    }

    MetricDimensionKey {
        what_values,
        state_values,
    }
}

fn extract_numeric_value(event: &LogEvent, value_field: i32) -> Option<(i64, f64, bool)> {
    let idx = if value_field > 0 {
        (value_field - 1) as usize
    } else {
        0
    };
    let field = event.values.get(idx)?;
    match &field.value {
        FieldValue::Int(v) => Some((*v as i64, *v as f64, false)),
        FieldValue::Long(v) => Some((*v, *v as f64, false)),
        FieldValue::Float(v) => Some((*v as i64, *v as f64, true)),
        FieldValue::Double(v) => Some((*v as i64, *v, true)),
        FieldValue::Bool(b) => {
            let n = i64::from(*b);
            Some((n, n as f64, false))
        }
        FieldValue::String(_) | FieldValue::Bytes(_) | FieldValue::AttributionChain(_) => None,
    }
}

fn pulled_atom_id_for_matcher(matchers: &[AtomMatcherConfig], matcher_id: i64) -> Option<i32> {
    const PULLED_ATOM_START: i32 = 10_000;
    let mut stack = vec![matcher_id];
    let mut visited = HashSet::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(cfg) = matchers.iter().find(|m| m.id == id) else {
            continue;
        };
        match &cfg.kind {
            AtomMatcherKind::Simple { atom_id, .. } => {
                if *atom_id >= PULLED_ATOM_START {
                    return Some(*atom_id);
                }
            }
            AtomMatcherKind::Combination { matchers: subs, .. } => {
                stack.extend(subs.iter().copied());
            }
        }
    }
    None
}

#[inline]
fn clamp_i128_to_i64(v: i128) -> i64 {
    v.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

// ============================================================================
// 1. EventMetricProducer
// ============================================================================

pub struct EventMetricProducer {
    pub metric_id: i64,
    pub what_matcher_id: i64,
    pub condition_id: Option<i64>,
    pub events: VecDeque<EventRecord>,
    pub dropped_events: u64,
    pub active: bool,
}

impl EventMetricProducer {
    pub fn new(config: &EventMetricConfig) -> Self {
        Self {
            metric_id: config.id,
            what_matcher_id: config.what,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            events: VecDeque::with_capacity(64),
            dropped_events: 0,
            active: true,
        }
    }

    pub fn on_matched_event(&mut self, event: &LogEvent, condition_true: bool) {
        if !self.active || !condition_true {
            return;
        }
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(EventRecord::from_log_event(event));
    }

    pub fn drop_oldest_half(&mut self) {
        let to_drop = self.events.len() / 2;
        for _ in 0..to_drop {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let elems: usize = self.events.iter().map(EventRecord::estimated_bytes).sum();
        std::mem::size_of::<Self>() + elems
    }

    pub fn write_stats_log_report(&mut self, writer: &mut ProtoWriter, erase_data: bool) {
        if self.events.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for rec in &self.events {
            let mut item = ProtoWriter::new();
            item.write_i64(wire::EVENT_ELAPSED_NANOS, rec.elapsed_timestamp_ns);
            item.write_bytes(wire::EVENT_ATOM, &rec.encoded_atom);
            wrapper.write_bytes(wire::WRAPPER_DATA, &item.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_EVENT_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.events.clear();
        }
    }
}

// ============================================================================
// 2. CountMetricProducer
// ============================================================================

#[derive(Debug, Clone)]
pub struct CountBucket {
    pub start_ns: i64,
    pub end_ns: i64,
    pub count: i64,
}

pub struct CountMetricProducer {
    pub metric_id: i64,
    pub what_matcher_id: i64,
    pub condition_id: Option<i64>,
    pub what_fields: Vec<i32>,
    pub slice_state_ids: Vec<i64>,
    pub time_base_ns: i64,
    pub bucket_size_ns: i64,
    pub current_bucket_start_ns: i64,
    pub current_bucket: FastMap<MetricDimensionKey, i64>,
    pub past_buckets: FastMap<MetricDimensionKey, VecDeque<CountBucket>>,
    pub dropped_dimensions: u64,
    pub active: bool,
}

impl CountMetricProducer {
    pub fn new(config: &CountMetricConfig, now_ns: i64) -> Self {
        let bucket_size_ns = resolve_bucket_size_ns(config.bucket.to_nanos());
        Self {
            metric_id: config.id,
            what_matcher_id: config.what,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            what_fields: collect_field_matcher_fields(&config.dimensions_in_what),
            slice_state_ids: config.slice_by_state.clone(),
            time_base_ns: now_ns,
            bucket_size_ns,
            current_bucket_start_ns: now_ns,
            current_bucket: FastMap::default(),
            past_buckets: FastMap::default(),
            dropped_dimensions: 0,
            active: true,
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        let bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
        if now_ns < bucket_end {
            return;
        }
        self.rotate_current_bucket(bucket_end);
        self.current_bucket_start_ns =
            bucket_start_for(self.time_base_ns, self.bucket_size_ns, now_ns);
    }

    fn rotate_current_bucket(&mut self, end_ns: i64) {
        let start_ns = self.current_bucket_start_ns;
        let drained = std::mem::take(&mut self.current_bucket);
        for (dim, count) in drained {
            if count == 0 {
                continue;
            }
            if !self.past_buckets.contains_key(&dim)
                && self.past_buckets.len() >= MAX_DIMENSIONS_PER_METRIC
            {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                continue;
            }
            let ring = self.past_buckets.entry(dim).or_default();
            if ring.len() >= MAX_PAST_BUCKETS {
                ring.pop_front();
            }
            ring.push_back(CountBucket {
                start_ns,
                end_ns,
                count,
            });
        }
    }

    pub fn on_matched_event(
        &mut self,
        event: &LogEvent,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active || !condition_true {
            return;
        }
        self.flush_if_needed(event.elapsed_timestamp_ns);
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        if !self.current_bucket.contains_key(&key)
            && self.current_bucket.len() >= MAX_DIMENSIONS_PER_METRIC
        {
            self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
            return;
        }
        let entry = self.current_bucket.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    pub fn trim_past_buckets(&mut self) {
        for ring in self.past_buckets.values_mut() {
            let to_drop = ring.len() / 2;
            for _ in 0..to_drop {
                ring.pop_front();
            }
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let cur: usize = self
            .current_bucket
            .keys()
            .map(|k| k.estimated_bytes() + std::mem::size_of::<i64>())
            .sum();
        let past: usize = self
            .past_buckets
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.capacity() * std::mem::size_of::<CountBucket>())
            .sum();
        std::mem::size_of::<Self>() + cur + past
    }

    pub fn write_stats_log_report(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
    ) {
        self.flush_if_needed(now_ns);
        if !self.current_bucket.is_empty() {
            self.rotate_current_bucket(now_ns.max(self.current_bucket_start_ns));
            self.current_bucket_start_ns = now_ns;
        }
        if self.past_buckets.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for (dim, buckets) in &self.past_buckets {
            if buckets.is_empty() {
                continue;
            }
            let mut data = ProtoWriter::new();
            encode_dimension_key(&mut data, dim);
            for b in buckets {
                let mut bi = ProtoWriter::new();
                bi.write_i64(wire::BUCKET_START_NANOS, b.start_ns);
                bi.write_i64(wire::BUCKET_END_NANOS, b.end_ns);
                bi.write_i64(wire::COUNT_BUCKET_COUNT, b.count);
                data.write_bytes(wire::DATA_BUCKET_INFO, &bi.into_bytes());
            }
            wrapper.write_bytes(wire::WRAPPER_DATA, &data.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_i64(wire::LOG_REPORT_TIME_BASE_NANOS, self.time_base_ns);
        report.write_i64(wire::LOG_REPORT_BUCKET_SIZE_NANOS, self.bucket_size_ns);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        if self.dropped_dimensions > 0 {
            report.write_bool(wire::LOG_REPORT_DIMENSION_GUARDRAIL_HIT, true);
        }
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_COUNT_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.past_buckets.clear();
        }
    }
}

// ============================================================================
// 3. DurationMetricProducer
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationAggregation {
    Sum,
    Max,
}

#[derive(Debug, Clone)]
pub struct DurationBucket {
    pub start_ns: i64,
    pub end_ns: i64,
    pub duration_ns: i64,
}

#[derive(Debug, Clone)]
struct ActiveDuration {
    start_ns: i64,
    span_accumulated_ns: i64,
    counting: bool,
    nesting: u32,
}

pub struct DurationMetricProducer {
    pub metric_id: i64,
    pub start_matcher_id: i64,
    pub stop_matcher_id: Option<i64>,
    pub stop_all_matcher_id: Option<i64>,
    pub condition_id: Option<i64>,
    pub aggregation: DurationAggregation,
    pub count_nesting: bool,
    pub what_fields: Vec<i32>,
    pub slice_state_ids: Vec<i64>,
    pub time_base_ns: i64,
    pub bucket_size_ns: i64,
    pub current_bucket_start_ns: i64,
    active_durations: FastMap<MetricDimensionKey, ActiveDuration>,
    current_bucket: FastMap<MetricDimensionKey, i64>,
    pub past_buckets: FastMap<MetricDimensionKey, VecDeque<DurationBucket>>,
    pub dropped_dimensions: u64,
    pub active: bool,
}

impl DurationMetricProducer {
    pub fn new(config: &DurationMetricConfig, predicates: &[PredicateConfig], now_ns: i64) -> Self {
        let bucket_size_ns = resolve_bucket_size_ns(config.bucket.to_nanos());
        let aggregation = match config.aggregation_type {
            DurationAggregationType::MaxSparse => DurationAggregation::Max,
            DurationAggregationType::Sum => DurationAggregation::Sum,
        };
        let (start_matcher_id, stop_matcher_id, stop_all_matcher_id, count_nesting) = predicates
            .iter()
            .find(|p| p.id == config.what)
            .and_then(|p| match &p.kind {
                PredicateKind::Simple {
                    start,
                    stop,
                    stop_all,
                    count_nesting,
                    ..
                } => Some((
                    *start,
                    if *stop != 0 { Some(*stop) } else { None },
                    if *stop_all != 0 { Some(*stop_all) } else { None },
                    *count_nesting,
                )),
                _ => None,
            })
            .unwrap_or((config.what, None, None, false));

        Self {
            metric_id: config.id,
            start_matcher_id,
            stop_matcher_id,
            stop_all_matcher_id,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            aggregation,
            count_nesting,
            what_fields: collect_field_matcher_fields(&config.dimensions_in_what),
            slice_state_ids: config.slice_by_state.clone(),
            time_base_ns: now_ns,
            bucket_size_ns,
            current_bucket_start_ns: now_ns,
            active_durations: FastMap::default(),
            current_bucket: FastMap::default(),
            past_buckets: FastMap::default(),
            dropped_dimensions: 0,
            active: true,
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        let mut bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
        if now_ns < bucket_end {
            return;
        }

        let mut steps = 0usize;
        while now_ns >= bucket_end && steps < MAX_PAST_BUCKETS {
            let keys: Vec<MetricDimensionKey> = self.active_durations.keys().cloned().collect();
            for key in keys {
                if let Some(ad) = self.active_durations.get_mut(&key) {
                    if ad.counting && bucket_end > ad.start_ns {
                        let delta = bucket_end.saturating_sub(ad.start_ns);
                        ad.span_accumulated_ns = ad.span_accumulated_ns.saturating_add(delta);
                        ad.start_ns = bucket_end;
                        let val = match self.aggregation {
                            DurationAggregation::Sum => delta,
                            DurationAggregation::Max => ad.span_accumulated_ns,
                        };
                        Self::record_bucket_value(
                            &mut self.current_bucket,
                            &mut self.dropped_dimensions,
                            key,
                            val,
                            self.aggregation,
                        );
                    }
                }
            }

            self.rotate_current_bucket(bucket_end);
            self.current_bucket_start_ns = bucket_end;
            bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
            steps += 1;
        }

        if now_ns >= bucket_end {
            let aligned = bucket_start_for(self.time_base_ns, self.bucket_size_ns, now_ns);
            for ad in self.active_durations.values_mut() {
                if ad.counting && aligned > ad.start_ns {
                    ad.start_ns = aligned;
                }
            }
            self.current_bucket.clear();
            self.current_bucket_start_ns = aligned;
        }
    }

    fn record_bucket_value(
        current_bucket: &mut FastMap<MetricDimensionKey, i64>,
        dropped_dimensions: &mut u64,
        key: MetricDimensionKey,
        value_ns: i64,
        agg: DurationAggregation,
    ) {
        if value_ns <= 0 {
            return;
        }
        if !current_bucket.contains_key(&key) && current_bucket.len() >= MAX_DIMENSIONS_PER_METRIC {
            *dropped_dimensions = dropped_dimensions.saturating_add(1);
            return;
        }
        let entry = current_bucket.entry(key).or_insert(0);
        match agg {
            DurationAggregation::Sum => *entry = entry.saturating_add(value_ns),
            DurationAggregation::Max => {
                if value_ns > *entry {
                    *entry = value_ns;
                }
            }
        }
    }

    fn rotate_current_bucket(&mut self, end_ns: i64) {
        let start_ns = self.current_bucket_start_ns;
        let drained = std::mem::take(&mut self.current_bucket);
        for (dim, duration_ns) in drained {
            if duration_ns <= 0 {
                continue;
            }
            if !self.past_buckets.contains_key(&dim)
                && self.past_buckets.len() >= MAX_DIMENSIONS_PER_METRIC
            {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                continue;
            }
            let ring = self.past_buckets.entry(dim).or_default();
            if ring.len() >= MAX_PAST_BUCKETS {
                ring.pop_front();
            }
            ring.push_back(DurationBucket {
                start_ns,
                end_ns,
                duration_ns,
            });
        }
    }

    pub fn on_start_event(
        &mut self,
        event: &LogEvent,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active {
            return;
        }
        let ts = event.elapsed_timestamp_ns;
        self.flush_if_needed(ts);
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        if let Some(ad) = self.active_durations.get_mut(&key) {
            if self.count_nesting {
                ad.nesting = ad.nesting.saturating_add(1);
            }
            if condition_true && !ad.counting {
                ad.start_ns = ts;
                ad.counting = true;
            }
        } else {
            if self.active_durations.len() >= MAX_DIMENSIONS_PER_METRIC {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                return;
            }
            self.active_durations.insert(
                key,
                ActiveDuration {
                    start_ns: ts,
                    span_accumulated_ns: 0,
                    counting: condition_true,
                    nesting: 1,
                },
            );
        }
    }

    pub fn on_stop_event(
        &mut self,
        event: &LogEvent,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active {
            return;
        }
        let ts = event.elapsed_timestamp_ns;
        self.flush_if_needed(ts);
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        let finished = if let Some(ad) = self.active_durations.get_mut(&key) {
            if self.count_nesting {
                ad.nesting = ad.nesting.saturating_sub(1);
                ad.nesting == 0
            } else {
                true
            }
        } else {
            false
        };
        if finished {
            if let Some(mut ad) = self.active_durations.remove(&key) {
                if ad.counting && ts > ad.start_ns {
                    let delta = ts.saturating_sub(ad.start_ns);
                    ad.span_accumulated_ns = ad.span_accumulated_ns.saturating_add(delta);
                    let recorded = match self.aggregation {
                        DurationAggregation::Sum => delta,
                        DurationAggregation::Max => ad.span_accumulated_ns,
                    };
                    Self::record_bucket_value(
                        &mut self.current_bucket,
                        &mut self.dropped_dimensions,
                        key,
                        recorded,
                        self.aggregation,
                    );
                } else if self.aggregation == DurationAggregation::Max && ad.span_accumulated_ns > 0
                {
                    Self::record_bucket_value(
                        &mut self.current_bucket,
                        &mut self.dropped_dimensions,
                        key,
                        ad.span_accumulated_ns,
                        self.aggregation,
                    );
                }
            }
        }
    }

    pub fn on_stop_all(&mut self, ts_ns: i64) {
        if !self.active {
            return;
        }
        self.flush_if_needed(ts_ns);
        let drained = std::mem::take(&mut self.active_durations);
        for (key, mut ad) in drained {
            if ad.counting && ts_ns > ad.start_ns {
                let delta = ts_ns.saturating_sub(ad.start_ns);
                ad.span_accumulated_ns = ad.span_accumulated_ns.saturating_add(delta);
                let recorded = match self.aggregation {
                    DurationAggregation::Sum => delta,
                    DurationAggregation::Max => ad.span_accumulated_ns,
                };
                Self::record_bucket_value(
                    &mut self.current_bucket,
                    &mut self.dropped_dimensions,
                    key,
                    recorded,
                    self.aggregation,
                );
            } else if self.aggregation == DurationAggregation::Max && ad.span_accumulated_ns > 0 {
                Self::record_bucket_value(
                    &mut self.current_bucket,
                    &mut self.dropped_dimensions,
                    key,
                    ad.span_accumulated_ns,
                    self.aggregation,
                );
            }
        }
    }

    pub fn on_condition_changed(&mut self, condition_true: bool, ts_ns: i64) {
        if !self.active {
            return;
        }
        self.flush_if_needed(ts_ns);
        let keys: Vec<MetricDimensionKey> = self.active_durations.keys().cloned().collect();
        for key in keys {
            if let Some(ad) = self.active_durations.get_mut(&key) {
                if condition_true && !ad.counting {
                    ad.start_ns = ts_ns;
                    ad.counting = true;
                } else if !condition_true && ad.counting {
                    if ts_ns > ad.start_ns {
                        let delta = ts_ns.saturating_sub(ad.start_ns);
                        ad.span_accumulated_ns = ad.span_accumulated_ns.saturating_add(delta);
                        let recorded = match self.aggregation {
                            DurationAggregation::Sum => delta,
                            DurationAggregation::Max => ad.span_accumulated_ns,
                        };
                        Self::record_bucket_value(
                            &mut self.current_bucket,
                            &mut self.dropped_dimensions,
                            key,
                            recorded,
                            self.aggregation,
                        );
                    }
                    ad.counting = false;
                }
            }
        }
    }

    pub fn trim_past_buckets(&mut self) {
        for ring in self.past_buckets.values_mut() {
            let to_drop = ring.len() / 2;
            for _ in 0..to_drop {
                ring.pop_front();
            }
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let act: usize = self
            .active_durations
            .keys()
            .map(|k| k.estimated_bytes() + std::mem::size_of::<ActiveDuration>())
            .sum();
        let cur: usize = self
            .current_bucket
            .keys()
            .map(|k| k.estimated_bytes() + std::mem::size_of::<i64>())
            .sum();
        let past: usize = self
            .past_buckets
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.capacity() * std::mem::size_of::<DurationBucket>())
            .sum();
        std::mem::size_of::<Self>() + act + cur + past
    }

    pub fn write_stats_log_report(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
    ) {
        self.flush_if_needed(now_ns);
        let keys: Vec<MetricDimensionKey> = self.active_durations.keys().cloned().collect();
        for key in keys {
            if let Some(ad) = self.active_durations.get_mut(&key) {
                if ad.counting && now_ns > ad.start_ns {
                    let delta = now_ns.saturating_sub(ad.start_ns);
                    ad.span_accumulated_ns = ad.span_accumulated_ns.saturating_add(delta);
                    ad.start_ns = now_ns;
                    let recorded = match self.aggregation {
                        DurationAggregation::Sum => delta,
                        DurationAggregation::Max => ad.span_accumulated_ns,
                    };
                    Self::record_bucket_value(
                        &mut self.current_bucket,
                        &mut self.dropped_dimensions,
                        key,
                        recorded,
                        self.aggregation,
                    );
                }
            }
        }
        if !self.current_bucket.is_empty() {
            self.rotate_current_bucket(now_ns.max(self.current_bucket_start_ns));
            self.current_bucket_start_ns = now_ns;
        }
        if self.past_buckets.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for (dim, buckets) in &self.past_buckets {
            if buckets.is_empty() {
                continue;
            }
            let mut data = ProtoWriter::new();
            encode_dimension_key(&mut data, dim);
            for b in buckets {
                let mut bi = ProtoWriter::new();
                bi.write_i64(wire::BUCKET_START_NANOS, b.start_ns);
                bi.write_i64(wire::BUCKET_END_NANOS, b.end_ns);
                bi.write_i64(wire::DURATION_BUCKET_NANOS, b.duration_ns);
                data.write_bytes(wire::DATA_BUCKET_INFO, &bi.into_bytes());
            }
            wrapper.write_bytes(wire::WRAPPER_DATA, &data.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_i64(wire::LOG_REPORT_TIME_BASE_NANOS, self.time_base_ns);
        report.write_i64(wire::LOG_REPORT_BUCKET_SIZE_NANOS, self.bucket_size_ns);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        if self.dropped_dimensions > 0 {
            report.write_bool(wire::LOG_REPORT_DIMENSION_GUARDRAIL_HIT, true);
        }
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_DURATION_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.past_buckets.clear();
        }
    }
}

// ============================================================================
// 4. ValueMetricProducer
// ============================================================================

#[derive(Debug, Clone)]
struct ValueAccumulator {
    min_i64: i64,
    max_i64: i64,
    sum_i64: i64,
    min_f64: f64,
    max_f64: f64,
    sum_f64: f64,
    count: u64,
    is_float: bool,
    samples_i64: Vec<i64>,
    samples_f64: Vec<f64>,
}

impl Default for ValueAccumulator {
    fn default() -> Self {
        Self {
            min_i64: i64::MAX,
            max_i64: i64::MIN,
            sum_i64: 0,
            min_f64: f64::INFINITY,
            max_f64: f64::NEG_INFINITY,
            sum_f64: 0.0,
            count: 0,
            is_float: false,
            samples_i64: Vec::new(),
            samples_f64: Vec::new(),
        }
    }
}

impl ValueAccumulator {
    fn push(&mut self, val_i64: i64, val_f64: f64, is_float: bool) {
        self.is_float |= is_float;
        if val_f64 < self.min_f64 {
            self.min_f64 = val_f64;
        }
        if val_f64 > self.max_f64 {
            self.max_f64 = val_f64;
        }
        if self.samples_i64.len() >= MAX_VALUE_SAMPLES_PER_BUCKET {
            self.fold_samples_simd();
        }
        self.samples_i64.push(val_i64);
        self.samples_f64.push(val_f64);
    }

    fn fold_samples_simd(&mut self) {
        if self.samples_i64.is_empty() {
            return;
        }
        let (batch_min, batch_max, batch_sum) = neon_stats_i64(&self.samples_i64);
        let batch_sum_f64 = neon_sum_f64(&self.samples_f64);
        if batch_min < self.min_i64 {
            self.min_i64 = batch_min;
        }
        if batch_max > self.max_i64 {
            self.max_i64 = batch_max;
        }
        self.sum_i64 = self.sum_i64.saturating_add(clamp_i128_to_i64(batch_sum));
        self.sum_f64 += batch_sum_f64;
        self.count = self.count.saturating_add(self.samples_i64.len() as u64);
        self.samples_i64.clear();
        self.samples_f64.clear();
    }

    fn finalize(mut self, start_ns: i64, end_ns: i64) -> Option<ValueBucket> {
        self.fold_samples_simd();
        if self.count == 0 {
            return None;
        }
        Some(ValueBucket {
            start_ns,
            end_ns,
            min_i64: self.min_i64,
            max_i64: self.max_i64,
            sum_i64: self.sum_i64,
            min_f64: self.min_f64,
            max_f64: self.max_f64,
            sum_f64: self.sum_f64,
            count: self.count,
            is_float: self.is_float,
        })
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.samples_i64.capacity() * std::mem::size_of::<i64>()
            + self.samples_f64.capacity() * std::mem::size_of::<f64>()
    }
}

#[derive(Debug, Clone)]
pub struct ValueBucket {
    pub start_ns: i64,
    pub end_ns: i64,
    pub min_i64: i64,
    pub max_i64: i64,
    pub sum_i64: i64,
    pub min_f64: f64,
    pub max_f64: f64,
    pub sum_f64: f64,
    pub count: u64,
    pub is_float: bool,
}

pub struct ValueMetricProducer {
    pub metric_id: i64,
    pub what_matcher_id: i64,
    pub pulled_atom_id: Option<i32>,
    pub condition_id: Option<i64>,
    pub value_field: i32,
    pub use_diff: bool,
    pub aggregation_type: ValueAggregationType,
    pub what_fields: Vec<i32>,
    pub slice_state_ids: Vec<i64>,
    pub time_base_ns: i64,
    pub bucket_size_ns: i64,
    pub current_bucket_start_ns: i64,
    current_bucket: FastMap<MetricDimensionKey, ValueAccumulator>,
    base_values: FastMap<MetricDimensionKey, (i64, f64)>,
    pub past_buckets: FastMap<MetricDimensionKey, VecDeque<ValueBucket>>,
    pub dropped_dimensions: u64,
    pub active: bool,
}

impl ValueMetricProducer {
    pub fn new(config: &ValueMetricConfig, pulled_atom_id: Option<i32>, now_ns: i64) -> Self {
        let bucket_size_ns = resolve_bucket_size_ns(config.bucket.to_nanos());
        Self {
            metric_id: config.id,
            what_matcher_id: config.what,
            pulled_atom_id,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            value_field: first_field_from_matcher(&config.value_field),
            use_diff: config.use_diff,
            aggregation_type: config.aggregation_type,
            what_fields: collect_field_matcher_fields(&config.dimensions_in_what),
            slice_state_ids: config.slice_by_state.clone(),
            time_base_ns: now_ns,
            bucket_size_ns,
            current_bucket_start_ns: now_ns,
            current_bucket: FastMap::default(),
            base_values: FastMap::default(),
            past_buckets: FastMap::default(),
            dropped_dimensions: 0,
            active: true,
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        let bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
        if now_ns < bucket_end {
            return;
        }
        self.rotate_current_bucket(bucket_end);
        self.current_bucket_start_ns =
            bucket_start_for(self.time_base_ns, self.bucket_size_ns, now_ns);
    }

    fn rotate_current_bucket(&mut self, end_ns: i64) {
        let start_ns = self.current_bucket_start_ns;
        let drained = std::mem::take(&mut self.current_bucket);
        for (dim, acc) in drained {
            let Some(bucket) = acc.finalize(start_ns, end_ns) else {
                continue;
            };
            if !self.past_buckets.contains_key(&dim)
                && self.past_buckets.len() >= MAX_DIMENSIONS_PER_METRIC
            {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                continue;
            }
            let ring = self.past_buckets.entry(dim).or_default();
            if ring.len() >= MAX_PAST_BUCKETS {
                ring.pop_front();
            }
            ring.push_back(bucket);
        }
    }

    pub fn on_matched_event(
        &mut self,
        event: &LogEvent,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active || !condition_true || self.pulled_atom_id.is_some() {
            return;
        }
        self.flush_if_needed(event.elapsed_timestamp_ns);
        let Some((vi, vf, is_float)) = extract_numeric_value(event, self.value_field) else {
            return;
        };
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        self.insert_sample(key, vi, vf, is_float);
    }

    pub fn on_pulled_data(
        &mut self,
        events: &[LogEvent],
        now_ns: i64,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active {
            return;
        }
        self.flush_if_needed(now_ns);

        for event in events {
            let Some((vi, vf, is_float)) = extract_numeric_value(event, self.value_field) else {
                continue;
            };
            let key = extract_dimension_key(
                event,
                &self.what_fields,
                &self.slice_state_ids,
                state_manager,
                state_atom_ids,
            );

            if self.use_diff {
                if let Some(&(prev_i, prev_f)) = self.base_values.get(&key) {
                    if condition_true {
                        let diff_i = vi.saturating_sub(prev_i);
                        let diff_f = vf - prev_f;
                        if diff_i >= 0 && diff_f >= 0.0 {
                            self.insert_sample(key.clone(), diff_i, diff_f, is_float);
                        }
                    }
                    self.base_values.insert(key, (vi, vf));
                } else if self.base_values.len() < MAX_DIMENSIONS_PER_METRIC {
                    self.base_values.insert(key, (vi, vf));
                } else {
                    self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                }
            } else if condition_true {
                self.insert_sample(key, vi, vf, is_float);
            }
        }
    }

    fn insert_sample(&mut self, key: MetricDimensionKey, vi: i64, vf: f64, is_float: bool) {
        if !self.current_bucket.contains_key(&key)
            && self.current_bucket.len() >= MAX_DIMENSIONS_PER_METRIC
        {
            self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
            return;
        }
        self.current_bucket
            .entry(key)
            .or_default()
            .push(vi, vf, is_float);
    }

    pub fn trim_past_buckets(&mut self) {
        for ring in self.past_buckets.values_mut() {
            let to_drop = ring.len() / 2;
            for _ in 0..to_drop {
                ring.pop_front();
            }
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let cur: usize = self
            .current_bucket
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.estimated_bytes())
            .sum();
        let base: usize = self
            .base_values
            .keys()
            .map(|k| k.estimated_bytes() + std::mem::size_of::<(i64, f64)>())
            .sum();
        let past: usize = self
            .past_buckets
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.capacity() * std::mem::size_of::<ValueBucket>())
            .sum();
        std::mem::size_of::<Self>() + cur + base + past
    }

    pub fn write_stats_log_report(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
    ) {
        self.flush_if_needed(now_ns);
        if !self.current_bucket.is_empty() {
            self.rotate_current_bucket(now_ns.max(self.current_bucket_start_ns));
            self.current_bucket_start_ns = now_ns;
        }
        if self.past_buckets.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for (dim, buckets) in &self.past_buckets {
            if buckets.is_empty() {
                continue;
            }
            let mut data = ProtoWriter::new();
            encode_dimension_key(&mut data, dim);
            for b in buckets {
                let mut bi = ProtoWriter::new();
                bi.write_i64(wire::BUCKET_START_NANOS, b.start_ns);
                bi.write_i64(wire::BUCKET_END_NANOS, b.end_ns);

                let mut val_msg = ProtoWriter::new();
                val_msg.write_i32(wire::VALUE_INDEX, 0);
                if b.is_float {
                    let out_f = match self.aggregation_type {
                        ValueAggregationType::Avg => b.sum_f64 / (b.count.max(1) as f64),
                        ValueAggregationType::Min => b.min_f64,
                        ValueAggregationType::Max => b.max_f64,
                        ValueAggregationType::Sum => b.sum_f64,
                    };
                    val_msg.write_f64(wire::VALUE_DOUBLE, out_f);
                } else {
                    let out_i = match self.aggregation_type {
                        ValueAggregationType::Avg => b.sum_i64 / (b.count.max(1) as i64),
                        ValueAggregationType::Min => b.min_i64,
                        ValueAggregationType::Max => b.max_i64,
                        ValueAggregationType::Sum => b.sum_i64,
                    };
                    val_msg.write_i64(wire::VALUE_LONG, out_i);
                }
                bi.write_bytes(wire::VALUE_BUCKET_VALUES, &val_msg.into_bytes());
                data.write_bytes(wire::DATA_BUCKET_INFO, &bi.into_bytes());
            }
            wrapper.write_bytes(wire::WRAPPER_DATA, &data.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_i64(wire::LOG_REPORT_TIME_BASE_NANOS, self.time_base_ns);
        report.write_i64(wire::LOG_REPORT_BUCKET_SIZE_NANOS, self.bucket_size_ns);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        if self.dropped_dimensions > 0 {
            report.write_bool(wire::LOG_REPORT_DIMENSION_GUARDRAIL_HIT, true);
        }
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_VALUE_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.past_buckets.clear();
        }
    }
}

// ============================================================================
// 5. GaugeMetricProducer
// ============================================================================

#[derive(Debug, Clone)]
pub struct GaugeBucket {
    pub start_ns: i64,
    pub end_ns: i64,
    pub samples: Vec<EventRecord>,
}

#[derive(Debug, Clone, Default)]
struct GaugeBucketBuilder {
    samples: Vec<EventRecord>,
    seen_count: u64,
}

impl GaugeBucketBuilder {
    fn estimated_bytes(&self) -> usize {
        let elems: usize = self.samples.iter().map(EventRecord::estimated_bytes).sum();
        std::mem::size_of::<Self>() + elems
    }
}

pub struct GaugeMetricProducer {
    pub metric_id: i64,
    pub what_matcher_id: i64,
    pub pulled_atom_id: Option<i32>,
    pub condition_id: Option<i64>,
    pub sampling_type: GaugeSamplingType,
    pub max_samples_per_bucket: usize,
    pub what_fields: Vec<i32>,
    pub slice_state_ids: Vec<i64>,
    pub time_base_ns: i64,
    pub bucket_size_ns: i64,
    pub current_bucket_start_ns: i64,
    current_bucket: FastMap<MetricDimensionKey, GaugeBucketBuilder>,
    pub past_buckets: FastMap<MetricDimensionKey, VecDeque<GaugeBucket>>,
    rng: FastRng,
    pub dropped_dimensions: u64,
    pub active: bool,
}

impl GaugeMetricProducer {
    pub fn new(config: &GaugeMetricConfig, pulled_atom_id: Option<i32>, now_ns: i64) -> Self {
        let bucket_size_ns = resolve_bucket_size_ns(config.bucket.to_nanos());
        let max_samples = (config.max_num_gauge_atoms_per_bucket.max(1) as usize)
            .clamp(1, MAX_GAUGE_SAMPLES_PER_BUCKET);
        Self {
            metric_id: config.id,
            what_matcher_id: config.what,
            pulled_atom_id,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            sampling_type: config.sampling_type,
            max_samples_per_bucket: max_samples,
            what_fields: collect_field_matcher_fields(&config.dimensions_in_what),
            slice_state_ids: Vec::new(),
            time_base_ns: now_ns,
            bucket_size_ns,
            current_bucket_start_ns: now_ns,
            current_bucket: FastMap::default(),
            past_buckets: FastMap::default(),
            rng: FastRng::new((config.id as u64) ^ (now_ns as u64)),
            dropped_dimensions: 0,
            active: true,
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        let bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
        if now_ns < bucket_end {
            return;
        }
        self.rotate_current_bucket(bucket_end);
        self.current_bucket_start_ns =
            bucket_start_for(self.time_base_ns, self.bucket_size_ns, now_ns);
    }

    fn rotate_current_bucket(&mut self, end_ns: i64) {
        let start_ns = self.current_bucket_start_ns;
        let drained = std::mem::take(&mut self.current_bucket);
        for (dim, builder) in drained {
            if builder.samples.is_empty() {
                continue;
            }
            if !self.past_buckets.contains_key(&dim)
                && self.past_buckets.len() >= MAX_DIMENSIONS_PER_METRIC
            {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                continue;
            }
            let ring = self.past_buckets.entry(dim).or_default();
            if ring.len() >= MAX_PAST_BUCKETS {
                ring.pop_front();
            }
            ring.push_back(GaugeBucket {
                start_ns,
                end_ns,
                samples: builder.samples,
            });
        }
    }

    pub fn on_matched_event(
        &mut self,
        event: &LogEvent,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active || !condition_true || self.pulled_atom_id.is_some() {
            return;
        }
        self.flush_if_needed(event.elapsed_timestamp_ns);
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        self.record_sample(key, EventRecord::from_log_event(event));
    }

    pub fn on_pulled_data(
        &mut self,
        events: &[LogEvent],
        now_ns: i64,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active {
            return;
        }
        if !condition_true && self.sampling_type != GaugeSamplingType::AllConditionChanges {
            return;
        }
        self.flush_if_needed(now_ns);
        for event in events {
            let key = extract_dimension_key(
                event,
                &self.what_fields,
                &self.slice_state_ids,
                state_manager,
                state_atom_ids,
            );
            self.record_sample(key, EventRecord::from_log_event(event));
        }
    }

    fn record_sample(&mut self, key: MetricDimensionKey, record: EventRecord) {
        if !self.current_bucket.contains_key(&key)
            && self.current_bucket.len() >= MAX_DIMENSIONS_PER_METRIC
        {
            self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
            return;
        }
        let builder = self.current_bucket.entry(key).or_default();
        builder.seen_count = builder.seen_count.saturating_add(1);

        match self.sampling_type {
            GaugeSamplingType::FirstNSamples => {
                if builder.samples.len() < self.max_samples_per_bucket {
                    builder.samples.push(record);
                }
            }
            GaugeSamplingType::RandomOneSample => {
                if builder.samples.is_empty() {
                    builder.samples.push(record);
                } else if self.rng.gen_range(builder.seen_count) == 0 {
                    builder.samples[0] = record;
                }
            }
            GaugeSamplingType::AllConditionChanges => {
                if builder.samples.len() < self.max_samples_per_bucket {
                    builder.samples.push(record);
                }
            }
        }
    }

    pub fn trim_past_buckets(&mut self) {
        for ring in self.past_buckets.values_mut() {
            let to_drop = ring.len() / 2;
            for _ in 0..to_drop {
                ring.pop_front();
            }
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let cur: usize = self
            .current_bucket
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.estimated_bytes())
            .sum();
        let past: usize = self
            .past_buckets
            .iter()
            .map(|(k, v)| {
                let b_bytes: usize = v
                    .iter()
                    .map(|b| {
                        std::mem::size_of::<GaugeBucket>()
                            + b.samples
                                .iter()
                                .map(EventRecord::estimated_bytes)
                                .sum::<usize>()
                    })
                    .sum();
                k.estimated_bytes() + b_bytes
            })
            .sum();
        std::mem::size_of::<Self>() + cur + past
    }

    pub fn write_stats_log_report(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
    ) {
        self.flush_if_needed(now_ns);
        if !self.current_bucket.is_empty() {
            self.rotate_current_bucket(now_ns.max(self.current_bucket_start_ns));
            self.current_bucket_start_ns = now_ns;
        }
        if self.past_buckets.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for (dim, buckets) in &self.past_buckets {
            if buckets.is_empty() {
                continue;
            }
            let mut data = ProtoWriter::new();
            encode_dimension_key(&mut data, dim);
            for b in buckets {
                let mut bi = ProtoWriter::new();
                bi.write_i64(wire::BUCKET_START_NANOS, b.start_ns);
                bi.write_i64(wire::BUCKET_END_NANOS, b.end_ns);
                for sample in &b.samples {
                    bi.write_bytes(wire::GAUGE_BUCKET_ATOM, &sample.encoded_atom);
                    bi.write_i64(
                        wire::GAUGE_BUCKET_ELAPSED_NANOS,
                        sample.elapsed_timestamp_ns,
                    );
                }
                data.write_bytes(wire::DATA_BUCKET_INFO, &bi.into_bytes());
            }
            wrapper.write_bytes(wire::WRAPPER_DATA, &data.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_i64(wire::LOG_REPORT_TIME_BASE_NANOS, self.time_base_ns);
        report.write_i64(wire::LOG_REPORT_BUCKET_SIZE_NANOS, self.bucket_size_ns);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        if self.dropped_dimensions > 0 {
            report.write_bool(wire::LOG_REPORT_DIMENSION_GUARDRAIL_HIT, true);
        }
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_GAUGE_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.past_buckets.clear();
        }
    }
}

// ============================================================================
// 6. KllMetricProducer
// ============================================================================

#[derive(Debug, Clone)]
pub struct KllSketchSummary {
    pub count: u64,
    pub min_val: i64,
    pub max_val: i64,
    pub sum_val: i64,
    pub bins: [u32; KLL_HISTOGRAM_BINS],
    pub quantiles_i64: [i64; 5],
}

impl KllSketchSummary {
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut w = ProtoWriter::new();
        w.write_i64(1, self.count as i64);
        w.write_i64(2, self.min_val);
        w.write_i64(3, self.max_val);
        w.write_i64(4, self.sum_val);
        for &q in &self.quantiles_i64 {
            w.write_i64(5, q);
        }
        let mut bin_bytes = Vec::with_capacity(KLL_HISTOGRAM_BINS * 4);
        for &b in &self.bins {
            bin_bytes.extend_from_slice(&b.to_le_bytes());
        }
        w.write_bytes(6, &bin_bytes);
        w.into_bytes()
    }
}

#[derive(Debug, Clone)]
pub struct KllBucket {
    pub start_ns: i64,
    pub end_ns: i64,
    pub sketch: KllSketchSummary,
}

#[derive(Debug, Clone, Default)]
struct KllAccumulator {
    samples_i64: Vec<i64>,
    total_seen: u64,
    compacted_min: i64,
    compacted_max: i64,
    compacted_sum: i128,
    has_compacted: bool,
}

impl KllAccumulator {
    fn push(&mut self, value: i64) {
        self.total_seen = self.total_seen.saturating_add(1);
        if self.samples_i64.len() >= MAX_KLL_SAMPLES_PER_BUCKET {
            self.compact();
        }
        self.samples_i64.push(value);
    }

    fn compact(&mut self) {
        if self.samples_i64.is_empty() {
            return;
        }
        let (mn, mx, sm) = neon_stats_i64(&self.samples_i64);
        if !self.has_compacted {
            self.compacted_min = mn;
            self.compacted_max = mx;
            self.compacted_sum = sm;
            self.has_compacted = true;
        } else {
            self.compacted_min = self.compacted_min.min(mn);
            self.compacted_max = self.compacted_max.max(mx);
            self.compacted_sum = self.compacted_sum.saturating_add(sm);
        }
        self.samples_i64.sort_unstable();
        let mut write_idx = 0usize;
        for read_idx in (0..self.samples_i64.len()).step_by(2) {
            self.samples_i64[write_idx] = self.samples_i64[read_idx];
            write_idx += 1;
        }
        self.samples_i64.truncate(write_idx);
    }

    fn finalize(mut self, start_ns: i64, end_ns: i64) -> Option<KllBucket> {
        if self.total_seen == 0 || self.samples_i64.is_empty() {
            return None;
        }
        let (cur_min, cur_max, cur_sum) = neon_stats_i64(&self.samples_i64);
        let min_val = if self.has_compacted {
            self.compacted_min.min(cur_min)
        } else {
            cur_min
        };
        let max_val = if self.has_compacted {
            self.compacted_max.max(cur_max)
        } else {
            cur_max
        };
        let sum_val = clamp_i128_to_i64(if self.has_compacted {
            self.compacted_sum.saturating_add(cur_sum)
        } else {
            cur_sum
        });

        let mut bins = [0u32; KLL_HISTOGRAM_BINS];
        let min_f = min_val as f32;
        let max_f = if max_val > min_val {
            max_val as f32
        } else {
            min_f + 1.0
        };
        let step = (max_f - min_f) / (KLL_HISTOGRAM_BINS as f32);
        let mut bounds = [0.0f32; KLL_HISTOGRAM_BINS - 1];
        for (i, b) in bounds.iter_mut().enumerate() {
            *b = min_f + step * ((i + 1) as f32);
        }
        for &v in &self.samples_i64 {
            let idx = neon_histogram_bin_f32(v as f32, &bounds).min(KLL_HISTOGRAM_BINS - 1);
            bins[idx] = bins[idx].saturating_add(1);
        }

        self.samples_i64.sort_unstable();
        let n = self.samples_i64.len();
        let at_pct = |p: usize| -> i64 {
            let idx = ((n.saturating_sub(1)) * p) / 100;
            self.samples_i64[idx.min(n - 1)]
        };
        let quantiles_i64 = [at_pct(10), at_pct(50), at_pct(90), at_pct(95), at_pct(99)];

        Some(KllBucket {
            start_ns,
            end_ns,
            sketch: KllSketchSummary {
                count: self.total_seen,
                min_val,
                max_val,
                sum_val,
                bins,
                quantiles_i64,
            },
        })
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.samples_i64.capacity() * std::mem::size_of::<i64>()
    }
}

pub struct KllMetricProducer {
    pub metric_id: i64,
    pub what_matcher_id: i64,
    pub condition_id: Option<i64>,
    pub value_field: i32,
    pub what_fields: Vec<i32>,
    pub slice_state_ids: Vec<i64>,
    pub time_base_ns: i64,
    pub bucket_size_ns: i64,
    pub current_bucket_start_ns: i64,
    current_bucket: FastMap<MetricDimensionKey, KllAccumulator>,
    pub past_buckets: FastMap<MetricDimensionKey, VecDeque<KllBucket>>,
    pub dropped_dimensions: u64,
    pub active: bool,
}

impl KllMetricProducer {
    pub fn new(config: &KllMetricConfig, now_ns: i64) -> Self {
        let bucket_size_ns = resolve_bucket_size_ns(config.bucket.to_nanos());
        Self {
            metric_id: config.id,
            what_matcher_id: config.what,
            condition_id: if config.condition != 0 { Some(config.condition) } else { None },
            value_field: first_field_from_matcher(&config.kll_field),
            what_fields: collect_field_matcher_fields(&config.dimensions_in_what),
            slice_state_ids: config.slice_by_state.clone(),
            time_base_ns: now_ns,
            bucket_size_ns,
            current_bucket_start_ns: now_ns,
            current_bucket: FastMap::default(),
            past_buckets: FastMap::default(),
            dropped_dimensions: 0,
            active: true,
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        let bucket_end = self.current_bucket_start_ns.saturating_add(self.bucket_size_ns);
        if now_ns < bucket_end {
            return;
        }
        self.rotate_current_bucket(bucket_end);
        self.current_bucket_start_ns =
            bucket_start_for(self.time_base_ns, self.bucket_size_ns, now_ns);
    }

    fn rotate_current_bucket(&mut self, end_ns: i64) {
        let start_ns = self.current_bucket_start_ns;
        let drained = std::mem::take(&mut self.current_bucket);
        for (dim, acc) in drained {
            let Some(bucket) = acc.finalize(start_ns, end_ns) else {
                continue;
            };
            if !self.past_buckets.contains_key(&dim)
                && self.past_buckets.len() >= MAX_DIMENSIONS_PER_METRIC
            {
                self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
                continue;
            }
            let ring = self.past_buckets.entry(dim).or_default();
            if ring.len() >= MAX_PAST_BUCKETS {
                ring.pop_front();
            }
            ring.push_back(bucket);
        }
    }

    pub fn on_matched_event(
        &mut self,
        event: &LogEvent,
        condition_true: bool,
        state_manager: &StateManager,
        state_atom_ids: &FastMap<i64, i32>,
    ) {
        if !self.active || !condition_true {
            return;
        }
        self.flush_if_needed(event.elapsed_timestamp_ns);
        let Some((vi, _, _)) = extract_numeric_value(event, self.value_field) else {
            return;
        };
        let key = extract_dimension_key(
            event,
            &self.what_fields,
            &self.slice_state_ids,
            state_manager,
            state_atom_ids,
        );
        if !self.current_bucket.contains_key(&key)
            && self.current_bucket.len() >= MAX_DIMENSIONS_PER_METRIC
        {
            self.dropped_dimensions = self.dropped_dimensions.saturating_add(1);
            return;
        }
        self.current_bucket.entry(key).or_default().push(vi);
    }

    pub fn trim_past_buckets(&mut self) {
        for ring in self.past_buckets.values_mut() {
            let to_drop = ring.len() / 2;
            for _ in 0..to_drop {
                ring.pop_front();
            }
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let cur: usize = self
            .current_bucket
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.estimated_bytes())
            .sum();
        let past: usize = self
            .past_buckets
            .iter()
            .map(|(k, v)| k.estimated_bytes() + v.capacity() * std::mem::size_of::<KllBucket>())
            .sum();
        std::mem::size_of::<Self>() + cur + past
    }

    pub fn write_stats_log_report(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
    ) {
        self.flush_if_needed(now_ns);
        if !self.current_bucket.is_empty() {
            self.rotate_current_bucket(now_ns.max(self.current_bucket_start_ns));
            self.current_bucket_start_ns = now_ns;
        }
        if self.past_buckets.is_empty() {
            return;
        }

        let mut wrapper = ProtoWriter::new();
        for (dim, buckets) in &self.past_buckets {
            if buckets.is_empty() {
                continue;
            }
            let mut data = ProtoWriter::new();
            encode_dimension_key(&mut data, dim);
            for b in buckets {
                let mut bi = ProtoWriter::new();
                bi.write_i64(wire::BUCKET_START_NANOS, b.start_ns);
                bi.write_i64(wire::BUCKET_END_NANOS, b.end_ns);
                let mut sk = ProtoWriter::new();
                sk.write_i32(wire::KLL_METRIC_INDEX, 0);
                sk.write_bytes(wire::KLL_SKETCH_BYTES, &b.sketch.to_wire_bytes());
                bi.write_bytes(wire::KLL_BUCKET_SKETCHES, &sk.into_bytes());
                data.write_bytes(wire::DATA_BUCKET_INFO, &bi.into_bytes());
            }
            wrapper.write_bytes(wire::WRAPPER_DATA, &data.into_bytes());
        }

        let mut report = ProtoWriter::new();
        report.write_i64(wire::LOG_REPORT_METRIC_ID, self.metric_id);
        report.write_i64(wire::LOG_REPORT_TIME_BASE_NANOS, self.time_base_ns);
        report.write_i64(wire::LOG_REPORT_BUCKET_SIZE_NANOS, self.bucket_size_ns);
        report.write_bool(wire::LOG_REPORT_IS_ACTIVE, self.active);
        if self.dropped_dimensions > 0 {
            report.write_bool(wire::LOG_REPORT_DIMENSION_GUARDRAIL_HIT, true);
        }
        report.write_i64(
            wire::LOG_REPORT_ESTIMATED_MEMORY_BYTES,
            self.estimated_memory_bytes() as i64,
        );
        report.write_bytes(wire::LOG_REPORT_KLL_METRICS, &wrapper.into_bytes());
        writer.write_bytes(wire::REPORT_METRICS, &report.into_bytes());

        if erase_data {
            self.past_buckets.clear();
        }
    }
}

// ============================================================================
// MetricManager
// ============================================================================

pub struct MetricManager {
    key: ConfigKey,
    matcher_engine: MatcherEngine,
    condition_engine: ConditionTrackerEngine,
    state_manager: StateManager,
    state_atom_ids: FastMap<i64, i32>,
    event_metrics: Vec<EventMetricProducer>,
    count_metrics: Vec<CountMetricProducer>,
    duration_metrics: Vec<DurationMetricProducer>,
    value_metrics: Vec<ValueMetricProducer>,
    gauge_metrics: Vec<GaugeMetricProducer>,
    kll_metrics: Vec<KllMetricProducer>,
    pulled_atoms: Vec<i32>,
    no_report_metric: HashSet<i64>,
    include_version_strings: bool,
    include_installer: bool,
    last_report_elapsed_ns: i64,
    last_report_wall_clock_ns: i64,
    active: bool,
    soft_limit_warnings: u64,
    hard_limit_trims: u64,
}

impl MetricManager {
    pub fn new(key: ConfigKey, config: StatsdConfig, now_ns: i64) -> Self {
        let mut config_valid = true;
        let matcher_engine = match MatcherEngine::new(&config.atom_matchers) {
            Ok(engine) => engine,
            Err(_) => {
                config_valid = false;
                MatcherEngine::new(&[]).expect("empty matcher engine")
            }
        };
        let condition_engine = match ConditionTrackerEngine::new(&config.predicates) {
            Ok(engine) => engine,
            Err(_) => {
                config_valid = false;
                ConditionTrackerEngine::new(&[]).expect("empty condition engine")
            }
        };
        let state_manager = StateManager::new(&config.states);
        let mut state_atom_ids = FastMap::default();
        for st in &config.states {
            state_atom_ids.insert(st.id, st.atom_id);
        }

        let mut pulled_set = HashSet::new();

        let event_metrics: Vec<EventMetricProducer> = config
            .event_metrics
            .iter()
            .map(EventMetricProducer::new)
            .collect();

        let count_metrics: Vec<CountMetricProducer> = config
            .count_metrics
            .iter()
            .map(|c| CountMetricProducer::new(c, now_ns))
            .collect();

        let duration_metrics: Vec<DurationMetricProducer> = config
            .duration_metrics
            .iter()
            .map(|c| DurationMetricProducer::new(c, &config.predicates, now_ns))
            .collect();

        let value_metrics: Vec<ValueMetricProducer> = config
            .value_metrics
            .iter()
            .map(|c| {
                let pulled = pulled_atom_id_for_matcher(&config.atom_matchers, c.what);
                if let Some(atom_id) = pulled {
                    pulled_set.insert(atom_id);
                }
                ValueMetricProducer::new(c, pulled, now_ns)
            })
            .collect();

        let gauge_metrics: Vec<GaugeMetricProducer> = config
            .gauge_metrics
            .iter()
            .map(|c| {
                let pulled = pulled_atom_id_for_matcher(&config.atom_matchers, c.what);
                if let Some(atom_id) = pulled {
                    pulled_set.insert(atom_id);
                }
                GaugeMetricProducer::new(c, pulled, now_ns)
            })
            .collect();

        let kll_metrics: Vec<KllMetricProducer> = config
            .kll_metrics
            .iter()
            .map(|c| KllMetricProducer::new(c, now_ns))
            .collect();

        let mut pulled_atoms: Vec<i32> = pulled_set.into_iter().collect();
        pulled_atoms.sort_unstable();

        let no_report_metric: HashSet<i64> = config.no_report_metric.into_iter().collect();

        let has_metrics = !(event_metrics.is_empty()
            && count_metrics.is_empty()
            && duration_metrics.is_empty()
            && value_metrics.is_empty()
            && gauge_metrics.is_empty()
            && kll_metrics.is_empty());

        Self {
            key,
            matcher_engine,
            condition_engine,
            state_manager,
            state_atom_ids,
            event_metrics,
            count_metrics,
            duration_metrics,
            value_metrics,
            gauge_metrics,
            kll_metrics,
            pulled_atoms,
            no_report_metric,
            include_version_strings: config.version_strings_in_metric_report,
            include_installer: config.installer_in_metric_report,
            last_report_elapsed_ns: now_ns,
            last_report_wall_clock_ns: now_ns,
            active: config_valid && has_metrics,
            soft_limit_warnings: 0,
            hard_limit_trims: 0,
        }
    }

    #[inline]
    fn eval_condition(condition_engine: &ConditionTrackerEngine, cond_id: Option<i64>) -> bool {
        match cond_id {
            None => true,
            Some(id) => {
                condition_engine.get_condition_state(id, &HashableDimensionKey::default())
                    == ConditionState::True
            }
        }
    }

    pub fn on_log_event(&mut self, event: &LogEvent, _uid_map: &UidMap) {
        if !self.active {
            return;
        }

        let matched = self.matcher_engine.match_event(event);
        let _ = self.state_manager.on_log_event(event);

        let changed_transitions = self.condition_engine.on_matched_event(event, &matched);
        if !changed_transitions.is_empty() {
            for dm in &mut self.duration_metrics {
                if let Some(cid) = dm.condition_id {
                    if changed_transitions.iter().any(|(pid, _, _)| *pid == cid) {
                        let is_true = self
                            .condition_engine
                            .get_condition_state(cid, &HashableDimensionKey::default())
                            == ConditionState::True;
                        dm.on_condition_changed(is_true, event.elapsed_timestamp_ns);
                    }
                }
            }
        }

        if matched.is_empty() {
            return;
        }

        self.enforce_memory_guardrails();

        for em in &mut self.event_metrics {
            if matched.contains(&em.what_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, em.condition_id);
                em.on_matched_event(event, cond_true);
            }
        }

        for cm in &mut self.count_metrics {
            if matched.contains(&cm.what_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, cm.condition_id);
                cm.on_matched_event(event, cond_true, &self.state_manager, &self.state_atom_ids);
            }
        }

        for dm in &mut self.duration_metrics {
            if matched.contains(&dm.start_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, dm.condition_id);
                dm.on_start_event(event, cond_true, &self.state_manager, &self.state_atom_ids);
            }
            if let Some(stop_id) = dm.stop_matcher_id {
                if matched.contains(&stop_id) {
                    dm.on_stop_event(event, &self.state_manager, &self.state_atom_ids);
                }
            }
            if let Some(stop_all_id) = dm.stop_all_matcher_id {
                if matched.contains(&stop_all_id) {
                    dm.on_stop_all(event.elapsed_timestamp_ns);
                }
            }
        }

        for vm in &mut self.value_metrics {
            if vm.pulled_atom_id.is_none() && matched.contains(&vm.what_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, vm.condition_id);
                vm.on_matched_event(event, cond_true, &self.state_manager, &self.state_atom_ids);
            }
        }

        for gm in &mut self.gauge_metrics {
            if gm.pulled_atom_id.is_none() && matched.contains(&gm.what_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, gm.condition_id);
                gm.on_matched_event(event, cond_true, &self.state_manager, &self.state_atom_ids);
            }
        }

        for km in &mut self.kll_metrics {
            if matched.contains(&km.what_matcher_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, km.condition_id);
                km.on_matched_event(event, cond_true, &self.state_manager, &self.state_atom_ids);
            }
        }
    }

    pub fn on_pulled_data(&mut self, atom_id: i32, events: &[LogEvent], now_ns: i64) {
        if !self.active {
            return;
        }
        self.enforce_memory_guardrails();

        for vm in &mut self.value_metrics {
            if vm.pulled_atom_id == Some(atom_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, vm.condition_id);
                vm.on_pulled_data(
                    events,
                    now_ns,
                    cond_true,
                    &self.state_manager,
                    &self.state_atom_ids,
                );
            }
        }

        for gm in &mut self.gauge_metrics {
            if gm.pulled_atom_id == Some(atom_id) {
                let cond_true = Self::eval_condition(&self.condition_engine, gm.condition_id);
                gm.on_pulled_data(
                    events,
                    now_ns,
                    cond_true,
                    &self.state_manager,
                    &self.state_atom_ids,
                );
            }
        }
    }

    pub fn flush_if_needed(&mut self, now_ns: i64) {
        for cm in &mut self.count_metrics {
            cm.flush_if_needed(now_ns);
        }
        for dm in &mut self.duration_metrics {
            dm.flush_if_needed(now_ns);
        }
        for vm in &mut self.value_metrics {
            vm.flush_if_needed(now_ns);
        }
        for gm in &mut self.gauge_metrics {
            gm.flush_if_needed(now_ns);
        }
        for km in &mut self.kll_metrics {
            km.flush_if_needed(now_ns);
        }
    }

    pub fn write_report_proto(
        &mut self,
        writer: &mut ProtoWriter,
        now_ns: i64,
        erase_data: bool,
        uid_map: &UidMap,
    ) {
        self.flush_if_needed(now_ns);

        for em in &mut self.event_metrics {
            if self.no_report_metric.contains(&em.metric_id) {
                if erase_data {
                    em.events.clear();
                }
            } else {
                em.write_stats_log_report(writer, erase_data);
            }
        }
        for cm in &mut self.count_metrics {
            if self.no_report_metric.contains(&cm.metric_id) {
                if erase_data {
                    cm.past_buckets.clear();
                }
            } else {
                cm.write_stats_log_report(writer, now_ns, erase_data);
            }
        }
        for dm in &mut self.duration_metrics {
            if self.no_report_metric.contains(&dm.metric_id) {
                if erase_data {
                    dm.past_buckets.clear();
                }
            } else {
                dm.write_stats_log_report(writer, now_ns, erase_data);
            }
        }
        for vm in &mut self.value_metrics {
            if self.no_report_metric.contains(&vm.metric_id) {
                if erase_data {
                    vm.past_buckets.clear();
                }
            } else {
                vm.write_stats_log_report(writer, now_ns, erase_data);
            }
        }
        for gm in &mut self.gauge_metrics {
            if self.no_report_metric.contains(&gm.metric_id) {
                if erase_data {
                    gm.past_buckets.clear();
                }
            } else {
                gm.write_stats_log_report(writer, now_ns, erase_data);
            }
        }
        for km in &mut self.kll_metrics {
            if self.no_report_metric.contains(&km.metric_id) {
                if erase_data {
                    km.past_buckets.clear();
                }
            } else {
                km.write_stats_log_report(writer, now_ns, erase_data);
            }
        }

        let mut uid_writer = ProtoWriter::new();
        uid_map.write_uid_mapping_proto(
            &mut uid_writer,
            self.include_version_strings,
            self.include_installer,
        );
        let uid_bytes = uid_writer.into_bytes();
        if !uid_bytes.is_empty() {
            writer.write_bytes(wire::REPORT_UID_MAP, &uid_bytes);
        }

        writer.write_i64(
            wire::REPORT_LAST_REPORT_ELAPSED_NANOS,
            self.last_report_elapsed_ns,
        );
        writer.write_i64(wire::REPORT_CURRENT_REPORT_ELAPSED_NANOS, now_ns);
        writer.write_i64(
            wire::REPORT_LAST_REPORT_WALL_CLOCK_NANOS,
            self.last_report_wall_clock_ns,
        );
        writer.write_i64(wire::REPORT_CURRENT_REPORT_WALL_CLOCK_NANOS, now_ns);

        if erase_data {
            self.last_report_elapsed_ns = now_ns;
            self.last_report_wall_clock_ns = now_ns;
        }
    }

    pub fn dump_report(&mut self, now_ns: i64, uid_map: &UidMap) -> Vec<u8> {
        let mut list_writer = ProtoWriter::new();
        let mut key_writer = ProtoWriter::new();
        key_writer.write_i32(wire::CONFIG_KEY_UID, self.key.uid);
        key_writer.write_i64(wire::CONFIG_KEY_ID, self.key.id);
        list_writer.write_bytes(wire::REPORT_LIST_CONFIG_KEY, &key_writer.into_bytes());

        let mut report_writer = ProtoWriter::new();
        self.write_report_proto(&mut report_writer, now_ns, true, uid_map);
        let report_bytes = report_writer.into_bytes();
        if !report_bytes.is_empty() {
            list_writer.write_bytes(wire::REPORT_LIST_REPORTS, &report_bytes);
        }
        list_writer.into_bytes()
    }

    pub fn metric_count(&self) -> usize {
        self.event_metrics.len()
            + self.count_metrics.len()
            + self.duration_metrics.len()
            + self.value_metrics.len()
            + self.gauge_metrics.len()
            + self.kll_metrics.len()
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>();
        total += self
            .event_metrics
            .iter()
            .map(EventMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total += self
            .count_metrics
            .iter()
            .map(CountMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total += self
            .duration_metrics
            .iter()
            .map(DurationMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total += self
            .value_metrics
            .iter()
            .map(ValueMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total += self
            .gauge_metrics
            .iter()
            .map(GaugeMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total += self
            .kll_metrics
            .iter()
            .map(KllMetricProducer::estimated_memory_bytes)
            .sum::<usize>();
        total
    }

    fn enforce_memory_guardrails(&mut self) {
        let mem = self.estimated_memory_bytes();
        if mem >= HARD_MEMORY_LIMIT_BYTES {
            self.hard_limit_trims = self.hard_limit_trims.saturating_add(1);
            for em in &mut self.event_metrics {
                em.drop_oldest_half();
            }
            for cm in &mut self.count_metrics {
                cm.trim_past_buckets();
            }
            for dm in &mut self.duration_metrics {
                dm.trim_past_buckets();
            }
            for vm in &mut self.value_metrics {
                vm.trim_past_buckets();
            }
            for gm in &mut self.gauge_metrics {
                gm.trim_past_buckets();
            }
            for km in &mut self.kll_metrics {
                km.trim_past_buckets();
            }
        } else if mem >= SOFT_MEMORY_LIMIT_BYTES {
            self.soft_limit_warnings = self.soft_limit_warnings.saturating_add(1);
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config_key(&self) -> ConfigKey {
        self.key
    }

    pub fn pulled_atom_ids(&self) -> Vec<i32> {
        self.pulled_atoms.clone()
    }

    pub fn dump_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let mem = self.estimated_memory_bytes();
        let _ = writeln!(
            out,
            "ConfigKey(uid={}, id={}) active={} mem={}B (soft={}B hard={}B trims={})",
            self.key.uid,
            self.key.id,
            self.active,
            mem,
            SOFT_MEMORY_LIMIT_BYTES,
            HARD_MEMORY_LIMIT_BYTES,
            self.hard_limit_trims
        );
        let _ = writeln!(
            out,
            "  Producers: event={} count={} duration={} value={} gauge={} kll={} pulled_atoms={:?}",
            self.event_metrics.len(),
            self.count_metrics.len(),
            self.duration_metrics.len(),
            self.value_metrics.len(),
            self.gauge_metrics.len(),
            self.kll_metrics.len(),
            self.pulled_atoms
        );
        out
    }
}
