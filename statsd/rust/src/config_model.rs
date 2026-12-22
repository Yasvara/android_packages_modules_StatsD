//! Android 17 `statsd` configuration model and zero-copy protobuf wire parser.
//!
//! Mirrors `packages/modules/StatsD/statsd/src/statsd_config.proto` with strict
//! memory/cardinality guardrails to prevent OOM on malformed or hostile configs.

use crate::proto_wire::ProtoReader;
use crate::simd::FastMap;
#[allow(unused_imports)]
use crate::types::*;

/// Maximum total metrics (across all metric types) permitted in a single `StatsdConfig`.
pub const MAX_METRICS_PER_CONFIG: usize = 1000;
/// Maximum total `AtomMatcher` entries permitted in a single `StatsdConfig`.
pub const MAX_MATCHERS_PER_CONFIG: usize = 2000;
/// Maximum nesting depth for recursive `FieldMatcher` / `FieldValueMatcher` trees.
const MAX_PROTO_DEPTH: usize = 16;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum LogicalOperation {
    #[default]
    Unspecified = 0,
    And = 1,
    Or = 2,
    Not = 3,
    Nand = 4,
    Nor = 5,
}

impl LogicalOperation {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::And,
            2 => Self::Or,
            3 => Self::Not,
            4 => Self::Nand,
            5 => Self::Nor,
            _ => Self::Unspecified,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum Position {
    #[default]
    Unknown = 0,
    First = 1,
    Last = 2,
    Any = 3,
    All = 4,
}

impl Position {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::First,
            2 => Self::Last,
            3 => Self::Any,
            4 => Self::All,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum TimeUnit {
    #[default]
    Unspecified = 0,
    OneMinute = 1,
    FiveMinutes = 2,
    TenMinutes = 3,
    ThirtyMinutes = 4,
    OneHour = 5,
    ThreeHours = 6,
    SixHours = 7,
    TwelveHours = 8,
    OneDay = 9,
    Cts = 1000,
}

impl TimeUnit {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::OneMinute,
            2 => Self::FiveMinutes,
            3 => Self::TenMinutes,
            4 => Self::ThirtyMinutes,
            5 => Self::OneHour,
            6 => Self::ThreeHours,
            7 => Self::SixHours,
            8 => Self::TwelveHours,
            9 => Self::OneDay,
            1000 => Self::Cts,
            _ => Self::Unspecified,
        }
    }

    pub fn to_nanos(self) -> i64 {
        const SEC: i64 = 1_000_000_000;
        const MIN: i64 = 60 * SEC;
        match self {
            Self::OneMinute => MIN,
            Self::FiveMinutes => 5 * MIN,
            Self::TenMinutes => 10 * MIN,
            Self::ThirtyMinutes => 30 * MIN,
            Self::OneHour => 60 * MIN,
            Self::ThreeHours => 180 * MIN,
            Self::SixHours => 360 * MIN,
            Self::TwelveHours => 720 * MIN,
            Self::OneDay => 1440 * MIN,
            Self::Cts => 1000,
            Self::Unspecified => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum InitialValue {
    #[default]
    Unknown = 0,
    False = 1,
}

impl InitialValue {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::False,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum DurationAggregationType {
    #[default]
    Sum = 1,
    MaxSparse = 2,
}

impl DurationAggregationType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            2 => Self::MaxSparse,
            _ => Self::Sum,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum ValueAggregationType {
    #[default]
    Sum = 1,
    Min = 2,
    Max = 3,
    Avg = 4,
}

impl ValueAggregationType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            2 => Self::Min,
            3 => Self::Max,
            4 => Self::Avg,
            _ => Self::Sum,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum GaugeSamplingType {
    #[default]
    RandomOneSample = 1,
    AllConditionChanges = 2,
    FirstNSamples = 3,
}

impl GaugeSamplingType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            2 => Self::AllConditionChanges,
            3 | 4 => Self::FirstNSamples,
            _ => Self::RandomOneSample,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum SubscriptionRuleType {
    #[default]
    Unspecified = 0,
    Alarm = 1,
    Alert = 2,
}

impl SubscriptionRuleType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Alarm,
            2 => Self::Alert,
            _ => Self::Unspecified,
        }
    }
}

// ---------------------------------------------------------------------------
// Field / Atom Matchers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum MatchOp {
    EqBool(bool),
    EqString(String),
    EqInt(i64),
    LtInt(i64),
    GtInt(i64),
    LteInt(i64),
    GteInt(i64),
    LtFloat(f32),
    GtFloat(f32),
    EqAnyString(Vec<String>),
    NeqAnyString(Vec<String>),
    EqAnyInt(Vec<i64>),
    NeqAnyInt(Vec<i64>),
    EqWildcardString(String),
    EqAnyWildcardString(Vec<String>),
    NeqAnyWildcardString(Vec<String>),
    ContainsSubstring(String),
    MatchesRegexLite(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldValueMatcherConfig {
    pub field: i32,
    pub position: Position,
    pub op: MatchOp,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AtomMatcherKind {
    Simple {
        atom_id: i32,
        field_value_matchers: Vec<FieldValueMatcherConfig>,
    },
    Combination {
        operation: LogicalOperation,
        matchers: Vec<i64>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct AtomMatcherConfig {
    pub id: i64,
    pub kind: AtomMatcherKind,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FieldMatcherConfig {
    pub field: i32,
    pub position: Position,
    pub children: Vec<FieldMatcherConfig>,
}

// ---------------------------------------------------------------------------
// Predicates & States
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum PredicateKind {
    Simple {
        start: i64,
        stop: i64,
        stop_all: i64,
        count_nesting: bool,
        initial_value: InitialValue,
        dimensions: Option<FieldMatcherConfig>,
    },
    Combination {
        operation: LogicalOperation,
        predicates: Vec<i64>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct PredicateConfig {
    pub id: i64,
    pub kind: PredicateKind,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateGroupConfig {
    pub group_id: i64,
    pub values: Vec<i32>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateMapConfig {
    pub groups: Vec<StateGroupConfig>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateConfig {
    pub id: i64,
    pub atom_id: i32,
    pub state_field: i32,
    pub primary_fields: Vec<i32>,
    pub map: Option<StateMapConfig>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MetricConditionLink {
    pub condition: i64,
    pub fields_in_what: Option<FieldMatcherConfig>,
    pub fields_in_condition: Option<FieldMatcherConfig>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MetricStateLink {
    pub state_atom_id: i32,
    pub fields_in_what: Option<FieldMatcherConfig>,
    pub fields_in_state: Option<FieldMatcherConfig>,
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct EventMetricConfig {
    pub id: i64,
    pub what: i64,
    pub condition: i64,
    pub links: Vec<MetricConditionLink>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CountMetricConfig {
    pub id: i64,
    pub what: i64,
    pub condition: i64,
    pub dimensions_in_what: Option<FieldMatcherConfig>,
    pub bucket: TimeUnit,
    pub links: Vec<MetricConditionLink>,
    pub slice_by_state: Vec<i64>,
    pub state_links: Vec<MetricStateLink>,
    pub split_bucket_for_app_upgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct DurationMetricConfig {
    pub id: i64,
    pub what: i64,
    pub condition: i64,
    pub links: Vec<MetricConditionLink>,
    pub aggregation_type: DurationAggregationType,
    pub bucket: TimeUnit,
    pub dimensions_in_what: Option<FieldMatcherConfig>,
    pub slice_by_state: Vec<i64>,
    pub state_links: Vec<MetricStateLink>,
    pub split_bucket_for_app_upgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ValueMetricConfig {
    pub id: i64,
    pub what: i64,
    pub value_field: Option<FieldMatcherConfig>,
    pub condition: i64,
    pub links: Vec<MetricConditionLink>,
    pub dimensions_in_what: Option<FieldMatcherConfig>,
    pub bucket: TimeUnit,
    pub aggregation_type: ValueAggregationType,
    pub min_bucket_size_nanos: i64,
    pub use_zero_default_base: bool,
    pub use_absolute_value_on_reset: bool,
    pub skip_zero_diff_output: bool,
    pub use_diff: bool,
    pub split_bucket_for_app_upgrade: bool,
    pub slice_by_state: Vec<i64>,
    pub state_links: Vec<MetricStateLink>,
    pub max_pull_delay_sec: i32,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct GaugeMetricConfig {
    pub id: i64,
    pub what: i64,
    pub trigger_event: i64,
    pub gauge_fields_filter: Option<FieldMatcherConfig>,
    pub condition: i64,
    pub links: Vec<MetricConditionLink>,
    pub dimensions_in_what: Option<FieldMatcherConfig>,
    pub bucket: TimeUnit,
    pub sampling_type: GaugeSamplingType,
    pub min_bucket_size_nanos: i64,
    pub max_num_gauge_atoms_per_bucket: i64,
    pub max_pull_delay_sec: i32,
    pub split_bucket_for_app_upgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct KllMetricConfig {
    pub id: i64,
    pub what: i64,
    pub kll_field: Option<FieldMatcherConfig>,
    pub condition: i64,
    pub links: Vec<MetricConditionLink>,
    pub dimensions_in_what: Option<FieldMatcherConfig>,
    pub bucket: TimeUnit,
    pub slice_by_state: Vec<i64>,
    pub state_links: Vec<MetricStateLink>,
    pub min_bucket_size_nanos: i64,
    pub split_bucket_for_app_upgrade: bool,
}

// ---------------------------------------------------------------------------
// Alerts, Alarms, Subscriptions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AlertConfig {
    pub id: i64,
    pub metric_id: i64,
    pub num_buckets: i32,
    pub refractory_period_secs: i32,
    pub trigger_if_sum_gt: f64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AlarmConfig {
    pub id: i64,
    pub offset_millis: i64,
    pub period_millis: i64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SubscriptionConfig {
    pub id: i64,
    pub rule_type: SubscriptionRuleType,
    pub rule_id: i64,
    pub subscriber_id: i64,
    pub probability_of_informing: f32,
}

// ---------------------------------------------------------------------------
// Top-level StatsdConfig
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct StatsdConfig {
    pub id: i64,
    pub event_metrics: Vec<EventMetricConfig>,
    pub count_metrics: Vec<CountMetricConfig>,
    pub duration_metrics: Vec<DurationMetricConfig>,
    pub value_metrics: Vec<ValueMetricConfig>,
    pub gauge_metrics: Vec<GaugeMetricConfig>,
    pub kll_metrics: Vec<KllMetricConfig>,
    pub atom_matchers: Vec<AtomMatcherConfig>,
    pub predicates: Vec<PredicateConfig>,
    pub states: Vec<StateConfig>,
    pub alerts: Vec<AlertConfig>,
    pub alarms: Vec<AlarmConfig>,
    pub subscriptions: Vec<SubscriptionConfig>,
    pub allowed_log_sources: Vec<String>,
    pub default_pull_packages: Vec<String>,
    pub pull_atom_packages: FastMap<i32, Vec<String>>,
    pub hash_strings_in_metric_report: bool,
    pub version_strings_in_metric_report: bool,
    pub installer_in_metric_report: bool,
    pub ttl_in_seconds: i32,
    pub no_report_metric: Vec<i64>,
    pub whitelisted_atom_ids: Vec<i32>,
}

impl Default for StatsdConfig {
    fn default() -> Self {
        Self {
            id: 0,
            event_metrics: Vec::new(),
            count_metrics: Vec::new(),
            duration_metrics: Vec::new(),
            value_metrics: Vec::new(),
            gauge_metrics: Vec::new(),
            kll_metrics: Vec::new(),
            atom_matchers: Vec::new(),
            predicates: Vec::new(),
            states: Vec::new(),
            alerts: Vec::new(),
            alarms: Vec::new(),
            subscriptions: Vec::new(),
            allowed_log_sources: Vec::new(),
            default_pull_packages: Vec::new(),
            pull_atom_packages: FastMap::default(),
            hash_strings_in_metric_report: true,
            version_strings_in_metric_report: false,
            installer_in_metric_report: false,
            ttl_in_seconds: 0,
            no_report_metric: Vec::new(),
            whitelisted_atom_ids: Vec::new(),
        }
    }
}

/// Thin adapter over `proto_wire::ProtoReader` returning `Result<_, String>`
/// for fallible `StatsdConfig` parsing.
struct WireReader<'a>(ProtoReader<'a>);

impl<'a> WireReader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self(ProtoReader::new(buf))
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.0.is_eof()
    }

    #[inline]
    fn next_tag(&mut self) -> Result<Option<(u32, u8)>, String> {
        if self.0.is_eof() {
            return Ok(None);
        }
        self.0
            .read_tag()
            .map(Some)
            .ok_or_else(|| "Truncated or invalid protobuf tag".to_string())
    }

    #[inline]
    fn read_varint(&mut self) -> Result<u64, String> {
        self.0
            .read_varint()
            .ok_or_else(|| "Truncated or invalid protobuf varint".to_string())
    }

    #[inline]
    fn read_fixed32(&mut self) -> Result<u32, String> {
        self.0
            .read_fixed32()
            .ok_or_else(|| "Truncated protobuf fixed32".to_string())
    }

    #[inline]
    fn read_fixed64(&mut self) -> Result<u64, String> {
        self.0
            .read_fixed64()
            .ok_or_else(|| "Truncated protobuf fixed64".to_string())
    }

    #[inline]
    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        self.0
            .read_bytes()
            .ok_or_else(|| "Truncated or oversized protobuf length-delimited field".to_string())
    }

    #[inline]
    fn read_string(&mut self) -> Result<String, String> {
        self.0
            .read_str()
            .map(str::to_owned)
            .ok_or_else(|| "Invalid UTF-8 or truncated protobuf string".to_string())
    }

    #[inline]
    fn skip_field(&mut self, wire_type: u8) -> Result<(), String> {
        self.0
            .skip_field(wire_type)
            .ok_or_else(|| format!("Failed to skip protobuf field (wire_type={wire_type})"))
    }
}

struct ScopedStateAtomMeta {
    atom_id: i32,
    state_field: i32,
    primary_fields: Vec<i32>,
}

impl StatsdConfig {
    #[inline]
    pub fn total_metric_count(&self) -> usize {
        self.event_metrics.len()
            + self.count_metrics.len()
            + self.duration_metrics.len()
            + self.value_metrics.len()
            + self.gauge_metrics.len()
            + self.kll_metrics.len()
    }

    pub fn parse(bytes: &[u8]) -> Result<StatsdConfig, String> {
        let mut cfg = StatsdConfig::default();
        let mut reader = WireReader::new(bytes);
        let mut scoped_state_metas: Vec<ScopedStateAtomMeta> = Vec::new();

        while let Some((field_num, wire_type)) = reader.next_tag()? {
            match field_num {
                1 => cfg.id = reader.read_varint()? as i64,
                2 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.event_metrics.push(parse_event_metric(sub)?);
                }
                3 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.count_metrics.push(parse_count_metric(sub)?);
                }
                4 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.value_metrics.push(parse_value_metric(sub)?);
                }
                5 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.gauge_metrics.push(parse_gauge_metric(sub)?);
                }
                6 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.duration_metrics.push(parse_duration_metric(sub)?);
                }
                7 => {
                    if cfg.atom_matchers.len() >= MAX_MATCHERS_PER_CONFIG {
                        return Err(format!(
                            "StatsdConfig exceeds MAX_MATCHERS_PER_CONFIG ({})",
                            MAX_MATCHERS_PER_CONFIG
                        ));
                    }
                    let sub = reader.read_bytes()?;
                    cfg.atom_matchers.push(parse_atom_matcher(sub)?);
                }
                8 => {
                    if cfg.predicates.len() >= MAX_MATCHERS_PER_CONFIG {
                        return Err(format!(
                            "StatsdConfig exceeds predicate limit ({})",
                            MAX_MATCHERS_PER_CONFIG
                        ));
                    }
                    let sub = reader.read_bytes()?;
                    cfg.predicates.push(parse_predicate(sub)?);
                }
                9 => {
                    let sub = reader.read_bytes()?;
                    cfg.alerts.push(parse_alert(sub)?);
                }
                10 => {
                    let sub = reader.read_bytes()?;
                    cfg.alarms.push(parse_alarm(sub)?);
                }
                11 => {
                    let sub = reader.read_bytes()?;
                    cfg.subscriptions.push(parse_subscription(sub)?);
                }
                12 => cfg.allowed_log_sources.push(reader.read_string()?),
                13 => read_repeated_i64(&mut reader, wire_type, &mut cfg.no_report_metric)?,
                15 => {
                    let raw = reader.read_varint()? as i64;
                    cfg.ttl_in_seconds = raw.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                }
                16 => cfg.hash_strings_in_metric_report = reader.read_varint()? != 0,
                18 => cfg.version_strings_in_metric_report = reader.read_varint()? != 0,
                19 => cfg.installer_in_metric_report = reader.read_varint()? != 0,
                21 => {
                    let sub = reader.read_bytes()?;
                    cfg.states.push(parse_state(sub)?);
                }
                22 => cfg.default_pull_packages.push(reader.read_string()?),
                23 => {
                    let sub = reader.read_bytes()?;
                    let (atom_id, pkgs) = parse_pull_atom_packages(sub)?;
                    cfg.pull_atom_packages
                        .entry(atom_id)
                        .or_default()
                        .extend(pkgs);
                }
                24 => read_repeated_i32(&mut reader, wire_type, &mut cfg.whitelisted_atom_ids)?,
                25 => {
                    ensure_metric_budget(&cfg)?;
                    let sub = reader.read_bytes()?;
                    cfg.kll_metrics.push(parse_kll_metric(sub)?);
                }
                31 => {
                    let sub = reader.read_bytes()?;
                    scoped_state_metas.push(parse_state_atom_metadata(sub)?);
                }
                _ => reader.skip_field(wire_type)?,
            }
        }

        // Link `scoped_state_atom` (StateAtomMetadata) fields into matching `StateConfig`s.
        for meta in scoped_state_metas {
            for state in &mut cfg.states {
                if state.atom_id == meta.atom_id {
                    if state.state_field == 0 {
                        state.state_field = meta.state_field;
                    }
                    if state.primary_fields.is_empty() {
                        state.primary_fields = meta.primary_fields.clone();
                    }
                }
            }
        }

        Ok(cfg)
    }
}

#[inline]
fn ensure_metric_budget(cfg: &StatsdConfig) -> Result<(), String> {
    if cfg.total_metric_count() >= MAX_METRICS_PER_CONFIG {
        return Err(format!(
            "StatsdConfig exceeds MAX_METRICS_PER_CONFIG ({})",
            MAX_METRICS_PER_CONFIG
        ));
    }
    Ok(())
}

const WIRE_TYPE_VARINT: u8 = 0;
const WIRE_TYPE_LEN: u8 = 2;

fn read_repeated_i64(
    reader: &mut WireReader<'_>,
    wire_type: u8,
    out: &mut Vec<i64>,
) -> Result<(), String> {
    match wire_type {
        WIRE_TYPE_VARINT => out.push(reader.read_varint()? as i64),
        WIRE_TYPE_LEN => {
            let sub = reader.read_bytes()?;
            let mut r = WireReader::new(sub);
            while !r.is_eof() {
                out.push(r.read_varint()? as i64);
            }
        }
        _ => reader.skip_field(wire_type)?,
    }
    Ok(())
}

fn read_repeated_i32(
    reader: &mut WireReader<'_>,
    wire_type: u8,
    out: &mut Vec<i32>,
) -> Result<(), String> {
    match wire_type {
        WIRE_TYPE_VARINT => out.push(reader.read_varint()? as i32),
        WIRE_TYPE_LEN => {
            let sub = reader.read_bytes()?;
            let mut r = WireReader::new(sub);
            while !r.is_eof() {
                out.push(r.read_varint()? as i32);
            }
        }
        _ => reader.skip_field(wire_type)?,
    }
    Ok(())
}

fn parse_pull_atom_packages(bytes: &[u8]) -> Result<(i32, Vec<String>), String> {
    let mut reader = WireReader::new(bytes);
    let mut atom_id = 0i32;
    let mut packages = Vec::new();
    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => atom_id = reader.read_varint()? as i32,
            2 => packages.push(reader.read_string()?),
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok((atom_id, packages))
}

fn parse_string_list_matcher(bytes: &[u8]) -> Result<Vec<String>, String> {
    let mut reader = WireReader::new(bytes);
    let mut values = Vec::new();
    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => values.push(reader.read_string()?),
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(values)
}

fn parse_int_list_matcher(bytes: &[u8]) -> Result<Vec<i64>, String> {
    let mut reader = WireReader::new(bytes);
    let mut values = Vec::new();
    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => read_repeated_i64(&mut reader, wire_type, &mut values)?,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(values)
}

fn parse_field_value_matcher(bytes: &[u8]) -> Result<FieldValueMatcherConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut field = 0i32;
    let mut position = Position::Unknown;
    let mut op: Option<MatchOp> = None;

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => field = reader.read_varint()? as i32,
            2 => position = Position::from_i32(reader.read_varint()? as i32),
            3 => op = Some(MatchOp::EqBool(reader.read_varint()? != 0)),
            4 => op = Some(MatchOp::EqString(reader.read_string()?)),
            5 => op = Some(MatchOp::EqInt(reader.read_varint()? as i64)),
            6 => op = Some(MatchOp::LtInt(reader.read_varint()? as i64)),
            7 => op = Some(MatchOp::GtInt(reader.read_varint()? as i64)),
            8 => op = Some(MatchOp::LtFloat(f32::from_bits(reader.read_fixed32()?))),
            9 => op = Some(MatchOp::GtFloat(f32::from_bits(reader.read_fixed32()?))),
            10 => op = Some(MatchOp::LteInt(reader.read_varint()? as i64)),
            11 => op = Some(MatchOp::GteInt(reader.read_varint()? as i64)),
            13 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::EqAnyString(parse_string_list_matcher(sub)?));
            }
            14 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::NeqAnyString(parse_string_list_matcher(sub)?));
            }
            15 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::EqAnyInt(parse_int_list_matcher(sub)?));
            }
            16 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::NeqAnyInt(parse_int_list_matcher(sub)?));
            }
            17 => op = Some(MatchOp::EqWildcardString(reader.read_string()?)),
            18 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::EqAnyWildcardString(parse_string_list_matcher(sub)?));
            }
            19 => {
                let sub = reader.read_bytes()?;
                op = Some(MatchOp::NeqAnyWildcardString(parse_string_list_matcher(
                    sub,
                )?));
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let op = op.ok_or_else(|| {
        format!(
            "FieldValueMatcher for field {} missing value_matcher operator",
            field
        )
    })?;

    Ok(FieldValueMatcherConfig {
        field,
        position,
        op,
    })
}

fn parse_simple_atom_matcher(bytes: &[u8]) -> Result<AtomMatcherKind, String> {
    let mut reader = WireReader::new(bytes);
    let mut atom_id = 0i32;
    let mut field_value_matchers = Vec::new();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => atom_id = reader.read_varint()? as i32,
            2 => {
                let sub = reader.read_bytes()?;
                field_value_matchers.push(parse_field_value_matcher(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(AtomMatcherKind::Simple {
        atom_id,
        field_value_matchers,
    })
}

fn parse_atom_matcher_combination(bytes: &[u8]) -> Result<AtomMatcherKind, String> {
    let mut reader = WireReader::new(bytes);
    let mut operation = LogicalOperation::Unspecified;
    let mut matchers = Vec::new();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => operation = LogicalOperation::from_i32(reader.read_varint()? as i32),
            2 => read_repeated_i64(&mut reader, wire_type, &mut matchers)?,
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(AtomMatcherKind::Combination {
        operation,
        matchers,
    })
}

fn parse_atom_matcher(bytes: &[u8]) -> Result<AtomMatcherConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut id = 0i64;
    let mut kind: Option<AtomMatcherKind> = None;

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => id = reader.read_varint()? as i64,
            2 => {
                let sub = reader.read_bytes()?;
                kind = Some(parse_simple_atom_matcher(sub)?);
            }
            3 => {
                let sub = reader.read_bytes()?;
                kind = Some(parse_atom_matcher_combination(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let kind = kind.ok_or_else(|| format!("AtomMatcher {} missing contents oneof", id))?;
    Ok(AtomMatcherConfig { id, kind })
}

fn parse_field_matcher(bytes: &[u8], depth: usize) -> Result<FieldMatcherConfig, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("FieldMatcher exceeds maximum nesting depth".to_string());
    }
    let mut reader = WireReader::new(bytes);
    let mut fm = FieldMatcherConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => fm.field = reader.read_varint()? as i32,
            2 => fm.position = Position::from_i32(reader.read_varint()? as i32),
            3 => {
                let sub = reader.read_bytes()?;
                fm.children.push(parse_field_matcher(sub, depth + 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(fm)
}

fn parse_field_filter(bytes: &[u8]) -> Result<Option<FieldMatcherConfig>, String> {
    let mut reader = WireReader::new(bytes);
    let mut fields = None;

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            2 => {
                let sub = reader.read_bytes()?;
                fields = Some(parse_field_matcher(sub, 0)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(fields)
}

fn parse_simple_predicate(bytes: &[u8]) -> Result<PredicateKind, String> {
    let mut reader = WireReader::new(bytes);
    let mut start = 0i64;
    let mut stop = 0i64;
    let mut stop_all = 0i64;
    let mut count_nesting = true;
    let mut initial_value = InitialValue::Unknown;
    let mut dimensions = None;

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => start = reader.read_varint()? as i64,
            2 => stop = reader.read_varint()? as i64,
            3 => count_nesting = reader.read_varint()? != 0,
            4 => stop_all = reader.read_varint()? as i64,
            5 => initial_value = InitialValue::from_i32(reader.read_varint()? as i32),
            6 => {
                let sub = reader.read_bytes()?;
                dimensions = Some(parse_field_matcher(sub, 0)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(PredicateKind::Simple {
        start,
        stop,
        stop_all,
        count_nesting,
        initial_value,
        dimensions,
    })
}

fn parse_predicate_combination(bytes: &[u8]) -> Result<PredicateKind, String> {
    let mut reader = WireReader::new(bytes);
    let mut operation = LogicalOperation::Unspecified;
    let mut predicates = Vec::new();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => operation = LogicalOperation::from_i32(reader.read_varint()? as i32),
            2 => read_repeated_i64(&mut reader, wire_type, &mut predicates)?,
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(PredicateKind::Combination {
        operation,
        predicates,
    })
}

fn parse_predicate(bytes: &[u8]) -> Result<PredicateConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut id = 0i64;
    let mut kind: Option<PredicateKind> = None;

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => id = reader.read_varint()? as i64,
            2 => {
                let sub = reader.read_bytes()?;
                kind = Some(parse_simple_predicate(sub)?);
            }
            3 => {
                let sub = reader.read_bytes()?;
                kind = Some(parse_predicate_combination(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let kind = kind.ok_or_else(|| format!("Predicate {} missing contents oneof", id))?;
    Ok(PredicateConfig { id, kind })
}

fn parse_state_group(bytes: &[u8]) -> Result<StateGroupConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut group = StateGroupConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => group.group_id = reader.read_varint()? as i64,
            2 => read_repeated_i32(&mut reader, wire_type, &mut group.values)?,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(group)
}

fn parse_state_map(bytes: &[u8]) -> Result<StateMapConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut groups = Vec::new();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => {
                let sub = reader.read_bytes()?;
                groups.push(parse_state_group(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(StateMapConfig { groups })
}

fn extract_leaf_fields(fm: &FieldMatcherConfig, out: &mut Vec<i32>) {
    if fm.children.is_empty() {
        if fm.field > 0 {
            out.push(fm.field);
        }
    } else {
        for child in &fm.children {
            extract_leaf_fields(child, out);
        }
    }
}

fn parse_state_atom_metadata(bytes: &[u8]) -> Result<ScopedStateAtomMeta, String> {
    let mut reader = WireReader::new(bytes);
    let mut atom_id = 0i32;
    let mut state_field = 0i32;
    let mut primary_fields = Vec::new();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => atom_id = reader.read_varint()? as i32,
            2 => {
                let sub = reader.read_bytes()?;
                let fm = parse_field_matcher(sub, 0)?;
                let mut fields = Vec::new();
                extract_leaf_fields(&fm, &mut fields);
                if let Some(&f) = fields.first() {
                    state_field = f;
                }
            }
            3 => {
                let sub = reader.read_bytes()?;
                let fm = parse_field_matcher(sub, 0)?;
                extract_leaf_fields(&fm, &mut primary_fields);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(ScopedStateAtomMeta {
        atom_id,
        state_field,
        primary_fields,
    })
}

fn parse_state(bytes: &[u8]) -> Result<StateConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut state = StateConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => state.id = reader.read_varint()? as i64,
            2 => state.atom_id = reader.read_varint()? as i32,
            3 => {
                let sub = reader.read_bytes()?;
                state.map = Some(parse_state_map(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(state)
}

fn parse_metric_condition_link(bytes: &[u8]) -> Result<MetricConditionLink, String> {
    let mut reader = WireReader::new(bytes);
    let mut link = MetricConditionLink::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => link.condition = reader.read_varint()? as i64,
            2 => {
                let sub = reader.read_bytes()?;
                link.fields_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            3 => {
                let sub = reader.read_bytes()?;
                link.fields_in_condition = Some(parse_field_matcher(sub, 0)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(link)
}

fn parse_metric_state_link(bytes: &[u8]) -> Result<MetricStateLink, String> {
    let mut reader = WireReader::new(bytes);
    let mut link = MetricStateLink::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => link.state_atom_id = reader.read_varint()? as i32,
            2 => {
                let sub = reader.read_bytes()?;
                link.fields_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            3 => {
                let sub = reader.read_bytes()?;
                link.fields_in_state = Some(parse_field_matcher(sub, 0)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(link)
}

fn parse_event_metric(bytes: &[u8]) -> Result<EventMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = EventMetricConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => m.condition = reader.read_varint()? as i64,
            4 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_count_metric(bytes: &[u8]) -> Result<CountMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = CountMetricConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => m.condition = reader.read_varint()? as i64,
            4 => {
                let sub = reader.read_bytes()?;
                m.dimensions_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            5 => m.bucket = TimeUnit::from_i32(reader.read_varint()? as i32),
            6 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            8 => read_repeated_i64(&mut reader, wire_type, &mut m.slice_by_state)?,
            9 => {
                let sub = reader.read_bytes()?;
                m.state_links.push(parse_metric_state_link(sub)?);
            }
            11 => m.split_bucket_for_app_upgrade = reader.read_varint()? != 0,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_duration_metric(bytes: &[u8]) -> Result<DurationMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = DurationMetricConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => m.condition = reader.read_varint()? as i64,
            4 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            5 => {
                m.aggregation_type =
                    DurationAggregationType::from_i32(reader.read_varint()? as i32)
            }
            6 => {
                let sub = reader.read_bytes()?;
                m.dimensions_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            7 => m.bucket = TimeUnit::from_i32(reader.read_varint()? as i32),
            9 => read_repeated_i64(&mut reader, wire_type, &mut m.slice_by_state)?,
            10 => {
                let sub = reader.read_bytes()?;
                m.state_links.push(parse_metric_state_link(sub)?);
            }
            12 => m.split_bucket_for_app_upgrade = reader.read_varint()? != 0,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_value_metric(bytes: &[u8]) -> Result<ValueMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = ValueMetricConfig {
        skip_zero_diff_output: true,
        max_pull_delay_sec: 30,
        ..Default::default()
    };

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => {
                let sub = reader.read_bytes()?;
                m.value_field = Some(parse_field_matcher(sub, 0)?);
            }
            4 => m.condition = reader.read_varint()? as i64,
            5 => {
                let sub = reader.read_bytes()?;
                m.dimensions_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            6 => m.bucket = TimeUnit::from_i32(reader.read_varint()? as i32),
            7 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            8 => m.aggregation_type = ValueAggregationType::from_i32(reader.read_varint()? as i32),
            10 => m.min_bucket_size_nanos = reader.read_varint()? as i64,
            11 => m.use_absolute_value_on_reset = reader.read_varint()? != 0,
            12 => m.use_diff = reader.read_varint()? != 0,
            14 => m.skip_zero_diff_output = reader.read_varint()? != 0,
            15 => m.use_zero_default_base = reader.read_varint()? != 0,
            16 => m.max_pull_delay_sec = reader.read_varint()? as i32,
            17 => m.split_bucket_for_app_upgrade = reader.read_varint()? != 0,
            18 => read_repeated_i64(&mut reader, wire_type, &mut m.slice_by_state)?,
            19 => {
                let sub = reader.read_bytes()?;
                m.state_links.push(parse_metric_state_link(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_gauge_metric(bytes: &[u8]) -> Result<GaugeMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = GaugeMetricConfig {
        max_num_gauge_atoms_per_bucket: 10,
        max_pull_delay_sec: 30,
        ..Default::default()
    };

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => {
                let sub = reader.read_bytes()?;
                m.gauge_fields_filter = parse_field_filter(sub)?;
            }
            4 => m.condition = reader.read_varint()? as i64,
            5 => {
                let sub = reader.read_bytes()?;
                m.dimensions_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            6 => m.bucket = TimeUnit::from_i32(reader.read_varint()? as i32),
            7 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            9 => m.sampling_type = GaugeSamplingType::from_i32(reader.read_varint()? as i32),
            10 => m.min_bucket_size_nanos = reader.read_varint()? as i64,
            11 => m.max_num_gauge_atoms_per_bucket = reader.read_varint()? as i64,
            12 => m.trigger_event = reader.read_varint()? as i64,
            13 => m.max_pull_delay_sec = reader.read_varint()? as i32,
            14 => m.split_bucket_for_app_upgrade = reader.read_varint()? != 0,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_kll_metric(bytes: &[u8]) -> Result<KllMetricConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut m = KllMetricConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => m.id = reader.read_varint()? as i64,
            2 => m.what = reader.read_varint()? as i64,
            3 => {
                let sub = reader.read_bytes()?;
                m.kll_field = Some(parse_field_matcher(sub, 0)?);
            }
            4 => m.condition = reader.read_varint()? as i64,
            5 => {
                let sub = reader.read_bytes()?;
                m.dimensions_in_what = Some(parse_field_matcher(sub, 0)?);
            }
            6 => m.bucket = TimeUnit::from_i32(reader.read_varint()? as i32),
            7 => {
                let sub = reader.read_bytes()?;
                m.links.push(parse_metric_condition_link(sub)?);
            }
            8 => m.min_bucket_size_nanos = reader.read_varint()? as i64,
            9 => m.split_bucket_for_app_upgrade = reader.read_varint()? != 0,
            10 => read_repeated_i64(&mut reader, wire_type, &mut m.slice_by_state)?,
            11 => {
                let sub = reader.read_bytes()?;
                m.state_links.push(parse_metric_state_link(sub)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(m)
}

fn parse_alert(bytes: &[u8]) -> Result<AlertConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut a = AlertConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => a.id = reader.read_varint()? as i64,
            2 => a.metric_id = reader.read_varint()? as i64,
            3 => a.num_buckets = reader.read_varint()? as i32,
            4 => a.refractory_period_secs = reader.read_varint()? as i32,
            5 => a.trigger_if_sum_gt = f64::from_bits(reader.read_fixed64()?),
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(a)
}

fn parse_alarm(bytes: &[u8]) -> Result<AlarmConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut a = AlarmConfig::default();

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => a.id = reader.read_varint()? as i64,
            2 => a.offset_millis = reader.read_varint()? as i64,
            3 => a.period_millis = reader.read_varint()? as i64,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(a)
}

fn parse_broadcast_subscriber_id(bytes: &[u8]) -> Result<i64, String> {
    let mut reader = WireReader::new(bytes);
    let mut subscriber_id = 0i64;
    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => subscriber_id = reader.read_varint()? as i64,
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(subscriber_id)
}

fn parse_subscription(bytes: &[u8]) -> Result<SubscriptionConfig, String> {
    let mut reader = WireReader::new(bytes);
    let mut s = SubscriptionConfig {
        probability_of_informing: 1.0,
        ..Default::default()
    };

    while let Some((field_num, wire_type)) = reader.next_tag()? {
        match field_num {
            1 => s.id = reader.read_varint()? as i64,
            2 => s.rule_type = SubscriptionRuleType::from_i32(reader.read_varint()? as i32),
            3 => s.rule_id = reader.read_varint()? as i64,
            6 => {
                let sub = reader.read_bytes()?;
                s.subscriber_id = parse_broadcast_subscriber_id(sub)?;
            }
            7 => s.probability_of_informing = f32::from_bits(reader.read_fixed32()?),
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(s)
}
