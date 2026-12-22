use std::mem::MaybeUninit;

pub use crate::simd::{FastMap, FastSet};

pub const MAX_EVENT_FIELDS: usize = 127;

pub type FieldMatcher = crate::config_model::FieldMatcherConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConfigKey {
    pub uid: i32,
    pub id: i64,
}

impl ConfigKey {
    pub fn new(uid: i32, id: i64) -> Self {
        Self { uid, id }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HashableValue {
    Int(i32),
    Long(i64),
    FloatBits(u32),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub enum FieldValue {
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    AttributionChain(Vec<(i32, String)>),
}

impl FieldValue {
    pub fn to_hashable(&self) -> HashableValue {
        match self {
            FieldValue::Int(v) => HashableValue::Int(*v),
            FieldValue::Long(v) => HashableValue::Long(*v),
            FieldValue::Float(v) => {
                let bits = if v.is_nan() {
                    f32::NAN.to_bits()
                } else if *v == 0.0 {
                    0.0_f32.to_bits()
                } else {
                    v.to_bits()
                };
                HashableValue::FloatBits(bits)
            }
            FieldValue::Double(v) => {
                let bits = if v.is_nan() {
                    f64::NAN.to_bits()
                } else if *v == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    v.to_bits()
                };
                HashableValue::Long(bits as i64)
            }
            FieldValue::String(s) => HashableValue::String(s.clone()),
            FieldValue::Bytes(b) => HashableValue::Bytes(b.clone()),
            FieldValue::Bool(b) => HashableValue::Bool(*b),
            FieldValue::AttributionChain(chain) => {
                let mut encoded = Vec::new();
                for (uid, tag) in chain {
                    encoded.extend_from_slice(&uid.to_le_bytes());
                    encoded.extend_from_slice(&(tag.len() as u32).to_le_bytes());
                    encoded.extend_from_slice(tag.as_bytes());
                }
                HashableValue::Bytes(encoded)
            }
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            FieldValue::Int(v) => Some(*v as i64),
            FieldValue::Long(v) => Some(*v),
            FieldValue::Bool(v) => Some(i64::from(*v)),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            FieldValue::Int(v) => Some(*v as f64),
            FieldValue::Long(v) => Some(*v as f64),
            FieldValue::Float(v) => Some(*v as f64),
            FieldValue::Double(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            FieldValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Mirrors `Value::getSize()` in `FieldValue.cpp`.
    pub fn get_size(&self) -> usize {
        match self {
            FieldValue::Int(_) => core::mem::size_of::<i32>(),
            FieldValue::Long(_) => core::mem::size_of::<i64>(),
            FieldValue::Float(_) => core::mem::size_of::<f32>(),
            FieldValue::Double(_) => core::mem::size_of::<f64>(),
            FieldValue::String(s) => s.len(),
            FieldValue::Bytes(b) => b.len(),
            FieldValue::Bool(_) => core::mem::size_of::<bool>(),
            FieldValue::AttributionChain(chain) => chain
                .iter()
                .map(|(_, tag)| core::mem::size_of::<i32>() + tag.len())
                .sum(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Field {
    pub tag: i32,
    pub field_num: i32,
}

#[derive(Clone, Debug)]
pub struct FieldValueEntry {
    pub field: Field,
    pub value: FieldValue,
    pub is_uid: bool,
    pub is_primary: bool,
    pub is_exclusive_state: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashableDimensionKey {
    pub values: Vec<(i32, HashableValue)>,
}

impl HashableDimensionKey {
    /// Mirrors `HashableDimensionKey::contains()` in `HashableDimensionKey.cpp`.
    pub fn contains(&self, other: &HashableDimensionKey) -> bool {
        if self.values.len() < other.values.len() {
            return false;
        }
        if self.values.len() == other.values.len() {
            return self == other;
        }
        other
            .values
            .iter()
            .all(|oval| self.values.iter().any(|mval| mval == oval))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MetricDimensionKey {
    pub dim_what: HashableDimensionKey,
    pub dim_state: HashableDimensionKey,
}

#[derive(Clone, Debug, Default)]
pub struct AtomAnnotation {
    pub field_index: usize,
    pub id: u8,
    pub value_int: i32,
    pub value_bool: bool,
}

#[derive(Clone, Debug)]
pub struct LogEvent {
    pub atom_id: i32,
    pub elapsed_timestamp_ns: i64,
    pub wall_clock_timestamp_ns: i64,
    pub log_uid: u32,
    pub log_pid: u32,
    pub values: Vec<FieldValueEntry>,
    pub annotations: Vec<AtomAnnotation>,
    pub is_valid: bool,
    pub state_nested: bool,
    pub reset_state: Option<i32>,
    pub default_state: Option<i32>,
    pub truncate_timestamp: bool,
}

impl LogEvent {
    /// Looks up a 1-based field value by `field_num` (supporting both plain 1-based
    /// field numbers and `FieldValue.h`-style bit-packed `(field_num << 16)` encodings,
    /// with positional fallback when `field_num == 0`).
    #[inline]
    pub fn get_field_value(&self, field_num: i32) -> Option<&FieldValue> {
        if field_num <= 0 {
            return None;
        }
        if let Some(entry) = self.values.iter().find(|e| {
            e.field.field_num == field_num
                || (e.field.field_num > 0x7F && ((e.field.field_num >> 16) & 0x7F) == field_num)
        }) {
            return Some(&entry.value);
        }
        self.values
            .get((field_num - 1) as usize)
            .filter(|e| e.field.field_num == 0)
            .map(|e| &e.value)
    }

    /// Extracts a primary-key [`HashableDimensionKey`] from `primary_fields`.
    /// When `primary_fields` is empty, falls back to entries annotated `is_primary`
    /// (matching `filterPrimaryKey` in `HashableDimensionKey.cpp`).
    pub fn extract_primary_key(&self, primary_fields: &[i32]) -> HashableDimensionKey {
        if primary_fields.is_empty() {
            let mut values = Vec::new();
            for entry in &self.values {
                if entry.is_primary {
                    values.push((entry.field.field_num, entry.value.to_hashable()));
                }
            }
            return HashableDimensionKey { values };
        }
        let mut values = Vec::with_capacity(primary_fields.len());
        for &field_num in primary_fields {
            if let Some(val) = self.get_field_value(field_num) {
                values.push((field_num, val.to_hashable()));
            }
        }
        HashableDimensionKey { values }
    }

    /// Extracts a [`HashableDimensionKey`] matching a `FieldMatcherConfig` tree
    /// (supporting top-level fields and nested `AttributionChain` position/subfield
    /// selectors matching `translateFieldMatcher` / `filterValues` in C++).
    pub fn extract_dimension_key(
        &self,
        matcher: &crate::config_model::FieldMatcherConfig,
    ) -> HashableDimensionKey {
        use crate::config_model::Position;

        let mut values = Vec::new();
        if matcher.children.is_empty() {
            if matcher.field > 0 {
                if let Some(val) = self.get_field_value(matcher.field) {
                    values.push((matcher.field, val.to_hashable()));
                }
            }
            return HashableDimensionKey { values };
        }

        for child in &matcher.children {
            if child.children.is_empty() {
                if let Some(val) = self.get_field_value(child.field) {
                    values.push((child.field, val.to_hashable()));
                }
            } else if let Some(val) = self.get_field_value(child.field) {
                match val {
                    FieldValue::AttributionChain(chain) if !chain.is_empty() => {
                        let nodes: &[(i32, String)] = match child.position {
                            Position::First | Position::Unknown => &chain[..1],
                            Position::Last => &chain[chain.len() - 1..],
                            Position::All | Position::Any => chain.as_slice(),
                        };
                        for (uid, tag) in nodes {
                            for sub in &child.children {
                                let encoded_key = (child.field << 8) | (sub.field & 0xFF);
                                match sub.field {
                                    1 => values.push((encoded_key, HashableValue::Int(*uid))),
                                    2 => values
                                        .push((encoded_key, HashableValue::String(tag.clone()))),
                                    _ => {}
                                }
                            }
                        }
                    }
                    _ => {
                        values.push((child.field, val.to_hashable()));
                    }
                }
            }
        }

        HashableDimensionKey { values }
    }
}

fn clock_gettime_ns(clock_id: libc::clockid_t) -> i64 {
    let mut ts = MaybeUninit::<libc::timespec>::uninit();
    let rc = unsafe { libc::clock_gettime(clock_id, ts.as_mut_ptr()) };
    if rc != 0 {
        return 0;
    }
    let ts = unsafe { ts.assume_init() };
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

pub fn monotonic_now_ns() -> i64 {
    clock_gettime_ns(libc::CLOCK_BOOTTIME)
}

pub fn realtime_now_ns() -> i64 {
    clock_gettime_ns(libc::CLOCK_REALTIME)
}
