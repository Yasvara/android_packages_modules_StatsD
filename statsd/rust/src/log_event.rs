// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Binary wire decoder for Android 17 `StatsEvent` / `AStatsEvent` payloads.
//!
//! Matches `LogEvent::parseBuffer`, `LogEvent::parseHeader`, and `LogEvent::parseBody`
//! from `packages/modules/StatsD/statsd/src/logd/LogEvent.cpp` with strict bounds
//! checking and zero panics on truncated or malformed datagrams.

use std::fmt;

use crate::simd;
pub use crate::types::LogEvent;
use crate::types::{
    AtomAnnotation, Field, FieldValue, FieldValueEntry, HashableDimensionKey, MAX_EVENT_FIELDS,
};

// ---------------------------------------------------------------------------
// Wire Type IDs (sync with LogEvent.h & stats_event.h)
// ---------------------------------------------------------------------------

pub const INT_TYPE: u8 = 0x00;
pub const LONG_TYPE: u8 = 0x01;
pub const STRING_TYPE: u8 = 0x02;
pub const LIST_TYPE: u8 = 0x03;
/// Legacy alias for `LIST_TYPE` in Android `event_log_tags` framing.
pub const EVENT_TYPE_LIST: u8 = 0x03;
pub const FLOAT_TYPE: u8 = 0x04;
pub const BOOL_TYPE: u8 = 0x05;
pub const BYTE_ARRAY_TYPE: u8 = 0x06;
pub const OBJECT_TYPE: u8 = 0x07;
pub const KEY_VALUE_PAIRS_TYPE: u8 = 0x08;
pub const ATTRIBUTION_CHAIN_TYPE: u8 = 0x09;
pub const ERROR_TYPE: u8 = 0x0F;

/// Lower 4 bits of `typeInfo` hold the wire type ID.
pub const TYPE_ID_MASK: u8 = 0x0F;
/// Upper 4 bits of `typeInfo` hold the annotation count (0..=15); bit 7 is `0x80`.
pub const ANNOTATION_COUNT_FLAG: u8 = 0x80;
pub const NUM_ANNOTATIONS_SHIFT: u8 = 4;

// ---------------------------------------------------------------------------
// Annotation IDs (sync with stats_annotations.h / StatsLog.java)
// ---------------------------------------------------------------------------

pub const ANNOTATION_ID_IS_UID: u8 = 1;
pub const ANNOTATION_ID_TRUNCATE_TIMESTAMP: u8 = 2;
pub const ANNOTATION_ID_PRIMARY_FIELD: u8 = 3;
pub const ANNOTATION_ID_EXCLUSIVE_STATE: u8 = 4;
pub const ANNOTATION_ID_PRIMARY_FIELD_FIRST_UID: u8 = 5;
pub const ANNOTATION_ID_DEFAULT_STATE: u8 = 6;
pub const ANNOTATION_ID_TRIGGER_STATE_RESET: u8 = 7;
pub const ANNOTATION_ID_STATE_NESTED: u8 = 8;
/// Android 14+ (U+) atom-level restriction category.
pub const ANNOTATION_ID_RESTRICTION_CATEGORY: u8 = 9;
/// Android 14+ (U+) field-level restriction annotations (IDs 10..=18).
pub const ANNOTATION_ID_FIELD_RESTRICTION_MIN: u8 = 10;
pub const ANNOTATION_ID_FIELD_RESTRICTION_MAX: u8 = 18;

// Restriction category valid values (sync with StatsLog.java)
const RESTRICTION_CATEGORY_DIAGNOSTIC: i32 = 1;
const RESTRICTION_CATEGORY_SYSTEM_INTELLIGENCE: i32 = 2;
const RESTRICTION_CATEGORY_AUTHENTICATION: i32 = 3;
const RESTRICTION_CATEGORY_FRAUD_AND_ABUSE: i32 = 4;

// ---------------------------------------------------------------------------
// Guardrails & Field Encoding Constants (sync with FieldValue.h)
// ---------------------------------------------------------------------------

/// Maximum allowed byte length for a single `STRING_TYPE` or `BYTE_ARRAY_TYPE` field (64 KiB).
pub const MAX_STRING_OR_BYTES_LEN: usize = 64 * 1024;
/// Maximum number of top-level elements / array elements / attribution nodes (127).
pub const MAX_ELEMENTS_U8: u8 = 127;
/// Maximum nested field depth (`kMaxLogDepth` in `FieldValue.h`).
const MAX_LOG_DEPTH: i32 = 2;
/// High bit marking the last item at a given depth (`kLastBitMask` in `FieldValue.h`).
const LAST_BIT_MASK: i32 = 0x80;

/// Error bitmask for parsing failures (`ERROR_PARSING_INVALID` in `LogEvent.h`).
pub const ERROR_PARSING_INVALID: u32 = 0x8000;

// ---------------------------------------------------------------------------
// ParseError
// ---------------------------------------------------------------------------

/// Errors returned while decoding a binary `StatsEvent` buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Buffer ended unexpectedly while reading `needed` bytes with only `remaining` available.
    Truncated { needed: usize, remaining: usize },
    /// Leading header byte was neither `OBJECT_TYPE` (0x07) nor `EVENT_TYPE_LIST` (0x03).
    InvalidHeaderType(u8),
    /// Element count in header was `< 2` or `> MAX_EVENT_FIELDS` (127).
    InvalidElementCount(u8),
    /// Expected `LONG_TYPE` for elapsed timestamp or `INT_TYPE` for atom ID.
    InvalidHeaderFieldType { expected: u8, actual: u8 },
    /// Atom ID was negative.
    InvalidAtomId(i32),
    /// Unknown or disallowed wire type ID.
    InvalidValueType(u8),
    /// String or byte-array length was negative, exceeded 64 KiB, or exceeded remaining buffer.
    InvalidLength { len: i32, remaining: usize },
    /// Nested list/array/attribution/KV count exceeded 127 or attribution chain was empty.
    InvalidNestedCount(u8),
    /// Unknown annotation ID or annotation type/placement mismatch.
    InvalidAnnotation { id: u8, value_type: u8 },
    /// Sender embedded an `ERROR_TYPE` (0x0F) field with a non-zero error bitmask.
    SenderErrorBitmask(u32),
    /// Unconsumed trailing bytes remained after decoding all declared fields.
    TrailingBytes(usize),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, remaining } => {
                write!(f, "truncated buffer: needed {needed} bytes, {remaining} remaining")
            }
            Self::InvalidHeaderType(t) => write!(f, "invalid header type: 0x{t:02x}"),
            Self::InvalidElementCount(n) => {
                write!(f, "invalid element count: {n} (expected 2..={MAX_EVENT_FIELDS})")
            }
            Self::InvalidHeaderFieldType { expected, actual } => {
                write!(f, "invalid header field type: expected 0x{expected:02x}, got 0x{actual:02x}")
            }
            Self::InvalidAtomId(id) => write!(f, "invalid negative atom id: {id}"),
            Self::InvalidValueType(t) => write!(f, "invalid value type id: 0x{t:02x}"),
            Self::InvalidLength { len, remaining } => {
                write!(f, "invalid string/bytes length: {len} (remaining={remaining})")
            }
            Self::InvalidNestedCount(n) => write!(f, "invalid nested element count: {n}"),
            Self::InvalidAnnotation { id, value_type } => {
                write!(f, "invalid annotation id={id} type=0x{value_type:02x}")
            }
            Self::SenderErrorBitmask(mask) => write!(f, "sender error bitmask: 0x{mask:08x}"),
            Self::TrailingBytes(n) => write!(f, "{n} trailing unconsumed bytes"),
        }
    }
}

impl std::error::Error for ParseError {}

// ---------------------------------------------------------------------------
// Zero-Copy Bounds-Checked Cursor
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.offset)
    }

    #[inline]
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        let end = self.offset.checked_add(len).ok_or(ParseError::Truncated {
            needed: len,
            remaining: self.remaining(),
        })?;
        let slice = self.buf.get(self.offset..end).ok_or(ParseError::Truncated {
            needed: len,
            remaining: self.remaining(),
        })?;
        self.offset = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, ParseError> {
        let b = *self.buf.get(self.offset).ok_or(ParseError::Truncated {
            needed: 1,
            remaining: 0,
        })?;
        self.offset += 1;
        Ok(b)
    }

    #[inline]
    fn read_i32_le(&mut self) -> Result<i32, ParseError> {
        let bytes = self.read_slice(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    #[inline]
    fn read_i64_le(&mut self) -> Result<i64, ParseError> {
        let bytes = self.read_slice(8)?;
        Ok(i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    #[inline]
    fn read_f32_le(&mut self) -> Result<f32, ParseError> {
        let bytes = self.read_slice(4)?;
        Ok(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

// ---------------------------------------------------------------------------
// Wire Helpers & Field Bit-Packing (matches FieldValue.h)
// ---------------------------------------------------------------------------

#[inline]
pub const fn get_type_id(type_info: u8) -> u8 {
    type_info & TYPE_ID_MASK
}

#[inline]
pub const fn get_num_annotations(type_info: u8) -> u8 {
    (type_info >> NUM_ANNOTATIONS_SHIFT) & TYPE_ID_MASK
}

/// Encodes a top-level (depth 0) field number identical to `getSimpleField()` in `FieldValue.h`.
#[inline]
pub const fn encode_simple_field(field_num: i32) -> i32 {
    field_num << 16
}

/// Encodes `(pos[0..=depth], depth, last[0..=depth])` into the 32-bit `Field::field_num` path
/// matching `FieldValue.h` (`[depth:8][pos0:8][L|pos1:8][L|pos2:8]`).
#[inline]
pub fn encode_field_path(pos: &[i32; 3], depth: i32, last: &[bool; 3]) -> i32 {
    let clamped_depth = depth.clamp(0, MAX_LOG_DEPTH);
    let mut encoded: i32 = clamped_depth << 24;
    for d in 0..=clamped_depth {
        let idx = d as usize;
        let shift = 8 * (MAX_LOG_DEPTH - d);
        let mut seg = pos[idx] & 0x7F;
        if d > 0 && last[idx] {
            seg |= LAST_BIT_MASK;
        }
        encoded |= seg << shift;
    }
    encoded
}

/// Parsed header metadata returned by [`parse_stats_event_header`] for fast pre-filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventHeader {
    pub atom_id: i32,
    pub elapsed_timestamp_ns: i64,
    pub num_body_elements: u8,
    pub body_offset: usize,
    pub truncate_timestamp: bool,
    pub restriction_category: Option<i32>,
}

/// Fast-path header parser matching `LogEvent::parseHeader`.
///
/// Allows callers to inspect `atom_id` and `elapsed_timestamp_ns` before decoding body fields.
pub fn parse_stats_event_header(buf: &[u8]) -> Result<EventHeader, ParseError> {
    let mut cursor = Cursor::new(buf);

    let header_type = get_type_id(cursor.read_u8()?);
    if header_type != OBJECT_TYPE && header_type != EVENT_TYPE_LIST {
        return Err(ParseError::InvalidHeaderType(header_type));
    }

    let num_elements = cursor.read_u8()?;
    let max_fields = MAX_EVENT_FIELDS.min(MAX_ELEMENTS_U8 as usize) as u8;
    if num_elements < 2 || num_elements > max_fields {
        return Err(ParseError::InvalidElementCount(num_elements));
    }

    // Element 1: elapsed realtime timestamp (INT64_TYPE)
    let ts_type_info = cursor.read_u8()?;
    let ts_type = get_type_id(ts_type_info);
    if ts_type != LONG_TYPE {
        return Err(ParseError::InvalidHeaderFieldType {
            expected: LONG_TYPE,
            actual: ts_type,
        });
    }
    let elapsed_timestamp_ns = cursor.read_i64_le()?;

    // Element 2: atom ID (INT32_TYPE) + atom-level annotations
    let atom_type_info = cursor.read_u8()?;
    let atom_type = get_type_id(atom_type_info);
    if atom_type != INT_TYPE {
        return Err(ParseError::InvalidHeaderFieldType {
            expected: INT_TYPE,
            actual: atom_type,
        });
    }
    let atom_id = cursor.read_i32_le()?;
    if atom_id < 0 {
        return Err(ParseError::InvalidAtomId(atom_id));
    }

    let mut truncate_timestamp = false;
    let mut restriction_category = None;
    let atom_annotations = get_num_annotations(atom_type_info);
    for _ in 0..atom_annotations {
        let ann_id = cursor.read_u8()?;
        let ann_type = cursor.read_u8()?;
        match ann_id {
            ANNOTATION_ID_TRUNCATE_TIMESTAMP => {
                if ann_type != BOOL_TYPE {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                truncate_timestamp = cursor.read_u8()? != 0;
            }
            ANNOTATION_ID_RESTRICTION_CATEGORY => {
                if ann_type != INT_TYPE {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let cat = cursor.read_i32_le()?;
                match cat {
                    RESTRICTION_CATEGORY_DIAGNOSTIC
                    | RESTRICTION_CATEGORY_SYSTEM_INTELLIGENCE
                    | RESTRICTION_CATEGORY_AUTHENTICATION
                    | RESTRICTION_CATEGORY_FRAUD_AND_ABUSE => {
                        restriction_category = Some(cat);
                    }
                    _ => {
                        return Err(ParseError::InvalidAnnotation {
                            id: ann_id,
                            value_type: ann_type,
                        });
                    }
                }
            }
            _ => {
                return Err(ParseError::InvalidAnnotation {
                    id: ann_id,
                    value_type: ann_type,
                });
            }
        }
    }

    Ok(EventHeader {
        atom_id,
        elapsed_timestamp_ns,
        num_body_elements: num_elements - 2,
        body_offset: cursor.offset,
        truncate_timestamp,
        restriction_category,
    })
}

// ---------------------------------------------------------------------------
// Complete StatsEvent Decoder
// ---------------------------------------------------------------------------

/// Decodes a complete Android 17 `StatsEvent` binary buffer (after stripping
/// `android_log_header_t` and `kStatsEventTag`) into a [`LogEvent`].
///
/// Mirrors `LogEvent::parseBuffer` with strict bounds checks on every read,
/// max 127 fields, max 64 KiB per string/byte-array, and zero panics.
pub fn parse_stats_event(
    buf: &[u8],
    uid: u32,
    pid: u32,
    recv_ts_ns: i64,
) -> Result<LogEvent, ParseError> {
    let header = parse_stats_event_header(buf)?;
    let mut cursor = Cursor::new(&buf[header.body_offset..]);

    let mut annotations = Vec::new();
    if header.truncate_timestamp {
        annotations.push(AtomAnnotation {
            field_index: 0,
            id: ANNOTATION_ID_TRUNCATE_TIMESTAMP,
            value_int: 0,
            value_bool: true,
        });
    }
    if let Some(cat) = header.restriction_category {
        annotations.push(AtomAnnotation {
            field_index: 0,
            id: ANNOTATION_ID_RESTRICTION_CATEGORY,
            value_int: cat,
            value_bool: false,
        });
    }

    let mut event = LogEvent {
        atom_id: header.atom_id,
        elapsed_timestamp_ns: header.elapsed_timestamp_ns,
        wall_clock_timestamp_ns: recv_ts_ns,
        log_uid: uid,
        log_pid: pid,
        values: Vec::with_capacity(header.num_body_elements as usize),
        annotations,
        is_valid: true,
        state_nested: false,
        reset_state: None,
        default_state: None,
        truncate_timestamp: header.truncate_timestamp,
    };

    let mut pos: [i32; 3] = [1, 1, 1];
    let mut last: [bool; 3] = [false, false, false];

    for idx in 1..=header.num_body_elements {
        pos[0] = idx as i32;
        last[0] = idx == header.num_body_elements;

        let type_info = cursor.read_u8()?;
        let type_id = get_type_id(type_info);
        let num_annotations = get_num_annotations(type_info);

        match type_id {
            INT_TYPE => {
                parse_int32(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            LONG_TYPE => {
                parse_int64(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            STRING_TYPE => {
                parse_string(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            FLOAT_TYPE => {
                parse_float(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            BOOL_TYPE => {
                parse_bool(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            BYTE_ARRAY_TYPE => {
                parse_byte_array(&mut cursor, &mut event, &pos, 0, &last, num_annotations)?;
            }
            LIST_TYPE => {
                parse_list(&mut cursor, &mut event, &mut pos, &mut last, num_annotations)?;
            }
            KEY_VALUE_PAIRS_TYPE => {
                parse_key_value_pairs(&mut cursor, &mut event, &mut pos, &mut last, num_annotations)?;
            }
            ATTRIBUTION_CHAIN_TYPE => {
                parse_attribution_chain(
                    &mut cursor,
                    &mut event,
                    &mut pos,
                    &mut last,
                    num_annotations,
                )?;
            }
            ERROR_TYPE => {
                let mask = cursor.read_i32_le()? as u32;
                if mask != 0 {
                    event.is_valid = false;
                    return Err(ParseError::SenderErrorBitmask(mask));
                }
            }
            OBJECT_TYPE | _ => {
                return Err(ParseError::InvalidValueType(type_id));
            }
        }
    }

    if cursor.remaining() != 0 {
        return Err(ParseError::TrailingBytes(cursor.remaining()));
    }

    Ok(event)
}

// ---------------------------------------------------------------------------
// Primitive & Composite Field Parsers
// ---------------------------------------------------------------------------

#[inline]
fn push_field(
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    value: FieldValue,
) {
    let field = Field {
        tag: event.atom_id,
        field_num: encode_field_path(pos, depth, last),
    };
    event.values.push(FieldValueEntry {
        field,
        value,
        is_uid: false,
        is_primary: false,
        is_exclusive_state: false,
    });
}

fn parse_int32(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let v = cursor.read_i32_le()?;
    push_field(event, pos, depth, last, FieldValue::Int(v));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_int64(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let v = cursor.read_i64_le()?;
    push_field(event, pos, depth, last, FieldValue::Long(v));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_float(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let v = cursor.read_f32_le()?;
    push_field(event, pos, depth, last, FieldValue::Float(v));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_bool(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    // Matches LogEvent::parseBool: booleans are stored as Int(0 | 1) in FieldValue.
    let raw = cursor.read_u8()?;
    let v = if raw != 0 { 1i32 } else { 0i32 };
    push_field(event, pos, depth, last, FieldValue::Int(v));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_string(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let raw_len = cursor.read_i32_le()?;
    if raw_len < 0
        || (raw_len as usize) > MAX_STRING_OR_BYTES_LEN
        || (raw_len as usize) > cursor.remaining()
    {
        return Err(ParseError::InvalidLength {
            len: raw_len,
            remaining: cursor.remaining(),
        });
    }
    let bytes = cursor.read_slice(raw_len as usize)?;
    // Fast-path AArch64 NEON ASCII check avoids full UTF-8 validation on ASCII strings.
    let s = if simd::neon_is_valid_ascii(bytes) {
        // SAFETY: Every byte is < 0x80, which is strictly valid UTF-8.
        unsafe { String::from_utf8_unchecked(bytes.to_vec()) }
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    push_field(event, pos, depth, last, FieldValue::String(s));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_byte_array(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &[i32; 3],
    depth: i32,
    last: &[bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let raw_len = cursor.read_i32_le()?;
    if raw_len < 0
        || (raw_len as usize) > MAX_STRING_OR_BYTES_LEN
        || (raw_len as usize) > cursor.remaining()
    {
        return Err(ParseError::InvalidLength {
            len: raw_len,
            remaining: cursor.remaining(),
        });
    }
    let bytes = cursor.read_slice(raw_len as usize)?;
    push_field(event, pos, depth, last, FieldValue::Bytes(bytes.to_vec()));
    parse_field_annotations(cursor, event, num_annotations, None, None)
}

fn parse_list(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &mut [i32; 3],
    last: &mut [bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let num_elements = cursor.read_u8()?;
    let elem_type_info = cursor.read_u8()?;
    let elem_type = get_type_id(elem_type_info);

    if num_elements > MAX_ELEMENTS_U8 {
        return Err(ParseError::InvalidNestedCount(num_elements));
    }

    for i in 1..=num_elements {
        pos[1] = i as i32;
        last[1] = i == num_elements;

        match elem_type {
            INT_TYPE => parse_int32(cursor, event, pos, 1, last, 0)?,
            LONG_TYPE => parse_int64(cursor, event, pos, 1, last, 0)?,
            FLOAT_TYPE => parse_float(cursor, event, pos, 1, last, 0)?,
            BOOL_TYPE => parse_bool(cursor, event, pos, 1, last, 0)?,
            STRING_TYPE => parse_string(cursor, event, pos, 1, last, 0)?,
            _ => return Err(ParseError::InvalidValueType(elem_type)),
        }
    }

    parse_field_annotations(cursor, event, num_annotations, Some(num_elements), None)?;

    pos[1] = 1;
    last[1] = false;
    Ok(())
}

fn parse_key_value_pairs(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &mut [i32; 3],
    last: &mut [bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let num_pairs = cursor.read_u8()?;
    if num_pairs > MAX_ELEMENTS_U8 {
        return Err(ParseError::InvalidNestedCount(num_pairs));
    }

    for i in 1..=num_pairs {
        pos[1] = i as i32;
        last[1] = i == num_pairs;

        // Key is always int32 at pos[2] = 1
        pos[2] = 1;
        last[2] = false;
        parse_int32(cursor, event, pos, 2, last, 0)?;

        // Value at pos[2] = 2..=5 depending on wire type (matches atoms.proto KeyValuePair)
        last[2] = true;
        let val_type_info = cursor.read_u8()?;
        match get_type_id(val_type_info) {
            INT_TYPE => {
                pos[2] = 2;
                parse_int32(cursor, event, pos, 2, last, 0)?;
            }
            LONG_TYPE => {
                pos[2] = 3;
                parse_int64(cursor, event, pos, 2, last, 0)?;
            }
            STRING_TYPE => {
                pos[2] = 4;
                parse_string(cursor, event, pos, 2, last, 0)?;
            }
            FLOAT_TYPE => {
                pos[2] = 5;
                parse_float(cursor, event, pos, 2, last, 0)?;
            }
            other => return Err(ParseError::InvalidValueType(other)),
        }
    }

    parse_field_annotations(cursor, event, num_annotations, None, None)?;

    pos[1] = 1;
    pos[2] = 1;
    last[1] = false;
    last[2] = false;
    Ok(())
}

fn parse_attribution_chain(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    pos: &mut [i32; 3],
    last: &mut [bool; 3],
    num_annotations: u8,
) -> Result<(), ParseError> {
    let start_idx = event.values.len();
    let num_nodes = cursor.read_u8()?;
    if num_nodes == 0 || num_nodes > MAX_ELEMENTS_U8 {
        return Err(ParseError::InvalidNestedCount(num_nodes));
    }

    for i in 1..=num_nodes {
        pos[1] = i as i32;
        last[1] = i == num_nodes;

        // Node UID (int32) at pos[2] = 1
        pos[2] = 1;
        last[2] = false;
        parse_int32(cursor, event, pos, 2, last, 0)?;

        // Node tag (string) at pos[2] = 2
        pos[2] = 2;
        last[2] = true;
        parse_string(cursor, event, pos, 2, last, 0)?;
    }

    if event.values.len() <= start_idx + 1 {
        return Err(ParseError::InvalidNestedCount(0));
    }

    parse_field_annotations(cursor, event, num_annotations, None, Some(start_idx))?;

    pos[1] = 1;
    pos[2] = 1;
    last[1] = false;
    last[2] = false;
    Ok(())
}

// ---------------------------------------------------------------------------
// Field-Level Annotation Parser (sync with LogEvent::parseAnnotations)
// ---------------------------------------------------------------------------

#[inline]
fn previous_value_is_int(event: &LogEvent) -> bool {
    matches!(
        event.values.last().map(|e| &e.value),
        Some(FieldValue::Int(_))
    )
}

fn parse_field_annotations(
    cursor: &mut Cursor<'_>,
    event: &mut LogEvent,
    num_annotations: u8,
    num_elements: Option<u8>,
    first_uid_in_chain_idx: Option<usize>,
) -> Result<(), ParseError> {
    for _ in 0..num_annotations {
        let ann_id = cursor.read_u8()?;
        let ann_type = cursor.read_u8()?;

        match ann_id {
            ANNOTATION_ID_IS_UID => {
                if ann_type != BOOL_TYPE {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let count = num_elements.unwrap_or(1) as usize;
                let is_uid = cursor.read_u8()? != 0;
                if count == 0 {
                    continue;
                }
                if event.values.len() < count || !previous_value_is_int(event) {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let start = event.values.len() - count;
                for (offset, entry) in event.values[start..].iter_mut().enumerate() {
                    entry.is_uid = is_uid;
                    event.annotations.push(AtomAnnotation {
                        field_index: start + offset,
                        id: ann_id,
                        value_int: 0,
                        value_bool: is_uid,
                    });
                }
            }
            ANNOTATION_ID_TRUNCATE_TIMESTAMP => {
                if !event.values.is_empty() || ann_type != BOOL_TYPE {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let truncate = cursor.read_u8()? != 0;
                event.truncate_timestamp = truncate;
                event.annotations.push(AtomAnnotation {
                    field_index: 0,
                    id: ann_id,
                    value_int: 0,
                    value_bool: truncate,
                });
            }
            ANNOTATION_ID_PRIMARY_FIELD => {
                if event.values.is_empty()
                    || ann_type != BOOL_TYPE
                    || first_uid_in_chain_idx.is_some()
                    || num_elements.is_some()
                {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let is_primary = cursor.read_u8()? != 0;
                let idx = event.values.len() - 1;
                event.values[idx].is_primary = is_primary;
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: 0,
                    value_bool: is_primary,
                });
            }
            ANNOTATION_ID_EXCLUSIVE_STATE => {
                if event.values.is_empty()
                    || ann_type != BOOL_TYPE
                    || !previous_value_is_int(event)
                    || num_elements.is_some()
                {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let exclusive = cursor.read_u8()? != 0;
                let idx = event.values.len() - 1;
                event.values[idx].is_exclusive_state = exclusive;
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: 0,
                    value_bool: exclusive,
                });
            }
            ANNOTATION_ID_PRIMARY_FIELD_FIRST_UID => {
                let first_idx = first_uid_in_chain_idx.ok_or(ParseError::InvalidAnnotation {
                    id: ann_id,
                    value_type: ann_type,
                })?;
                if ann_type != BOOL_TYPE || first_idx >= event.values.len() {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let is_primary = cursor.read_u8()? != 0;
                event.values[first_idx].is_primary = is_primary;
                event.annotations.push(AtomAnnotation {
                    field_index: first_idx,
                    id: ann_id,
                    value_int: 0,
                    value_bool: is_primary,
                });
            }
            ANNOTATION_ID_DEFAULT_STATE => {
                if event.values.is_empty()
                    || ann_type != INT_TYPE
                    || !previous_value_is_int(event)
                    || num_elements.is_some()
                {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let val = cursor.read_i32_le()?;
                let idx = event.values.len() - 1;
                event.default_state = Some(val);
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: val,
                    value_bool: false,
                });
            }
            ANNOTATION_ID_TRIGGER_STATE_RESET => {
                if event.values.is_empty()
                    || ann_type != INT_TYPE
                    || !previous_value_is_int(event)
                    || num_elements.is_some()
                {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let val = cursor.read_i32_le()?;
                let idx = event.values.len() - 1;
                event.reset_state = Some(val);
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: val,
                    value_bool: false,
                });
            }
            ANNOTATION_ID_STATE_NESTED => {
                if event.values.is_empty()
                    || ann_type != BOOL_TYPE
                    || !previous_value_is_int(event)
                    || num_elements.is_some()
                {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let nested = cursor.read_u8()? != 0;
                let idx = event.values.len() - 1;
                event.state_nested = nested;
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: 0,
                    value_bool: nested,
                });
            }
            ANNOTATION_ID_FIELD_RESTRICTION_MIN..=ANNOTATION_ID_FIELD_RESTRICTION_MAX => {
                // Android 14..17 field restriction annotations: validate BOOL_TYPE and consume.
                if event.values.is_empty() || ann_type != BOOL_TYPE {
                    return Err(ParseError::InvalidAnnotation {
                        id: ann_id,
                        value_type: ann_type,
                    });
                }
                let flag = cursor.read_u8()? != 0;
                let idx = event.values.len() - 1;
                event.annotations.push(AtomAnnotation {
                    field_index: idx,
                    id: ann_id,
                    value_int: 0,
                    value_bool: flag,
                });
            }
            _ => {
                return Err(ParseError::InvalidAnnotation {
                    id: ann_id,
                    value_type: ann_type,
                });
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// LogEvent Query & Dimension Extraction Helpers
// ---------------------------------------------------------------------------

impl LogEvent {
    /// Returns the first top-level field value matching 1-based `field_num` (depth 0).
    ///
    /// Mirrors `LogEvent::GetInt` / `GetLong` / `GetString` lookup semantics from `LogEvent.cpp`.
    #[inline]
    pub fn get_field(&self, field_num: i32) -> Option<&FieldValue> {
        if field_num <= 0 {
            return None;
        }
        let target = encode_simple_field(field_num);
        for entry in &self.values {
            if entry.field.field_num == target || entry.field.field_num == field_num {
                return Some(&entry.value);
            }
            // Top-level fields parsed from wire are stored in ascending order of pos[0].
            let pos0 = (entry.field.field_num >> 16) & 0x7F;
            if pos0 > field_num {
                break;
            }
        }
        None
    }

    /// Typed `int32` accessor matching `LogEvent::GetInt`.
    #[inline]
    pub fn get_int(&self, field_num: i32) -> Option<i32> {
        match self.get_field(field_num)? {
            FieldValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Typed `int64` accessor matching `LogEvent::GetLong` (widens `Int` to `i64`).
    #[inline]
    pub fn get_long(&self, field_num: i32) -> Option<i64> {
        match self.get_field(field_num)? {
            FieldValue::Long(v) => Some(*v),
            FieldValue::Int(v) => Some(*v as i64),
            _ => None,
        }
    }

    /// Typed `bool` accessor matching `LogEvent::GetBool`.
    #[inline]
    pub fn get_bool(&self, field_num: i32) -> Option<bool> {
        match self.get_field(field_num)? {
            FieldValue::Bool(b) => Some(*b),
            FieldValue::Int(v) => Some(*v != 0),
            FieldValue::Long(v) => Some(*v != 0),
            _ => None,
        }
    }

    /// Typed `f32` accessor matching `LogEvent::GetFloat`.
    #[inline]
    pub fn get_float(&self, field_num: i32) -> Option<f32> {
        match self.get_field(field_num)? {
            FieldValue::Float(v) => Some(*v),
            _ => None,
        }
    }

    /// Typed string accessor matching `LogEvent::GetString`.
    #[inline]
    pub fn get_string(&self, field_num: i32) -> Option<&str> {
        match self.get_field(field_num)? {
            FieldValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Typed byte-slice accessor matching `LogEvent::GetStorage`.
    #[inline]
    pub fn get_bytes(&self, field_num: i32) -> Option<&[u8]> {
        match self.get_field(field_num)? {
            FieldValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Extracts a [`HashableDimensionKey`] containing the entries matching the requested
    /// 1-based top-level `matcher_fields` (preserving `matcher_fields` order).
    pub fn extract_dimension_key_by_fields(&self, matcher_fields: &[i32]) -> HashableDimensionKey {
        let mut values = Vec::with_capacity(matcher_fields.len());
        for &field_num in matcher_fields {
            if field_num <= 0 {
                continue;
            }
            let target_pos0 = field_num & 0x7F;
            for entry in &self.values {
                let encoded = entry.field.field_num;
                let entry_pos0 = if (encoded >> 16) != 0 {
                    (encoded >> 16) & 0x7F
                } else {
                    encoded & 0x7F
                };
                if entry_pos0 == target_pos0 {
                    values.push((encoded, entry.value.to_hashable()));
                } else if (encoded >> 16) != 0 && entry_pos0 > target_pos0 {
                    break;
                }
            }
        }
        HashableDimensionKey { values }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::HashableValue;

    fn build_event_bytes(
        atom_id: i32,
        ts_ns: i64,
        atom_anns: &[(u8, u8, &[u8])],
        fields: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(OBJECT_TYPE);
        out.push((2 + fields.len()) as u8);
        out.push(LONG_TYPE);
        out.extend_from_slice(&ts_ns.to_le_bytes());
        out.push(INT_TYPE | ((atom_anns.len() as u8) << NUM_ANNOTATIONS_SHIFT));
        out.extend_from_slice(&atom_id.to_le_bytes());
        for (id, ty, val) in atom_anns {
            out.push(*id);
            out.push(*ty);
            out.extend_from_slice(val);
        }
        for f in fields {
            out.extend_from_slice(f);
        }
        out
    }

    #[test]
    fn decode_primitives_and_annotations() {
        let mut f1 = vec![INT_TYPE | (2 << NUM_ANNOTATIONS_SHIFT)];
        f1.extend_from_slice(&10042i32.to_le_bytes());
        f1.extend_from_slice(&[ANNOTATION_ID_IS_UID, BOOL_TYPE, 1]);
        f1.extend_from_slice(&[ANNOTATION_ID_PRIMARY_FIELD, BOOL_TYPE, 1]);

        let mut f2 = vec![STRING_TYPE];
        let s = b"com.android.systemui";
        f2.extend_from_slice(&(s.len() as i32).to_le_bytes());
        f2.extend_from_slice(s);

        let mut f3 = vec![BOOL_TYPE];
        f3.push(1);

        let mut f4 = vec![FLOAT_TYPE];
        f4.extend_from_slice(&3.5f32.to_le_bytes());

        let mut f5 = vec![BYTE_ARRAY_TYPE];
        let payload = b"\xde\xad\xbe\xef";
        f5.extend_from_slice(&(payload.len() as i32).to_le_bytes());
        f5.extend_from_slice(payload);

        let mut f6 = vec![INT_TYPE | (4 << NUM_ANNOTATIONS_SHIFT)];
        f6.extend_from_slice(&2i32.to_le_bytes());
        f6.extend_from_slice(&[ANNOTATION_ID_EXCLUSIVE_STATE, BOOL_TYPE, 1]);
        f6.extend_from_slice(&[ANNOTATION_ID_STATE_NESTED, BOOL_TYPE, 1]);
        f6.extend_from_slice(&[ANNOTATION_ID_DEFAULT_STATE, INT_TYPE]);
        f6.extend_from_slice(&0i32.to_le_bytes());
        f6.extend_from_slice(&[ANNOTATION_ID_TRIGGER_STATE_RESET, INT_TYPE]);
        f6.extend_from_slice(&(-1i32).to_le_bytes());

        let buf = build_event_bytes(
            244,
            1_234_567_890,
            &[(ANNOTATION_ID_TRUNCATE_TIMESTAMP, BOOL_TYPE, &[1])],
            &[f1, f2, f3, f4, f5, f6],
        );

        let ev = parse_stats_event(&buf, 1000, 4242, 9_999).expect("valid stats event");
        assert_eq!(ev.atom_id, 244);
        assert_eq!(ev.elapsed_timestamp_ns, 1_234_567_890);
        assert_eq!(ev.wall_clock_timestamp_ns, 9_999);
        assert_eq!(ev.log_uid, 1000);
        assert_eq!(ev.log_pid, 4242);
        assert!(ev.is_valid);
        assert!(ev.truncate_timestamp);
        assert!(ev.state_nested);
        assert_eq!(ev.default_state, Some(0));
        assert_eq!(ev.reset_state, Some(-1));
        assert!(ev.values[0].is_uid);
        assert!(ev.values[0].is_primary);
        assert!(ev.values[5].is_exclusive_state);
        assert_eq!(ev.get_field(1), Some(&FieldValue::Int(10042)));
        assert_eq!(ev.get_string(2), Some("com.android.systemui"));
        assert_eq!(ev.get_bool(3), Some(true));
        assert_eq!(ev.get_float(4), Some(3.5));
        assert_eq!(ev.get_bytes(5), Some(payload.as_slice()));
        assert_eq!(ev.get_field(7), None);

        let dim = ev.extract_dimension_key_by_fields(&[1, 2]);
        assert_eq!(dim.values.len(), 2);
        assert_eq!(dim.values[0].1, HashableValue::Int(10042));
        assert_eq!(
            dim.values[1].1,
            HashableValue::String("com.android.systemui".to_string())
        );
    }

    #[test]
    fn decode_attribution_chain_and_repeated_fields() {
        // Attribution chain with 2 nodes + PRIMARY_FIELD_FIRST_UID
        let mut chain = vec![ATTRIBUTION_CHAIN_TYPE | (1 << NUM_ANNOTATIONS_SHIFT)];
        chain.push(2); // 2 nodes
        chain.extend_from_slice(&1001i32.to_le_bytes());
        chain.extend_from_slice(&3i32.to_le_bytes());
        chain.extend_from_slice(b"tag");
        chain.extend_from_slice(&1002i32.to_le_bytes());
        chain.extend_from_slice(&4i32.to_le_bytes());
        chain.extend_from_slice(b"next");
        chain.extend_from_slice(&[ANNOTATION_ID_PRIMARY_FIELD_FIRST_UID, BOOL_TYPE, 1]);

        // Repeated INT_TYPE list with IS_UID annotation
        let mut list = vec![LIST_TYPE | (1 << NUM_ANNOTATIONS_SHIFT)];
        list.push(2);
        list.push(INT_TYPE);
        list.extend_from_slice(&2001i32.to_le_bytes());
        list.extend_from_slice(&2002i32.to_le_bytes());
        list.extend_from_slice(&[ANNOTATION_ID_IS_UID, BOOL_TYPE, 1]);

        let buf = build_event_bytes(50, 500_000, &[], &[chain, list]);
        let ev = parse_stats_event(&buf, 1000, 123, 999).expect("valid composite event");
        assert_eq!(ev.values.len(), 6);
        assert!(ev.values[0].is_primary);
        assert!(!ev.values[2].is_primary);
        assert!(ev.values[4].is_uid);
        assert!(ev.values[5].is_uid);
    }

    #[test]
    fn reject_truncated_and_oversized() {
        assert!(matches!(
            parse_stats_event(&[], 0, 0, 0),
            Err(ParseError::Truncated { .. })
        ));

        let mut huge_str = vec![STRING_TYPE];
        huge_str.extend_from_slice(&((MAX_STRING_OR_BYTES_LEN as i32) + 1).to_le_bytes());
        let buf = build_event_bytes(10, 100, &[], &[huge_str]);
        assert!(matches!(
            parse_stats_event(&buf, 0, 0, 0),
            Err(ParseError::InvalidLength { .. })
        ));
    }
}
