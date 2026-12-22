//! Zero-copy Protobuf wire decoder and zero-overhead wire encoder for Android 17 `statsd`.
//!
//! Enforces strict recursion depth (`MAX_NESTING_DEPTH = 32`) and slice length
//! (`MAX_FIELD_LEN = 32 MiB`) guards so malformed wire payloads can never panic or OOM.

use crate::simd::{neon_count_varint_terminators, neon_find_varint_end, neon_is_valid_ascii};

pub const MAX_NESTING_DEPTH: usize = 32;
pub const MAX_FIELD_LEN: usize = 32 * 1024 * 1024;

pub const WIRE_VARINT: u8 = 0;
pub const WIRE_FIXED64: u8 = 1;
pub const WIRE_LEN: u8 = 2;
pub const WIRE_START_GROUP: u8 = 3;
pub const WIRE_END_GROUP: u8 = 4;
pub const WIRE_FIXED32: u8 = 5;

#[derive(Clone, Debug)]
pub struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> ProtoReader<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            depth: 0,
        }
    }

    #[inline]
    pub fn with_depth(buf: &'a [u8], depth: usize) -> Option<Self> {
        if depth > MAX_NESTING_DEPTH {
            return None;
        }
        Some(Self { buf, pos: 0, depth })
    }

    #[inline]
    pub fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn read_tag(&mut self) -> Option<(u32, u8)> {
        if self.is_eof() {
            return None;
        }
        let raw = self.read_varint()?;
        let wire_type = (raw & 0x07) as u8;
        let field_num = raw >> 3;
        if field_num == 0 || field_num > u32::MAX as u64 || wire_type > WIRE_FIXED32 {
            return None;
        }
        Some((field_num as u32, wire_type))
    }

    #[inline]
    pub fn next_tag(&mut self) -> Result<Option<(u32, u8)>, String> {
        if self.is_eof() {
            return Ok(None);
        }
        self.read_tag()
            .map(Some)
            .ok_or_else(|| "invalid or truncated protobuf tag".to_string())
    }

    #[inline]
    pub fn read_varint(&mut self) -> Option<u64> {
        let rem = self.buf.get(self.pos..)?;
        let first = *rem.first()?;
        if (first & 0x80) == 0 {
            self.pos += 1;
            return Some(first as u64);
        }

        let end = neon_find_varint_end(rem)?;
        if end >= 10 || (end == 9 && rem[9] > 0x01) {
            return None;
        }

        let mut val = (first & 0x7F) as u64;
        let mut shift = 7u32;
        for &b in &rem[1..=end] {
            val |= ((b & 0x7F) as u64) << shift;
            shift += 7;
        }
        self.pos += end + 1;
        Some(val)
    }

    #[inline]
    pub fn read_sint32(&mut self) -> Option<i32> {
        let n = self.read_varint()? as u32;
        Some(((n >> 1) as i32) ^ (-((n & 1) as i32)))
    }

    #[inline]
    pub fn read_sint64(&mut self) -> Option<i64> {
        let n = self.read_varint()?;
        Some(((n >> 1) as i64) ^ (-((n & 1) as i64)))
    }

    #[inline]
    pub fn read_bool(&mut self) -> Option<bool> {
        self.read_varint().map(|v| v != 0)
    }

    #[inline]
    pub fn read_fixed32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let bytes: [u8; 4] = self.buf.get(self.pos..end)?.try_into().ok()?;
        self.pos = end;
        Some(u32::from_le_bytes(bytes))
    }

    #[inline]
    pub fn read_fixed64(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let bytes: [u8; 8] = self.buf.get(self.pos..end)?.try_into().ok()?;
        self.pos = end;
        Some(u64::from_le_bytes(bytes))
    }

    #[inline]
    pub fn read_float(&mut self) -> Option<f32> {
        self.read_fixed32().map(f32::from_bits)
    }

    #[inline]
    pub fn read_double(&mut self) -> Option<f64> {
        self.read_fixed64().map(f64::from_bits)
    }

    #[inline]
    pub fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len_u64 = self.read_varint()?;
        if len_u64 > MAX_FIELD_LEN as u64 {
            return None;
        }
        let len = usize::try_from(len_u64).ok()?;
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    #[inline]
    pub fn read_str(&mut self) -> Option<&'a str> {
        let bytes = self.read_bytes()?;
        if neon_is_valid_ascii(bytes) {
            Some(unsafe { core::str::from_utf8_unchecked(bytes) })
        } else {
            core::str::from_utf8(bytes).ok()
        }
    }

    #[inline]
    pub fn read_string(&mut self) -> Result<String, String> {
        self.read_str()
            .map(str::to_owned)
            .ok_or_else(|| "invalid or truncated UTF-8 string field".to_string())
    }

    pub fn skip_field(&mut self, wire_type: u8) -> Option<()> {
        match wire_type {
            WIRE_VARINT => {
                self.read_varint()?;
                Some(())
            }
            WIRE_FIXED64 => {
                self.read_fixed64()?;
                Some(())
            }
            WIRE_LEN => {
                self.read_bytes()?;
                Some(())
            }
            WIRE_START_GROUP => {
                if self.depth >= MAX_NESTING_DEPTH {
                    return None;
                }
                self.depth += 1;
                loop {
                    let (_, wt) = match self.read_tag() {
                        Some(t) => t,
                        None => {
                            self.depth -= 1;
                            return None;
                        }
                    };
                    if wt == WIRE_END_GROUP {
                        self.depth -= 1;
                        return Some(());
                    }
                    if self.skip_field(wt).is_none() {
                        self.depth -= 1;
                        return None;
                    }
                }
            }
            WIRE_END_GROUP => None,
            WIRE_FIXED32 => {
                self.read_fixed32()?;
                Some(())
            }
            _ => None,
        }
    }

    pub fn read_packed_varints(&mut self) -> Option<Vec<u64>> {
        let slice = self.read_bytes()?;
        let count = neon_count_varint_terminators(slice);
        if count > MAX_FIELD_LEN / core::mem::size_of::<u64>() {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        let mut sub = ProtoReader::new(slice);
        while !sub.is_eof() {
            out.push(sub.read_varint()?);
        }
        Some(out)
    }

    pub fn read_packed_i64(&mut self) -> Option<Vec<i64>> {
        let slice = self.read_bytes()?;
        let count = neon_count_varint_terminators(slice);
        if count > MAX_FIELD_LEN / core::mem::size_of::<i64>() {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        let mut sub = ProtoReader::new(slice);
        while !sub.is_eof() {
            out.push(sub.read_varint()? as i64);
        }
        Some(out)
    }

    pub fn read_packed_i32(&mut self) -> Option<Vec<i32>> {
        let slice = self.read_bytes()?;
        let count = neon_count_varint_terminators(slice);
        if count > MAX_FIELD_LEN / core::mem::size_of::<i32>() {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        let mut sub = ProtoReader::new(slice);
        while !sub.is_eof() {
            out.push(sub.read_varint()? as i32);
        }
        Some(out)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProtoWriter {
    buf: Vec<u8>,
    depth: usize,
}

impl ProtoWriter {
    #[inline]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            depth: 0,
        }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(MAX_FIELD_LEN)),
            depth: 0,
        }
    }

    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn write_varint_raw(&mut self, mut v: u64) {
        let mut tmp = [0u8; 10];
        let mut idx = 0usize;
        while v >= 0x80 {
            tmp[idx] = (v as u8) | 0x80;
            v >>= 7;
            idx += 1;
        }
        tmp[idx] = v as u8;
        self.buf.extend_from_slice(&tmp[..=idx]);
    }

    #[inline]
    pub fn write_tag(&mut self, field: u32, wire_type: u8) {
        let tag = ((field as u64) << 3) | ((wire_type & 0x07) as u64);
        self.write_varint_raw(tag);
    }

    #[inline]
    pub fn write_u64(&mut self, field: u32, v: u64) {
        self.write_tag(field, WIRE_VARINT);
        self.write_varint_raw(v);
    }

    #[inline]
    pub fn write_uint64(&mut self, field: u32, v: u64) {
        self.write_u64(field, v);
    }

    #[inline]
    pub fn write_i64(&mut self, field: u32, v: i64) {
        self.write_tag(field, WIRE_VARINT);
        self.write_varint_raw(v as u64);
    }

    #[inline]
    pub fn write_int64(&mut self, field: u32, v: i64) {
        self.write_i64(field, v);
    }

    #[inline]
    pub fn write_i32(&mut self, field: u32, v: i32) {
        self.write_tag(field, WIRE_VARINT);
        self.write_varint_raw(v as i64 as u64);
    }

    #[inline]
    pub fn write_int32(&mut self, field: u32, v: i32) {
        self.write_i32(field, v);
    }

    #[inline]
    pub fn write_u32(&mut self, field: u32, v: u32) {
        self.write_tag(field, WIRE_VARINT);
        self.write_varint_raw(v as u64);
    }

    #[inline]
    pub fn write_uint32(&mut self, field: u32, v: u32) {
        self.write_u32(field, v);
    }

    #[inline]
    pub fn write_sint32(&mut self, field: u32, v: i32) {
        self.write_tag(field, WIRE_VARINT);
        let zz = ((v << 1) ^ (v >> 31)) as u32;
        self.write_varint_raw(zz as u64);
    }

    #[inline]
    pub fn write_sint64(&mut self, field: u32, v: i64) {
        self.write_tag(field, WIRE_VARINT);
        let zz = ((v << 1) ^ (v >> 63)) as u64;
        self.write_varint_raw(zz);
    }

    #[inline]
    pub fn write_bool(&mut self, field: u32, v: bool) {
        self.write_tag(field, WIRE_VARINT);
        self.write_varint_raw(u64::from(v));
    }

    #[inline]
    pub fn write_f32(&mut self, field: u32, v: f32) {
        self.write_tag(field, WIRE_FIXED32);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_float(&mut self, field: u32, v: f32) {
        self.write_f32(field, v);
    }

    #[inline]
    pub fn write_fixed32(&mut self, field: u32, v: u32) {
        self.write_tag(field, WIRE_FIXED32);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_f64(&mut self, field: u32, v: f64) {
        self.write_tag(field, WIRE_FIXED64);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_double(&mut self, field: u32, v: f64) {
        self.write_f64(field, v);
    }

    #[inline]
    pub fn write_fixed64(&mut self, field: u32, v: u64) {
        self.write_tag(field, WIRE_FIXED64);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_bytes(&mut self, field: u32, data: &[u8]) {
        if data.len() > MAX_FIELD_LEN {
            return;
        }
        self.write_tag(field, WIRE_LEN);
        self.write_varint_raw(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    #[inline]
    pub fn write_str(&mut self, field: u32, s: &str) {
        self.write_bytes(field, s.as_bytes());
    }

    #[inline]
    pub fn write_string(&mut self, field: u32, s: &str) {
        self.write_str(field, s);
    }

    pub fn write_message<F: FnOnce(&mut ProtoWriter)>(&mut self, field: u32, f: F) {
        if self.depth >= MAX_NESTING_DEPTH {
            return;
        }
        let mut sub = ProtoWriter {
            buf: Vec::new(),
            depth: self.depth + 1,
        };
        f(&mut sub);
        self.write_bytes(field, &sub.buf);
    }
}
