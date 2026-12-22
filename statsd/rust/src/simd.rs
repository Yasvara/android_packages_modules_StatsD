//! Hand-written AArch64 NEON + ARMv8.1 HW CRC32C SIMD primitives for Android 17 `statsd`.
//! Target: SM8735 (Snapdragon 8s Gen 4 / Cortex-A720). Strictly 0 SVE/SVE2.

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;
use core::hash::{BuildHasher, Hasher};

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_POLY: u32 = 0x82F6_3B78;

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline(always)]
fn crc32c_step_u8(crc: u32, byte: u8) -> u32 {
    CRC32C_TABLE[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8)
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline]
fn crc32c_sw(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = crc32c_step_u8(crc, b);
    }
    !crc
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline]
fn crc32c_dual_sw(seed0: u32, seed1: u32, data: &[u8]) -> (u32, u32) {
    let mut c0 = !seed0;
    let mut c1 = !seed1;
    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for ch in chunks {
        for &b in ch {
            c0 = crc32c_step_u8(c0, b);
        }
        for &b in ch.iter().rev() {
            c1 = crc32c_step_u8(c1, b);
        }
    }
    for &b in rem {
        c0 = crc32c_step_u8(c0, b);
        c1 = crc32c_step_u8(c1, b ^ 0xA5);
    }
    (!c0, !c1)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask_4bit(cmp: uint8x16_t) -> u64 {
    let narrowed = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
    vget_lane_u64::<0>(vreinterpret_u64_u8(narrowed))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_find_byte_aarch64(haystack: &[u8], needle: u8) -> Option<usize> {
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let vneedle = vdupq_n_u8(needle);
    let mut i = 0usize;

    while i + 32 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let v1 = vld1q_u8(ptr.add(i + 16));
        let eq0 = vceqq_u8(v0, vneedle);
        let eq1 = vceqq_u8(v1, vneedle);
        let any = vorrq_u8(eq0, eq1);
        if vmaxvq_u8(any) != 0 {
            let m0 = neon_movemask_4bit(eq0);
            if m0 != 0 {
                return Some(i + ((m0.trailing_zeros() as usize) >> 2));
            }
            let m1 = neon_movemask_4bit(eq1);
            return Some(i + 16 + ((m1.trailing_zeros() as usize) >> 2));
        }
        i += 32;
    }

    if i + 16 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let eq0 = vceqq_u8(v0, vneedle);
        let m0 = neon_movemask_4bit(eq0);
        if m0 != 0 {
            return Some(i + ((m0.trailing_zeros() as usize) >> 2));
        }
        i += 16;
    }

    while i < len {
        if *ptr.add(i) == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn neon_find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_find_byte_aarch64(haystack, needle) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_memeq_aarch64(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut i = 0usize;

    while i + 32 <= len {
        let a0 = vld1q_u8(pa.add(i));
        let b0 = vld1q_u8(pb.add(i));
        let a1 = vld1q_u8(pa.add(i + 16));
        let b1 = vld1q_u8(pb.add(i + 16));
        let diff = vorrq_u8(veorq_u8(a0, b0), veorq_u8(a1, b1));
        if vmaxvq_u8(diff) != 0 {
            return false;
        }
        i += 32;
    }

    if i + 16 <= len {
        let a0 = vld1q_u8(pa.add(i));
        let b0 = vld1q_u8(pb.add(i));
        let diff = veorq_u8(a0, b0);
        if vmaxvq_u8(diff) != 0 {
            return false;
        }
        i += 16;
    }

    while i + 8 <= len {
        let va = pa.add(i).cast::<u64>().read_unaligned();
        let vb = pb.add(i).cast::<u64>().read_unaligned();
        if va != vb {
            return false;
        }
        i += 8;
    }

    while i < len {
        if *pa.add(i) != *pb.add(i) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
pub fn neon_memeq(a: &[u8], b: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_memeq_aarch64(a, b) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        a == b
    }
}

#[inline]
pub fn neon_find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    let hlen = haystack.len();
    if nlen > hlen {
        return None;
    }
    let first = needle[0];
    if nlen == 1 {
        return neon_find_byte(haystack, first);
    }

    let last_start = hlen - nlen;
    let tail = &needle[1..];
    let mut pos = 0usize;

    while pos <= last_start {
        let off = neon_find_byte(&haystack[pos..=last_start], first)?;
        let idx = pos + off;
        if neon_memeq(&haystack[idx + 1..idx + nlen], tail) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_find_varint_end_aarch64(buf: &[u8]) -> Option<usize> {
    let len = buf.len();
    let ptr = buf.as_ptr();
    let vhigh = vdupq_n_u8(0x80);
    let mut i = 0usize;

    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        let cont = vcgeq_u8(v, vhigh);
        let cont_mask = neon_movemask_4bit(cont);
        let term_mask = !cont_mask;
        if term_mask != 0 {
            return Some(i + ((term_mask.trailing_zeros() as usize) >> 2));
        }
        i += 16;
    }

    while i < len {
        if (*ptr.add(i) & 0x80) == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn neon_find_varint_end(buf: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_find_varint_end_aarch64(buf) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        buf.iter().position(|&b| (b & 0x80) == 0)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_count_varint_terminators_aarch64(buf: &[u8]) -> usize {
    let len = buf.len();
    let ptr = buf.as_ptr();
    let vhigh = vdupq_n_u8(0x80);
    let mut i = 0usize;
    let mut total = 0usize;

    while i + 32 <= len {
        let mut acc = vdupq_n_u8(0);
        let mut iters = 0usize;
        while i + 32 <= len && iters < 127 {
            let v0 = vld1q_u8(ptr.add(i));
            let v1 = vld1q_u8(ptr.add(i + 16));
            let t0 = vcltq_u8(v0, vhigh);
            let t1 = vcltq_u8(v1, vhigh);
            acc = vsubq_u8(acc, t0);
            acc = vsubq_u8(acc, t1);
            i += 32;
            iters += 1;
        }
        total += vaddlvq_u8(acc) as usize;
    }

    if i + 16 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let t0 = vcltq_u8(v0, vhigh);
        let ones = vsubq_u8(vdupq_n_u8(0), t0);
        total += vaddlvq_u8(ones) as usize;
        i += 16;
    }

    while i < len {
        total += usize::from((*ptr.add(i) & 0x80) == 0);
        i += 1;
    }
    total
}

#[inline]
pub fn neon_count_varint_terminators(buf: &[u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_count_varint_terminators_aarch64(buf) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        buf.iter().filter(|&&b| (b & 0x80) == 0).count()
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_is_valid_ascii_aarch64(buf: &[u8]) -> bool {
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut acc = vdupq_n_u8(0);
    let mut i = 0usize;

    while i + 32 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        let v1 = vld1q_u8(ptr.add(i + 16));
        acc = vorrq_u8(acc, vorrq_u8(v0, v1));
        i += 32;
    }

    if i + 16 <= len {
        let v0 = vld1q_u8(ptr.add(i));
        acc = vorrq_u8(acc, v0);
        i += 16;
    }

    if (vmaxvq_u8(acc) & 0x80) != 0 {
        return false;
    }

    let mut tail_or = 0u8;
    while i < len {
        tail_or |= *ptr.add(i);
        i += 1;
    }
    (tail_or & 0x80) == 0
}

#[inline]
pub fn neon_is_valid_ascii(buf: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_is_valid_ascii_aarch64(buf) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        buf.is_ascii()
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_stats_i64_aarch64(vals: &[i64]) -> (i64, i64, i128) {
    let len = vals.len();
    if len == 0 {
        return (i64::MAX, i64::MIN, 0);
    }

    let ptr = vals.as_ptr();
    let first = *ptr;
    let mut vmin0 = vdupq_n_s64(first);
    let mut vmin1 = vmin0;
    let mut vmax0 = vmin0;
    let mut vmax1 = vmin0;
    let mut sum = 0i128;
    let mut i = 0usize;

    while i + 4 <= len {
        let v0 = vld1q_s64(ptr.add(i));
        let v1 = vld1q_s64(ptr.add(i + 2));

        vmax0 = vbslq_s64(vcgtq_s64(v0, vmax0), v0, vmax0);
        vmax1 = vbslq_s64(vcgtq_s64(v1, vmax1), v1, vmax1);
        vmin0 = vbslq_s64(vcgtq_s64(vmin0, v0), v0, vmin0);
        vmin1 = vbslq_s64(vcgtq_s64(vmin1, v1), v1, vmin1);

        sum += vgetq_lane_s64::<0>(v0) as i128;
        sum += vgetq_lane_s64::<1>(v0) as i128;
        sum += vgetq_lane_s64::<0>(v1) as i128;
        sum += vgetq_lane_s64::<1>(v1) as i128;

        i += 4;
    }

    let vmin_vec = vbslq_s64(vcgtq_s64(vmin0, vmin1), vmin1, vmin0);
    let vmax_vec = vbslq_s64(vcgtq_s64(vmax1, vmax0), vmax1, vmax0);

    let mut min_val = vgetq_lane_s64::<0>(vmin_vec).min(vgetq_lane_s64::<1>(vmin_vec));
    let mut max_val = vgetq_lane_s64::<0>(vmax_vec).max(vgetq_lane_s64::<1>(vmax_vec));

    while i < len {
        let v = *ptr.add(i);
        if v < min_val {
            min_val = v;
        }
        if v > max_val {
            max_val = v;
        }
        sum += v as i128;
        i += 1;
    }

    (min_val, max_val, sum)
}

#[inline]
pub fn neon_stats_i64(vals: &[i64]) -> (i64, i64, i128) {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_stats_i64_aarch64(vals) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if vals.is_empty() {
            return (i64::MAX, i64::MIN, 0);
        }
        let mut min_v = vals[0];
        let mut max_v = vals[0];
        let mut sum = 0i128;
        for &v in vals {
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
            sum += v as i128;
        }
        (min_v, max_v, sum)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_sum_f64_aarch64(vals: &[f64]) -> f64 {
    let len = vals.len();
    let ptr = vals.as_ptr();
    let mut acc0 = vdupq_n_f64(0.0);
    let mut acc1 = vdupq_n_f64(0.0);
    let mut i = 0usize;

    while i + 4 <= len {
        acc0 = vaddq_f64(acc0, vld1q_f64(ptr.add(i)));
        acc1 = vaddq_f64(acc1, vld1q_f64(ptr.add(i + 2)));
        i += 4;
    }

    let mut acc = vaddq_f64(acc0, acc1);
    if i + 2 <= len {
        acc = vaddq_f64(acc, vld1q_f64(ptr.add(i)));
        i += 2;
    }

    let mut sum = vgetq_lane_f64::<0>(acc) + vgetq_lane_f64::<1>(acc);
    if i < len {
        sum += *ptr.add(i);
    }
    sum
}

#[inline]
pub fn neon_sum_f64(vals: &[f64]) -> f64 {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_sum_f64_aarch64(vals) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut sum = 0.0f64;
        for &v in vals {
            sum += v;
        }
        sum
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_histogram_bin_f32_aarch64(val: f32, bounds: &[f32]) -> usize {
    let len = bounds.len();
    let ptr = bounds.as_ptr();
    let vval = vdupq_n_f32(val);
    let mut bin = 0usize;
    let mut i = 0usize;

    while i + 4 <= len {
        let vb = vld1q_f32(ptr.add(i));
        let mask = vcgeq_f32(vval, vb);
        let ones = vshrq_n_u32::<31>(mask);
        bin += vaddvq_u32(ones) as usize;
        i += 4;
    }

    while i < len {
        if val >= *ptr.add(i) {
            bin += 1;
        }
        i += 1;
    }
    bin
}

#[inline]
pub fn neon_histogram_bin_f32(val: f32, bounds: &[f32]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_histogram_bin_f32_aarch64(val, bounds) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut bin = 0usize;
        for &b in bounds {
            if val >= b {
                bin += 1;
            }
        }
        bin
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_zeroize_aarch64(buf: &mut [u8]) {
    let len = buf.len();
    if len == 0 {
        return;
    }
    let ptr = buf.as_mut_ptr();
    let zero = vdupq_n_u8(0);
    let mut i = 0usize;

    while i + 64 <= len {
        vst1q_u8(ptr.add(i), zero);
        vst1q_u8(ptr.add(i + 16), zero);
        vst1q_u8(ptr.add(i + 32), zero);
        vst1q_u8(ptr.add(i + 48), zero);
        i += 64;
    }

    while i + 16 <= len {
        vst1q_u8(ptr.add(i), zero);
        i += 16;
    }

    while i < len {
        ptr.add(i).write_volatile(0);
        i += 1;
    }

    core::arch::asm!(
        "/* {p} {n} */",
        p = in(reg) ptr,
        n = in(reg) len,
        options(nostack, preserves_flags),
    );
}

#[inline]
pub fn neon_zeroize(buf: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_zeroize_aarch64(buf) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if buf.is_empty() {
            return;
        }
        unsafe {
            core::ptr::write_bytes(buf.as_mut_ptr(), 0, buf.len());
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_hw_aarch64(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let v = ptr.cast::<u64>().read_unaligned().to_le();
        crc = __crc32cd(crc, v);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem >= 4 {
        let v = ptr.cast::<u32>().read_unaligned().to_le();
        crc = __crc32cw(crc, v);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem >= 2 {
        let v = ptr.cast::<u16>().read_unaligned().to_le();
        crc = __crc32ch(crc, v);
        ptr = ptr.add(2);
        rem -= 2;
    }
    if rem == 1 {
        crc = __crc32cb(crc, *ptr);
    }
    !crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_dual_aarch64(seed0: u32, seed1: u32, data: &[u8]) -> (u32, u32) {
    let mut c0 = !seed0;
    let mut c1 = !seed1;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let v = ptr.cast::<u64>().read_unaligned().to_le();
        c0 = __crc32cd(c0, v);
        c1 = __crc32cd(c1, v.swap_bytes());
        ptr = ptr.add(8);
        rem -= 8;
    }
    while rem > 0 {
        let b = *ptr;
        c0 = __crc32cb(c0, b);
        c1 = __crc32cb(c1, b ^ 0xA5);
        ptr = ptr.add(1);
        rem -= 1;
    }
    (!c0, !c1)
}

#[inline]
pub fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        unsafe { crc32c_hw_aarch64(seed, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            unsafe { crc32c_hw_aarch64(seed, data) }
        } else {
            crc32c_sw(seed, data)
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_sw(seed, data)
    }
}

#[inline]
fn crc32c_dual(seed0: u32, seed1: u32, data: &[u8]) -> (u32, u32) {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        unsafe { crc32c_dual_aarch64(seed0, seed1, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            unsafe { crc32c_dual_aarch64(seed0, seed1, data) }
        } else {
            crc32c_dual_sw(seed0, seed1, data)
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_dual_sw(seed0, seed1, data)
    }
}

const HASH_SEED_LO: u32 = 0x9E37_79B9;
const HASH_SEED_HI: u32 = 0x85EB_CA6B;

#[inline]
pub fn hash_bytes_crc32c(data: &[u8]) -> u64 {
    let len_lo = data.len() as u32;
    let len_hi = (data.len() as u64).wrapping_shr(32) as u32;
    let (lo, hi) = crc32c_dual(HASH_SEED_LO ^ len_lo, HASH_SEED_HI ^ len_hi, data);
    ((hi as u64) << 32) | (lo as u64)
}

#[derive(Clone, Debug)]
pub struct Crc32cHasher(u64);

impl Default for Crc32cHasher {
    #[inline]
    fn default() -> Self {
        Self(((HASH_SEED_HI as u64) << 32) | (HASH_SEED_LO as u64))
    }
}

impl Hasher for Crc32cHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let lo = self.0 as u32;
        let hi = (self.0 >> 32) as u32;
        let (nlo, nhi) = crc32c_dual(lo ^ (bytes.len() as u32), hi, bytes);
        self.0 = ((nhi as u64) << 32) | (nlo as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.write(&i.to_le_bytes());
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write(&i.to_le_bytes());
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write(&(i as u64).to_le_bytes());
    }
}

#[derive(Clone, Default)]
pub struct Crc32cBuildHasher;

impl BuildHasher for Crc32cBuildHasher {
    type Hasher = Crc32cHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Crc32cHasher::default()
    }
}

pub type FastMap<K, V> = std::collections::HashMap<K, V, Crc32cBuildHasher>;
pub type FastSet<K> = std::collections::HashSet<K, Crc32cBuildHasher>;

/// Hashes a slice of [`crate::types::FieldValueEntry`] using ARMv8.1 HW CRC32C
/// (with software Castagnoli fallback on non-CRC targets).
///
/// Mirrors `hashDimension()` in `HashableDimensionKey.cpp` while replacing Jenkins
/// mixing with dual-lane hardware CRC32C.
#[inline]
pub fn hash_dimension_fields(fields: &[crate::types::FieldValueEntry]) -> u64 {
    let mut hasher = Crc32cHasher::default();
    hasher.write_usize(fields.len());
    for entry in fields {
        hasher.write_u32(entry.field.tag as u32);
        hasher.write_u32(entry.field.field_num as u32);
        match &entry.value {
            crate::types::FieldValue::Int(v) => {
                hasher.write(&[1u8]);
                hasher.write_u32(*v as u32);
            }
            crate::types::FieldValue::Long(v) => {
                hasher.write(&[2u8]);
                hasher.write_u64(*v as u64);
            }
            crate::types::FieldValue::Float(v) => {
                hasher.write(&[3u8]);
                let bits = if v.is_nan() {
                    f32::NAN.to_bits()
                } else if *v == 0.0 {
                    0.0_f32.to_bits()
                } else {
                    v.to_bits()
                };
                hasher.write_u32(bits);
            }
            crate::types::FieldValue::Double(v) => {
                hasher.write(&[4u8]);
                let bits = if v.is_nan() {
                    f64::NAN.to_bits()
                } else if *v == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    v.to_bits()
                };
                hasher.write_u64(bits);
            }
            crate::types::FieldValue::String(s) => {
                hasher.write(&[5u8]);
                hasher.write(s.as_bytes());
            }
            crate::types::FieldValue::Bytes(b) => {
                hasher.write(&[6u8]);
                hasher.write(b);
            }
            crate::types::FieldValue::Bool(b) => {
                hasher.write(&[7u8, u8::from(*b)]);
            }
            crate::types::FieldValue::AttributionChain(chain) => {
                hasher.write(&[8u8]);
                hasher.write_usize(chain.len());
                for (uid, tag) in chain {
                    hasher.write_u32(*uid as u32);
                    hasher.write(tag.as_bytes());
                }
            }
        }
    }
    hasher.finish()
}
