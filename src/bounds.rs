//! Pure length checks, also verified standalone with `kani src/bounds.rs`.
use std::ops::Range;

pub fn span(len: usize, start: usize, count: usize) -> Option<Range<usize>> {
    let end = start.checked_add(count)?;
    (end <= len).then_some(start..end)
}

// KMIP TTLV has an eight-byte header and zero padding up to an eight-byte
// boundary. The declared size excludes both the header and padding.
pub fn ttlv_size(available: usize, declared: u32) -> Option<usize> {
    let len = std::convert::TryFrom::try_from(declared).ok()?;
    let total = usize::checked_add(len, 15)? & !7;
    (total <= available).then_some(total)
}

#[cfg(kani)]
#[kani::proof]
fn ttlv_size_is_exact() {
    let available: usize = kani::any();
    let declared: u32 = kani::any();
    let required = u64::from(declared) + 8;
    match ttlv_size(available, declared) {
        Some(total) => {
            assert!(total <= available && total % 8 == 0);
            assert!(total as u64 >= required && (total as u64) < required + 8);
            kani::cover!(total == 16 && declared == 1);
        }
        None => {
            assert!((available as u64) < ((required + 7) & !7));
            kani::cover!(available == 9 && declared == 1);
        }
    }
}

// QE v1 indexed values start with a little-endian u64 count covering the
// user UUID and client ciphertext, not the counter, tokens or range metadata
// that follow. Never allocate from this unauthenticated count.
pub fn legacy_client(len: usize, declared: u64) -> Option<Range<usize>> {
    if declared < 16 {
        return None;
    }
    span(len, 8, std::convert::TryFrom::try_from(declared).ok()?)
}

#[cfg(kani)]
#[kani::proof]
fn legacy_client_is_exact() {
    let len: usize = kani::any();
    let declared: u64 = kani::any();
    let expected_end = u128::from(declared) + 8;
    match legacy_client(len, declared) {
        Some(r) => {
            assert!(r.start == 8 && r.end <= len && r.end as u128 == expected_end);
            assert!(r.end - r.start >= 16);
            kani::cover!(r.end < len && declared == 65);
        }
        None => {
            assert!(declared < 16 || expected_end > len as u128);
            kani::cover!(declared == u64::MAX && len == usize::MAX);
        }
    }
}

// PKCS#7 always adds padding, even when the input is block aligned.
pub fn padded(len: usize) -> Option<usize> {
    let size = len.checked_add(16 - len % 16)?;
    // BSON wrapper (13), FLE1 header (18), IV (16) and MAC (32).
    (size <= i32::MAX as usize - 79).then_some(size)
}

// QE v2 equality: 18-byte header, CTR IV, user UUID, client IV, at least
// one CBC block, 32-byte tag and exactly one 96-byte metadata block.
pub fn equality_body(len: usize) -> Option<Range<usize>> {
    let end = len.checked_sub(96)?;
    let body = end.checked_sub(18)?;
    (body >= 96 && body.is_multiple_of(16)).then_some(18..end)
}

// Tag 15 adds a one-byte edge count and a metadata block per edge.
pub fn range_body(len: usize, edges: u8) -> Option<Range<usize>> {
    if edges == 0 {
        return None;
    }
    let end = len.checked_sub(96 * usize::from(edges))?;
    let body = end.checked_sub(19)?;
    (body >= 96 && body.is_multiple_of(16)).then_some(19..end)
}

// Tag 17: 18-byte header and three u32 LE counts, then the encrypted
// envelope and 96 bytes of metadata per token (including one exact token).
pub fn text_body(len: usize, total: u32, substring: u32, suffix: u32) -> Option<Range<usize>> {
    if u64::from(total) <= u64::from(substring) + u64::from(suffix) {
        return None;
    }
    let metadata = (total as usize).checked_mul(96)?;
    let end = len.checked_sub(metadata)?;
    let body = end.checked_sub(30)?;
    (body >= 96 && body.is_multiple_of(16)).then_some(30..end)
}

#[cfg(kani)]
#[kani::proof]
fn text_envelope_is_exact() {
    let len: usize = kani::any();
    let (total, sub, suf): (u32, u32, u32) = kani::any();
    let valid = u64::from(total) > u64::from(sub) + u64::from(suf);
    let min = 30 + 96 + 96 * u128::from(total);
    let n = len as u128;
    let body = text_body(len, total, sub, suf);
    assert_eq!(body.is_some(), valid && n >= min && (n - min) % 16 == 0);
    if let Some(r) = body {
        assert!(r.start == 30 && r.end + 96 * total as usize == len && r.end - r.start >= 96);
        kani::cover!(total == 1 && n == min);
    } else {
        kani::cover!(sub == u32::MAX && suf == 1);
    }
}

#[cfg(kani)]
#[kani::proof]
fn range_envelope_is_exact() {
    let len: usize = kani::any();
    let edges: u8 = kani::any();
    let min = 19 + 96 + 96 * usize::from(edges);
    let body = range_body(len, edges);
    assert_eq!(
        body.is_some(),
        edges != 0 && len >= min && (len - min) % 16 == 0
    );
    if let Some(r) = body {
        assert!(r.start == 19 && r.end + 96 * usize::from(edges) == len && r.end - r.start >= 96);
        kani::cover!(edges == 255 && len == min);
    } else {
        kani::cover!(edges == 0 && len >= min);
    }
}

#[cfg(kani)]
#[kani::proof]
fn equality_envelope_is_exact() {
    let n: usize = kani::any();
    match equality_body(n) {
        Some(r) => {
            assert!(r.start == 18 && r.end + 96 == n);
            let cbc_len = r.end - r.start - 16 - 16 - 16 - 32;
            assert!(cbc_len >= 16 && cbc_len % 16 == 0);
            kani::cover!(cbc_len == 16);
        }
        None => {
            assert!(n < 210 || (n - 210) % 16 != 0);
            kani::cover!(n == 209);
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn span_is_exact() {
    let (len, start, count): (usize, usize, usize) = kani::any();
    let end = start as u128 + count as u128;
    match span(len, start, count) {
        Some(r) => {
            assert!(r.start == start && r.end <= len && r.end - r.start == count);
            kani::cover!(r.end == len && count > 0);
        }
        None => {
            assert!(end > len as u128);
            kani::cover!(end > usize::MAX as u128);
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn padding_fits_bson() {
    let n: usize = kani::any();
    let total = (n as u128 / 16 + 1) * 16 + 79;
    match padded(n) {
        Some(p) => {
            assert!(p % 16 == 0 && p > n && p - n <= 16);
            assert!(p + 79 <= i32::MAX as usize);
            kani::cover!(p - n == 16);
        }
        None => {
            assert!(total > i32::MAX as u128);
            kani::cover!(n == usize::MAX);
        }
    }
}
