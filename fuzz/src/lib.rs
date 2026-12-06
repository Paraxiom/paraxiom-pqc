//! Input layout shared by the fuzz targets and the corpus generator.
//!
//! `[selector: u8] [len_a: u16 LE] [a] [len_b: u16 LE] [b] [rest]`
//!
//! Every byte string is a valid input: missing bytes make the remaining fields shorter or
//! empty, and a length longer than what is left takes what is left. The lengths are explicit so
//! that the fuzzer can try wrong lengths as easily as right ones.

pub struct Fields<'a> {
    pub selector: u8,
    pub a: &'a [u8],
    pub b: &'a [u8],
    pub rest: &'a [u8],
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let n = n.min(data.len());
    let (head, tail) = data.split_at(n);
    *data = tail;
    head
}

fn take_len(data: &mut &[u8]) -> usize {
    let b = take(data, 2);
    match b {
        [lo, hi] => usize::from(u16::from_le_bytes([*lo, *hi])),
        [lo] => usize::from(*lo),
        _ => 0,
    }
}

pub fn split(mut data: &[u8]) -> Fields<'_> {
    let selector = take(&mut data, 1).first().copied().unwrap_or(0);
    let len_a = take_len(&mut data);
    let a = take(&mut data, len_a);
    let len_b = take_len(&mut data);
    let b = take(&mut data, len_b);
    Fields {
        selector,
        a,
        b,
        rest: data,
    }
}

/// The longest message, context or QKD key that a fuzz target passes to the library. OSS Verify
/// asks that each size taken from the input be bounded, so that each run ends quickly (its
/// enrollment skill, section 3.5). No property here needs a longer one.
pub const MAX_LEN: usize = 1024;

/// The first [`MAX_LEN`] bytes of `s`.
pub fn bounded(s: &[u8]) -> &[u8] {
    &s[..s.len().min(MAX_LEN)]
}

pub fn join(selector: u8, a: &[u8], b: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(&u16::try_from(a.len()).unwrap().to_le_bytes());
    out.extend_from_slice(a);
    out.extend_from_slice(&u16::try_from(b.len()).unwrap().to_le_bytes());
    out.extend_from_slice(b);
    out.extend_from_slice(rest);
    out
}

/// FIPS 203 section 7.2, written independently of ml-kem: an encapsulation key is valid when it
/// has the right length and every 12-bit coefficient of its first 384 * k bytes is below q.
pub fn ek_is_valid(k: usize, ek: &[u8]) -> bool {
    if ek.len() != 384 * k + 32 {
        return false;
    }
    ek[..384 * k].chunks(3).all(|t| {
        let a = u16::from(t[0]) | (u16::from(t[1] & 0x0f) << 8);
        let b = u16::from(t[1] >> 4) | (u16::from(t[2]) << 4);
        a < 3329 && b < 3329
    })
}

/// Big-endian `u32` at `at`, if the bytes are there.
pub fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// LM-OTS types, written out from RFC 8554 table 1 and RFC 9858 table 1 independently of the
/// library (which derives them by arithmetic on the code): `(SHAKE256?, n, p)`.
pub fn lmots_type(code: u32) -> Option<(bool, usize, usize)> {
    Some(match code {
        0x01 => (false, 32, 265),
        0x02 => (false, 32, 133),
        0x03 => (false, 32, 67),
        0x04 => (false, 32, 34),
        0x05 => (false, 24, 200),
        0x06 => (false, 24, 101),
        0x07 => (false, 24, 51),
        0x08 => (false, 24, 26),
        0x09 => (true, 32, 265),
        0x0a => (true, 32, 133),
        0x0b => (true, 32, 67),
        0x0c => (true, 32, 34),
        0x0d => (true, 24, 200),
        0x0e => (true, 24, 101),
        0x0f => (true, 24, 51),
        0x10 => (true, 24, 26),
        _ => return None,
    })
}

/// LMS types, written out from RFC 8554 table 2 and RFC 9858 table 2: `(SHAKE256?, n, h)`.
pub fn lms_type(code: u32) -> Option<(bool, usize, usize)> {
    Some(match code {
        0x05 => (false, 32, 5),
        0x06 => (false, 32, 10),
        0x07 => (false, 32, 15),
        0x08 => (false, 32, 20),
        0x09 => (false, 32, 25),
        0x0a => (false, 24, 5),
        0x0b => (false, 24, 10),
        0x0c => (false, 24, 15),
        0x0d => (false, 24, 20),
        0x0e => (false, 24, 25),
        0x0f => (true, 32, 5),
        0x10 => (true, 32, 10),
        0x11 => (true, 32, 15),
        0x12 => (true, 32, 20),
        0x13 => (true, 32, 25),
        0x14 => (true, 24, 5),
        0x15 => (true, 24, 10),
        0x16 => (true, 24, 15),
        0x17 => (true, 24, 20),
        0x18 => (true, 24, 25),
        _ => return None,
    })
}

/// Whether `key` and `sig` have the shape of an LMS public key and an LMS signature made
/// under it (RFC 8554 sections 5.3 and 5.4): known types that use the same hash, the same
/// types in both, the exact lengths those types give, and a leaf number inside the tree.
/// Says nothing about whether the signature verifies.
pub fn lms_shape_is_valid(key: &[u8], sig: &[u8]) -> bool {
    let (Some(lms), Some(ots)) = (be32(key, 0), be32(key, 4)) else {
        return false;
    };
    let (Some((lms_shake, n, h)), Some((ots_shake, ots_n, p))) = (lms_type(lms), lmots_type(ots))
    else {
        return false;
    };
    let ots_len = 4 + n * (p + 1);
    lms_shake == ots_shake
        && n == ots_n
        && key.len() == 4 + 4 + 16 + n
        && sig.len() == 4 + ots_len + 4 + n * h
        && be32(sig, 4) == Some(ots)
        && be32(sig, 4 + ots_len) == Some(lms)
        && be32(sig, 0).is_some_and(|q| u64::from(q) < 1 << h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_inverts_join() {
        let data = join(7, b"abc", b"", b"rest");
        let f = split(&data);
        assert_eq!((f.selector, f.a, f.b, f.rest), (7, &b"abc"[..], &b""[..], &b"rest"[..]));
        let f = split(&[]);
        assert_eq!((f.selector, f.a.len(), f.b.len(), f.rest.len()), (0, 0, 0, 0));
        let f = split(&[1, 0xff, 0xff, 9]);
        assert_eq!((f.selector, f.a, f.b.len()), (1, &[9u8][..], 0));
    }

    #[test]
    fn lms_shape_of_the_smallest_set() {
        // LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8: key 48 bytes, signature 4 + 652 + 4 + 120.
        let mut key = vec![0u8; 48];
        key[3] = 0x0a;
        key[7] = 0x08;
        let mut sig = vec![0u8; 780];
        sig[7] = 0x08;
        sig[659] = 0x0a;
        assert!(lms_shape_is_valid(&key, &sig));
        sig[3] = 32; // leaf 32 of a tree with 32 leaves
        assert!(!lms_shape_is_valid(&key, &sig));
        sig[3] = 31;
        assert!(lms_shape_is_valid(&key, &sig));
        assert!(!lms_shape_is_valid(&key, &sig[..779]));
        key[7] = 0x10; // SHAKE256 one-time type under a SHA-256 tree
        assert!(!lms_shape_is_valid(&key, &sig));
        assert!(!lms_shape_is_valid(&[], &[]));
    }
}
