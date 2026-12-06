//! LMS and HSS signature verification (RFC 8554, RFC 9858, NIST SP 800-208).
//!
//! Verification only. LMS is a stateful hash-based signature: each signature uses up one
//! one-time key, and signing twice with the same one lets anyone forge. Keeping that count is
//! the job of the module that holds the private key, and SP 800-208 requires that key to be
//! made and used inside a hardware module. This crate therefore has no LMS key generation and
//! no LMS signing, and will not grow them: what software can do safely is check a signature,
//! which needs the public key only and keeps no state.
//!
//! [`verify`] checks an HSS signature (RFC 8554, section 6), the form LMS takes in
//! certificates (RFC 9802) and in CMS (RFC 9708): one to eight levels of LMS trees, where a
//! single tree is HSS with one level. [`verify_lms`] checks a bare LMS signature (section 5).
//!
//! Every parameter set of RFC 8554 and RFC 9858 is accepted: SHA-256 or SHAKE256, 32-byte or
//! 24-byte hash output, tree heights 5, 10, 15, 20 and 25, Winternitz widths 1, 2, 4 and 8.
//! The LM-OTS type of a key must use the same hash function and output length as its LMS
//! type, as SP 800-208 requires; RFC 8554 alone would allow a mix. The code is this crate's
//! own (no LMS crate is used); it handles public data only and has no secret to protect, so
//! it makes no attempt to run in constant time.

use sha2::{Digest, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

/// Length of the tree identifier `I`.
const ID_LEN: usize = 16;
/// Domain separation values of RFC 8554, section 7.1.
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];
/// HSS allows one to eight levels (RFC 8554, section 6).
const MAX_HSS_LEVELS: u32 = 8;
/// The longest hash output of any parameter set.
const MAX_N: usize = 32;
/// The largest number of hash chains of any parameter set (w = 1, n = 32).
const MAX_P: usize = 265;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashFn {
    Sha256,
    Shake256,
}

/// A hash function with its output length: SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Hash {
    function: HashFn,
    n: usize,
}

impl Hash {
    /// The first `n` bytes of the hash of the concatenated parts. For SHA-256/192 that is
    /// SHA-256 with its last 8 bytes dropped (RFC 9858, section 2.1).
    fn digest(self, parts: &[&[u8]]) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        match self.function {
            HashFn::Sha256 => {
                let mut h = Sha256::new();
                for part in parts {
                    Digest::update(&mut h, part);
                }
                out.copy_from_slice(&h.finalize());
                out[self.n..].fill(0);
            }
            HashFn::Shake256 => {
                let mut h = Shake256::default();
                for part in parts {
                    Update::update(&mut h, part);
                }
                h.finalize_xof().read(&mut out[..self.n]);
            }
        }
        out
    }
}

/// An LM-OTS parameter set (RFC 8554, table 1; RFC 9858, table 1).
#[derive(Clone, Copy)]
struct Ots {
    hash: Hash,
    /// Winternitz width in bits: 1, 2, 4 or 8.
    w: usize,
    /// Number of hash chains.
    p: usize,
    /// Left shift of the checksum.
    ls: u32,
}

impl Ots {
    fn from_typecode(code: u32) -> Option<Self> {
        let (function, n) = match code {
            0x01..=0x04 => (HashFn::Sha256, 32),
            0x05..=0x08 => (HashFn::Sha256, 24),
            0x09..=0x0C => (HashFn::Shake256, 32),
            0x0D..=0x10 => (HashFn::Shake256, 24),
            _ => return None,
        };
        let (w, p, ls) = match ((code - 1) % 4, n) {
            (0, 32) => (1, 265, 7),
            (1, 32) => (2, 133, 6),
            (2, 32) => (4, 67, 4),
            (3, 32) => (8, 34, 0),
            (0, _) => (1, 200, 8),
            (1, _) => (2, 101, 6),
            (2, _) => (4, 51, 4),
            _ => (8, 26, 0),
        };
        Some(Self {
            hash: Hash { function, n },
            w,
            p,
            ls,
        })
    }

    /// Length of an LM-OTS signature: type, `C`, and `p` chain values.
    fn signature_len(self) -> usize {
        4 + self.hash.n * (self.p + 1)
    }
}

/// An LMS parameter set (RFC 8554, table 2; RFC 9858, table 2).
#[derive(Clone, Copy)]
struct Lms {
    hash: Hash,
    /// Tree height.
    h: usize,
}

impl Lms {
    fn from_typecode(code: u32) -> Option<Self> {
        let (function, n) = match code {
            0x05..=0x09 => (HashFn::Sha256, 32),
            0x0A..=0x0E => (HashFn::Sha256, 24),
            0x0F..=0x13 => (HashFn::Shake256, 32),
            0x14..=0x18 => (HashFn::Shake256, 24),
            _ => return None,
        };
        let h = 5 * (1 + (code as usize - 5) % 5);
        Some(Self {
            hash: Hash { function, n },
            h,
        })
    }

    /// Length of an LMS public key: both types, `I`, and the root.
    fn public_key_len(self) -> usize {
        8 + ID_LEN + self.hash.n
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(four.try_into().ok()?))
}

/// The `i`-th `w`-bit digit of `s` (RFC 8554, section 3.1.3).
fn coef(s: &[u8], i: usize, w: usize) -> usize {
    let per_byte = 8 / w;
    let shift = 8 - w * (i % per_byte) - w;
    (usize::from(s[i / per_byte]) >> shift) & ((1 << w) - 1)
}

/// The parameter sets a public key names, and its `I` and root. `None` unless the key has
/// exactly the length its types give and the two types agree on the hash.
fn parse_public_key(key: &[u8]) -> Option<(Lms, Ots, &[u8], &[u8])> {
    let lms = Lms::from_typecode(u32_at(key, 0)?)?;
    let ots = Ots::from_typecode(u32_at(key, 4)?)?;
    if lms.hash != ots.hash || key.len() != lms.public_key_len() {
        return None;
    }
    Some((lms, ots, &key[8..8 + ID_LEN], &key[8 + ID_LEN..]))
}

/// Length of the LMS signature that starts `sig`, read from the types it carries. Used to cut
/// an HSS signature into its parts; [`verify_lms`] then checks those types against the key.
fn lms_signature_len(sig: &[u8]) -> Option<usize> {
    let ots = Ots::from_typecode(u32_at(sig, 4)?)?;
    let lms = Lms::from_typecode(u32_at(sig, 4 + ots.signature_len())?)?;
    Some(8 + ots.signature_len() + lms.hash.n * lms.h)
}

/// Verify a bare LMS signature (RFC 8554, algorithm 6a) under an LMS public key
/// (`u32 type || u32 otstype || I || T[1]`).
///
/// `false` for anything that is not a valid signature of `message` under `public_key`,
/// malformed or wrong-length input included.
pub fn verify_lms(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    lms_root_candidate(public_key, message, signature)
        .is_some_and(|(candidate, root)| candidate[..root.len()] == *root)
}

/// The tree root the signature leads to, with the root the key holds.
fn lms_root_candidate<'a>(
    public_key: &'a [u8],
    message: &[u8],
    signature: &[u8],
) -> Option<([u8; MAX_N], &'a [u8])> {
    let (lms, ots, id, root) = parse_public_key(public_key)?;
    let hash = lms.hash;
    let n = hash.n;

    // u32 q || LM-OTS signature (u32 type || C || y[0..p]) || u32 LMS type || path[0..h]
    let q = u32_at(signature, 0)?;
    if u32_at(signature, 4)? != u32_at(public_key, 4)? {
        return None;
    }
    let lms_type_at = 4 + ots.signature_len();
    if u32_at(signature, lms_type_at)? != u32_at(public_key, 0)? {
        return None;
    }
    if signature.len() != lms_type_at + 4 + n * lms.h || u64::from(q) >= 1u64 << lms.h {
        return None;
    }
    let c = &signature[8..8 + n];
    let y = &signature[8 + n..lms_type_at];
    let path = &signature[lms_type_at + 4..];
    let q_bytes = q.to_be_bytes();

    // LM-OTS public key candidate (algorithm 4b).
    let mut q_and_checksum = [0u8; MAX_N + 2];
    q_and_checksum[..n].copy_from_slice(&hash.digest(&[id, &q_bytes, &D_MESG, c, message])[..n]);
    let digits = n * 8 / ots.w;
    let max_digit = (1usize << ots.w) - 1;
    let sum: usize = (0..digits)
        .map(|i| max_digit - coef(&q_and_checksum[..n], i, ots.w))
        .sum();
    // The sum is at most 265 * 1 or 34 * 255, and its shifted value fits 16 bits by design.
    let checksum = (sum << ots.ls) as u16;
    q_and_checksum[n..n + 2].copy_from_slice(&checksum.to_be_bytes());

    let mut chain_ends = [0u8; MAX_P * MAX_N];
    for i in 0..ots.p {
        let a = coef(&q_and_checksum[..n + 2], i, ots.w);
        let mut tmp = [0u8; MAX_N];
        tmp[..n].copy_from_slice(&y[i * n..(i + 1) * n]);
        // p is at most 265 and j at most 254: both casts keep their value.
        let chain = (i as u16).to_be_bytes();
        for j in a..max_digit {
            tmp = hash.digest(&[id, &q_bytes, &chain, &[j as u8], &tmp[..n]]);
        }
        chain_ends[i * n..(i + 1) * n].copy_from_slice(&tmp[..n]);
    }
    let kc = hash.digest(&[id, &q_bytes, &D_PBLC, &chain_ends[..ots.p * n]]);

    // Up the tree from leaf q to the root (algorithm 6a).
    let mut node = (1u32 << lms.h) + q;
    let mut tmp = hash.digest(&[id, &node.to_be_bytes(), &D_LEAF, &kc[..n]]);
    for sibling in path.chunks_exact(n) {
        let parent = (node / 2).to_be_bytes();
        tmp = if node % 2 == 1 {
            hash.digest(&[id, &parent, &D_INTR, sibling, &tmp[..n]])
        } else {
            hash.digest(&[id, &parent, &D_INTR, &tmp[..n], sibling])
        };
        node /= 2;
    }
    Some((tmp, root))
}

/// Verify an HSS signature (RFC 8554, section 6.3) under an HSS public key
/// (`u32 L || LMS public key` of the top tree).
///
/// The signature carries, for each level but the last, an LMS signature by that level's key
/// over the public key of the level below, then that public key; the last LMS signature is
/// over `message`. All of them are checked. A single LMS tree is `L = 1`.
///
/// `false` for anything that is not a valid signature of `message` under `public_key`:
/// malformed or wrong-length input, a level count other than the key's, trailing bytes.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    hss_verify(public_key, message, signature).unwrap_or(false)
}

fn hss_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
    let levels = u32_at(public_key, 0)?;
    if !(1..=MAX_HSS_LEVELS).contains(&levels) || u32_at(signature, 0)? != levels - 1 {
        return None;
    }
    let mut key = public_key.get(4..)?;
    let mut rest = signature.get(4..)?;
    for _ in 1..levels {
        let sig_len = lms_signature_len(rest)?;
        let sig = rest.get(..sig_len)?;
        rest = &rest[sig_len..];
        let next_len = Lms::from_typecode(u32_at(rest, 0)?)?.public_key_len();
        let next_key = rest.get(..next_len)?;
        rest = &rest[next_len..];
        if !verify_lms(key, next_key, sig) {
            return Some(false);
        }
        key = next_key;
    }
    Some(verify_lms(key, message, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typecodes_give_the_tables_of_the_rfcs() {
        // RFC 8554 table 1 and RFC 9858 table 1: (code, n, w, p, ls).
        let ots = [
            (0x01, 32, 1, 265, 7),
            (0x02, 32, 2, 133, 6),
            (0x03, 32, 4, 67, 4),
            (0x04, 32, 8, 34, 0),
            (0x05, 24, 1, 200, 8),
            (0x06, 24, 2, 101, 6),
            (0x07, 24, 4, 51, 4),
            (0x08, 24, 8, 26, 0),
            (0x09, 32, 1, 265, 7),
            (0x0C, 32, 8, 34, 0),
            (0x0D, 24, 1, 200, 8),
            (0x10, 24, 8, 26, 0),
        ];
        for (code, n, w, p, ls) in ots {
            let o = Ots::from_typecode(code).unwrap();
            assert_eq!(
                (o.hash.n, o.w, o.p, o.ls),
                (n, w, p, ls),
                "LM-OTS {code:#x}"
            );
            assert_eq!(o.hash.function == HashFn::Shake256, code >= 0x09);
        }
        assert!(Ots::from_typecode(0).is_none());
        assert!(Ots::from_typecode(0x11).is_none());

        // RFC 8554 table 2 and RFC 9858 table 2: (code, m, h).
        let lms = [
            (0x05, 32, 5),
            (0x09, 32, 25),
            (0x0A, 24, 5),
            (0x0D, 24, 20),
            (0x0E, 24, 25),
            (0x0F, 32, 5),
            (0x13, 32, 25),
            (0x14, 24, 5),
            (0x18, 24, 25),
        ];
        for (code, m, h) in lms {
            let l = Lms::from_typecode(code).unwrap();
            assert_eq!((l.hash.n, l.h), (m, h), "LMS {code:#x}");
            assert_eq!(l.hash.function == HashFn::Shake256, code >= 0x0F);
        }
        assert!(Lms::from_typecode(4).is_none());
        assert!(Lms::from_typecode(0x19).is_none());
    }

    #[test]
    fn the_checksum_always_fits_16_bits() {
        for code in 1..=0x10 {
            let o = Ots::from_typecode(code).unwrap();
            let largest = (o.hash.n * 8 / o.w) * ((1 << o.w) - 1);
            assert!(largest << o.ls <= usize::from(u16::MAX), "LM-OTS {code:#x}");
            // The chains cover the digest and the checksum, as the tables say.
            assert_eq!(
                o.p,
                (o.hash.n * 8).div_ceil(o.w) + (16 - o.ls as usize).div_ceil(o.w)
            );
        }
    }

    #[test]
    fn sha256_192_is_sha256_cut_short() {
        // RFC 9858, section 2.1.
        let h = Hash {
            function: HashFn::Sha256,
            n: 24,
        };
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        ];
        let got = h.digest(&[b"a", b"bc"]);
        assert_eq!(got[..24], expected);
        assert_eq!(got[24..], [0u8; 8]);
    }

    #[test]
    fn coef_reads_digits_from_the_high_bits_first() {
        // RFC 8554, section 3.1.3: the string 0x1234 has 4-bit digits 1, 2, 3, 4.
        let s = [0x12, 0x34];
        assert_eq!(
            [
                coef(&s, 0, 4),
                coef(&s, 1, 4),
                coef(&s, 2, 4),
                coef(&s, 3, 4)
            ],
            [1, 2, 3, 4]
        );
        assert_eq!(coef(&s, 7, 1), 0);
        assert_eq!(coef(&s, 3, 1), 1);
        assert_eq!(coef(&s, 0, 2), 0);
        assert_eq!(coef(&s, 1, 2), 1);
        assert_eq!(coef(&s, 1, 8), 0x34);
    }
}
