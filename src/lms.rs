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

// Verus (`verus/README.md`) checks this file, except the bodies of nine one-line functions: the
// six calls into the hash crates and the three byte conversions. The lines behind `verus_only`, a flag only Verus sets, are for it:
// contracts, loop invariants and proof steps. A normal build has none of them and compiles the
// same bodies.

use sha2::{Digest, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

// The specification, for Verus (`src/lms_spec.rs`).
#[cfg(verus_only)]
#[path = "lms_spec.rs"]
mod spec;
#[cfg(verus_only)]
use spec::*;
#[cfg(verus_only)]
use vstd::prelude::*;

/// Length of the tree identifier `I`.
#[cfg_attr(verus_only, verus_verify)]
const ID_LEN: usize = 16;
/// Domain separation values of RFC 8554, section 7.1.
#[cfg_attr(verus_only, verus_verify)]
const D_PBLC: [u8; 2] = [0x80, 0x80];
#[cfg_attr(verus_only, verus_verify)]
const D_MESG: [u8; 2] = [0x81, 0x81];
#[cfg_attr(verus_only, verus_verify)]
const D_LEAF: [u8; 2] = [0x82, 0x82];
#[cfg_attr(verus_only, verus_verify)]
const D_INTR: [u8; 2] = [0x83, 0x83];
/// HSS allows one to eight levels (RFC 8554, section 6).
#[cfg_attr(verus_only, verus_verify)]
const MAX_HSS_LEVELS: u32 = 8;
/// The longest hash output of any parameter set.
#[cfg_attr(verus_only, verus_verify)]
const MAX_N: usize = 32;
/// The largest number of hash chains of any parameter set (w = 1, n = 32).
#[cfg_attr(verus_only, verus_verify)]
const MAX_P: usize = 265;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_only, derive(Structural))]
#[cfg_attr(verus_only, verus_verify)]
enum HashFn {
    Sha256,
    Shake256,
}

/// A hash function with its output length: SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_only, derive(Structural))]
#[cfg_attr(verus_only, verus_verify)]
struct Hash {
    function: HashFn,
    n: usize,
}

#[cfg_attr(verus_only, verus_verify)]
impl Hash {
    /// The first `n` bytes of the hash of the concatenated parts. For SHA-256/192 that is
    /// SHA-256 with its last 8 bytes dropped (RFC 9858, section 2.1). The bytes after the
    /// first `n` are zero.
    ///
    /// Verus checks that every part is taken, once and in order, by the hash function this
    /// parameter set names, and that the output is cut as the RFC says.
    #[cfg_attr(verus_only, verus_spec(out =>
        requires
            self.n <= MAX_N,
        ensures
            out@.subrange(0, self.n as int) == hash_of(
                is_shake(self),
                self.n as int,
                joined(parts@),
            ),
            parts@.len() == 4 ==> out@.subrange(0, self.n as int) == hash_of(
                is_shake(self),
                self.n as int,
                parts@[0]@ + parts@[1]@ + parts@[2]@ + parts@[3]@,
            ),
            parts@.len() == 5 ==> out@.subrange(0, self.n as int) == hash_of(
                is_shake(self),
                self.n as int,
                parts@[0]@ + parts@[1]@ + parts@[2]@ + parts@[3]@ + parts@[4]@,
            ),
    ))]
    fn digest(self, parts: &[&[u8]]) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        #[cfg(verus_only)]
        proof! {
            reveal(hash_of);
            assert(parts@.take(parts@.len() as int) =~= parts@);
            if parts@.len() == 4 {
                joined_4(parts@);
            }
            if parts@.len() == 5 {
                joined_5(parts@);
            }
        }
        match self.function {
            HashFn::Sha256 => {
                let mut h = sha256_start();
                #[cfg_attr(verus_only, verus_spec(iter =>
                    invariant
                        sha256_taken(h) == joined(parts@.take(iter.index())),
                ))]
                for part in parts {
                    #[cfg(verus_only)]
                    proof! {
                        assert(parts@.take(iter.index() + 1).drop_last() =~= parts@.take(iter.index()));
                    }
                    sha256_take(&mut h, part);
                }
                out[..self.n].copy_from_slice(&sha256_finish(h)[..self.n]);
            }
            HashFn::Shake256 => {
                let mut h = shake256_start();
                #[cfg_attr(verus_only, verus_spec(iter =>
                    invariant
                        shake256_taken(h) == joined(parts@.take(iter.index())),
                ))]
                for part in parts {
                    #[cfg(verus_only)]
                    proof! {
                        assert(parts@.take(iter.index() + 1).drop_last() =~= parts@.take(iter.index()));
                    }
                    shake256_take(&mut h, part);
                }
                shake256_finish(h, &mut out[..self.n]);
            }
        }
        out
    }
}

// The six functions below are the calls into the two hash crates, one call each. Verus does not
// read their bodies. It is told that a new hasher has taken nothing, that taking a part adds
// it after what was taken before, and that the output depends only on what was taken (and,
// for SHAKE256, on how many bytes are asked for). Nothing is assumed about what the output is.

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(h => ensures sha256_taken(h) == Seq::<u8>::empty()))]
fn sha256_start() -> Sha256 {
    Sha256::new()
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(ensures sha256_taken(*final(h)) == sha256_taken(*old(h)) + part@))]
fn sha256_take(h: &mut Sha256, part: &[u8]) {
    Digest::update(h, part);
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(out => ensures out@ == sha256_of(sha256_taken(h))))]
fn sha256_finish(h: Sha256) -> [u8; 32] {
    h.finalize().into()
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(h => ensures shake256_taken(h) == Seq::<u8>::empty()))]
fn shake256_start() -> Shake256 {
    Shake256::default()
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(ensures shake256_taken(*final(h)) == shake256_taken(*old(h)) + part@))]
fn shake256_take(h: &mut Shake256, part: &[u8]) {
    Update::update(h, part);
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(
    ensures
        final(out)@.len() == old(out)@.len(),
        final(out)@ == shake256_of(shake256_taken(h), old(out)@.len() as int),
))]
fn shake256_finish(h: Shake256, out: &mut [u8]) {
    h.finalize_xof().read(out);
}

/// An LM-OTS parameter set (RFC 8554, table 1; RFC 9858, table 1).
#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
struct Ots {
    hash: Hash,
    /// Winternitz width in bits: 1, 2, 4 or 8.
    w: usize,
    /// Number of hash chains.
    p: usize,
    /// Left shift of the checksum.
    ls: u32,
}

#[cfg_attr(verus_only, verus_verify)]
impl Ots {
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            match r {
                Some(ots) => ots_known(code) && ots_is(ots, code),
                None => !ots_known(code),
            },
    ))]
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
    #[cfg_attr(verus_only, verus_spec(len =>
        requires
            self.hash.n <= MAX_N,
            self.p <= MAX_P,
        ensures
            len == 4 + self.hash.n * (self.p + 1),
            len <= 8516,
    ))]
    fn signature_len(self) -> usize {
        #[cfg(verus_only)]
        proof! {
            assert(self.hash.n * (self.p + 1) <= 32 * 266) by (nonlinear_arith)
                requires self.hash.n <= 32, self.p <= 265;
        }
        4 + self.hash.n * (self.p + 1)
    }
}

/// An LMS parameter set (RFC 8554, table 2; RFC 9858, table 2).
#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
struct Lms {
    hash: Hash,
    /// Tree height.
    h: usize,
}

#[cfg_attr(verus_only, verus_verify)]
impl Lms {
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            match r {
                Some(lms) => lms_known(code) && lms_is(lms, code),
                None => !lms_known(code),
            },
    ))]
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
    #[cfg_attr(verus_only, verus_spec(len =>
        requires
            self.hash.n <= MAX_N,
        ensures
            len == 24 + self.hash.n,
    ))]
    fn public_key_len(self) -> usize {
        8 + ID_LEN + self.hash.n
    }
}

#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        match r {
            Some(v) => at + 4 <= bytes@.len() && v == u32_in(bytes@, at as int),
            None => at + 4 > bytes@.len(),
        },
))]
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let (_, from) = bytes.split_at_checked(at)?;
    let (four, _) = from.split_at_checked(4)?;
    #[cfg(verus_only)]
    proof! {
        assert(four@ =~= bytes@.subrange(at as int, at + 4));
        assert([four[0], four[1], four[2], four[3]]@ =~= four@);
    }
    Some(u32_from_be([four[0], four[1], four[2], four[3]]))
}

// The three conversions below are the standard library's. Verus cannot be given a statement
// about those directly (their signatures name a constant it does not accept), so each is
// wrapped in a function whose body Verus does not read. It is told that they return, and that
// the same input gives the same output.

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(v => ensures v == be_u32(bytes@)))]
fn u32_from_be(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes)
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(bytes => ensures bytes@ == u32_bytes(v)))]
fn u32_to_be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

#[cfg_attr(verus_only, verus_verify(external_body))]
#[cfg_attr(verus_only, verus_spec(bytes => ensures bytes@ == u16_bytes(v)))]
fn u16_to_be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// The `i`-th `w`-bit digit of `s` (RFC 8554, section 3.1.3).
#[cfg_attr(verus_only, verus_spec(digit =>
    requires
        w == 1 || w == 2 || w == 4 || w == 8,
        i * w < s@.len() * 8,
    ensures
        digit == coef_of(s@, i as int, w as int),
        w == 1 ==> digit <= 1,
        w == 2 ==> digit <= 3,
        w == 4 ==> digit <= 15,
        w == 8 ==> digit <= 255,
))]
fn coef(s: &[u8], i: usize, w: usize) -> usize {
    let per_byte = 8 / w;
    #[cfg(verus_only)]
    proof! {
        assert(w == 1 ==> per_byte == 8);
        assert(w == 2 ==> per_byte == 4);
        assert(w == 4 ==> per_byte == 2);
        assert(w == 8 ==> per_byte == 1);
        assert(1usize << 1usize == 2usize) by (bit_vector);
        assert(1usize << 2usize == 4usize) by (bit_vector);
        assert(1usize << 4usize == 16usize) by (bit_vector);
        assert(1usize << 8usize == 256usize) by (bit_vector);
        assert(forall|a: usize, m: usize| a & m <= m) by (bit_vector);
        // The byte and the shift are the ones the formula of the RFC names. Each product
        // with `w` is spelled out for the width at hand, so that the rest is plain arithmetic.
        reveal(coef_of);
        if w == 1 {
            assert(i * w == i) by (nonlinear_arith)
                requires w == 1;
            assert(8int / (w as int) == 8);
            assert((w as int) * ((i as int) % 8) == (i as int) % 8) by (nonlinear_arith)
                requires w == 1;
        }
        if w == 2 {
            assert(i * w == 2 * i) by (nonlinear_arith)
                requires w == 2;
            assert(8int / (w as int) == 4);
            assert((w as int) * ((i as int) % 4) == 2 * ((i as int) % 4)) by (nonlinear_arith)
                requires w == 2;
        }
        if w == 4 {
            assert(i * w == 4 * i) by (nonlinear_arith)
                requires w == 4;
            assert(8int / (w as int) == 2);
            assert((w as int) * ((i as int) % 2) == 4 * ((i as int) % 2)) by (nonlinear_arith)
                requires w == 4;
        }
        if w == 8 {
            assert(i * w == 8 * i) by (nonlinear_arith)
                requires w == 8;
            assert(8int / (w as int) == 1);
            assert((w as int) * ((i as int) % 1) == 0) by (nonlinear_arith)
                requires w == 8;
        }
    }
    let shift = 8 - w * (i % per_byte) - w;
    (usize::from(s[i / per_byte]) >> shift) & ((1 << w) - 1)
}

/// The parameter sets a public key names, and its `I` and root. `None` unless the key has
/// exactly the length its types give and the two types agree on the hash.
#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        match r {
            Some((lms, ots, id, root)) => {
                &&& lms_key_shape(key@)
                &&& lms_is(lms, u32_in(key@, 0))
                &&& ots_is(ots, u32_in(key@, 4))
                &&& id@ == key@.subrange(8, 24)
                &&& root@ == key@.subrange(24, key@.len() as int)
            },
            None => !lms_key_shape(key@),
        },
))]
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
#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        match r {
            Some(len) => first_sig_ok(sig@) && len == first_sig_len(sig@),
            None => !first_sig_ok(sig@),
        },
))]
fn lms_signature_len(sig: &[u8]) -> Option<usize> {
    let ots = Ots::from_typecode(u32_at(sig, 4)?)?;
    let lms = Lms::from_typecode(u32_at(sig, 4 + ots.signature_len())?)?;
    #[cfg(verus_only)]
    proof! {
        assert(lms.hash.n * lms.h <= 32 * 25) by (nonlinear_arith)
            requires lms.hash.n <= 32, lms.h <= 25;
    }
    Some(8 + ots.signature_len() + lms.hash.n * lms.h)
}

/// Verify a bare LMS signature (RFC 8554, algorithm 6a) under an LMS public key
/// (`u32 type || u32 otstype || I || T[1]`).
///
/// `false` for anything that is not a valid signature of `message` under `public_key`,
/// malformed or wrong-length input included.
#[cfg_attr(verus_only, verus_spec(accepted =>
    ensures
        accepted == lms_valid(public_key@, message@, signature@),
))]
pub fn verify_lms(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match lms_root_candidate(public_key, message, signature) {
        Some((candidate, root)) => {
            // For Verus: two slices compare equal exactly when they hold the same bytes.
            #[cfg(verus_only)]
            proof! {
                assert((candidate@.subrange(0, root@.len() as int) =~= root@)
                    == (candidate@.subrange(0, root@.len() as int) == root@));
            }
            candidate[..root.len()] == *root
        }
        None => false,
    }
}

/// The tree root the signature leads to, with the root the key holds.
#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        match r {
            Some((candidate, root)) => {
                &&& lms_shape(public_key@, signature@)
                &&& root@ == public_key@.subrange(24, public_key@.len() as int)
                &&& root@.len() <= MAX_N
                &&& candidate@.subrange(0, root@.len() as int) == lms_root_of(
                    public_key@,
                    message@,
                    signature@,
                )
            },
            None => !lms_shape(public_key@, signature@),
        },
))]
fn lms_root_candidate<'a>(
    public_key: &'a [u8],
    message: &[u8],
    signature: &[u8],
) -> Option<([u8; MAX_N], &'a [u8])> {
    let (lms, ots, id, root) = parse_public_key(public_key)?;
    let hash = lms.hash;
    let n = hash.n;
    // For Verus: the products used below, and the powers of two the shifts give.
    #[cfg(verus_only)]
    proof! {
        assert(n == 24 || n == 32);
        assert(ots.hash.n == n);
        assert(n * (ots.p + 1) == ots.p * n + n && 0 <= ots.p * n <= 265 * 32) by (nonlinear_arith)
            requires 0 <= ots.p <= 265, 0 <= n <= 32;
        assert(n * lms.h == lms.h * n && 0 <= lms.h * n <= 25 * 32) by (nonlinear_arith)
            requires 0 <= n <= 32, 0 <= lms.h <= 25;
        assert(1u64 << 5u64 == 32u64) by (bit_vector);
        assert(1u64 << 10u64 == 1024u64) by (bit_vector);
        assert(1u64 << 15u64 == 32768u64) by (bit_vector);
        assert(1u64 << 20u64 == 1048576u64) by (bit_vector);
        assert(1u64 << 25u64 == 33554432u64) by (bit_vector);
        assert(1u32 << 5u32 == 32u32) by (bit_vector);
        assert(1u32 << 10u32 == 1024u32) by (bit_vector);
        assert(1u32 << 15u32 == 32768u32) by (bit_vector);
        assert(1u32 << 20u32 == 1048576u32) by (bit_vector);
        assert(1u32 << 25u32 == 33554432u32) by (bit_vector);
        assert(1usize << 1usize == 2usize) by (bit_vector);
        assert(1usize << 2usize == 4usize) by (bit_vector);
        assert(1usize << 4usize == 16usize) by (bit_vector);
        assert(1usize << 8usize == 256usize) by (bit_vector);
    }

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
    let q_bytes = u32_to_be(q);

    // LM-OTS public key candidate (algorithm 4b).
    let mut q_and_checksum = [0u8; MAX_N + 2];
    q_and_checksum[..n].copy_from_slice(&hash.digest(&[id, &q_bytes, &D_MESG, c, message])[..n]);
    // For Verus: names for what was just hashed, used in what follows.
    #[cfg(verus_only)]
    proof_decl! {
        let ghost shake = is_shake(hash);
        let ghost message_hash = q_and_checksum@.subrange(0, n as int);
    }
    #[cfg(verus_only)]
    proof! {
        assert(D_MESG@ =~= d_mesg());
        assert(message_hash == hash_of(
            shake,
            n as int,
            id@ + u32_bytes(q) + d_mesg() + c@ + message@,
        ));
    }
    let digits = n * 8 / ots.w;
    let max_digit = (1usize << ots.w) - 1;
    // For Verus: how many digits the hash has, and that every chain has a digit to read.
    #[cfg(verus_only)]
    proof! {
        assert(ots.w == 1 || ots.w == 2 || ots.w == 4 || ots.w == 8);
        if ots.w == 1 {
            assert(n * 8 / 1 == 8 * n);
        }
        if ots.w == 2 {
            assert(n * 8 / 2 == 4 * n);
        }
        if ots.w == 4 {
            assert(n * 8 / 4 == 2 * n);
        }
        if ots.w == 8 {
            assert(n * 8 / 8 == n);
        }
        assert(ots.w == 1 ==> digits == 8 * n && max_digit == 1 && ots.p <= 8 * (n + 2));
        assert(ots.w == 2 ==> digits == 4 * n && max_digit == 3 && 2 * ots.p <= 8 * (n + 2));
        assert(ots.w == 4 ==> digits == 2 * n && max_digit == 15 && 4 * ots.p <= 8 * (n + 2));
        assert(ots.w == 8 ==> digits == n && max_digit == 255 && 8 * ots.p <= 8 * (n + 2));
        assert(max_digit == max_digit_of(ots.w as int));
    }
    let mut sum: usize = 0;
    // Verus checks each loop on its own: the invariant lists what the loop relies on.
    #[cfg_attr(verus_only, verus_spec(
        invariant
            n == 24 || n == 32,
            message_hash == q_and_checksum@.subrange(0, n as int),
            ots.w == 1 && digits == 8 * n && max_digit == 1
                || ots.w == 2 && digits == 4 * n && max_digit == 3
                || ots.w == 4 && digits == 2 * n && max_digit == 15
                || ots.w == 8 && digits == n && max_digit == 255,
            max_digit == max_digit_of(ots.w as int),
            sum == digit_sum(message_hash, ots.w as int, i as int),
            ots.w == 1 ==> sum <= i,
            ots.w == 2 ==> sum <= 3 * i,
            ots.w == 4 ==> sum <= 15 * i,
            ots.w == 8 ==> sum <= 255 * i,
    ))]
    for i in 0..digits {
        #[cfg(verus_only)]
        proof! {
            assert(i * ots.w < n * 8) by (nonlinear_arith)
                requires
                    0 <= i < digits,
                    ots.w == 1 && digits == 8 * n || ots.w == 2 && digits == 4 * n
                        || ots.w == 4 && digits == 2 * n || ots.w == 8 && digits == n,
            ;
        }
        sum += max_digit - coef(&q_and_checksum[..n], i, ots.w);
    }
    // The sum is at most 265 * 1 or 34 * 255, and its shifted value fits 16 bits by design.
    // For Verus, which is asked to check that below: the largest sum of each parameter set,
    // shifted.
    #[cfg(verus_only)]
    proof! {
        assert(forall|x: usize| x <= 256 ==> (x << 7usize) <= 65535usize) by (bit_vector);
        assert(forall|x: usize| x <= 192 ==> (x << 8usize) <= 65535usize) by (bit_vector);
        assert(forall|x: usize| x <= 384 ==> (x << 6usize) <= 65535usize) by (bit_vector);
        assert(forall|x: usize| x <= 960 ==> (x << 4usize) <= 65535usize) by (bit_vector);
        assert(forall|x: usize| (x << 0usize) == x) by (bit_vector);
    }
    let shifted = sum << ots.ls;
    #[cfg(verus_only)]
    proof! {
        assert(shifted <= 0xFFFF);
    }
    let checksum = shifted as u16;
    q_and_checksum[n..n + 2].copy_from_slice(&u16_to_be(checksum));
    // For Verus: the message hash followed by its checksum, as the RFC defines it.
    #[cfg(verus_only)]
    proof_decl! {
        let ghost qc = q_and_checksum@.subrange(0, n + 2);
    }
    #[cfg(verus_only)]
    proof! {
        assert(digits == (message_hash.len() as int * 8) / (ots.w as int));
        assert(checksum == checksum_of(message_hash, ots.w as int, ots.ls as int));
        assert(qc =~= message_hash + u16_bytes(checksum));
    }

    let mut chain_ends = [0u8; MAX_P * MAX_N];
    #[cfg(verus_only)]
    proof! {
        assert(chain_ends@.subrange(0, 0) =~= Seq::<u8>::empty());
        assert(0 * n == 0);
        assert(chain_ends_of(shake, n as int, id@, q, ots.w as int, qc, y@, 0) =~= Seq::<u8>::empty());
        assert(y@.len() == ots.p * n);
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            n == 24 || n == 32,
            hash.n == n,
            shake == is_shake(hash),
            ots.p <= MAX_P,
            ots.w == 1 && max_digit == 1 && ots.p <= 8 * (n + 2)
                || ots.w == 2 && max_digit == 3 && 2 * ots.p <= 8 * (n + 2)
                || ots.w == 4 && max_digit == 15 && 4 * ots.p <= 8 * (n + 2)
                || ots.w == 8 && max_digit == 255 && 8 * ots.p <= 8 * (n + 2),
            max_digit == max_digit_of(ots.w as int),
            y@.len() == ots.p * n,
            q_bytes@ == u32_bytes(q),
            qc == q_and_checksum@.subrange(0, n + 2),
            chain_ends@.subrange(0, i * n) == chain_ends_of(
                shake,
                n as int,
                id@,
                q,
                ots.w as int,
                qc,
                y@,
                i as int,
            ),
    ))]
    for i in 0..ots.p {
        // For Verus: where chain `i` starts and ends, and that it has a digit to read.
        #[cfg(verus_only)]
        proof! {
            assert(0 <= i * n && i * n + n == (i + 1) * n && (i + 1) * n <= ots.p * n) by (nonlinear_arith)
                requires 0 <= i < ots.p, 0 <= n;
            assert(ots.p * n <= 265 * 32) by (nonlinear_arith)
                requires 0 <= ots.p <= 265, 0 <= n <= 32;
            assert(i * ots.w < (n + 2) * 8) by (nonlinear_arith)
                requires
                    0 <= i < ots.p,
                    ots.w == 1 && ots.p <= 8 * (n + 2) || ots.w == 2 && 2 * ots.p <= 8 * (n + 2)
                        || ots.w == 4 && 4 * ots.p <= 8 * (n + 2) || ots.w == 8 && 8 * ots.p <= 8 * (n + 2),
            ;
        }
        let a = coef(&q_and_checksum[..n + 2], i, ots.w);
        let mut tmp = [0u8; MAX_N];
        tmp[..n].copy_from_slice(&y[i * n..(i + 1) * n]);
        #[cfg(verus_only)]
        proof_decl! {
            let ghost start = y@.subrange(i * n, (i + 1) * n);
        }
        #[cfg(verus_only)]
        proof! {
            assert(tmp@.subrange(0, n as int) =~= start);
        }
        // p is at most 265 and j at most 254: both casts keep their value.
        #[cfg(verus_only)]
        proof! {
            assert(i <= 0xFFFF);
        }
        let chain = u16_to_be(i as u16);
        #[cfg(verus_only)]
        proof! {
            assert(chain_of(shake, n as int, id@, q, i as int, a as int, a as int, start) == start);
        }
        #[cfg_attr(verus_only, verus_spec(
            invariant
                n <= MAX_N,
                hash.n == n,
                shake == is_shake(hash),
                max_digit <= 255,
                i <= MAX_P,
                q_bytes@ == u32_bytes(q),
                chain@ == u16_bytes(i as u16),
                tmp@.subrange(0, n as int) == chain_of(
                    shake,
                    n as int,
                    id@,
                    q,
                    i as int,
                    a as int,
                    j as int,
                    start,
                ),
        ))]
        for j in a..max_digit {
            #[cfg(verus_only)]
            proof! {
                assert(j <= 0xFF);
                assert([j as u8]@ =~= seq![j as u8]);
            }
            tmp = hash.digest(&[id, &q_bytes, &chain, &[j as u8], &tmp[..n]]);
        }
        #[cfg(verus_only)]
        proof_decl! {
            let ghost ends_before = chain_ends@;
        }
        chain_ends[i * n..(i + 1) * n].copy_from_slice(&tmp[..n]);
        #[cfg(verus_only)]
        proof! {
            assert(chain_ends@.subrange(0, (i + 1) * n) =~= ends_before.subrange(0, i * n)
                + tmp@.subrange(0, n as int));
        }
    }
    let kc = hash.digest(&[id, &q_bytes, &D_PBLC, &chain_ends[..ots.p * n]]);
    // For Verus: `kc` is the candidate of algorithm 4b, and the names used up the tree.
    #[cfg(verus_only)]
    proof_decl! {
        let ghost kc_seq = kc@.subrange(0, n as int);
        let ghost leaf_node = leaves(lms.h as int) + q;
    }
    #[cfg(verus_only)]
    proof! {
        assert(D_PBLC@ =~= d_pblc());
        assert(D_LEAF@ =~= d_leaf());
        assert(D_INTR@ =~= d_intr());
        assert(kc_seq == ots_candidate(
            shake,
            n as int,
            ots.w as int,
            ots.p as int,
            ots.ls as int,
            id@,
            q,
            c@,
            y@,
            message@,
        ));
    }

    // Up the tree from leaf q to the root (algorithm 6a).
    let mut node = (1u32 << lms.h) + q;
    let mut tmp = hash.digest(&[id, &u32_to_be(node), &D_LEAF, &kc[..n]]);
    #[cfg_attr(verus_only, verus_spec(
        invariant
            n == 24 || n == 32,
            hash.n == n,
            shake == is_shake(hash),
            lms.h <= 25,
            path@.len() == lms.h * n,
            node == node_at(leaf_node, level as int),
            tmp@.subrange(0, n as int) == tree_at(
                shake,
                n as int,
                id@,
                leaf_node,
                kc_seq,
                path@,
                level as int,
            ),
    ))]
    for level in 0..lms.h {
        // For Verus: where the sibling of this level starts and ends.
        #[cfg(verus_only)]
        proof! {
            assert(0 <= level * n && level * n + n == (level + 1) * n && (level + 1) * n <= lms.h * n) by (nonlinear_arith)
                requires 0 <= level < lms.h, 0 <= n;
            assert(lms.h * n <= 25 * 32) by (nonlinear_arith)
                requires 0 <= lms.h <= 25, 0 <= n <= 32;
            assert(D_INTR@ =~= d_intr());
        }
        let sibling = &path[level * n..(level + 1) * n];
        let parent = u32_to_be(node / 2);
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
#[cfg_attr(verus_only, verus_spec(accepted =>
    ensures
        accepted == hss_valid(public_key@, message@, signature@),
))]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    hss_verify(public_key, message, signature).unwrap_or(false)
}

#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        (r == Some(true)) == hss_valid(public_key@, message@, signature@),
))]
fn hss_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
    let levels = u32_at(public_key, 0)?;
    if !(1..=MAX_HSS_LEVELS).contains(&levels) || u32_at(signature, 0)? != levels - 1 {
        return None;
    }
    // Both have at least four bytes: the two numbers were just read from them.
    let mut key = &public_key[4..];
    let mut rest = &signature[4..];
    // For Verus: the levels left are valid exactly when the whole is.
    #[cfg_attr(verus_only, verus_spec(
        invariant
            public_key@.len() >= 4,
            signature@.len() >= 4,
            1 <= levels <= MAX_HSS_LEVELS,
            levels == u32_in(public_key@, 0),
            u32_in(signature@, 0) == levels - 1,
            hss_levels_valid(key@, message@, rest@, (levels - _level) as nat) == hss_levels_valid(
                public_key@.skip(4),
                message@,
                signature@.skip(4),
                (levels - 1) as nat,
            ),
    ))]
    for _level in 1..levels {
        // For Verus: if the levels left are valid, `rest` is cut where its own types say, so
        // none of the steps below can fail on a valid signature.
        #[cfg(verus_only)]
        proof_decl! {
            let ghost below = (levels - _level) as nat;
            let ghost cut = lms_sig_len(u32_in(key@, 0), u32_in(key@, 4));
            let ghost valid = hss_levels_valid(key@, message@, rest@, below);
        }
        #[cfg(verus_only)]
        proof! {
            if valid {
                a_valid_level_is_cut_by_its_types(key@, message@, rest@, below);
            }
        }
        let sig_len = lms_signature_len(rest)?;
        let (sig, after) = rest.split_at_checked(sig_len)?;
        #[cfg(verus_only)]
        proof! {
            assert(sig@ =~= rest@.subrange(0, sig_len as int));
            if after@.len() >= 4 {
                assert(after@.subrange(0, 4) =~= rest@.subrange(sig_len as int, sig_len + 4));
            }
        }
        let next_len = Lms::from_typecode(u32_at(after, 0)?)?.public_key_len();
        let (next_key, after_key) = after.split_at_checked(next_len)?;
        #[cfg(verus_only)]
        proof! {
            assert(next_key@ =~= rest@.subrange(sig_len as int, sig_len + next_len));
            assert(after_key@ =~= rest@.skip(sig_len + next_len));
        }
        if !verify_lms(key, next_key, sig) {
            return Some(false);
        }
        #[cfg(verus_only)]
        proof! {
            assert(sig_len == cut);
            assert(valid == hss_levels_valid(next_key@, message@, after_key@, (below - 1) as nat));
        }
        key = next_key;
        rest = after_key;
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
