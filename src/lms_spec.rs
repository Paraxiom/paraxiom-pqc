//! What Verus checks `src/lms.rs` against, and what it is told without checking.
//!
//! Compiled only while Verus runs (`verus/README.md`); a normal build never sees this file.
//!
//! Two statements are checked, for every key, message and signature of any length:
//!
//! - `verify_lms` and `verify` return: no index out of range, no arithmetic overflow, no
//!   shift out of range, every loop ends.
//! - `verify_lms` answers `true` only for a key and a signature of the shape RFC 8554 gives
//!   ([`lms_shape`]), and `verify` only for an HSS key and signature of that shape
//!   ([`hss_shape`]).
//!
//! Nothing here says what the hash functions compute, so nothing here says that an accepted
//! signature is a valid one: a function that answered `true` for every input of the right
//! shape would pass. The RFC test vectors and the comparison with a second implementation
//! (`tests/lms.rs`) are what check the computation.

use super::{Hash, HashFn, Lms, Ots};
use vstd::prelude::*;

verus! {

// ── What Verus is told and does not check ───────────────────────────────────────────────

/// "The number the standard library's `u32::from_be_bytes` gives for these four bytes."
/// No definition and no property: it only gives that number a name.
pub uninterp spec fn be_u32(four: Seq<u8>) -> u32;

// The rest of what Verus is told is in `src/lms.rs`, on four functions whose bodies it does
// not read:
//
// - `u32_from_be`, whose body is `u32::from_be_bytes`: it returns, and answers the same for
//   the same four bytes (the number named above).
// - `u32_to_be` and `u16_to_be`, whose bodies are `to_be_bytes`: they return.
// - `Hash::digest`: it returns when the output length is at most 32, whatever the parts.
//   Nothing is assumed about the bytes it returns.
//
// Verus's own library adds what it states of the standard library's slices, ranges and
// options (`vstd::std_specs`).

// ── The tables of RFC 8554 and RFC 9858, written out code by code ───────────────────────

/// The four bytes of `s` from `at`, read as a number.
pub open spec fn u32_in(s: Seq<u8>, at: int) -> u32 {
    be_u32(s.subrange(at, at + 4))
}

/// An LM-OTS type code that the two RFCs define.
pub open spec fn ots_known(code: u32) -> bool {
    1 <= code <= 0x10
}

/// Hash output length of an LM-OTS type.
pub open spec fn ots_n(code: u32) -> int {
    if code == 0x01 || code == 0x02 || code == 0x03 || code == 0x04 {
        32
    } else if code == 0x05 || code == 0x06 || code == 0x07 || code == 0x08 {
        24
    } else if code == 0x09 || code == 0x0A || code == 0x0B || code == 0x0C {
        32
    } else {
        24
    }
}

/// Whether an LM-OTS type uses SHAKE256 (otherwise SHA-256).
pub open spec fn ots_shake(code: u32) -> bool {
    code >= 0x09
}

/// Winternitz width of an LM-OTS type.
pub open spec fn ots_w(code: u32) -> int {
    if code == 0x01 || code == 0x05 || code == 0x09 || code == 0x0D {
        1
    } else if code == 0x02 || code == 0x06 || code == 0x0A || code == 0x0E {
        2
    } else if code == 0x03 || code == 0x07 || code == 0x0B || code == 0x0F {
        4
    } else {
        8
    }
}

/// Number of hash chains of an LM-OTS type.
pub open spec fn ots_p(code: u32) -> int {
    if code == 0x01 || code == 0x09 {
        265
    } else if code == 0x02 || code == 0x0A {
        133
    } else if code == 0x03 || code == 0x0B {
        67
    } else if code == 0x04 || code == 0x0C {
        34
    } else if code == 0x05 || code == 0x0D {
        200
    } else if code == 0x06 || code == 0x0E {
        101
    } else if code == 0x07 || code == 0x0F {
        51
    } else {
        26
    }
}

/// Left shift of the checksum of an LM-OTS type.
pub open spec fn ots_ls(code: u32) -> int {
    if code == 0x01 || code == 0x09 {
        7
    } else if code == 0x05 || code == 0x0D {
        8
    } else if ots_w(code) == 2 {
        6
    } else if ots_w(code) == 4 {
        4
    } else {
        0
    }
}

/// An LMS type code that the two RFCs define.
pub open spec fn lms_known(code: u32) -> bool {
    0x05 <= code <= 0x18
}

/// Hash output length of an LMS type.
pub open spec fn lms_n(code: u32) -> int {
    if 0x05 <= code <= 0x09 {
        32
    } else if 0x0A <= code <= 0x0E {
        24
    } else if 0x0F <= code <= 0x13 {
        32
    } else {
        24
    }
}

/// Whether an LMS type uses SHAKE256 (otherwise SHA-256).
pub open spec fn lms_shake(code: u32) -> bool {
    code >= 0x0F
}

/// Tree height of an LMS type.
pub open spec fn lms_h(code: u32) -> int {
    if code == 0x05 || code == 0x0A || code == 0x0F || code == 0x14 {
        5
    } else if code == 0x06 || code == 0x0B || code == 0x10 || code == 0x15 {
        10
    } else if code == 0x07 || code == 0x0C || code == 0x11 || code == 0x16 {
        15
    } else if code == 0x08 || code == 0x0D || code == 0x12 || code == 0x17 {
        20
    } else {
        25
    }
}

/// Number of leaves of a tree of height `h`, for the five heights of the RFCs: 2^h.
pub open spec fn leaves(h: int) -> int {
    if h == 5 {
        32
    } else if h == 10 {
        1024
    } else if h == 15 {
        32768
    } else if h == 20 {
        1048576
    } else {
        33554432
    }
}

// ── The shape of a key and of a signature ───────────────────────────────────────────────

/// An LMS public key of the right shape (RFC 8554, section 5.3; SP 800-208 for the last
/// line but one): `u32 type || u32 otstype || I (16 bytes) || root (n bytes)`, both types
/// known, both naming the same hash function and output length, and nothing after the root.
pub open spec fn lms_key_shape(key: Seq<u8>) -> bool {
    &&& key.len() >= 8
    &&& lms_known(u32_in(key, 0))
    &&& ots_known(u32_in(key, 4))
    &&& lms_n(u32_in(key, 0)) == ots_n(u32_in(key, 4))
    &&& lms_shake(u32_in(key, 0)) == ots_shake(u32_in(key, 4))
    &&& key.len() == 24 + lms_n(u32_in(key, 0))
}

/// Length of an LMS signature under a key that names these two types: the leaf number, the
/// LM-OTS signature (type, `C`, `p` chain values), the LMS type and the `h` path values.
pub open spec fn lms_sig_len(lms_code: u32, ots_code: u32) -> int {
    12 + lms_n(lms_code) * (ots_p(ots_code) + 1) + lms_n(lms_code) * lms_h(lms_code)
}

/// An LMS signature of the right shape for the key `key` (RFC 8554, section 5.4):
/// `u32 q || u32 otstype || C (n) || y (n * p) || u32 type || path (n * h)`, with the two
/// types the key names, a leaf number below the number of leaves, and nothing after the
/// path.
pub open spec fn lms_shape(key: Seq<u8>, sig: Seq<u8>) -> bool {
    &&& lms_key_shape(key)
    &&& {
        let n = lms_n(u32_in(key, 0));
        let h = lms_h(u32_in(key, 0));
        let p = ots_p(u32_in(key, 4));
        &&& sig.len() == lms_sig_len(u32_in(key, 0), u32_in(key, 4))
        &&& u32_in(sig, 4) == u32_in(key, 4)
        &&& u32_in(sig, 8 + n * (p + 1)) == u32_in(key, 0)
        &&& u32_in(sig, 0) < leaves(h)
    }
}

/// What follows the level count in an HSS key and signature, when `below` levels remain
/// under the key `key` (RFC 8554, section 6.2): for each of them an LMS signature of the
/// right shape for the key above, then the next key, as long as its own type says; then an
/// LMS signature of the right shape for the last key, and nothing after it.
pub open spec fn hss_levels_shape(key: Seq<u8>, rest: Seq<u8>, below: nat) -> bool
    decreases below,
{
    if below == 0 {
        lms_shape(key, rest)
    } else {
        let sig_len = lms_sig_len(u32_in(key, 0), u32_in(key, 4));
        let key_len = 24 + lms_n(u32_in(rest, sig_len));
        &&& lms_key_shape(key)
        &&& sig_len + 4 <= rest.len()
        &&& sig_len + key_len <= rest.len()
        &&& lms_shape(key, rest.subrange(0, sig_len))
        &&& hss_levels_shape(
            rest.subrange(sig_len, sig_len + key_len),
            rest.skip(sig_len + key_len),
            (below - 1) as nat,
        )
    }
}

/// An HSS public key and signature of the right shape (RFC 8554, sections 6.1 and 6.2):
/// the key is `u32 L || LMS public key` with 1 to 8 levels, the signature starts with
/// `L - 1`, and the rest is [`hss_levels_shape`].
pub open spec fn hss_shape(key: Seq<u8>, sig: Seq<u8>) -> bool {
    &&& key.len() >= 4
    &&& sig.len() >= 4
    &&& 1 <= u32_in(key, 0) <= 8
    &&& u32_in(sig, 0) == u32_in(key, 0) - 1
    &&& hss_levels_shape(key.skip(4), sig.skip(4), (u32_in(key, 0) - 1) as nat)
}

// ── What the parameter sets in the code hold ────────────────────────────────────────────

/// The hash of a parameter set is the one the tables give.
pub(super) open spec fn hash_is(hash: Hash, shake: bool, n: int) -> bool {
    &&& (hash.function == HashFn::Shake256) == shake
    &&& (hash.function == HashFn::Sha256) == !shake
    &&& hash.n == n
}

/// `ots` holds what the tables give for the LM-OTS type `code`.
pub(super) open spec fn ots_is(ots: Ots, code: u32) -> bool {
    &&& hash_is(ots.hash, ots_shake(code), ots_n(code))
    &&& ots.w == ots_w(code)
    &&& ots.p == ots_p(code)
    &&& ots.ls == ots_ls(code)
}

/// `lms` holds what the tables give for the LMS type `code`.
pub(super) open spec fn lms_is(lms: Lms, code: u32) -> bool {
    &&& hash_is(lms.hash, lms_shake(code), lms_n(code))
    &&& lms.h == lms_h(code)
}

} // verus!
