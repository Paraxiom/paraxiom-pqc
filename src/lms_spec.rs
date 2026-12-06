//! What Verus checks `src/lms.rs` against, and what it is told without checking.
//!
//! Compiled only while Verus runs (`verus/README.md`); a normal build never sees this file.
//!
//! Three statements are checked, for every key, message and signature of any length:
//!
//! - `verify_lms` and `verify` do not panic: no index out of range, no arithmetic overflow,
//!   no shift out of range.
//! - `verify_lms` answers `true` exactly when [`lms_valid`] holds: the key and the signature
//!   have the shape RFC 8554 gives ([`lms_shape`]), and the root that algorithms 4b and 6a of
//!   that RFC compute from them ([`lms_root_of`]) is the root the key holds.
//! - `verify` answers `true` exactly when [`hss_valid`] holds: the same at each of the 1 to 8
//!   levels, each key signing the next and the last signing the message.
//!
//! A fourth is checked on the hash routine, `Hash::digest`: every part is taken, once and in
//! order, by the hash function the parameter set names, and the output is cut as RFC 9858
//! says ([`hash_of`]).
//!
//! SHA-256 and SHAKE256 themselves are left out. [`sha256_of`] and [`shake256_of`] are names
//! for "what the hash crate gives after taking this input", with no definition, so these
//! statements say what is hashed, in what order, with which function and how the results
//! are combined, and nothing of what the two functions compute. This file is what has to be
//! read against the RFC: Verus checks the code against it, and nobody checks it but its
//! reader and the RFC test vectors (`tests/lms.rs`), which go through the code and the real
//! hash functions.

use super::{Hash, HashFn, Lms, Ots};
use vstd::prelude::*;

verus! {

// ── What Verus is told and does not check ───────────────────────────────────────────────

/// "The number the standard library's `u32::from_be_bytes` gives for these four bytes."
/// No definition and no property: it only gives that number a name.
pub uninterp spec fn be_u32(four: Seq<u8>) -> u32;

// The rest of what Verus is told is in `src/lms.rs`, on nine functions of one line each,
// whose bodies it does not read:
//
// - `u32_from_be`, whose body is `u32::from_be_bytes`: it returns, and answers the same for
//   the same four bytes (the number named above).
// - `u32_to_be` and `u16_to_be`, whose bodies are `to_be_bytes`: they return, and answer the
//   same for the same number (`u32_bytes` and `u16_bytes` below).
// - `sha256_start`, `sha256_take`, `sha256_finish` and the same three for SHAKE256, whose
//   bodies are the calls into the `sha2` and `sha3` crates: a new hasher has taken nothing,
//   taking a part adds it after what was taken before, and the output depends only on what
//   was taken and, for SHAKE256, on how many bytes are asked for (`sha256_of` and
//   `shake256_of` below). Nothing is assumed about what the output is.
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

// ── What is hashed (RFC 8554, algorithms 4b and 6a) ────────────────────────────────────

/// The two hashers of the hash crates: types Verus knows exist, and nothing of what is
/// inside.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSha256(sha2::Sha256);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExShake256(sha3::Shake256);

/// "The bytes this hasher has taken so far." No definition and no property.
pub uninterp spec fn sha256_taken(h: sha2::Sha256) -> Seq<u8>;

pub uninterp spec fn shake256_taken(h: sha3::Shake256) -> Seq<u8>;

/// "The 32 bytes the `sha2` crate's SHA-256 gives after taking this input", and "the `len`
/// bytes the `sha3` crate's SHAKE256 gives after taking this input". No definition and no
/// property: they only give the two outputs a name.
pub uninterp spec fn sha256_of(input: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn shake256_of(input: Seq<u8>, len: int) -> Seq<u8>;

/// The hash of a parameter set (RFC 8554, section 5.1; RFC 9858, section 2.1): the first `n`
/// bytes of SHA-256, or `n` bytes of SHAKE256. Its body is hidden from the proofs that only
/// need a name for it; `Hash::digest` is checked against it.
#[verifier::opaque]
pub open spec fn hash_of(shake: bool, n: int, input: Seq<u8>) -> Seq<u8> {
    if shake {
        shake256_of(input, n)
    } else {
        sha256_of(input).subrange(0, n)
    }
}

/// The parts put end to end, in order.
pub open spec fn joined(parts: Seq<&[u8]>) -> Seq<u8>
    decreases parts.len(),
{
    if parts.len() == 0 {
        Seq::empty()
    } else {
        joined(parts.drop_last()) + parts.last()@
    }
}

pub proof fn joined_4(parts: Seq<&[u8]>)
    requires
        parts.len() == 4,
    ensures
        joined(parts) == parts[0]@ + parts[1]@ + parts[2]@ + parts[3]@,
{
    let p3 = parts.drop_last();
    let p2 = p3.drop_last();
    let p1 = p2.drop_last();
    let p0 = p1.drop_last();
    assert(joined(p0) =~= Seq::<u8>::empty());
    assert(joined(p1) =~= parts[0]@);
    assert(joined(p2) =~= parts[0]@ + parts[1]@);
    assert(joined(p3) =~= parts[0]@ + parts[1]@ + parts[2]@);
}

pub proof fn joined_5(parts: Seq<&[u8]>)
    requires
        parts.len() == 5,
    ensures
        joined(parts) == parts[0]@ + parts[1]@ + parts[2]@ + parts[3]@ + parts[4]@,
{
    let p4 = parts.drop_last();
    joined_4(p4);
    assert(joined(parts) =~= joined(p4) + parts[4]@);
}

/// "The four bytes the standard library's `u32::to_be_bytes` gives for this number", and
/// the two bytes of `u16::to_be_bytes`. No definition and no property.
pub uninterp spec fn u32_bytes(v: u32) -> Seq<u8>;

pub uninterp spec fn u16_bytes(v: u16) -> Seq<u8>;

/// The domain separation values of RFC 8554, section 7.1.
pub open spec fn d_pblc() -> Seq<u8> {
    seq![0x80u8, 0x80u8]
}

pub open spec fn d_mesg() -> Seq<u8> {
    seq![0x81u8, 0x81u8]
}

pub open spec fn d_leaf() -> Seq<u8> {
    seq![0x82u8, 0x82u8]
}

pub open spec fn d_intr() -> Seq<u8> {
    seq![0x83u8, 0x83u8]
}

/// The largest digit of width `w`: 2^w - 1.
pub open spec fn max_digit_of(w: int) -> int {
    (1usize << (w as usize)) - 1
}

/// The `i`-th `w`-bit digit of `s` (RFC 8554, section 3.1.3):
/// `(2^w - 1) AND ( byte(S, floor(i * w / 8)) >> (8 - (w * (i % (8 / w)) + w)) )`.
#[verifier::opaque]
pub open spec fn coef_of(s: Seq<u8>, i: int, w: int) -> int {
    let shift = 8int - (w * (i % (8int / w)) + w);
    (((s[(i * w) / 8] as usize) >> (shift as usize)) & (max_digit_of(w) as usize)) as int
}

/// The sum of the checksum over the first `count` digits (RFC 8554, section 4.4).
pub open spec fn digit_sum(s: Seq<u8>, w: int, count: int) -> int
    decreases count,
{
    if count <= 0 {
        0
    } else {
        digit_sum(s, w, count - 1) + max_digit_of(w) - coef_of(s, count - 1, w)
    }
}

/// The checksum of `s` (RFC 8554, section 4.4): the sum over all its digits, shifted left.
pub open spec fn checksum_of(s: Seq<u8>, w: int, ls: int) -> u16 {
    ((digit_sum(s, w, (s.len() as int * 8) / w) as usize) << (ls as usize)) as u16
}

/// Chain `i` taken from step `from` up to step `to` (the inner loop of algorithm 4b):
/// each step hashes `I || u32str(q) || u16str(i) || u8str(j) || tmp`.
pub open spec fn chain_of(
    shake: bool,
    n: int,
    id: Seq<u8>,
    q: u32,
    i: int,
    from: int,
    to: int,
    start: Seq<u8>,
) -> Seq<u8>
    decreases to - from,
{
    if to <= from {
        start
    } else {
        hash_of(
            shake,
            n,
            id + u32_bytes(q) + u16_bytes(i as u16) + seq![(to - 1) as u8] + chain_of(
                shake,
                n,
                id,
                q,
                i,
                from,
                to - 1,
                start,
            ),
        )
    }
}

/// The ends of the first `count` chains, one after the other (`z[0] || ... || z[count-1]`
/// of algorithm 4b). `qc` is the message hash followed by its checksum; chain `i` starts
/// from `y[i]` at the step its digit gives.
pub open spec fn chain_ends_of(
    shake: bool,
    n: int,
    id: Seq<u8>,
    q: u32,
    w: int,
    qc: Seq<u8>,
    y: Seq<u8>,
    count: int,
) -> Seq<u8>
    decreases count,
{
    if count <= 0 {
        Seq::empty()
    } else {
        chain_ends_of(shake, n, id, q, w, qc, y, count - 1) + chain_of(
            shake,
            n,
            id,
            q,
            count - 1,
            coef_of(qc, count - 1, w),
            max_digit_of(w),
            y.subrange((count - 1) * n, count * n),
        )
    }
}

/// The LM-OTS public key candidate `Kc` (RFC 8554, algorithm 4b).
pub open spec fn ots_candidate(
    shake: bool,
    n: int,
    w: int,
    p: int,
    ls: int,
    id: Seq<u8>,
    q: u32,
    c: Seq<u8>,
    y: Seq<u8>,
    message: Seq<u8>,
) -> Seq<u8> {
    let message_hash = hash_of(shake, n, id + u32_bytes(q) + d_mesg() + c + message);
    let qc = message_hash + u16_bytes(checksum_of(message_hash, w, ls));
    hash_of(shake, n, id + u32_bytes(q) + d_pblc() + chain_ends_of(shake, n, id, q, w, qc, y, p))
}

/// The number of the tree node reached `level` steps above the node `leaf_node`.
pub open spec fn node_at(leaf_node: int, level: int) -> int
    decreases level,
{
    if level <= 0 {
        leaf_node
    } else {
        node_at(leaf_node, level - 1) / 2
    }
}

/// The value of the tree node reached `level` steps above the leaf (RFC 8554, algorithm
/// 6a): the leaf is `H(I || u32str(node) || D_LEAF || Kc)`, and each step hashes the node
/// with its sibling from the path, the odd one on the right.
pub open spec fn tree_at(
    shake: bool,
    n: int,
    id: Seq<u8>,
    leaf_node: int,
    kc: Seq<u8>,
    path: Seq<u8>,
    level: int,
) -> Seq<u8>
    decreases level,
{
    if level <= 0 {
        hash_of(shake, n, id + u32_bytes(leaf_node as u32) + d_leaf() + kc)
    } else {
        let below = tree_at(shake, n, id, leaf_node, kc, path, level - 1);
        let node = node_at(leaf_node, level - 1);
        let sibling = path.subrange((level - 1) * n, level * n);
        if node % 2 == 1 {
            hash_of(shake, n, id + u32_bytes((node / 2) as u32) + d_intr() + sibling + below)
        } else {
            hash_of(shake, n, id + u32_bytes((node / 2) as u32) + d_intr() + below + sibling)
        }
    }
}

/// The root candidate `Tc` that algorithm 6a computes from a key, a message and a
/// signature of the right shape.
pub open spec fn lms_root_of(key: Seq<u8>, message: Seq<u8>, sig: Seq<u8>) -> Seq<u8> {
    let shake = lms_shake(u32_in(key, 0));
    let n = lms_n(u32_in(key, 0));
    let h = lms_h(u32_in(key, 0));
    let w = ots_w(u32_in(key, 4));
    let p = ots_p(u32_in(key, 4));
    let ls = ots_ls(u32_in(key, 4));
    let id = key.subrange(8, 24);
    let q = u32_in(sig, 0);
    let c = sig.subrange(8, 8 + n);
    let y = sig.subrange(8 + n, 8 + n * (p + 1));
    let path = sig.subrange(12 + n * (p + 1), sig.len() as int);
    let kc = ots_candidate(shake, n, w, p, ls, id, q, c, y, message);
    tree_at(shake, n, id, leaves(h) + q, kc, path, h)
}

/// What RFC 8554 calls a valid LMS signature, with the hash functions as named above: the
/// key and the signature have the right shape, and the root candidate is the root the key
/// holds.
pub open spec fn lms_valid(key: Seq<u8>, message: Seq<u8>, sig: Seq<u8>) -> bool {
    &&& lms_shape(key, sig)
    &&& lms_root_of(key, message, sig) == key.subrange(24, key.len() as int)
}

/// The HSS levels (RFC 8554, algorithm 6.3): each key signs the next key, and the last key
/// signs the message. Cut as in [`hss_levels_shape`].
pub open spec fn hss_levels_valid(
    key: Seq<u8>,
    message: Seq<u8>,
    rest: Seq<u8>,
    below: nat,
) -> bool
    decreases below,
{
    if below == 0 {
        lms_valid(key, message, rest)
    } else {
        let sig_len = lms_sig_len(u32_in(key, 0), u32_in(key, 4));
        let key_len = 24 + lms_n(u32_in(rest, sig_len));
        &&& lms_key_shape(key)
        &&& sig_len + 4 <= rest.len()
        &&& sig_len + key_len <= rest.len()
        &&& lms_valid(
            key,
            rest.subrange(sig_len, sig_len + key_len),
            rest.subrange(0, sig_len),
        )
        &&& hss_levels_valid(
            rest.subrange(sig_len, sig_len + key_len),
            message,
            rest.skip(sig_len + key_len),
            (below - 1) as nat,
        )
    }
}

/// What RFC 8554 calls a valid HSS signature, with the hash functions as named above.
pub open spec fn hss_valid(key: Seq<u8>, message: Seq<u8>, sig: Seq<u8>) -> bool {
    &&& key.len() >= 4
    &&& sig.len() >= 4
    &&& 1 <= u32_in(key, 0) <= 8
    &&& u32_in(sig, 0) == u32_in(key, 0) - 1
    &&& hss_levels_valid(key.skip(4), message, sig.skip(4), (u32_in(key, 0) - 1) as nat)
}

/// A valid HSS signature has the right shape, at every level.
pub proof fn valid_levels_have_the_shape(key: Seq<u8>, message: Seq<u8>, rest: Seq<u8>, below: nat)
    requires
        hss_levels_valid(key, message, rest, below),
    ensures
        hss_levels_shape(key, rest, below),
    decreases below,
{
    if below > 0 {
        let sig_len = lms_sig_len(u32_in(key, 0), u32_in(key, 4));
        let key_len = 24 + lms_n(u32_in(rest, sig_len));
        valid_levels_have_the_shape(
            rest.subrange(sig_len, sig_len + key_len),
            message,
            rest.skip(sig_len + key_len),
            (below - 1) as nat,
        );
    }
}

/// What starts with an LMS signature: enough bytes for its two types, both known.
pub open spec fn first_sig_ok(sig: Seq<u8>) -> bool {
    &&& sig.len() >= 8
    &&& ots_known(u32_in(sig, 4))
    &&& {
        let lms_at = 8 + ots_n(u32_in(sig, 4)) * (ots_p(u32_in(sig, 4)) + 1);
        &&& sig.len() >= lms_at + 4
        &&& lms_known(u32_in(sig, lms_at))
    }
}

/// The length of the LMS signature that starts `sig`, read from the two types it carries.
pub open spec fn first_sig_len(sig: Seq<u8>) -> int {
    let lms_at = 8 + ots_n(u32_in(sig, 4)) * (ots_p(u32_in(sig, 4)) + 1);
    lms_at + 4 + lms_n(u32_in(sig, lms_at)) * lms_h(u32_in(sig, lms_at))
}

/// If the levels under `key` are valid and there is at least one, then `rest` starts with an
/// LMS signature whose own two types give the length the key's types give, and the type of
/// the next key is known. This is why the code may cut `rest` by the types it reads there.
pub proof fn a_valid_level_is_cut_by_its_types(
    key: Seq<u8>,
    message: Seq<u8>,
    rest: Seq<u8>,
    below: nat,
)
    requires
        below > 0,
        hss_levels_valid(key, message, rest, below),
    ensures
        first_sig_ok(rest),
        first_sig_len(rest) == lms_sig_len(u32_in(key, 0), u32_in(key, 4)),
        lms_known(u32_in(rest, lms_sig_len(u32_in(key, 0), u32_in(key, 4)))),
{
    let n = lms_n(u32_in(key, 0));
    let h = lms_h(u32_in(key, 0));
    let p = ots_p(u32_in(key, 4));
    let sig_len = lms_sig_len(u32_in(key, 0), u32_in(key, 4));
    let key_len = 24 + lms_n(u32_in(rest, sig_len));
    let sig = rest.subrange(0, sig_len);
    let next = rest.subrange(sig_len, sig_len + key_len);
    let lms_at = 8 + n * (p + 1);
    assert(0 <= n * (p + 1) && 0 <= n * h) by (nonlinear_arith)
        requires
            0 <= n,
            0 <= p,
            0 <= h,
    ;
    assert(sig.subrange(4, 8) =~= rest.subrange(4, 8));
    assert(sig.subrange(lms_at, lms_at + 4) =~= rest.subrange(lms_at, lms_at + 4));
    assert(next.subrange(0, 4) =~= rest.subrange(sig_len, sig_len + 4));
    // The next key has the shape of a key, whichever branch of the definition applies to it.
    reveal_with_fuel(hss_levels_valid, 2);
    assert(lms_key_shape(next));
}

// ── What the parameter sets in the code hold ────────────────────────────────────────────

/// Whether a hash in the code is SHAKE256.
pub(super) open spec fn is_shake(hash: Hash) -> bool {
    hash.function == HashFn::Shake256
}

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
