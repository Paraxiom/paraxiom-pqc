# Verus on the LMS and HSS verification code

[Verus](https://github.com/verus-lang/verus) is a program verifier for Rust: it reads the code
that runs and proves statements about it for every input, with an SMT solver (Z3). This crate
has no code of its own. It compiles `../src/lms.rs`, the same file the library compiles (by
path), with the specification in `../src/lms_spec.rs`. It is outside the library's workspace,
like `kani/` and `fuzz/`: Verus's library (`vstd`) is a dependency of this crate only.

## What is checked

For every public key, message and signature, of any length and with any contents, and for a
`usize` of 32 or 64 bits:

1. **`lms::verify_lms` and `lms::verify` do not panic.** Every index and slice range is in
   bounds, no addition, subtraction or multiplication overflows, no division is by zero, and
   every shift is by less than the width. The loops are `for` loops over ranges.
2. **The three narrowing casts keep their value** (the checksum to 16 bits, the chain number
   to 16 bits, the chain step to 8 bits). Verus does not refuse a cast that loses bits by
   itself, so each has an assertion on the value just before it.
3. **`lms::verify_lms` answers `true` only for a key and signature of the shape RFC 8554
   gives** (`lms_shape` in `src/lms_spec.rs`): both type codes known, both naming the same hash
   function and output length, the key exactly as long as its types say, the signature exactly
   as long as the key's types say, the same two types in the signature as in the key, the leaf
   number below the number of leaves.
4. **`lms::verify` answers `true` only for an HSS key and signature of that shape**
   (`hss_shape`): 1 to 8 levels, the signature starting with the level count less one, then
   for each level but the last an LMS signature of the right shape for the key above and the
   next key, as long as its own type says, then an LMS signature of the right shape for the
   last key, and nothing after it.

The tables of RFC 8554 and RFC 9858 are written out a second time in the specification, code by
code, and the code's own tables are checked against them.

## What is not checked

- **What the hash functions compute, and so whether an accepted signature is valid.** A
  function that answered `true` for every input of the right shape would pass. Three planted
  changes to what is hashed (the parity of a tree node, a domain value, the length of a chain)
  are accepted by Verus; `tests/lms.rs` fails on each (the RFC test vectors and the signatures
  of a second implementation). That is by design of this first step, not a limit of the tool.
- **The other direction:** nothing says that a valid signature is accepted.
- **The body of `Hash::digest`** (about 20 lines over `sha2` and `sha3`). Verus is told that it
  returns when the output length is at most 32, and checks that every call keeps to that.
- Anything outside `src/lms.rs`. Timing: the code handles public data only.

## What Verus is told without checking

- `Hash::digest` returns when `n <= 32`. Nothing is assumed about the bytes it returns.
- `u32_from_be` (its body is `u32::from_be_bytes`) returns, and gives the same number for the
  same four bytes. The specification names that number and says nothing else about it, so
  "type code" below means the number that function reads. `u32_to_be` and `u16_to_be` return.
- What `vstd` states of the standard library: indexing a slice or an array by a range,
  `split_at_checked`, `copy_from_slice`, `len`, the comparison of two slices (that it returns),
  `RangeInclusive::contains` on numbers, `Option::unwrap_or`, `u64::from(u32)` and
  `usize::from(u8)`.
- Verus itself, Z3, and Verus's model of Rust's integers and shifts.

## Running it

Verus release `0.2026.11.02.8bf68ee` (its Z3 is 4.16.0), which asks for the rustup toolchain
`1.99.1`; `vstd` is pinned to the version that release names. With the release's directory on
the `PATH`, from this directory:

    cargo clean -p paraxiom-pqc-verus    # a result line is fresh only after this
    cargo verus verify

Result on 2026-12-06: `verification results:: 63 verified, 0 errors`, in about six seconds.
The count is Verus's own: functions, loops, and each bit-vector or nonlinear step.

## Can it fail? Planted changes

`python3 planted_changes.py` applies one change at a time to a temporary copy of `src/lms.rs`
and runs Verus on it. Result on 2026-12-06:

- **32 changes to the code, all refused.** Among them: the key length check removed; the two
  types allowed to name different hashes; bytes accepted after the path; the leaf number check
  removed or off by one; either type of the signature not compared with the key's; a buffer one
  byte too small; one chain, one tree level or one digit too many; a wrong entry in either
  table; nine or zero HSS levels; the level count compared wrongly; a level skipped; the
  signature over the next key not checked; `true` returned when parsing fails; a checksum
  shifted one bit too far; a chain step past 255.
- **18 false statements (`assert(false)`), all refused**: in each of the twelve functions
  Verus reads (two in `hss_verify`) and inside each of the five loops. What Verus was told does not contradict
  itself at those points.
- **3 changes to what is hashed, all accepted**, as said above.

The script exits with an error if any of this changes.

## How the code was changed for it

Verus reads ordinary Rust; its contracts and proof steps are attributes and blocks behind
`verus_only`, a flag only Verus sets, so a normal build compiles the same bodies without them.
Six places in `src/lms.rs` were rewritten so that Verus could read them, with the same
behaviour (the library's tests, the `lms_verify` fuzz target and the Kani harnesses were rerun
on the result), and one line was split in two:

- `u32_at` cuts its four bytes with `split_at_checked` (was `get` with a range, about which
  `vstd` states nothing).
- The three byte conversions are small functions around `from_be_bytes` and `to_be_bytes`
  (Verus cannot be given a statement about those directly).
- `verify_lms` matches on the result (was `is_some_and` with a closure).
- The checksum is summed in a `for` loop (was an iterator with `map` and `sum`).
- The path is walked by index (was `chunks_exact`).
- `hss_verify` cuts each level with `split_at_checked`, and indexes the key and the signature
  after the level count (was `get`): Verus checks that those two indexings are in bounds.
- The shifted checksum has a name before it is cut to 16 bits, so that the assertion is about
  the value that is cut.

## Next steps, not done

- State what is hashed, with the hash function left unspecified: that `verify_lms` computes
  algorithm 6a of RFC 8554 (and 4b inside it). That would close the first gap above up to
  the hash functions themselves.
- The same for the two functions of 0.3.1 (`sign::verification_key`,
  `kem::encapsulation_key`): their work is inside the algorithm crates, which Verus would have
  to read.
