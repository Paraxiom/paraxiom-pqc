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
3. **`lms::verify_lms` answers `true` exactly when the signature is valid in the sense of
   RFC 8554, with SHA-256 and SHAKE256 themselves left out** (`lms_valid` in
   `src/lms_spec.rs`):
   - the key and the signature have the shape the RFC gives (`lms_shape`): both type codes
     known, both naming the same hash function and output length, the key and the signature
     exactly as long as those types say, the same two types in the signature as in the key,
     the leaf number below the number of leaves;
   - and the root computed as algorithms 4b and 6a say (`lms_root_of`) is the root the key
     holds. That covers what is hashed and in what order at each step: the message hash, the
     digits and the checksum, each chain with its number and step numbers, the candidate over
     all chain ends, the leaf, and each step up the tree with the sibling on the correct side.
4. **`lms::verify` answers `true` exactly when the HSS signature is valid in the same sense**
   (`hss_valid`, section 6.3 of the RFC): 1 to 8 levels, the signature starting with the
   level count less one, each key signing the next key, the last key signing the message, and
   nothing after the last signature.

5. **The hash routine, `Hash::digest`, takes every part once and in order, with the hash
   function the parameter set names, and cuts the output as RFC 9858 says** (`hash_of`): the
   first `n` bytes of SHA-256, or `n` bytes of SHAKE256.

"Exactly when" goes both ways: nothing invalid is accepted, and nothing valid is refused.

The tables of RFC 8554 and RFC 9858 are written out a second time in the specification, code by
code, and the code's own tables are checked against them.

## What is not checked

- **What SHA-256 and SHAKE256 compute.** In the specification they are two names,
  `sha256_of` and `shake256_of`, for "what the hash crate gives after taking this input", with
  no definition. So Verus shows that the code hashes what the RFC says to hash, with the
  function the RFC says; it does not show that the `sha2` and `sha3` crates compute those
  functions. The six calls into those crates are functions of one line that Verus does not
  read.
- **The byte order of numbers.** The three conversions are the standard library's
  (`from_be_bytes`, `to_be_bytes`), in functions of one line that Verus does not read. "Type
  code", "leaf number as four bytes" and so on mean what those functions give.
- **The specification itself.** `src/lms_spec.rs` is a reading of the RFC. Verus checks the
  code against it; nobody checks it but its reader. Where it departs from the letter of the
  RFC: the walk up the tree is `h` steps (the RFC writes "while the node number is above 1",
  which is the same count for a leaf number in range); the two types of a key must name the
  same hash (SP 800-208); bytes after the last signature are refused.
- Whether LMS is secure, anything outside `src/lms.rs`, and timing (public data only).

Four planted changes inside the unread bodies (SHA-256 takes half of each part; a new SHAKE256
hasher has already taken a byte; numbers written least significant byte first; type codes read
least significant byte first) are accepted by Verus. `tests/lms.rs` fails on each: the RFC
test vectors and the signatures of a second implementation go through the real hash functions.

## What Verus is told without checking

- The six calls into the hash crates (`sha256_start`, `sha256_take`, `sha256_finish` and the
  same three for SHAKE256) return; a new hasher has taken nothing; taking a part adds it after
  what was taken before; the output depends only on what was taken and, for SHAKE256, on how
  many bytes are asked for. Nothing is assumed about what the output is.
- `u32_from_be`, `u32_to_be` and `u16_to_be` return, and give the same output for the same
  input.
- What `vstd` states of the standard library: indexing a slice or an array by a range,
  `split_at_checked`, `copy_from_slice`, `len`, the comparison of two slices,
  `RangeInclusive::contains` on numbers, `Option::unwrap_or`, `u64::from(u32)` and
  `usize::from(u8)`.
- Verus itself, Z3, and Verus's model of Rust's integers and shifts.

## Running it

Verus release `0.2026.11.02.8bf68ee` (its Z3 is 4.16.0), which asks for the rustup toolchain
`1.99.1`; `vstd` is pinned to the version that release names. With the release's directory on
the `PATH`, from this directory:

    cargo clean -p paraxiom-pqc-verus    # a result line is fresh only after this
    cargo verus verify

Result on 2026-12-06: `verification results:: 93 verified, 0 errors`, in under ten seconds, and
the same under six other solver seeds (`-- --smt-option smt.random_seed=N --smt-option
sat.random_seed=N`). The count is Verus's own: functions, loops, and each bit-vector or
nonlinear step.

## Can it fail? Planted changes

`python3 planted_changes.py` applies one change at a time to a temporary copy of `src/lms.rs`
and runs Verus on it (about ten minutes). Result on 2026-12-06, 89 changes:

- **64 changes to the code, all refused.**
  - 32 on lengths, types and bounds, among them: the key length check removed; the two types
    allowed to name different hashes; bytes accepted after the path; the leaf number check
    removed or off by one; either type of the signature not compared with the key's; a buffer
    one byte too small; one chain, one tree level or one digit too many; a wrong entry in
    either table; nine or zero HSS levels; a level skipped; `true` returned when parsing
    fails; a checksum shifted one bit too far; a chain step past 255.
  - 21 on what is hashed, among them: parts swapped or in the wrong order; a wrong domain
    value; a chain under the next chain's number, with its steps numbered one too high, or run
    one step short; the checksum summed or shifted wrongly; digits read from the low bits;
    the candidate hashed without its last chain; the leaf or a parent under the wrong node
    number; the node number not halved; the sibling on the wrong side; the root compared on
    all but its last byte; an HSS level signing the message and not the next key; the last
    HSS signature not checked, or checked under the first key.
  - 5 in the hash routine: a part taken twice (either function); the SHA-256 output cut from
    its end; the hasher started again before its output; the two functions swapped.
  - 6 that refuse a valid signature: one leaf number, 24-byte roots, eight HSS levels, long
    signatures at an HSS level, one known LMS type, a signature of the exact length.
- **21 false statements (`assert(false)`), all refused**: in each of the thirteen functions
  Verus reads (two in `hss_verify`) and inside each of the seven loops. What Verus was told
  does not contradict itself at those points.
- **4 changes inside the bodies Verus does not read, all accepted**, as said above.

The script exits with an error if any of this changes.

## How the code was changed for it

Verus reads ordinary Rust; its contracts, loop invariants and proof steps are attributes and
blocks behind `verus_only`, a flag only Verus sets, so a normal build compiles the same bodies
without them. Seven places in `src/lms.rs` were rewritten so that Verus could read them, with
the same behaviour (the library's tests, the `lms_verify` fuzz target and the Kani harnesses
were rerun on the result), and one line was split in two:

- `Hash::digest` calls the hash crates through six functions of one call each, and copies the
  first `n` bytes of SHA-256 into a zeroed buffer (it copied all 32 and zeroed the rest).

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

- SHA-256 and SHAKE256 themselves: that is the `sha2` and `sha3` crates, not this code.
- The two functions of 0.3.1 (`sign::verification_key`, `kem::encapsulation_key`): their work
  is inside the algorithm crates, which Verus would have to read.
