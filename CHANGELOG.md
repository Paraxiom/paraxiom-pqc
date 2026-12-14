# Changelog

## 0.3.5 (2026-12-13)

One change in ML-DSA signing, in the ML-DSA crate this library carries (`paraxiom-ml-dsa`
0.1.0-rc.9, from 0.1.0-rc.8). Keys and signatures are the same bytes as in 0.3.4.

### Changed

- **ML-DSA: the accept or reject test of RejBoundedPoly no longer branches.** When a signing
  key is expanded (at every signature, since this library keeps the key as its seed), each
  candidate half-byte for s1 and s2 is kept or rejected by the test FIPS 204 specifies. In
  0.3.4 that test was a branch, and the processor's branch predictor learned the accept and
  reject pattern of a key used again: on an Apple M1 Max, signing with a key used again was
  faster than with a new key by about 5 µs of 490 on ML-DSA-65 (|t| above 11 at 500,000
  measurements, controls quiet). Now every candidate is written and the place moves on by 1 or
  0; with the same harness the difference is no longer seen (|t| 0.6 to 2.3). By our reasoning
  the pattern only says whether a half-byte was 9 (or 15) or more, and a rejected half-byte is
  never used; the place written and the number of bytes drawn still follow it. Not a claim of
  constant time. The keys and deterministic signatures of 0.3.4 and 0.3.5 were compared for
  2,000 key seeds of each of ML-DSA-44, 65 and 87: the same bytes. ML-DSA-65 signing is about
  3 % faster on that machine. Details in `docs/SIDE-CHANNEL-AUDIT.md`.

## 0.3.4 (2026-12-13)

One correction in ML-DSA signing, in the ML-DSA crate this library carries
(`paraxiom-ml-dsa` 0.1.0-rc.8, from 0.1.0-rc.7). Keys and signatures are the same bytes as
in 0.3.3.

### Fixed

- **ML-DSA: the secret coefficients were computed with branches on their own value (low
  severity, no attack was built).** When a signing key is expanded, each coefficient of the
  secret vectors s1 and s2 was made with a branch on which third of 0..15 the kept half-byte
  is in and a branch on whether the coefficient is negative. This library keeps a signing key
  as its seed and expands it at every signature, so those branches ran at every signature.
  Someone who can observe the direction of individual branches of the signing process on the
  same machine (a branch predictor or single-stepping attack) could learn the signs of the
  secret coefficients, which is known to help attacks on this family of schemes. Over a
  network only the total time is visible. Now only the rejection test branches; the
  coefficient is computed without a branch. ML-DSA-44, 65 and 87 are concerned. The NIST
  ACVP vectors pass unchanged, and the verification keys and deterministic signatures of 0.3.3 and 0.3.4
  were compared for 2,000 key seeds of each of the three parameter sets: the same bytes.

## 0.3.3 (2026-12-12)

Three corrections that came out of a review of the published crate: two in the optional
`qrng` feature and one in the optional `combiner` feature. None of the three is in ML-KEM,
ML-DSA, SLH-DSA, Falcon or LMS, and a build with neither feature is not concerned by them.
A fourth change is in ML-DSA signing: where hedged signing stopped the program when the
operating system gave no random bytes, it now returns an error (see Fixed).

### Changed

- `qrng::QrngRng::new` hashes bytes of the operating system together with the bytes of the
  source, at the start and at every reseed. Until 0.3.2 the generator was a function of the
  source alone, so a source that was stuck, wrongly implemented or controlled by someone else
  decided the keys: the same bytes from the source gave the same keys on every start.
  `QrngRng::new` now also fails if the operating system gives no random bytes.
- A block of 64 identical bytes from the source is refused, at the start and at a reseed, and a
  block equal to the one delivered just before is not taken as fresh at a reseed. These two
  checks catch a dead device; they are not the health tests of SP 800-90B.
- The generator's key is replaced after every call. Until 0.3.2 it stayed the same for about
  1 MiB of output, so whoever read it from memory once could compute again what the generator
  had produced since its last reseed, seeds of earlier keys included. The hash state of a call
  is on the stack during the call and is not cleared (see `SECURITY.md` on stack copies).
- **For code that counted on reproducible output:** from the same source bytes,
  `QrngRng::new` no longer gives the same keys (use `QrngRng::source_only`), and a
  source-only generator gives the same first call as 0.3.2 and different bytes from the second
  call on.

### Added

- `qrng::QrngRng::source_only`: the generator as a function of the source alone, with the two
  checks above. For a system whose policy forbids the operating system's generator, and for
  tests. With it a source that repeats itself gives the same keys again.
- `qrng::QrngRng::failed_reseeds` and `qrng::QrngRng::reseed_now`. Until 0.3.2 a source that
  stopped answering after the start was noticed by nobody: the generator went on, which is
  sound, and could not say so. The first counts the reseeds that got nothing usable from the
  source; the second asks the source at once and answers with its error.
- `combiner::qkd_pqc_v2_checked`: PQTG's QKD + PQC mixing, the same bytes as `qkd_pqc_v2`, that
  refuses a QKD key shorter than 16 bytes (`CombinerError::BadLength`), as `Policy::combine`
  always did.

### Fixed

- Hedged ML-DSA signing (`sign`, `sign_randomized`, `sign_with_context`) returns an error when
  the operating system gives no random bytes. Until 0.3.2 it panicked there, where key
  generation and hedged SLH-DSA signing already returned an error. Not shown by a test: nothing
  here makes the operating system's source fail.
- Documentation: `verify` says that only `Ok(true)` means valid (a signature that does not
  verify is `Ok(false)` or an error, depending on the algorithm), and `Policy::combine` says
  that the context is what binds the key to one handshake.

### Deprecated

- `combiner::qkd_pqc_v2`. It takes a QKD key of any length, an empty one included, and the key
  it returns then rests on the ML-KEM secret alone, with nothing to say so. Its bytes are
  unchanged. Use `qkd_pqc_v2_checked`.

### Tested, and not

- New tests: `tests/qrng_seeding.rs` (a source that delivers nothing, one that repeats
  itself, one that dies after the start, a block delivered twice), two tests inside
  `src/qrng.rs` on the key after a call, `tests/combiner.rs` (lengths 0, 1 and 15 refused, 16
  accepted, PQTG's two vectors unchanged). They use the new functions, so they do not build
  against 0.3.2; each was checked by putting the old behaviour back, one at a time, which
  makes it fail. The fuzz target `combiner` checks the new function against the old one; it
  was built, not run.
- Not done: no measurement of any source, no SP 800-90B assessment of the conditioner, and
  nothing in `lean/`, `kani/` or `verus/` covers `qrng`.

## 0.3.2 (2026-12-07)

### Added

- Feature `lms-verify`, module `paraxiom_pqc::lms`: verification of LMS and HSS signatures
  (RFC 8554, RFC 9858, NIST SP 800-208). Off by default.
  - `lms::verify(public_key, message, signature)` checks an HSS signature of one to eight
    levels, the form LMS takes in certificates (RFC 9802) and in CMS (RFC 9708).
  - `lms::verify_lms` checks a bare LMS signature.
  - Every parameter set of the two RFCs: SHA-256 or SHAKE256, 32-byte or 24-byte output, tree
    heights 5 to 25, Winternitz widths 1, 2, 4 and 8. The LM-OTS type of a key must use the
    same hash and output length as its LMS type, as SP 800-208 requires.
  - Both return `false` for anything that is not a valid signature, malformed input included.
- Verification only, by design. LMS is stateful: signing twice with the same one-time key lets
  anyone forge, and SP 800-208 requires the private key to be made and used inside a hardware
  module. This crate has no LMS key generation and no LMS signing.
- The verification code is this crate's own, about 230 lines over `sha2` and `sha3`. The
  `lms-signature` crate (0.1.0-rc.2) was not used for it: it has no HSS, only SHA-256 with
  32-byte output, and does not build for tree heights of 15 and more. It is a test dependency,
  as an independent signer.
- New optional dependency `sha2` 0.11, already in the dependency graph through the signature
  crates. No crate is added to the graph of the library.

### Tests

- `tests/lms.rs`: the six test cases of RFC 8554 (Appendix F) and RFC 9858 (Appendix A)
  verify. They cover two-level HSS, the four hash variants, heights 5, 10 and 20, widths 4
  and 8. A changed bit in the signature (every byte in release builds), the public key or
  the message is refused, as is a missing or added byte.
- Signatures made by `lms-signature` verify for widths 1, 2, 4 and 8 (heights 5 and 10),
  and so does a two-level HSS signature put together from them.
- Property tests: arbitrary bytes, and well-formed keys and signatures with arbitrary
  content, are refused without a panic.

### Fuzz targets and Kani harnesses

Outside the library's workspace, as before: nothing here changes the library or its
dependency graph.

- Three cargo-fuzz targets (`fuzz/`): `lms_verify` (acceptance only for a key and signature
  of the shape RFC 8554 gives them, checked from the RFC tables written independently;
  one-level HSS equals bare LMS), `rebuild_verification_key` and `rebuild_encapsulation_key`
  for the two functions of 0.3.1 (lengths, labels, the rho that the seed gives computed
  independently, the stored SLH-DSA public key, a signature round trip for ML-DSA and
  SLH-DSA). Ten minutes each on 2026-12-06: 350,994, 55,844 and 996,743 runs, no failure. Six
  one-line changes to a copy of the library each made the matching target abort
  (`fuzz/README.md`).
- Eleven Kani harnesses (`kani/`): `lms::verify_lms` and `lms::verify` refuse, without a
  panic, keys and signatures of the wrong length, unknown types, types of different hashes
  and level counts outside 1 to 8, with symbolic contents, for the type codes and lengths
  each harness lists (8 harnesses); `sign::verification_key` refuses ML-DSA, SLH-DSA and
  Falcon signing keys of the wrong lengths listed (3 harnesses). `kani/README.md` gives the
  bounds.
- Not proved: anything about a key and signature of the right shape (the hash computation),
  and the ML-KEM seed length in `kem::encapsulation_key`, whose harness timed out and was
  removed.

### Verus on the LMS and HSS code

Verus, a program verifier for Rust, checks `src/lms.rs` for every key, message and signature
of any length (`verus/`, outside the workspace like `kani/` and `fuzz/`; `verus/README.md`
says what is checked, what is not, and what Verus is told without checking).

- Checked: `lms::verify_lms` and `lms::verify` do not panic (no index or slice out of range,
  no overflow, no shift out of range), and their three narrowing casts keep their value.
- Checked: `lms::verify_lms` answers `true` exactly when the signature is valid in the sense
  of RFC 8554 with SHA-256 and SHAKE256 left out: the key and the signature have the shape the
  RFC gives, and the root computed as algorithms 4b and 6a say is the root the key holds.
  `lms::verify` answers `true` exactly when the HSS signature is valid in the same sense, at
  each of the 1 to 8 levels. Both ways: nothing invalid is accepted, nothing valid is refused.
  The specification is `src/lms_spec.rs`, with the tables of the two RFCs written out a
  second time.
- Checked: the hash routine takes every part once and in order, with the hash function the
  parameter set names, and cuts the output as RFC 9858 says (the first `n` bytes of SHA-256,
  or `n` bytes of SHAKE256).
- Not checked: what SHA-256 and SHAKE256 compute. In the specification they are two names
  with no definition, for what the `sha2` and `sha3` crates give. Verus does not read nine
  functions of one line each (the six calls into those crates and the three byte
  conversions); it is told that a new hasher has taken nothing, that taking a part adds it
  after the others, and that each output depends only on the input. The specification itself
  is a reading of the RFC that Verus cannot check. The RFC test vectors and the second
  implementation in `tests/lms.rs` go through the real hash functions.
- Verus's line on 2026-12-06: 93 verified, 0 errors, the same under six other solver seeds.
  `verus/planted_changes.py` plants 64 faults in a copy of the code (32 on lengths, types and
  bounds, 21 on what is hashed, 5 in the hash routine, 6 that refuse a valid signature) and
  21 false statements: Verus refuses each. It accepts 4 faults inside the bodies it does not
  read, as expected, and `tests/lms.rs` fails on each of those.
- `src/lms.rs` carries the contracts and proof steps behind `verus_only`, a flag only Verus
  sets; a normal build compiles the same bodies without them (`Cargo.toml` declares the flag
  so that the compiler does not warn). Seven places were rewritten so that Verus could read
  them, with the same behaviour: the hash routine (it now calls the hash crates through six
  functions of one call each), the reading of a 4-byte number, the three byte conversions,
  the result match in `verify_lms`, the checksum sum, the walk up the path, and the cutting of
  an HSS signature into levels; the shifted checksum has a name before it is cut to 16 bits.
  The tests, the `lms_verify` fuzz target and the Kani harnesses were rerun on the result.
- No dependency is added to the library: `vstd` is a dependency of `verus/` only.

### Not in this change

- XMSS (RFC 8391). The pure-Rust `xmss` crate is a first pre-release on the previous
  generation of the hash crates.
- No known-answer test for SHAKE256 at widths 1 and 2, for SHA-256/192 at widths 1 and 2, or
  for height 25: the RFCs print none and `lms-signature` cannot make them.
- No Lean statement, and no proof about the hash functions themselves (see the Verus section
  above for what is proved). No timing measurement (verification handles public data only).
  Not externally audited, like the rest of the crate.
- `sign::SignAlgorithm` has no LMS variant: `sign` is for key pairs this crate can make.

## 0.3.1 (2026-12-01)

The public key rebuilt from the private key. Additions only: nothing that compiled against 0.3.0
stops compiling, and no existing function changes what it does.

### Added

- `sign::verification_key(&SigningKey)`: the verification key that belongs to a signing key.
  ML-DSA: the public key of ML-DSA.KeyGen_internal on the 32-byte seed (FIPS 204), which is also
  the way to get a key pair from a seed made elsewhere. SLH-DSA: PK.seed and PK.root, with
  PK.root computed again from SK.seed and PK.seed; a key whose stored PK.root differs is an
  error. Falcon: computed from the private polynomials, on the targets where Falcon signing is
  built, an error elsewhere.
- `kem::encapsulation_key(&DecapsulationKey)`: the encapsulation key of ML-KEM.KeyGen_internal on
  the 64-byte seed `d || z` (FIPS 203).
- Both exist for a module that takes in a private key together with a public key it did not
  compute (an import, a backup, a key migration) and has to check that the two belong together:
  rebuild the public key and compare. Until now a caller had to reach into the backend crates
  for that.
- A key of the wrong length is `PqcError::InvalidKeySize` with the expected length.
- Tests: every NIST ACVP keyGen vector already in `tests/acvp/` now also goes through the two
  functions (30 ML-KEM, 30 ML-DSA, 30 SLH-DSA), with each SLH-DSA key refused after one bit is
  changed in SK.seed or in PK.root; property tests from arbitrary seeds; unit tests for every
  algorithm, wrong lengths, and a Falcon key under the label of the other degree.

### Not in this release

- No fuzz target for the two functions.
- No Falcon known-answer vector for the rebuilt public key; it is checked against `keypair` only.
- The cost is that of key generation. For SLH-DSA-SHAKE-256s that is much the slowest.

## 0.3.0 (2026-11-27)

SLH-DSA-SHAKE-256f, context strings, and hedged SLH-DSA signing in `sign_randomized`. 0.3.0
rather than 0.2.2 because one change breaks callers at compile time and one changes what a
function does at run time. Everything of 0.2.1 is in it: ml-kem 0.3.3 and falcon-rs 0.3.1.

### Breaking: compile time

- `SignAlgorithm` has a new variant, `SlhDsaShake256f`, so an exhaustive `match` on it no longer
  compiles until it handles that variant. It is added after `Falcon1024`, so the existing variants
  keep their positions.

### Breaking: run time

- `sign::sign_randomized` now signs SLH-DSA in the hedged mode of FIPS 205 (fresh `opt_rand`),
  where it used to fall back to the deterministic `sign`. Two calls on one message now give
  different signatures. Both are standard FIPS 205 signatures and verify as before. `sign` itself
  is unchanged: SLH-DSA stays deterministic there.

### Added

- SLH-DSA-SHAKE-256f (`SignAlgorithm::SlhDsaShake256f`, FIPS 205, category 5): 128-byte signing
  key, 64-byte verification key, 49,856-byte signature.
- Context strings: `sign::sign_with_context`, `sign::verify_with_context` and
  `sign::MAX_CONTEXT_LEN` (255), the domain separation of FIPS 204 and FIPS 205 in pure mode.
  Signing is hedged. A context longer than 255 bytes is an error, and so is a non-empty context
  with Falcon. `verify` is `verify_with_context` with an empty context. For SLH-DSA,
  `sign_with_context` is hedged even with an empty context, while `sign` stays deterministic.
- NIST ACVP vectors for SLH-DSA-SHAKE-256f (keyGen 10, sigGen 3, sigVer 8), cut with
  `tests/acvp/extract.py` from the same ACVP-Server commit and source files (SHA-256 unchanged).
  `sign::verify_with_context` is checked against every ML-DSA and SLH-DSA sigVer vector, with
  its own context.

### Not in this release

- No fuzz target for SLH-DSA-SHAKE-256f.
- No NIST vector for hedged SLH-DSA signing: the vector subsets keep the deterministic groups.
- `SignAlgorithm` is not `#[non_exhaustive]`, so a later variant will break an exhaustive
  `match` again.

## 0.2.1 (2026-11-04)

Two pinned dependencies move forward, one test is adapted to the new ML-KEM key layout, and one
test is added. The crate's code and public API are unchanged; one doc comment in `src/sign.rs`
now names falcon-rs 0.3.1.

### Security

- ml-kem 0.3.0-rc.0 to 0.3.3 (pinned `=0.3.3`). In 0.3.0-rc.0, CBD sampling, used in key
  generation, encapsulation and decapsulation, read a small table at an index taken from secret
  bits: a cache-timing side channel. ml-kem 0.3.3 computes each coefficient arithmetically
  instead (RustCrypto/KEMs #386), and its maintainers list the change under Security. This crate
  rebuilds the ML-KEM key from its seed on every `kem::decapsulate` call, so under 0.2.0 that
  lookup ran on the long-term secret once per decapsulation. The pin also moves ML-KEM from a
  release candidate to a release.
- ml-kem 0.3.3 depends on module-lattice 0.2, which resolves to 0.2.4, in this repository's
  `Cargo.lock` and in a fresh resolve. 0.2.4 computes its modular reduction with ctutils's
  constant-time comparison and selection (RustCrypto/KEMs #409). module-lattice 0.1.0, which
  0.2.0 used, wrote that reduction as a branch in the source.
- ml-kem 0.3.4 (2026-10-31) is not taken. It requires Rust 1.87, so users on Rust 1.85 could not
  take this release at all and would stay on 0.3.0-rc.0. Its fixes are in code this crate does
  not call (printing a key with `Debug`, comparing keys, PKCS#8 encoding, importing an expanded
  key), and its other change speeds up a step that works on public data.
- falcon-rs 0.2.3 to 0.3.1 (pinned `=0.3.1`; 0.3.0 has the code changes, 0.3.1 changes only
  documentation). Signing now checks each new signature against the public key before returning
  it. A signature that fails the check is discarded: `sign::sign` and the other signing
  functions return `PqcError::Sign` with the text `FaultDetected`, which should be treated as a
  security event, not retried. falcon-rs 0.3.1 also wipes more of its signing buffers, but not
  all of them: the raw signature vector is freed without being cleared, so after a detected
  fault the discarded signature stays in freed memory. falcon-rs's opt-in integer emulation of
  floating point (`fpemu`, which its author describes as constant time) is not enabled here, so
  Falcon key generation and signing still use hardware floating point, and
  `sign::FALCON_SIGNING_AVAILABLE` is unchanged.

### Performance

Measured through this crate's API on one Apple M1 Max (aarch64-apple-darwin), release builds,
medians of runs alternating between 0.2.0 and 0.2.1. x86_64 was not measured.

- ML-KEM takes about 30 to 50 percent longer. ML-KEM-768 on that machine: key generation 33 to
  44 microseconds, encapsulation 31 to 45, decapsulation 67 to 92. The cost comes from
  module-lattice 0.2.4's constant-time reduction: built with module-lattice 0.2.3 instead,
  ML-KEM-768 decapsulation takes about 43 microseconds, less than under 0.2.0. This release
  keeps 0.2.4, trading that speed for the hardened reduction.
- Falcon-512 signing takes about 15 percent longer (314 to 363 microseconds), from falcon-rs's
  signature check and wiping. falcon-rs's README puts these at about 10 percent for the check
  and about 16 percent more for the wiping, against its 0.2.x baseline.

### Dependency graph

- New: module-lattice 0.2.4, sha3 0.12.0, shake 0.1.0 and sponge-cursor 0.1.0. ctutils moves
  from 0.4.2 to 0.4.8, and subtle is no longer used. None of them compiles or binds C (checked by
  `scripts/check-zero-c.sh` in the repository).

### Minimum Rust version

- With this repository's `Cargo.lock`: 1.87, up from 1.85 with 0.2.0's. ml-kem 0.3.3 needs
  1.85, but module-lattice 0.2.4 and ctutils 0.4.8, to which cargo resolves its dependencies,
  declare 1.87. In this repository, Rust 1.85 builds the library and its tests after
  `cargo update -p module-lattice@0.2.4 --precise 0.2.3` and
  `cargo update -p ctutils --precise 0.4.2`.
- A crate that depends on paraxiom-pqc resolves its own versions, so these figures do not carry
  over. A fresh resolve today also takes sha2 0.11.1 (through paraxiom-slh-dsa, with the
  default `sign` feature), which declares 1.88. On Rust 1.85, either let cargo's MSRV-aware
  resolver choose (set `package.rust-version = "1.85"` and `resolver = "3"`), or run the two
  commands above and `cargo update -p sha2@0.11.1 --precise 0.11.0`.
- module-lattice 0.2.3 writes the reduction with a bit mask rather than through ctutils (see
  Security and Performance).

### Tests

- `tests/zeroize.rs`: since ml-kem 0.3.2 the ML-KEM decapsulation key keeps d, z, the secret
  vector s_hat and the public encryption key in four separate heap allocations, not inside the
  key struct, so the old check, which looked for the secrets inside the boxed key, failed before
  the drop. The test now records the allocations the key makes, checks that d, z and s_hat each
  sit in an allocation of their own, and checks that each of those is all zero when freed. Two
  controls show that the check can fail: a copy of d in an allocation of the same kind, freed
  without being cleared, must be reported as still holding d, and the allocation holding the
  public encryption key, which ml-kem does not clear, must be reported as still holding rho.
  With ml-kem's `zeroize` feature turned off, the test fails on the wipe check. It covers the
  key's own allocations, checked when the key is dropped.
- `tests/zeroize_freed_heap.rs` (new): while one call runs, it copies every buffer the call
  frees, just before the buffer goes back to the allocator, then searches the copies for
  secrets. This covers temporary copies, which `tests/zeroize.rs` does not see. ML-KEM key
  generation, encapsulation and decapsulation (of a valid and of a modified ciphertext) are
  searched for d, z, windows of s_hat, the message and the shared secret; Falcon key generation
  and signing for windows of the encoded private key. None is found with ml-kem 0.3.3 and
  falcon-rs 0.3.1. The test fails on two modified copies of ml-kem 0.3.3: one frees an unwiped
  copy of the key while building it, the other while decapsulating. In a release build the
  compiler removes the first copy, which nothing reads, so no secret reaches the heap and the
  test rightly finds none; the second copy is used, and the test fails on it in both builds.

### Packaging

- `.github/`, which 0.2.0 shipped, is now left out of the published crate, and so is `scripts/`:
  both hold files for the repository's own checks.

### Other

- `kani/Cargo.lock` follows the new versions. It had also still named the vendored ML-DSA and
  SLH-DSA crates by their upstream names. It is not part of the published crate.
- README.md, SECURITY.md and docs/SIDE-CHANNEL-AUDIT.md no longer call ml-kem a pre-release,
  and the timing document says that its ML-KEM and Falcon rows were measured on the old
  versions.

## 0.2.0 (2026-10-15)

0.2.0 rather than 0.1.5 because some changes break callers at compile time, on purpose, and
some change what is accepted at run time.

### Packaging

- The vendored ML-DSA and SLH-DSA code is published under its own names,
  `paraxiom-ml-dsa` (from RustCrypto ml-dsa 0.1.0-rc.7) and `paraxiom-slh-dsa` (from
  RustCrypto slh-dsa 0.2.0-rc.4), pinned with `=` versions. Inside the crate they keep the
  names `ml_dsa` and `slh_dsa`. Without this, a crates.io build would resolve upstream
  ml-dsa and lose the zeroization and fixed-round signing changes.

### Breaking: compile time

- `kem::DecapsulationKey`, `kem::SharedSecret` and `sign::SigningKey` now implement `Drop`
  (`ZeroizeOnDrop`), so their `bytes` field can no longer be moved out: code such as
  `let seed = keypair.sk.bytes;` or `let key = shared_secret.bytes;` fails with E0509.
  Borrowing, cloning, struct literals and in-place changes still compile. Fix: borrow
  (`&sk.bytes`), clone, or `std::mem::take(&mut sk.bytes)`. Known affected caller: the
  QuantumHarmony node, `node/src/quantum_p2p/identity.rs`, which returns
  `shared_secret.bytes` by move after `kem::encapsulate` and after `kem::decapsulate`.
- `qrng::TestQuantumSource` (a non-cryptographic xorshift generator) is removed from the
  library. Tests that need a deterministic source must define their own.

### Breaking: run time

- Falcon `keypair`, `sign`, `sign_randomized` and `sign_deterministic_dangerous` return an error
  on targets other than x86/x86_64 with SSE2 and AArch64 with NEON, where falcon-rs's floating
  point on secret values would run in software. Verification works on every target. New
  constant: `sign::FALCON_SIGNING_AVAILABLE`.
- Falcon verification now checks the degree. `falcon::verify` accepts only Falcon-512 keys
  (header 0x09, 897 bytes) and Falcon-1024 keys (header 0x0A, 1793 bytes); before, it accepted
  every degree falcon-rs parses, n = 2 to 1024, including toy degrees with no security.
  `sign::verify` returns `Ok(false)` when the key's degree is not the one its label
  (`SignAlgorithm::Falcon512` or `Falcon1024`) names; before, a key labelled Falcon-1024
  accepted Falcon-512 signatures. `sign::sign` (and the other signing functions) refuse a Falcon
  signing key whose header and length do not match its label. Callers that labelled keys of one
  degree with the other must fix the label. Present in every release since the initial public
  release (9c821a9), including 0.1.0 to 0.1.3 on crates.io and git 0.1.4: `sign::verify`
  passed Falcon keys to falcon-rs with no degree or label check from the start, and the
  `falcon-verify` feature (a54d439) added `falcon::verify` with the same gap. Known 0.1.3 user:
  pq-transport-gateway (pinned at git c0ee1f7), whose Falcon keys are pinned or allow-listed by
  the operator and labelled Falcon-512, so its exposure is low.
- `sign_deterministic_dangerous` for ML-DSA runs its fixed-round kernel for 814 rounds, the
  lowest loop limit FIPS 204 allows, instead of 256. Signatures are the same; signing is about
  3.2 times slower. The documentation now gives the failure probability of the kernel (about
  2^-315, 2^-256 and 2^-353 for ML-DSA-44, -65 and -87); the earlier "< 2^-128" figure for 256
  rounds was wrong (it was about 2^-81 to 2^-111).

### Fixed

- Secret keys and shared secrets are cleared from memory when dropped. The ML-KEM, ML-DSA and
  SLH-DSA backends are built with their `zeroize` feature (the vendored ML-DSA fork's `zeroize`
  feature did not compile before), and the fork's `SigningKey` fields are private again.
- ML-DSA verification no longer reads the OS random number generator.
- The `dudect_timing` example measures the deterministic ML-DSA path again (it had been
  measuring the hedged one).
- Documentation: the ML-KEM decapsulation key is the 64-byte seed `d || z`, not 32 bytes (Rust
  docs and the Lean model); the claim that the code was audited is removed (it has not been
  externally audited).

### Added

- NIST ACVP vector tests for ML-KEM, ML-DSA and SLH-DSA (`tests/acvp.rs`).
- Property tests (`tests/properties.rs`), run-time zeroization checks with a watching allocator
  (`tests/zeroize.rs`), cargo-fuzz targets (`fuzz/`) and Kani harnesses (`kani/`). See the README
  for what each covers. None of this is an audit or a proof of the cryptographic code.

### Supported versions

0.1.x is no longer supported: it does not clear secret keys from memory, and its Falcon
verification does not check the degree.
