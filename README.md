# paraxiom-pqc

**Post-quantum cryptography in pure Rust, with no C code.**

One API for four NIST post-quantum algorithms, three of them published standards:

| Standard | Algorithm | Parameter sets |
|---|---|---|
| **FIPS 203** | ML-KEM | 512, 768, 1024 |
| **FIPS 204** | ML-DSA | 44, 65, 87 |
| **FIPS 205** | SLH-DSA | SHAKE-128f, SHAKE-256s, SHAKE-256f |
| **FIPS 206** (draft) | Falcon (FN-DSA) | 512, 1024 |

With the `lms-verify` feature it also verifies **LMS and HSS** signatures (RFC 8554, RFC 9858,
NIST SP 800-208). Verification only: see "LMS and HSS" below.

> FN-DSA (FIPS 206) is not yet a final NIST standard. Deployments that need a final signature
> standard today should use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or pair Falcon with one of
> them.

## Usage

```rust
use paraxiom_pqc::kem::{keypair, encapsulate, decapsulate, KemAlgorithm};
use paraxiom_pqc::sign::{keypair as sign_keypair, sign, verify, SignAlgorithm};

// ML-KEM key exchange
let kp = keypair(KemAlgorithm::MlKem1024).unwrap();
let (ct, ss_enc) = encapsulate(&kp.ek).unwrap();
let ss_dec = decapsulate(&kp.dk, &ct).unwrap();
assert_eq!(ss_enc.bytes, ss_dec.bytes);

// ML-DSA signing (hedged, the default)
let kp = sign_keypair(SignAlgorithm::MlDsa65).unwrap();
let sig = sign(&kp.sk, b"message").unwrap();
assert!(verify(&kp.vk, b"message", &sig).unwrap());
```

### Key combiner (feature `combiner`)

Combines a QKD key, ML-KEM shared secrets or a pre-shared key into one 32-byte key bound to a
transcript. The mechanism set is a per-link policy, and a missing or reordered input is refused
(fail closed). The output stays secret as long as at least one input does.

```rust
use paraxiom_pqc::combiner::{Mechanism, Policy, Secret};

let policy = Policy::new(&[Mechanism::Qkd, Mechanism::MlKem768]).unwrap();
let key = policy.combine(
    &[Secret::new(Mechanism::Qkd, &qkd_key), Secret::new(Mechanism::MlKem768, &ss_enc.bytes)],
    &transcript_hash,
).unwrap();
```

`combiner::qkd_pqc_v2_checked` reproduces the QKD + PQC mixing used by pq-transport-gateway byte
for byte, and refuses a QKD key shorter than 16 bytes. `combiner::qkd_pqc_v2`, which takes a QKD
key of any length, an empty one included, is deprecated.

### LMS and HSS verification (feature `lms-verify`)

```rust
// An HSS public key and signature, as a certificate (RFC 9802) or CMS (RFC 9708) carries them.
let valid: bool = paraxiom_pqc::lms::verify(&hss_public_key, message, &hss_signature);
```

LMS is a stateful hash-based signature. Each signature uses up one one-time key, and signing
twice with the same one lets anyone forge. NIST SP 800-208 requires the private key to be made
and used inside a hardware module that does not export it. So this crate verifies LMS and HSS
signatures and does nothing else with them: no key generation, no signing. All parameter sets
of RFC 8554 and RFC 9858 are accepted (SHA-256 or SHAKE256, 32-byte or 24-byte output, heights
5 to 25, one to eight HSS levels). `lms::verify_lms` checks a bare LMS signature. The
verification code is this crate's own and is tested against the test cases of both RFCs and
against signatures made by the `lms-signature` crate.

## Key handling

- Secret material is cleared from memory when it is dropped. `kem::DecapsulationKey`,
  `kem::SharedSecret` and `sign::SigningKey` implement `ZeroizeOnDrop` (the `zeroize` crate), and
  the ML-KEM, ML-DSA and SLH-DSA backends are built with their `zeroize` feature; falcon-rs clears
  its keys itself. Copies that the compiler makes on the stack, and intermediate values inside the
  algorithms, are not covered.
- Because of that `Drop` impl, `bytes` cannot be moved out of those three types (since 0.2.0).
  Borrow it, clone it, or take it with `std::mem::take(&mut key.bytes)`.
- `kem::DecapsulationKey.bytes` is the 64-byte FIPS 203 seed `d || z` for all three parameter
  sets. An ML-DSA `sign::SigningKey` holds the 32-byte FIPS 204 seed.
- `sign::verification_key` and `kem::encapsulation_key` rebuild the public key from the private
  one (since 0.3.1). Use them when a private key arrives with a public key you did not compute
  (an import, a backup, a key migration): rebuild and compare before accepting the pair. For
  ML-DSA and ML-KEM this is also how to get a key pair from a seed made elsewhere. An SLH-DSA
  key whose stored PK.root is not the one its seeds give is refused.
- The `qrng` feature conditions entropy from a `qrng::QuantumSource` that you implement over your
  hardware. The crate ships no source. `QrngRng::new` hashes bytes of the operating system in
  with the source's; `QrngRng::source_only` uses the source alone. A source that delivers 64
  identical bytes is refused, and `failed_reseeds` counts the reseeds the source failed.

## Signing notes

- **ML-DSA.** `sign` uses the hedged (randomized) mode of FIPS 204.
  `sign_deterministic_dangerous` runs a fixed-round kernel (814 rounds, the lowest loop limit
  FIPS 204 allows) that has never been timing-measured and is not fully constant time. Read its
  documentation and `WP2_TIMING_ORACLE_MITIGATION.md` before using it.
- **Falcon.** falcon-rs computes key generation and signing in floating point on secret values.
  They are built only on x86/x86_64 with SSE2 and AArch64 with NEON, where all of it runs in
  hardware. On other targets `keypair` and `sign` return an error for Falcon and
  `sign::FALCON_SIGNING_AVAILABLE` is false. Verification uses integer arithmetic and works
  everywhere, including with the `falcon-verify` feature alone. Verification accepts only
  Falcon-512 and Falcon-1024 keys, and `sign::verify` only a key of the degree its label names
  (since 0.2.0; before, any degree falcon-rs parses was accepted). Signatures use falcon-rs's FN-DSA
  framing and fixed-length encoding (809 bytes for Falcon-512), which differs from the round 3
  format and may change when FIPS 206 is final.
- **SLH-DSA.** `sign` signs deterministically; `sign_randomized` and `sign_with_context` sign in
  the hedged mode of FIPS 205 (`opt_rand` of n fresh bytes).
- **Context strings.** `sign_with_context` and `verify_with_context` take a context of up to
  `MAX_CONTEXT_LEN` (255) bytes for ML-DSA and SLH-DSA (FIPS 204 and FIPS 205, pure mode). A
  signature verifies only under the context it was made with; `verify` is the empty context.
  Falcon has no context string here: a non-empty one is an error.
- Timing measurements are in `docs/SIDE-CHANNEL-AUDIT.md`. They cover the timing channel only.

## Security status

This code has not been externally audited. The authors of the algorithm crates (`ml-kem`,
`ml-dsa`, `slh-dsa`) state that they have never been independently audited, and falcon-rs's
author states that it has had no independent third-party audit. `ml-dsa` and `slh-dsa` are
pre-release versions, vendored here with local changes (`vendor/`) and published as
`paraxiom-ml-dsa` and `paraxiom-slh-dsa`; `ml-kem` is a release (0.3.3) since 0.2.1. See
`SECURITY.md`.

## Why This Exists

The PQC ecosystem is fragmented: `pqcrypto-*` crates wrap C code from PQClean, `ml-kem`/`ml-dsa`/`slh-dsa` are separate crates with incompatible `rand_core` versions, and `falcon-rs` has its own API. `paraxiom-pqc` puts them behind one API with no C dependencies.

## Lean model

`lean/ParaxiomPQC.lean` holds 30 Lean 4 theorems (Mathlib v4.27.0, no `sorry`) about a
hand-written model of the API: parameter, key and signature sizes, algorithm dispatch, and
correctness statements that hold by definition or assume the scheme is correct. They do not
verify the Rust code or any security property. The zero-C theorem checks a hand-written list of
dependency names; the dependency tree itself is checked with `cargo tree`.

`lean/Combiner.lean` (core Lean) proves that the combiner's input encoding is injective, so two
different input lists never hash the same bytes.

An earlier version of the Lean files was published as
[DOI 10.5281/zenodo.18663125](https://doi.org/10.5281/zenodo.18663125).

## Tests

`cargo test --all-features` runs round trips and tamper checks for every parameter set, the
combiner vectors (including cross-implementation vectors from pq-transport-gateway), QRNG
seeding, a fixed Falcon-512 verification vector, the Falcon target guard, and checks that secret
buffers are zero when their memory is freed. The vendored ML-DSA fork has its own tests:
`cargo test -p ml-dsa --all-features`. Its unit tests run on the default stack; its pkcs8 test
overflows the default stack in debug builds (it did before 0.2.0 too) and needs
`RUST_MIN_STACK=16777216`.

`tests/acvp.rs` runs subsets of the NIST ACVP vectors for ML-KEM, ML-DSA and SLH-DSA
(SHAKE-128f, SHAKE-256s and SHAKE-256f): key generation, encapsulation, decapsulation including modified
ciphertexts, the encapsulation-key check, deterministic and hedged signing (the fixed-round
ML-DSA kernel included) and verification. `tests/acvp/README.md` gives the source commit, the
selection rules and what each test checks. Falcon has no ACVP vectors yet.

`tests/lms.rs` runs the HSS/LMS test cases of RFC 8554 and RFC 9858 (`tests/lms/README.md`),
changes each of them in every byte, and verifies signatures made by another implementation.

`tests/properties.rs` holds property tests (proptest) for every exported algorithm: round trips,
a flipped bit in the signature, message or key refused, a signature refused under another valid
key or another scheme's label, ML-KEM implicit rejection (checked against J(z || c) computed
independently), the FIPS 203 encapsulation-key check, and malformed or wrong-length input giving
an error rather than a panic. The default case counts are small; set `PROPTEST_CASES` to run
more. Property tests that sign once per case skip SLH-DSA-SHAKE-256s and SHAKE-256f in debug
builds, where one signature takes about a minute and several seconds respectively;
`cargo test --release --all-features` runs them.

`fuzz/` holds cargo-fuzz targets for the byte-parsing and verification entry points
(`kem::encapsulate`, `kem::decapsulate`, `sign::verify` for each scheme except SLH-DSA-SHAKE-256f, which has no target yet, `falcon::verify`, the
signing functions on arbitrary key bytes, the combiner, `sign::verification_key` and
`kem::encapsulation_key` on arbitrary private-key bytes, and `lms::verify` with
`lms::verify_lms`). It is a separate workspace: libFuzzer
is C++ and never enters this crate's dependency graph. Run with a nightly toolchain from `fuzz/`:
`cargo +nightly fuzz run <target> -- -max_total_time=<seconds>`.

`kani/` holds Kani bounded model-checking harnesses, also outside the workspace: wrong-length
Falcon keys, ML-DSA signatures and SLH-DSA keys are refused (for the lengths each harness
lists), the combiner's policy rules, and what `zeroize()` leaves in the secret types' buffers.
Since 0.3.2 also: `sign::verification_key` refuses signing keys of wrong lengths, and
`lms::verify_lms` and `lms::verify` refuse keys and signatures of the wrong length, unknown or
mixed types and wrong level counts, for the type codes and lengths each harness lists.
Harnesses for the ML-KEM seed (decapsulation and key rebuilding) and the ML-DSA signing seed timed out and are not included. `kani/README.md` states each property, its bounds and
what is not covered. None of them covers the cryptographic computations.

`verus/` holds a Verus check of `src/lms.rs` (since 0.3.2), also outside the workspace. Verus
reads the code that runs and proves, for every key, message and signature of any length, that
`lms::verify_lms` and `lms::verify` do not panic, and that they answer `true` exactly when the
signature is valid in the sense of RFC 8554 with SHA-256 and SHAKE256 left out: the shape the RFC
gives, and the root computed as its algorithms 4b and 6a say equal to the root in the key, at
every HSS level. It shows what is hashed, in what order and with which of the two functions,
not what SHA-256 or SHAKE256 compute: the test vectors check that. `verus/README.md` states what is checked, what Verus is
told without checking, and the planted faults it refuses.

## License

**GPL-3.0-only**, or a **Paraxiom commercial licence**, at your option (see `LICENSING.md`).

Free under GPL-3.0 for research, evaluation and open-source products. Embedding in a
**proprietary** product requires a commercial licence: sylvain@paraxiom.org

Releases published before 8 August 2026 were under `MIT OR Apache-2.0`; that change is
not retroactive.

## Contact

Sylvain Cormier, [Paraxiom Technologies Inc.](https://paraxiom.org), Montreal
