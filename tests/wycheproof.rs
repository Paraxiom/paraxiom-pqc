//! Project Wycheproof test vectors for ML-KEM and ML-DSA (`tests/wycheproof/`, taken from
//! `C2SP/wycheproof`, `testvectors_v1`, at the commit named in `tests/wycheproof/README.md`).
//!
//! These are the vectors other libraries are held to: edge cases and known implementation
//! mistakes (keys with coefficients out of range, signatures with hints in the wrong order,
//! ciphertexts of the wrong length, contexts that are too long), each marked valid or invalid.
//!
//! Every case goes through the public API (`paraxiom_pqc::kem`, `paraxiom_pqc::sign`,
//! `paraxiom_pqc::key_containers`) wherever the public API can express it. Where it cannot
//! (encapsulation with a given random value, signing with a given random value or under a
//! context deterministically, expanded private keys, which the public API never accepts), the
//! case runs against the backend crate the library pins, called the way the wrapper calls it,
//! and the test says so. Cases for an interface the library does not have are counted as not
//! applicable, never silently dropped.
//!
//! Each test runs all its cases and reports every failure, instead of stopping at the first.
//! Run with `cargo test --release --test wycheproof -- --nocapture` to see the counts.

use paraxiom_pqc::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey, KemAlgorithm};
use serde_json::Value;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/wycheproof")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// Hex field of a test case. A field that is absent is the empty string.
fn unhex(v: &Value) -> Vec<u8> {
    let Some(s) = v.as_str() else {
        return Vec::new();
    };
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn has_flag(t: &Value, flag: &str) -> bool {
    t["flags"]
        .as_array()
        .is_some_and(|f| f.iter().any(|x| x == flag))
}

fn label(t: &Value) -> String {
    format!(
        "tc {} ({})",
        t["tcId"],
        t["comment"].as_str().unwrap_or("no comment")
    )
}

/// Counts for one vector file: cases run, failures (with what went wrong), and cases that do
/// not apply to this library, by reason.
struct Tally {
    name: String,
    run: usize,
    failed: Vec<String>,
    not_applicable: Vec<(String, usize)>,
    /// Cases where the code under test is known to fall short, by reason. They are printed,
    /// and the test that records them pins their number.
    known_limits: Vec<(String, usize)>,
}

impl Tally {
    fn new(name: impl Into<String>) -> Self {
        Tally {
            name: name.into(),
            run: 0,
            failed: Vec::new(),
            not_applicable: Vec::new(),
            known_limits: Vec::new(),
        }
    }

    /// Runs one case. A panic is a failure, like a wrong answer.
    fn case(&mut self, what: String, f: impl FnOnce() -> Result<(), String>) {
        self.run += 1;
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => self.failed.push(format!("{what}: {e}")),
            Err(_) => self.failed.push(format!("{what}: PANIC")),
        }
    }

    fn skip(&mut self, reason: &str) {
        match self.not_applicable.iter_mut().find(|(r, _)| r == reason) {
            Some((_, n)) => *n += 1,
            None => self.not_applicable.push((reason.to_string(), 1)),
        }
    }

    fn known_limit(&mut self, reason: &str) {
        match self.known_limits.iter_mut().find(|(r, _)| r == reason) {
            Some((_, n)) => *n += 1,
            None => self.known_limits.push((reason.to_string(), 1)),
        }
    }

    fn known_limit_count(&self) -> usize {
        self.known_limits.iter().map(|(_, n)| n).sum()
    }

    /// Prints the counts and returns the failures.
    fn finish(self) -> Vec<String> {
        println!(
            "WYCHEPROOF {}: {} run, {} passed, {} failed",
            self.name,
            self.run,
            self.run - self.failed.len(),
            self.failed.len()
        );
        for (reason, n) in &self.not_applicable {
            println!("    not applicable: {n} ({reason})");
        }
        for (reason, n) in &self.known_limits {
            println!("    known limit: {n} ({reason})");
        }
        for f in &self.failed {
            println!("    FAILED {f}");
        }
        self.failed
            .into_iter()
            .map(|f| format!("{}: {f}", self.name))
            .collect()
    }
}

fn expect(valid: bool, accepted: bool, detail: impl FnOnce() -> String) -> Result<(), String> {
    match (valid, accepted) {
        (true, true) | (false, false) => Ok(()),
        (true, false) => Err(format!("refused a valid case: {}", detail())),
        (false, true) => Err("accepted an invalid case".to_string()),
    }
}

fn kem_alg(set: &str) -> KemAlgorithm {
    match set {
        "ML-KEM-512" => KemAlgorithm::MlKem512,
        "ML-KEM-768" => KemAlgorithm::MlKem768,
        "ML-KEM-1024" => KemAlgorithm::MlKem1024,
        other => panic!("unexpected parameter set {other}"),
    }
}

/// Runs `$body` with `$P` bound to the ml-kem parameter type of `$alg`.
macro_rules! with_ml_kem {
    ($alg:expr, $P:ident => $body:block) => {
        match $alg {
            KemAlgorithm::MlKem512 => {
                type $P = ml_kem::MlKem512;
                $body
            }
            KemAlgorithm::MlKem768 => {
                type $P = ml_kem::MlKem768;
                $body
            }
            KemAlgorithm::MlKem1024 => {
                type $P = ml_kem::MlKem1024;
                $body
            }
        }
    };
}

const KEM_SETS: [&str; 3] = ["512", "768", "1024"];

// ── ML-KEM (FIPS 203) ──────────────────────────────────────────────────────

/// `mlkem_*_test.json`: decapsulation from the 64-byte seed, through the public API. Valid
/// cases must give exactly the expected shared secret (this includes modified ciphertexts,
/// whose expected secret is the implicit rejection value). A seed or a ciphertext of the wrong
/// length must be refused. The encapsulation key rebuilt from the seed must be the vector's
/// (backend: the public API of 0.3.0 has no function for it).
#[test]
fn ml_kem_decapsulation_from_seed() {
    use ml_kem::{KeyExport, KeyInit};

    let mut failures = Vec::new();
    for set in KEM_SETS {
        let file = load(&format!("mlkem_{set}_test"));
        let mut tally = Tally::new(format!("mlkem_{set}_test (public API)"));
        for g in file["testGroups"].as_array().unwrap() {
            let alg = kem_alg(g["parameterSet"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let (seed, ek, c, k) = (
                    unhex(&t["seed"]),
                    unhex(&t["ek"]),
                    unhex(&t["c"]),
                    unhex(&t["K"]),
                );
                let valid = t["result"] == "valid";
                tally.case(label(t), || {
                    let out = kem::decapsulate(
                        &DecapsulationKey {
                            algorithm: alg,
                            bytes: seed.clone(),
                        },
                        &Ciphertext {
                            algorithm: alg,
                            bytes: c.clone(),
                        },
                    );
                    if valid {
                        match &out {
                            Ok(ss) if ss.bytes == k => {}
                            Ok(_) => return Err("wrong shared secret".to_string()),
                            Err(e) => return Err(format!("refused a valid case: {e}")),
                        }
                        if !ek.is_empty() {
                            with_ml_kem!(alg, P => {
                                let seed_arr = ml_kem::Seed::try_from(seed.as_slice())
                                    .map_err(|_| "seed length".to_string())?;
                                let dk_t = ml_kem::DecapsulationKey::<P>::new(&seed_arr);
                                if dk_t.encapsulation_key().to_bytes().as_slice() != ek.as_slice() {
                                    return Err("encapsulation key from the seed differs".to_string());
                                }
                            });
                        }
                        Ok(())
                    } else {
                        expect(false, out.is_ok(), String::new)
                    }
                });
            }
        }
        failures.extend(tally.finish());
    }
    assert!(failures.is_empty(), "{} failure(s)", failures.len());
}

/// `mlkem_*_encaps_test.json`: the encapsulation key check of FIPS 203 section 7.2. Through
/// the public API, `kem::encapsulate` must refuse every key marked invalid (coefficients not
/// reduced modulo q, wrong length) and accept every valid one. For valid keys the backend,
/// given the vector's random value m, must produce the vector's ciphertext and shared secret
/// (the public API draws m itself).
#[test]
fn ml_kem_encapsulation_key_check_and_encapsulation() {
    use ml_kem::TryKeyInit;

    let mut failures = Vec::new();
    for set in KEM_SETS {
        let file = load(&format!("mlkem_{set}_encaps_test"));
        let mut tally = Tally::new(format!(
            "mlkem_{set}_encaps_test (public API key check; backend for the given m)"
        ));
        for g in file["testGroups"].as_array().unwrap() {
            let alg = kem_alg(g["parameterSet"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let (ek, m, c, k) = (
                    unhex(&t["ek"]),
                    unhex(&t["m"]),
                    unhex(&t["c"]),
                    unhex(&t["K"]),
                );
                let valid = t["result"] == "valid";
                tally.case(label(t), || {
                    let out = kem::encapsulate(&EncapsulationKey {
                        algorithm: alg,
                        bytes: ek.clone(),
                    });
                    if !valid {
                        return expect(false, out.is_ok(), String::new);
                    }
                    let (ct, ss) = out.map_err(|e| format!("refused a valid key: {e}"))?;
                    if ct.bytes.len() != c.len() || ss.bytes.len() != 32 {
                        return Err("ciphertext or secret of the wrong length".to_string());
                    }
                    with_ml_kem!(alg, P => {
                        let ek_t = ml_kem::EncapsulationKey::<P>::new_from_slice(&ek)
                            .map_err(|_| "backend refused a valid key".to_string())?;
                        let m = ml_kem::B32::try_from(m.as_slice())
                            .map_err(|_| "m length".to_string())?;
                        let (c_t, k_t) = ek_t.encapsulate_deterministic(&m);
                        if c_t.as_slice() != c.as_slice() {
                            return Err("backend: wrong ciphertext".to_string());
                        }
                        if k_t.as_slice() != k.as_slice() {
                            return Err("backend: wrong shared secret".to_string());
                        }
                    });
                    Ok(())
                });
            }
        }
        failures.extend(tally.finish());
    }
    assert!(failures.is_empty(), "{} failure(s)", failures.len());
}

/// `mlkem_*_keygen_seed_test.json`: the 64-byte seed rebuilds the vector's encapsulation key
/// and expanded decapsulation key (backend, called as `kem::decapsulate` builds its key), and
/// the vector's key pair, used through the public API, encapsulates and decapsulates to the
/// same secret.
#[test]
fn ml_kem_key_generation_from_seed() {
    #[allow(deprecated)]
    use ml_kem::ExpandedKeyEncoding;
    use ml_kem::{KeyExport, KeyInit};

    let mut failures = Vec::new();
    for set in KEM_SETS {
        let file = load(&format!("mlkem_{set}_keygen_seed_test"));
        let mut tally = Tally::new(format!(
            "mlkem_{set}_keygen_seed_test (backend key generation; public API round trip)"
        ));
        for g in file["testGroups"].as_array().unwrap() {
            let alg = kem_alg(g["parameterSet"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let (seed, ek, dk) = (unhex(&t["seed"]), unhex(&t["ek"]), unhex(&t["dk"]));
                assert_eq!(t["result"], "valid", "these files hold valid cases only");
                tally.case(label(t), || {
                    with_ml_kem!(alg, P => {
                        let seed_arr = ml_kem::Seed::try_from(seed.as_slice())
                            .map_err(|_| "seed length".to_string())?;
                        let dk_t = ml_kem::DecapsulationKey::<P>::new(&seed_arr);
                        if dk_t.encapsulation_key().to_bytes().as_slice() != ek.as_slice() {
                            return Err("wrong encapsulation key".to_string());
                        }
                        #[allow(deprecated)]
                        let expanded = dk_t.to_expanded_bytes();
                        if expanded.as_slice() != dk.as_slice() {
                            return Err("wrong expanded decapsulation key".to_string());
                        }
                    });
                    let (ct, ss) = kem::encapsulate(&EncapsulationKey {
                        algorithm: alg,
                        bytes: ek.clone(),
                    })
                    .map_err(|e| format!("encapsulate: {e}"))?;
                    let ss2 = kem::decapsulate(
                        &DecapsulationKey {
                            algorithm: alg,
                            bytes: seed.clone(),
                        },
                        &ct,
                    )
                    .map_err(|e| format!("decapsulate: {e}"))?;
                    if ss.bytes != ss2.bytes {
                        return Err("round trip: secrets differ".to_string());
                    }
                    Ok(())
                });
            }
        }
        failures.extend(tally.finish());
    }
    assert!(failures.is_empty(), "{} failure(s)", failures.len());
}

/// `mlkem_*_semi_expanded_decaps_test.json`: decapsulation keys in the expanded encoding,
/// some of them malformed. The public API never accepts an expanded key (a
/// `kem::DecapsulationKey` is the 64-byte seed, and `key_containers` refuses the expanded and
/// both forms), so none of these keys can reach the library. This test records what the
/// pinned backend does with them, for the day an expanded form is ever accepted.
#[test]
fn ml_kem_expanded_decapsulation_keys_backend_only() {
    use ml_kem::Decapsulate;
    #[allow(deprecated)]
    use ml_kem::ExpandedKeyEncoding;

    let mut failures = Vec::new();
    for set in KEM_SETS {
        let file = load(&format!("mlkem_{set}_semi_expanded_decaps_test"));
        let mut tally = Tally::new(format!(
            "mlkem_{set}_semi_expanded_decaps_test (backend only: not reachable through the public API)"
        ));
        for g in file["testGroups"].as_array().unwrap() {
            let alg = kem_alg(g["parameterSet"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let (dk, c, k) = (unhex(&t["dk"]), unhex(&t["c"]), unhex(&t["K"]));
                let valid = t["result"] == "valid";
                tally.case(label(t), || {
                    let out: Result<Vec<u8>, String> = with_ml_kem!(alg, P => {
                        (|| {
                            #[allow(deprecated)]
                            let enc = ml_kem::ExpandedDecapsulationKey::<P>::try_from(dk.as_slice())
                                .map_err(|_| "key length".to_string())?;
                            #[allow(deprecated)]
                            let dk_t = ml_kem::DecapsulationKey::<P>::from_expanded_bytes(&enc)
                                .map_err(|_| "key refused".to_string())?;
                            let c_t = ml_kem::Ciphertext::<P>::try_from(c.as_slice())
                                .map_err(|_| "ciphertext length".to_string())?;
                            Ok(dk_t.decapsulate(&c_t).as_slice().to_vec())
                        })()
                    });
                    match (valid, out) {
                        (true, Ok(got)) if got == k => Ok(()),
                        (true, Ok(_)) => Err("wrong shared secret".to_string()),
                        (true, Err(e)) => Err(format!("refused a valid case: {e}")),
                        (false, Err(_)) => Ok(()),
                        (false, Ok(_)) => Err("accepted an invalid case".to_string()),
                    }
                });
            }
        }
        failures.extend(tally.finish());
    }
    assert!(failures.is_empty(), "{} failure(s)", failures.len());
}

// ── ML-DSA (FIPS 204) ──────────────────────────────────────────────────────

#[cfg(feature = "sign")]
mod signatures {
    use super::*;
    use paraxiom_pqc::key_containers;
    use paraxiom_pqc::sign::{self, SignAlgorithm, Signature, SigningKey, VerificationKey};

    const DSA_SETS: [&str; 3] = ["44", "65", "87"];

    /// A "random" source that hands out the vector's `rnd` bytes, so hedged signing is
    /// reproducible.
    struct FixedRng(Vec<u8>);

    impl rand_core::TryRng for FixedRng {
        type Error = rand_core::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("ML-DSA draws rnd with fill_bytes")
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("ML-DSA draws rnd with fill_bytes")
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            assert!(
                dst.len() <= self.0.len(),
                "more randomness drawn than rnd holds"
            );
            dst.copy_from_slice(&self.0[..dst.len()]);
            self.0.drain(..dst.len());
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for FixedRng {}

    fn ml_dsa_alg(name: &str) -> SignAlgorithm {
        match name {
            "ML-DSA-44" => SignAlgorithm::MlDsa44,
            "ML-DSA-65" => SignAlgorithm::MlDsa65,
            "ML-DSA-87" => SignAlgorithm::MlDsa87,
            other => panic!("unexpected algorithm {other}"),
        }
    }

    fn public_key_len(alg: SignAlgorithm) -> usize {
        match alg {
            SignAlgorithm::MlDsa44 => 1312,
            SignAlgorithm::MlDsa65 => 1952,
            SignAlgorithm::MlDsa87 => 2592,
            other => panic!("not ML-DSA: {other:?}"),
        }
    }

    /// Calls the generic function `$f::<P>($args)` with `P` the ml-dsa parameter type of `$alg`.
    macro_rules! ml_dsa_call {
        ($alg:expr, $f:ident($($args:expr),*)) => {
            match $alg {
                SignAlgorithm::MlDsa44 => $f::<ml_dsa::MlDsa44>($($args),*),
                SignAlgorithm::MlDsa65 => $f::<ml_dsa::MlDsa65>($($args),*),
                SignAlgorithm::MlDsa87 => $f::<ml_dsa::MlDsa87>($($args),*),
                other => panic!("not ML-DSA: {other:?}"),
            }
        };
    }

    fn seed_key<P: ml_dsa::MlDsaParams>(seed: &[u8]) -> Option<ml_dsa::SigningKey<P>> {
        let xi = ml_dsa::B32::try_from(seed).ok()?;
        Some(ml_dsa::SigningKey::<P>::from_seed(&xi))
    }

    #[allow(deprecated)]
    fn expanded_key<P: ml_dsa::MlDsaParams>(sk: &[u8]) -> Option<ml_dsa::SigningKey<P>> {
        let enc = ml_dsa::ExpandedSigningKey::<P>::try_from(sk).ok()?;
        Some(ml_dsa::SigningKey::<P>::from_expanded(&enc))
    }

    fn public_from_seed<P: ml_dsa::MlDsaParams>(seed: &[u8]) -> Option<Vec<u8>> {
        Some(seed_key::<P>(seed)?.verifying_key().encode().to_vec())
    }

    /// What the backend signs: deterministically (the fixed-round kernel behind
    /// `sign::sign_deterministic_dangerous`) when `rnd` is empty, hedged with the vector's `rnd`
    /// otherwise (the call behind `sign::sign`).
    fn backend_sign<P: ml_dsa::MlDsaParams>(
        key: Option<ml_dsa::SigningKey<P>>,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8],
    ) -> Option<Vec<u8>> {
        let key = key?;
        if rnd.is_empty() {
            key.sign_deterministic_constant_time(msg, ctx)
                .ok()
                .map(|s| s.encode().to_vec())
        } else {
            let mut rng = FixedRng(rnd.to_vec());
            key.sign_randomized(msg, ctx, &mut rng)
                .ok()
                .map(|s| s.encode().to_vec())
        }
    }

    fn sign_from_seed<P: ml_dsa::MlDsaParams>(
        seed: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8],
    ) -> Option<Vec<u8>> {
        backend_sign(seed_key::<P>(seed), msg, ctx, rnd)
    }

    fn sign_from_expanded<P: ml_dsa::MlDsaParams>(
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8],
    ) -> Option<Vec<u8>> {
        backend_sign(expanded_key::<P>(sk), msg, ctx, rnd)
    }

    fn public_verify(alg: SignAlgorithm, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
        matches!(
            sign::verify_with_context(
                &VerificationKey {
                    algorithm: alg,
                    bytes: pk.to_vec(),
                },
                msg,
                &Signature {
                    algorithm: alg,
                    bytes: sig.to_vec(),
                },
                ctx,
            ),
            Ok(true)
        )
    }

    /// `mldsa_*_verify_test.json`, through the public API: `sign::verify_with_context` accepts
    /// exactly the signatures marked valid. The invalid ones include a flipped bit in each part
    /// of the signature, hints in the wrong order, a response out of range, a signature or a
    /// public key of the wrong length and a context that is too long. The public key in its
    /// standard container (`publicKeyDer`) must read back, through `key_containers`, as the raw
    /// key of the group.
    #[test]
    fn ml_dsa_verification() {
        let mut failures = Vec::new();
        for set in DSA_SETS {
            let file = load(&format!("mldsa_{set}_verify_test"));
            let alg = ml_dsa_alg(file["algorithm"].as_str().unwrap());
            let mut tally = Tally::new(format!("mldsa_{set}_verify_test (public API)"));
            let mut containers = Tally::new(format!(
                "mldsa_{set}_verify_test, publicKeyDer (public API, key_containers)"
            ));
            for (gi, g) in file["testGroups"].as_array().unwrap().iter().enumerate() {
                let (pk, der) = (unhex(&g["publicKey"]), unhex(&g["publicKeyDer"]));
                if der.is_empty() {
                    containers.skip("the group gives no container");
                } else {
                    containers.case(format!("group {gi}"), || {
                        let read = key_containers::verification_key_from_spki(&der);
                        if pk.len() == public_key_len(alg) {
                            let vk = read.map_err(|e| format!("refused a well formed key: {e}"))?;
                            if vk.algorithm != alg || vk.bytes != pk {
                                return Err("read back a different key".to_string());
                            }
                            Ok(())
                        } else {
                            expect(false, read.is_ok(), String::new)
                        }
                    });
                }
                for t in g["tests"].as_array().unwrap() {
                    let (msg, ctx, sig) = (unhex(&t["msg"]), unhex(&t["ctx"]), unhex(&t["sig"]));
                    let valid = t["result"] == "valid";
                    tally.case(label(t), || {
                        expect(valid, public_verify(alg, &pk, &msg, &sig, &ctx), || {
                            "sign::verify_with_context did not accept".to_string()
                        })
                    });
                }
            }
            failures.extend(tally.finish());
            failures.extend(containers.finish());
        }
        assert!(failures.is_empty(), "{} failure(s)", failures.len());
    }

    /// `mldsa_*_sign_seed_test.json`: signing from the 32-byte seed, the only private key form
    /// the library holds.
    ///
    /// Through the public API: every valid signature verifies; with an empty context and no
    /// `rnd`, `sign::sign_deterministic_dangerous` returns the vector's signature byte for
    /// byte; a seed of the wrong length and a context that is too long are refused; the private
    /// key container of the group (`privateKeyPkcs8`) reads back as the seed.
    ///
    /// Through the backend (the public API has no deterministic signing under a context, takes
    /// no `rnd`, and in 0.3.0 does not rebuild a public key): the signature under a context,
    /// the hedged signature for the vector's `rnd`, and the public key of the seed.
    ///
    /// Not applicable: cases flagged `Internal`, which give the digest mu in place of the
    /// message. The library has no such interface.
    #[test]
    fn ml_dsa_signing_from_seed() {
        let mut failures = Vec::new();
        for set in DSA_SETS {
            let file = load(&format!("mldsa_{set}_sign_seed_test"));
            let alg = ml_dsa_alg(file["algorithm"].as_str().unwrap());
            let mut tally = Tally::new(format!(
                "mldsa_{set}_sign_seed_test (public API; backend for context and rnd)"
            ));
            let mut containers = Tally::new(format!(
                "mldsa_{set}_sign_seed_test, privateKeyPkcs8 and public key (key_containers; backend)"
            ));
            for (gi, g) in file["testGroups"].as_array().unwrap().iter().enumerate() {
                let (seed, der, pk) = (
                    unhex(&g["privateSeed"]),
                    unhex(&g["privateKeyPkcs8"]),
                    unhex(&g["publicKey"]),
                );
                if der.is_empty() {
                    containers.skip("the group gives no container");
                } else {
                    containers.case(format!("group {gi}, container"), || {
                        let read = key_containers::signing_key_from_pkcs8(&der);
                        if seed.len() == 32 {
                            let sk = read.map_err(|e| format!("refused a well formed key: {e}"))?;
                            if sk.algorithm != alg || sk.bytes != seed {
                                return Err("read back a different key".to_string());
                            }
                            Ok(())
                        } else {
                            expect(false, read.is_ok(), String::new)
                        }
                    });
                }
                if seed.len() == 32 && !pk.is_empty() {
                    containers.case(format!("group {gi}, public key of the seed"), || {
                        match ml_dsa_call!(alg, public_from_seed(&seed)) {
                            Some(got) if got == pk => Ok(()),
                            Some(_) => Err("backend: wrong public key".to_string()),
                            None => Err("backend: no key".to_string()),
                        }
                    });
                }
                for t in g["tests"].as_array().unwrap() {
                    if has_flag(t, "Internal") {
                        tally.skip("internal interface: the digest mu in place of the message");
                        continue;
                    }
                    let (msg, ctx, rnd, sig) = (
                        unhex(&t["msg"]),
                        unhex(&t["ctx"]),
                        unhex(&t["rnd"]),
                        unhex(&t["sig"]),
                    );
                    let valid = t["result"] == "valid";
                    tally.case(label(t), || {
                        let sk = SigningKey {
                            algorithm: alg,
                            bytes: seed.clone(),
                        };
                        if !valid {
                            // A wrong seed length or a context that is too long: no signature.
                            let made = sign::sign_with_context(&sk, &msg, &ctx).is_ok();
                            return expect(false, made, String::new);
                        }
                        if !public_verify(alg, &pk, &msg, &sig, &ctx) {
                            return Err("the vector's signature does not verify".to_string());
                        }
                        if rnd.is_empty() && ctx.is_empty() {
                            let made = sign::sign_deterministic_dangerous(&sk, &msg)
                                .map_err(|e| format!("sign_deterministic_dangerous: {e}"))?;
                            if made.bytes != sig {
                                return Err("public API: a different deterministic signature".to_string());
                            }
                        }
                        match ml_dsa_call!(alg, sign_from_seed(&seed, &msg, &ctx, &rnd)) {
                            Some(made) if made == sig => {}
                            Some(_) => return Err("backend: a different signature".to_string()),
                            None => return Err("backend: no signature".to_string()),
                        }
                        // And a fresh hedged signature from the public API verifies.
                        let fresh = sign::sign_with_context(&sk, &msg, &ctx)
                            .map_err(|e| format!("sign_with_context: {e}"))?;
                        if !public_verify(alg, &pk, &msg, &fresh.bytes, &ctx) {
                            return Err("a fresh signature does not verify".to_string());
                        }
                        Ok(())
                    });
                }
            }
            failures.extend(tally.finish());
            failures.extend(containers.finish());
        }
        assert!(failures.is_empty(), "{} failure(s)", failures.len());
    }

    /// `mldsa_*_sign_noseed_test.json`: private keys in the expanded encoding. The public API
    /// never accepts one (a `sign::SigningKey` is the 32-byte seed, and `key_containers`
    /// refuses the expanded and both forms), so the signing half runs against the backend only.
    /// The verification half is the public API: every valid signature verifies under the
    /// group's public key.
    ///
    /// Known limit of the backend, pinned here: given an expanded private key whose s1 or s2
    /// part is out of range (two cases per parameter set), `SigningKey::from_expanded` stops
    /// with a panic (an assertion in the vendored fork's `encode.rs`) where the vectors expect
    /// an error. No signature is produced, and the library cannot be handed such a key, but a
    /// caller of that function would be stopped, not told. If this count changes, the backend
    /// changed: update this note.
    #[test]
    fn ml_dsa_signing_from_expanded_keys_backend_only() {
        let mut failures = Vec::new();
        for set in DSA_SETS {
            let file = load(&format!("mldsa_{set}_sign_noseed_test"));
            let alg = ml_dsa_alg(file["algorithm"].as_str().unwrap());
            let mut tally = Tally::new(format!(
                "mldsa_{set}_sign_noseed_test (backend signing, not reachable through the public API; public API verification)"
            ));
            for g in file["testGroups"].as_array().unwrap() {
                let (sk, pk) = (unhex(&g["privateKey"]), unhex(&g["publicKey"]));
                for t in g["tests"].as_array().unwrap() {
                    if has_flag(t, "Internal") {
                        tally.skip("internal interface: the digest mu in place of the message");
                        continue;
                    }
                    let (msg, ctx, rnd, sig) = (
                        unhex(&t["msg"]),
                        unhex(&t["ctx"]),
                        unhex(&t["rnd"]),
                        unhex(&t["sig"]),
                    );
                    let valid = t["result"] == "valid";
                    if !valid && has_flag(t, "InvalidPrivateKey") {
                        let outcome = catch_unwind(AssertUnwindSafe(|| {
                            ml_dsa_call!(alg, sign_from_expanded(&sk, &msg, &ctx, &rnd))
                        }));
                        match outcome {
                            Err(_) => tally.known_limit(
                                "backend: a panic, not an error, on an expanded private key with a part out of range",
                            ),
                            Ok(None) => tally.case(label(t), || Ok(())),
                            Ok(Some(_)) => {
                                tally.case(label(t), || Err("accepted an invalid case".to_string()))
                            }
                        }
                        continue;
                    }
                    tally.case(label(t), || {
                        let made = ml_dsa_call!(alg, sign_from_expanded(&sk, &msg, &ctx, &rnd));
                        if !valid {
                            return expect(false, made.is_some(), String::new);
                        }
                        if !public_verify(alg, &pk, &msg, &sig, &ctx) {
                            return Err("the vector's signature does not verify".to_string());
                        }
                        match made {
                            Some(made) if made == sig => Ok(()),
                            Some(_) => Err("backend: a different signature".to_string()),
                            None => Err("backend: no signature".to_string()),
                        }
                    });
                }
            }
            assert_eq!(
                tally.known_limit_count(),
                2,
                "mldsa_{set}_sign_noseed_test: the backend's handling of out of range expanded keys changed"
            );
            failures.extend(tally.finish());
        }
        assert!(failures.is_empty(), "{} failure(s)", failures.len());
    }
}
