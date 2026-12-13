//! Project Wycheproof vectors for ML-KEM and ML-DSA.
//!
//! The ACVP vectors (`tests/acvp.rs`) show that normal inputs give the right
//! answers. These show what happens at the edges: encapsulation keys with
//! coefficients that are not reduced, ciphertexts and keys of the wrong
//! length, ciphertexts changed in each of their parts, signatures with hints
//! in the wrong order or coefficients over the limit, and signatures that
//! need many rejection steps.
//!
//! The vectors come from the `wycheproof` crate (a dev-dependency: it is in
//! nothing that this crate ships), so their version is pinned by Cargo.lock.
//! `tests/wycheproof/README.md` says which sets are used and which cannot be
//! with this crate's API.
//!
//! Without optimization the five tests take about 12 minutes together, so a
//! plain `cargo test` lists them as ignored. Run them with
//!
//!   cargo test --release --test wycheproof
//!
//! (about 35 seconds), and have CI do so.
#![cfg(feature = "sign")]

use paraxiom_pqc::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey, KemAlgorithm};
use paraxiom_pqc::sign::{self, SignAlgorithm, Signature, SigningKey, VerificationKey};
use wycheproof::TestResult;

fn bytes(field: &Option<wycheproof::ByteString>) -> Vec<u8> {
    field.as_ref().map(|b| b.to_vec()).unwrap_or_default()
}

const KEM: [(KemAlgorithm, &str); 3] = [
    (KemAlgorithm::MlKem512, "512"),
    (KemAlgorithm::MlKem768, "768"),
    (KemAlgorithm::MlKem1024, "1024"),
];

/// A seed gives the encapsulation key that the vector gives.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow without optimization: cargo test --release --test wycheproof"
)]
fn ml_kem_key_generation_from_a_seed() {
    use wycheproof::mlkem::{TestName, TestSet};
    let mut checked = 0;
    for (algorithm, name) in KEM {
        let set = TestSet::load(match name {
            "512" => TestName::MlKem512KeyGenSeed,
            "768" => TestName::MlKem768KeyGenSeed,
            _ => TestName::MlKem1024KeyGenSeed,
        })
        .unwrap();
        for test in set.test_groups.iter().flat_map(|g| &g.tests) {
            let dk = DecapsulationKey {
                algorithm,
                bytes: bytes(&test.seed),
            };
            let ek = kem::encapsulation_key(&dk).unwrap();
            assert_eq!(
                ek.bytes,
                bytes(&test.encaps_key),
                "ML-KEM-{name} keygen case {}",
                test.tc_id
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 300, "the number of cases in wycheproof 0.7.0");
}

/// Decapsulation gives the shared secret of the vector, also for the
/// ciphertexts that were changed (the secret is then the one of implicit
/// rejection), and refuses a ciphertext or a key of the wrong length.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow without optimization: cargo test --release --test wycheproof"
)]
fn ml_kem_decapsulation() {
    use wycheproof::mlkem::{TestName, TestSet};
    let (mut valid, mut invalid) = (0, 0);
    for (algorithm, name) in KEM {
        let set = TestSet::load(match name {
            "512" => TestName::MlKem512,
            "768" => TestName::MlKem768,
            _ => TestName::MlKem1024,
        })
        .unwrap();
        for test in set.test_groups.iter().flat_map(|g| &g.tests) {
            let case = format!(
                "ML-KEM-{name} decapsulation case {} ({})",
                test.tc_id, test.comment
            );
            let dk = DecapsulationKey {
                algorithm,
                bytes: bytes(&test.seed),
            };
            let ct = Ciphertext {
                algorithm,
                bytes: bytes(&test.ct),
            };
            let answer = kem::decapsulate(&dk, &ct);
            match test.result {
                TestResult::Valid => {
                    assert_eq!(
                        answer.expect(&case).bytes.to_vec(),
                        bytes(&test.shared_secret),
                        "{case}"
                    );
                    if test.encaps_key.is_some() {
                        assert_eq!(
                            kem::encapsulation_key(&dk).unwrap().bytes,
                            bytes(&test.encaps_key),
                            "{case}"
                        );
                    }
                    valid += 1;
                }
                TestResult::Invalid => {
                    assert!(answer.is_err(), "{case}: accepted");
                    invalid += 1;
                }
                TestResult::Acceptable => panic!("{case}: no case is marked acceptable in 0.7.0"),
            }
        }
    }
    assert_eq!(
        (valid, invalid),
        (483, 120),
        "the number of cases in wycheproof 0.7.0"
    );
}

/// An encapsulation key whose coefficients are not reduced modulo q, or of
/// the wrong length, is refused (FIPS 203, the modulus check); a good one
/// is accepted. The randomness of an encapsulation cannot be chosen through
/// this crate's API, so the ciphertext of the vector is not compared.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow without optimization: cargo test --release --test wycheproof"
)]
fn ml_kem_encapsulation_key_check() {
    use wycheproof::mlkem::{TestName, TestSet};
    let (mut valid, mut invalid) = (0, 0);
    for (algorithm, name) in KEM {
        let set = TestSet::load(match name {
            "512" => TestName::MlKem512Encaps,
            "768" => TestName::MlKem768Encaps,
            _ => TestName::MlKem1024Encaps,
        })
        .unwrap();
        for test in set.test_groups.iter().flat_map(|g| &g.tests) {
            let case = format!(
                "ML-KEM-{name} encapsulation case {} ({})",
                test.tc_id, test.comment
            );
            let ek = EncapsulationKey {
                algorithm,
                bytes: bytes(&test.encaps_key),
            };
            let answer = kem::encapsulate(&ek);
            match test.result {
                TestResult::Valid => {
                    answer.expect(&case);
                    valid += 1;
                }
                _ => {
                    assert!(answer.is_err(), "{case}: accepted");
                    invalid += 1;
                }
            }
        }
    }
    assert!(
        valid > 300 && invalid > 300,
        "{valid} valid, {invalid} invalid"
    );
}

const DSA: [(SignAlgorithm, &str); 3] = [
    (SignAlgorithm::MlDsa44, "44"),
    (SignAlgorithm::MlDsa65, "65"),
    (SignAlgorithm::MlDsa87, "87"),
];

/// Verification says what the vector says, for every case.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow without optimization: cargo test --release --test wycheproof"
)]
fn ml_dsa_verification() {
    use wycheproof::mldsa_verify::{TestName, TestSet};
    let (mut valid, mut invalid) = (0, 0);
    for (algorithm, name) in DSA {
        let set = TestSet::load(match name {
            "44" => TestName::MlDsa44Verify,
            "65" => TestName::MlDsa65Verify,
            _ => TestName::MlDsa87Verify,
        })
        .unwrap();
        for group in &set.test_groups {
            let vk = VerificationKey {
                algorithm,
                bytes: group.pubkey.to_vec(),
            };
            for test in &group.tests {
                let case = format!(
                    "ML-DSA-{name} verification case {} ({})",
                    test.tc_id, test.comment
                );
                let sig = Signature {
                    algorithm,
                    bytes: test.sig.to_vec(),
                };
                let answer = sign::verify_with_context(&vk, &test.msg, &sig, &bytes(&test.ctx));
                match test.result {
                    TestResult::Valid => {
                        assert_eq!(answer.ok(), Some(true), "{case}: refused");
                        valid += 1;
                    }
                    _ => {
                        // refused: `false`, or an error for a wrong length
                        assert_ne!(answer.ok(), Some(true), "{case}: accepted");
                        invalid += 1;
                    }
                }
            }
        }
    }
    assert!(
        valid > 200 && invalid > 300,
        "{valid} valid, {invalid} invalid"
    );
}

/// A seed gives the public key of the vector and, where the vector is a
/// deterministic signature of a message without a context, the very
/// signature of the vector. Signatures with a context or with given
/// randomness are checked by verification (this crate signs
/// deterministically only without a context, and takes no randomness from
/// the caller). A seed of the wrong length and a context that is too long
/// are refused.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow without optimization: cargo test --release --test wycheproof"
)]
fn ml_dsa_signing_from_a_seed() {
    use wycheproof::mldsa_sign::{TestFlag, TestName, TestSet};
    let (mut same, mut verified, mut refused, mut internal) = (0, 0, 0, 0);
    for (algorithm, name) in DSA {
        let set = TestSet::load(match name {
            "44" => TestName::MlDsa44SignSeed,
            "65" => TestName::MlDsa65SignSeed,
            _ => TestName::MlDsa87SignSeed,
        })
        .unwrap();
        for group in &set.test_groups {
            let sk = SigningKey {
                algorithm,
                bytes: bytes(&group.privseed),
            };
            let vk = sign::verification_key(&sk);
            if let (Ok(vk), Some(expected)) = (&vk, &group.pubkey) {
                assert_eq!(
                    vk.bytes,
                    expected.to_vec(),
                    "ML-DSA-{name}: the public key of a seed"
                );
            }
            for test in &group.tests {
                let case = format!(
                    "ML-DSA-{name} signing case {} ({})",
                    test.tc_id, test.comment
                );
                let ctx = bytes(&test.ctx);
                let Some(msg) = &test.msg else {
                    // the internal interface (a prepared mu): not in this crate's API
                    assert!(test.flags.contains(&TestFlag::Internal), "{case}");
                    internal += 1;
                    continue;
                };
                if test.result != TestResult::Valid {
                    assert!(
                        sign::sign_with_context(&sk, msg, &ctx).is_err(),
                        "{case}: signed"
                    );
                    refused += 1;
                    continue;
                }
                let vk = vk.as_ref().expect(&case);
                let sig = Signature {
                    algorithm,
                    bytes: test.sig.to_vec(),
                };
                assert_eq!(
                    sign::verify_with_context(vk, msg, &sig, &ctx).ok(),
                    Some(true),
                    "{case}"
                );
                verified += 1;
                if ctx.is_empty() && test.rnd.is_none() {
                    let ours = sign::sign_deterministic_dangerous(&sk, msg).expect(&case);
                    assert_eq!(ours.bytes, test.sig.to_vec(), "{case}: another signature");
                    same += 1;
                }
            }
        }
    }
    assert!(
        same > 150 && verified > same && refused >= 12 && internal > 0,
        "{same} same, {verified} verified, {refused} refused, {internal} internal"
    );
    println!("ML-DSA signing: {same} signatures identical, {verified} verified, {refused} refused, {internal} internal cases not applicable");
}
