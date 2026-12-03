//! The key containers against the example keys printed in RFC 9935 (ML-KEM) and RFC 9881
//! (ML-DSA). The examples are in `tests/key_containers/`, one hexadecimal DER value per file.

use paraxiom_pqc::kem::{self, DecapsulationKey, EncapsulationKey, KemAlgorithm};
use paraxiom_pqc::key_containers::*;

fn unhex(text: &str) -> Vec<u8> {
    let t = text.trim();
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).expect("hexadecimal")).collect()
}

macro_rules! example {
    ($name:literal) => {
        unhex(include_str!(concat!("key_containers/", $name, ".hex")))
    };
}

/// The seed every private key example of both RFCs is made from: 00 01 02 ...
fn counting_seed(len: usize) -> Vec<u8> {
    (0..len as u8).collect()
}

struct Example<A> {
    algorithm: A,
    seed: Vec<u8>,
    expanded: Vec<u8>,
    both: Vec<u8>,
    public: Vec<u8>,
}

fn kem_examples() -> Vec<Example<KemAlgorithm>> {
    vec![
        Example {
            algorithm: KemAlgorithm::MlKem512,
            seed: example!("rfc9935-ml-kem-512-private-seed"),
            expanded: example!("rfc9935-ml-kem-512-private-expanded"),
            both: example!("rfc9935-ml-kem-512-private-both"),
            public: example!("rfc9935-ml-kem-512-public"),
        },
        Example {
            algorithm: KemAlgorithm::MlKem768,
            seed: example!("rfc9935-ml-kem-768-private-seed"),
            expanded: example!("rfc9935-ml-kem-768-private-expanded"),
            both: example!("rfc9935-ml-kem-768-private-both"),
            public: example!("rfc9935-ml-kem-768-public"),
        },
        Example {
            algorithm: KemAlgorithm::MlKem1024,
            seed: example!("rfc9935-ml-kem-1024-private-seed"),
            expanded: example!("rfc9935-ml-kem-1024-private-expanded"),
            both: example!("rfc9935-ml-kem-1024-private-both"),
            public: example!("rfc9935-ml-kem-1024-public"),
        },
    ]
}

/// Either the reader refuses `bytes`, or it reads a key whose container is exactly `bytes`.
/// A reader with that property accepts one encoding per key and nothing else.
fn refused_or_canonical<K, E>(bytes: &[u8], read: impl Fn(&[u8]) -> Result<K, E>, write: impl Fn(&K) -> Vec<u8>) {
    if let Ok(key) = read(bytes) {
        assert_eq!(write(&key), bytes, "a container was read that is not the one its key is written as");
    }
}

/// Every truncation and every byte appended is refused; a changed byte is refused or canonical.
fn strictness<K, E: std::fmt::Debug>(valid: &[u8], read: impl Fn(&[u8]) -> Result<K, E>, write: impl Fn(&K) -> Vec<u8>) {
    assert_eq!(write(&read(valid).expect("the valid container is read")), valid);
    for cut in 0..valid.len() {
        assert!(read(&valid[..cut]).is_err(), "a container cut at {cut} bytes was read");
    }
    let mut longer = valid.to_vec();
    longer.push(0);
    assert!(read(&longer).is_err(), "a container with a byte added at the end was read");
    for at in 0..valid.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut changed = valid.to_vec();
            changed[at] ^= mask;
            refused_or_canonical(&changed, &read, &write);
        }
    }
}

/// Where `part` lies in `whole`.
fn position(whole: &[u8], part: &[u8]) -> usize {
    whole.windows(part.len()).position(|w| w == part).expect("the part is in the container")
}

/// For a container with both a seed and an expanded key that agree, whose seed is `seed`:
/// no change of one byte is read. A change inside the seed or inside the expanded key is
/// refused as a disagreement between the two. `step` thins the positions tried inside the
/// expanded key (1 tries every byte).
fn no_changed_byte_of_the_both_form_is_read<K>(
    both: &[u8],
    seed: &[u8],
    step: usize,
    read: impl Fn(&[u8]) -> Result<K, ContainerError>,
) {
    let seed_at = position(both, seed);
    // After the seed: the tag and the three length bytes of the expanded key, then the key.
    let expanded_at = seed_at + seed.len() + 4;
    let mut tried = 0;
    for at in (0..expanded_at).chain((expanded_at..both.len()).step_by(step)).chain([both.len() - 1]) {
        let mut changed = both.to_vec();
        changed[at] ^= 0x01;
        let outcome = read(&changed);
        assert!(outcome.is_err(), "a container changed at byte {at} was read");
        let in_seed = (seed_at..seed_at + seed.len()).contains(&at);
        if in_seed || at >= expanded_at {
            assert!(
                matches!(outcome, Err(ContainerError::SeedAndExpandedDisagree)),
                "byte {at}: {:?}",
                outcome.err()
            );
        }
        tried += 1;
    }
    assert!(tried > expanded_at + (both.len() - expanded_at) / step);
}

// ---------------------------------------------------------------- ML-KEM, RFC 9935

#[test]
fn the_rfc_9935_seed_keys_are_read_and_written_back_byte_for_byte() {
    for e in kem_examples() {
        let dk = decapsulation_key_from_pkcs8(&e.seed).expect("seed form is read");
        assert_eq!(dk.algorithm, e.algorithm);
        assert_eq!(dk.bytes, counting_seed(64));
        assert_eq!(*decapsulation_key_to_pkcs8(&dk).unwrap(), e.seed);
    }
}

#[test]
fn the_rfc_9935_public_keys_are_read_and_written_back_byte_for_byte() {
    for e in kem_examples() {
        let ek = encapsulation_key_from_spki(&e.public).expect("public key is read");
        assert_eq!(ek.algorithm, e.algorithm);
        assert_eq!(encapsulation_key_to_spki(&ek).unwrap(), e.public);
    }
}

/// The private and public examples of the RFC belong together: what is sealed to the public
/// key is opened by the private key.
#[test]
fn each_rfc_9935_private_key_opens_what_was_sealed_to_its_public_key() {
    for e in kem_examples() {
        let ek = encapsulation_key_from_spki(&e.public).unwrap();
        let dk = decapsulation_key_from_pkcs8(&e.seed).unwrap();
        let (ct, sealed) = kem::encapsulate(&ek).unwrap();
        let opened = kem::decapsulate(&dk, &ct).unwrap();
        assert_eq!(sealed.bytes, opened.bytes);
    }
}

#[test]
fn the_expanded_form_alone_is_refused_for_ml_kem() {
    for e in kem_examples() {
        assert!(matches!(decapsulation_key_from_pkcs8(&e.expanded), Err(ContainerError::FormNotAccepted(_))));
    }
}

#[test]
fn the_rfc_9935_keys_with_both_are_read_as_their_seed() {
    for e in kem_examples() {
        let key = decapsulation_key_from_pkcs8(&e.both).expect("the RFC's seed and expanded key agree");
        assert_eq!(key.algorithm, e.algorithm);
        assert_eq!(key.bytes, counting_seed(64));
        // What is written back is the seed form: the RFC's own seed example, byte for byte.
        assert_eq!(decapsulation_key_to_pkcs8(&key).unwrap().to_vec(), e.seed);
    }
}

#[test]
fn an_ml_kem_seed_and_expanded_key_that_disagree_are_refused() {
    for e in kem_examples() {
        no_changed_byte_of_the_both_form_is_read(&e.both, &counting_seed(64), 1, decapsulation_key_from_pkcs8);
    }
}

#[test]
fn an_ml_kem_expanded_key_of_another_parameter_set_is_refused_by_its_length() {
    // The ML-KEM-512 container relabelled ML-KEM-768 (the last byte of the algorithm
    // identifier): the seed is fine, the expanded key is 1632 bytes where 2400 are due.
    let mut relabelled = kem_examples().remove(0).both;
    assert_eq!(relabelled[19], 1);
    relabelled[19] = 2;
    assert_eq!(
        decapsulation_key_from_pkcs8(&relabelled).err(),
        Some(ContainerError::InvalidKeySize { got: 1632, expected: 2400 })
    );
}

#[test]
fn ml_kem_containers_are_read_strictly() {
    for e in kem_examples() {
        strictness(&e.seed, decapsulation_key_from_pkcs8, |k: &DecapsulationKey| decapsulation_key_to_pkcs8(k).unwrap().to_vec());
        strictness(&e.public, encapsulation_key_from_spki, |k: &EncapsulationKey| encapsulation_key_to_spki(k).unwrap());
    }
}

#[test]
fn a_fresh_ml_kem_key_pair_survives_its_containers() {
    for algorithm in [KemAlgorithm::MlKem512, KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
        let pair = kem::keypair(algorithm).unwrap();
        let ek = encapsulation_key_from_spki(&encapsulation_key_to_spki(&pair.ek).unwrap()).unwrap();
        let dk = decapsulation_key_from_pkcs8(&decapsulation_key_to_pkcs8(&pair.dk).unwrap()).unwrap();
        assert_eq!((ek.algorithm, &ek.bytes), (algorithm, &pair.ek.bytes));
        assert_eq!((dk.algorithm, &dk.bytes), (algorithm, &pair.dk.bytes));
    }
}

#[test]
fn an_ml_kem_key_of_the_wrong_length_is_not_written() {
    let short = EncapsulationKey { algorithm: KemAlgorithm::MlKem768, bytes: vec![0; 1183] };
    assert_eq!(encapsulation_key_to_spki(&short), Err(ContainerError::InvalidKeySize { got: 1183, expected: 1184 }));
    let short = DecapsulationKey { algorithm: KemAlgorithm::MlKem768, bytes: vec![0; 63] };
    assert_eq!(decapsulation_key_to_pkcs8(&short).map(|_| ()), Err(ContainerError::InvalidKeySize { got: 63, expected: 64 }));
}

/// A public key container whose key is too short for its parameter set is refused with the
/// length that was expected. Built by hand: ML-KEM-512's identifier over 799 key bytes.
#[test]
fn a_public_key_of_the_wrong_length_is_refused_with_the_expected_length() {
    let mut der = vec![0x30, 0x82, 0x03, 0x31, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
    der.extend_from_slice(&[0x03, 0x82, 0x03, 0x20, 0x00]);
    der.extend_from_slice(&[0u8; 799]);
    assert_eq!(encapsulation_key_from_spki(&der).map(|_| ()), Err(ContainerError::InvalidKeySize { got: 799, expected: 800 }));
}

#[test]
fn a_length_that_is_not_in_its_shortest_form_is_refused() {
    let valid = example!("rfc9935-ml-kem-512-private-seed");
    assert_eq!(&valid[..2], &[0x30, 0x54]);
    // The same content with its outer length written on two bytes (0x81 0x54) instead of one.
    let mut padded = vec![0x30, 0x81, 0x54];
    padded.extend_from_slice(&valid[2..]);
    assert_eq!(decapsulation_key_from_pkcs8(&padded).map(|_| ()), Err(ContainerError::Malformed("length not in its shortest form")));
}

/// Nothing may follow the private key inside the container. Built by hand: the RFC's seed
/// example with an empty attributes field (`a0 00`) added, and the outer length raised by two.
#[test]
fn a_private_key_container_with_attributes_is_refused() {
    let mut with_attributes = example!("rfc9935-ml-kem-512-private-seed");
    with_attributes[1] += 2;
    with_attributes.extend_from_slice(&[0xa0, 0x00]);
    assert!(matches!(decapsulation_key_from_pkcs8(&with_attributes), Err(ContainerError::Malformed(_))));
}

// ---------------------------------------------------------------- ML-DSA, RFC 9881

#[cfg(feature = "sign")]
mod ml_dsa {
    use super::*;
    use paraxiom_pqc::sign::{self, SignAlgorithm, SigningKey, VerificationKey};

    fn dsa_examples() -> Vec<Example<SignAlgorithm>> {
        vec![
            Example {
                algorithm: SignAlgorithm::MlDsa44,
                seed: example!("rfc9881-ml-dsa-44-private-seed"),
                expanded: example!("rfc9881-ml-dsa-44-private-expanded"),
                both: example!("rfc9881-ml-dsa-44-private-both"),
                public: example!("rfc9881-ml-dsa-44-public"),
            },
            Example {
                algorithm: SignAlgorithm::MlDsa65,
                seed: example!("rfc9881-ml-dsa-65-private-seed"),
                expanded: example!("rfc9881-ml-dsa-65-private-expanded"),
                both: example!("rfc9881-ml-dsa-65-private-both"),
                public: example!("rfc9881-ml-dsa-65-public"),
            },
            Example {
                algorithm: SignAlgorithm::MlDsa87,
                seed: example!("rfc9881-ml-dsa-87-private-seed"),
                expanded: example!("rfc9881-ml-dsa-87-private-expanded"),
                both: example!("rfc9881-ml-dsa-87-private-both"),
                public: example!("rfc9881-ml-dsa-87-public"),
            },
        ]
    }

    #[test]
    fn the_rfc_9881_seed_keys_are_read_and_written_back_byte_for_byte() {
        for e in dsa_examples() {
            let sk = signing_key_from_pkcs8(&e.seed).expect("seed form is read");
            assert_eq!(sk.algorithm, e.algorithm);
            assert_eq!(sk.bytes, counting_seed(32));
            assert_eq!(*signing_key_to_pkcs8(&sk).unwrap(), e.seed);
        }
    }

    #[test]
    fn the_rfc_9881_public_keys_are_read_and_written_back_byte_for_byte() {
        for e in dsa_examples() {
            let vk = verification_key_from_spki(&e.public).expect("public key is read");
            assert_eq!(vk.algorithm, e.algorithm);
            assert_eq!(verification_key_to_spki(&vk).unwrap(), e.public);
        }
    }

    /// The private and public examples of the RFC belong together: a signature made with the
    /// private key verifies under the public key, and not on another message.
    #[test]
    fn a_signature_by_each_rfc_9881_private_key_verifies_under_its_public_key() {
        for e in dsa_examples() {
            let sk = signing_key_from_pkcs8(&e.seed).unwrap();
            let vk = verification_key_from_spki(&e.public).unwrap();
            let signature = sign::sign(&sk, b"key containers").unwrap();
            assert!(sign::verify(&vk, b"key containers", &signature).unwrap());
            assert!(!sign::verify(&vk, b"another message", &signature).unwrap_or(false));
        }
    }

    #[test]
    fn the_expanded_form_alone_is_refused_for_ml_dsa() {
        for e in dsa_examples() {
            assert!(matches!(signing_key_from_pkcs8(&e.expanded), Err(ContainerError::FormNotAccepted(_))));
        }
    }

    #[test]
    fn the_rfc_9881_keys_with_both_are_read_as_their_seed() {
        for e in dsa_examples() {
            let key = signing_key_from_pkcs8(&e.both).expect("the RFC's seed and expanded key agree");
            assert_eq!(key.algorithm, e.algorithm);
            assert_eq!(key.bytes, counting_seed(32));
            assert_eq!(signing_key_to_pkcs8(&key).unwrap().to_vec(), e.seed);
        }
    }

    #[test]
    fn an_ml_dsa_seed_and_expanded_key_that_disagree_are_refused() {
        // Every byte up to the expanded key, then one byte in seven of it (rebuilding an ML-DSA
        // key for each of its 2560 to 4896 bytes is slow in a debug build).
        for e in dsa_examples() {
            no_changed_byte_of_the_both_form_is_read(&e.both, &counting_seed(32), 7, signing_key_from_pkcs8);
        }
    }

    #[test]
    fn an_ml_dsa_expanded_key_of_another_parameter_set_is_refused_by_its_length() {
        // The ML-DSA-44 container relabelled ML-DSA-65: 2560 bytes where 4032 are due.
        let mut relabelled = dsa_examples().remove(0).both;
        assert_eq!(relabelled[19], 17);
        relabelled[19] = 18;
        assert_eq!(
            signing_key_from_pkcs8(&relabelled).err(),
            Some(ContainerError::InvalidKeySize { got: 2560, expected: 4032 })
        );
    }

    #[test]
    fn ml_dsa_containers_are_read_strictly() {
        for e in dsa_examples() {
            strictness(&e.seed, signing_key_from_pkcs8, |k: &SigningKey| signing_key_to_pkcs8(k).unwrap().to_vec());
            strictness(&e.public, verification_key_from_spki, |k: &VerificationKey| verification_key_to_spki(k).unwrap());
        }
    }

    #[test]
    fn a_fresh_ml_dsa_key_pair_survives_its_containers() {
        for algorithm in [SignAlgorithm::MlDsa44, SignAlgorithm::MlDsa65, SignAlgorithm::MlDsa87] {
            let pair = sign::keypair(algorithm).unwrap();
            let vk = verification_key_from_spki(&verification_key_to_spki(&pair.vk).unwrap()).unwrap();
            let sk = signing_key_from_pkcs8(&signing_key_to_pkcs8(&pair.sk).unwrap()).unwrap();
            assert_eq!((vk.algorithm, &vk.bytes), (algorithm, &pair.vk.bytes));
            assert_eq!((sk.algorithm, &sk.bytes), (algorithm, &pair.sk.bytes));
        }
    }

    /// A container of one family given to the reader of the other is refused as another
    /// algorithm, not misread.
    #[test]
    fn a_key_of_one_family_is_refused_by_the_reader_of_the_other() {
        let kem = &kem_examples()[2];
        let dsa = &dsa_examples()[2];
        assert_eq!(verification_key_from_spki(&kem.public).map(|_| ()), Err(ContainerError::OtherAlgorithm));
        assert_eq!(signing_key_from_pkcs8(&kem.seed).map(|_| ()), Err(ContainerError::OtherAlgorithm));
        assert_eq!(encapsulation_key_from_spki(&dsa.public).map(|_| ()), Err(ContainerError::OtherAlgorithm));
        assert_eq!(decapsulation_key_from_pkcs8(&dsa.seed).map(|_| ()), Err(ContainerError::OtherAlgorithm));
    }

    #[test]
    fn keys_of_the_other_signature_algorithms_are_not_written() {
        let pair = sign::keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        assert_eq!(verification_key_to_spki(&pair.vk), Err(ContainerError::AlgorithmNotHandled));
        assert_eq!(signing_key_to_pkcs8(&pair.sk).map(|_| ()), Err(ContainerError::AlgorithmNotHandled));
    }
}
