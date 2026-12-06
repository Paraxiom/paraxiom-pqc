//! Kani harnesses; see README.md.
#![cfg_attr(not(kani), allow(dead_code))]

#[cfg(kani)]
mod falcon_gate {
    /// The public constant agrees with the target condition it documents.
    #[kani::proof]
    fn falcon_gate_matches_target() {
        let expected = (cfg!(any(target_arch = "x86", target_arch = "x86_64"))
            && cfg!(target_feature = "sse2"))
            || (cfg!(target_arch = "aarch64") && cfg!(target_feature = "neon"));
        assert_eq!(paraxiom_pqc::sign::FALCON_SIGNING_AVAILABLE, expected);
    }
}

/// What `zeroize()` leaves in the allocation of the three secret types.
///
/// An earlier version of these harnesses checked the buffer inside a `#[global_allocator]` at
/// deallocation. Kani 0.67 models heap memory itself and does not call a global allocator, so
/// those checks never ran (the "buffer was released" assertion failed). These harnesses instead
/// read the allocation, through a raw pointer, after `zeroize()` and before the value is
/// dropped. The `Drop` impl that calls `zeroize()` comes from `#[derive(ZeroizeOnDrop)]`;
/// that it runs and clears the buffer at deallocation is checked at run time by
/// tests/zeroize.rs (a watching allocator), not here.
#[cfg(kani)]
mod zeroize_clears_allocation {
    use paraxiom_pqc::kem::{DecapsulationKey, KemAlgorithm, SharedSecret};
    use paraxiom_pqc::sign::{SignAlgorithm, SigningKey};
    use zeroize::Zeroize;

    const MAX_LEN: usize = 4;
    const MAX_SPARE: usize = 2;

    /// A buffer of symbolic length (up to MAX_LEN), symbolic contents and symbolic spare
    /// capacity (up to MAX_SPARE), with the spare capacity filled with symbolic bytes too.
    fn any_buffer() -> Vec<u8> {
        let len: usize = kani::any();
        let spare: usize = kani::any();
        kani::assume(len <= MAX_LEN && spare <= MAX_SPARE && len + spare > 0);
        let mut v: Vec<u8> = Vec::with_capacity(len + spare);
        let mut i = 0;
        while i < len + spare {
            v.push(kani::any());
            i += 1;
        }
        v.truncate(len); // keeps the bytes past len in the allocation
        v
    }

    /// Every byte of the `cap`-byte allocation at `p` is zero. The allocation must be live.
    fn all_zero(p: *const u8, cap: usize) {
        let mut i = 0;
        while i < cap {
            // SAFETY: `p` is a live allocation of `cap` initialised bytes (see callers).
            assert!(
                unsafe { *p.add(i) } == 0,
                "a byte of the allocation was not cleared"
            );
            i += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn decapsulation_key_zeroize_clears_every_byte() {
        let mut dk = DecapsulationKey {
            algorithm: KemAlgorithm::MlKem768,
            bytes: any_buffer(),
        };
        let (p, cap) = (dk.bytes.as_ptr(), dk.bytes.capacity());
        dk.zeroize();
        // zeroize() keeps the allocation (it clears and empties the Vec), so `p` is still live.
        assert!(dk.bytes.as_ptr() == p && dk.bytes.capacity() == cap && dk.bytes.is_empty());
        all_zero(p, cap);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn shared_secret_zeroize_clears_every_byte() {
        let mut ss = SharedSecret {
            bytes: any_buffer(),
        };
        let (p, cap) = (ss.bytes.as_ptr(), ss.bytes.capacity());
        ss.zeroize();
        assert!(ss.bytes.as_ptr() == p && ss.bytes.capacity() == cap && ss.bytes.is_empty());
        all_zero(p, cap);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn signing_key_zeroize_clears_every_byte() {
        let mut sk = SigningKey {
            algorithm: SignAlgorithm::MlDsa65,
            bytes: any_buffer(),
        };
        let (p, cap) = (sk.bytes.as_ptr(), sk.bytes.capacity());
        sk.zeroize();
        assert!(sk.bytes.as_ptr() == p && sk.bytes.capacity() == cap && sk.bytes.is_empty());
        all_zero(p, cap);
    }

    /// Control: `clear()` on a plain Vec does not clear its bytes, so the check must fail.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::should_panic]
    fn control_vec_clear_does_not_clear_bytes() {
        let mut v = any_buffer();
        let (p, cap) = (v.as_ptr(), v.capacity());
        v.clear();
        all_zero(p, cap);
    }
}

/// Length checks on the parsing entry points, and the combiner's policy rules.
///
/// The length runs over a range in a loop, concrete in each iteration, with symbolic contents;
/// the algorithm is concrete too. With a symbolic length (or a symbolic algorithm label) CBMC
/// also explores the cryptographic code that the length check rules out, and the harnesses did
/// not finish: the symbolic Falcon harness was stopped after more than 30 minutes.
///
/// Two harnesses written in this concrete form were run on 2026-10-15 and timed out at the
/// 15-minute harness timeout, and were removed: `kem::decapsulate` refusing ML-KEM-768 seeds of
/// lengths 0 to 80 other than 64 (it reached length 10), and ML-DSA-65 signing refusing seeds of
/// lengths 0 to 40 other than 32 through the three signing functions (it reached length 11).
/// In both, CBMC still explored the backend (SHA-3, key expansion). Wrong lengths there are
/// covered by the property tests (`kem_wrong_lengths_are_errors`,
/// `wrong_length_signing_key_is_an_error`) and the fuzz targets, which test and do not prove.
#[cfg(kani)]
mod length_checks {
    use paraxiom_pqc::combiner::{Mechanism, Policy, Secret, MIN_SECRET_LEN};
    use paraxiom_pqc::sign::{self, SignAlgorithm, Signature, VerificationKey};

    /// `len` bytes (concrete) of symbolic contents, `len <= N`.
    fn any_bytes_of_len<const N: usize>(len: usize) -> Vec<u8> {
        let all: [u8; N] = kani::any();
        all[..len].to_vec()
    }

    /// `falcon::verify` refuses a public key of each length 0 to 32 (Falcon-512 keys are 897
    /// bytes), whatever its contents (header byte included) and an 8-byte symbolic signature;
    /// so does `sign::verify` under each Falcon label (`Ok(false)`). The length is concrete in
    /// each loop iteration.
    #[kani::proof]
    #[kani::unwind(34)]
    fn falcon_verify_refuses_a_short_key() {
        let mut len = 0;
        while len <= 32 {
            let vk = any_bytes_of_len::<32>(len);
            let sig = any_bytes_of_len::<8>(8);
            assert!(!paraxiom_pqc::falcon::verify(&vk, b"m", &sig));
            for label in [SignAlgorithm::Falcon512, SignAlgorithm::Falcon1024] {
                let r = sign::verify(
                    &VerificationKey {
                        algorithm: label,
                        bytes: vk.clone(),
                    },
                    b"m",
                    &Signature {
                        algorithm: label,
                        bytes: sig.clone(),
                    },
                );
                assert!(matches!(r, Ok(false)));
            }
            len += 1;
        }
    }

    /// ML-DSA-44 verification refuses a signature of each length 0 to 16 (the right one is
    /// 2420), with any contents. The unwinding bound is 2421 because ml-dsa builds a
    /// 2420-element array while parsing, whatever the input length.
    #[kani::proof]
    #[kani::unwind(2421)]
    fn ml_dsa_verify_refuses_a_signature_of_the_wrong_length() {
        let mut len = 0;
        while len <= 16 {
            let sig = Signature {
                algorithm: SignAlgorithm::MlDsa44,
                bytes: any_bytes_of_len::<16>(len),
            };
            let vk = VerificationKey {
                algorithm: SignAlgorithm::MlDsa44,
                bytes: Vec::new(),
            };
            assert!(sign::verify(&vk, b"m", &sig).is_err());
            len += 1;
        }
    }

    /// SLH-DSA-SHAKE-128f verification refuses a verification key of each length 0 to 40 other
    /// than 32, with any contents.
    #[kani::proof]
    #[kani::unwind(42)]
    fn slh_dsa_verify_refuses_a_key_of_the_wrong_length() {
        let mut len = 0;
        while len <= 40 {
            if len != 32 {
                let vk = VerificationKey {
                    algorithm: SignAlgorithm::SlhDsaShake128f,
                    bytes: any_bytes_of_len::<40>(len),
                };
                let sig = Signature {
                    algorithm: SignAlgorithm::SlhDsaShake128f,
                    bytes: Vec::new(),
                };
                assert!(sign::verify(&vk, b"m", &sig).is_err());
            }
            len += 1;
        }
    }

    fn any_mechanism() -> Mechanism {
        match kani::any::<u8>() % 5 {
            0 => Mechanism::Qkd,
            1 => Mechanism::MlKem512,
            2 => Mechanism::MlKem768,
            3 => Mechanism::MlKem1024,
            _ => Mechanism::PreShared,
        }
    }

    /// `Policy::new` on any list of up to 4 mechanisms (symbolic length and contents):
    /// accepted exactly when the list is not empty and has no duplicate, and then it keeps the
    /// list as given.
    #[kani::proof]
    #[kani::unwind(6)]
    fn policy_new_accepts_exactly_nonempty_lists_without_duplicates() {
        let all = [
            any_mechanism(),
            any_mechanism(),
            any_mechanism(),
            any_mechanism(),
        ];
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let list = &all[..n];
        let mut dup = false;
        let mut i = 0;
        while i < n {
            let mut j = 0;
            while j < i {
                if list[i] == list[j] {
                    dup = true;
                }
                j += 1;
            }
            i += 1;
        }
        match Policy::new(list) {
            Ok(p) => {
                assert!(n > 0 && !dup);
                assert!(p.mechanisms() == list);
            }
            Err(_) => assert!(n == 0 || dup),
        }
    }

    /// `Policy::combine`, for the policy (QKD, ML-KEM-768), refuses secrets that do not match
    /// it one for one: every count 0 to 3 and every pair of mechanisms other than the policy's
    /// own (with lengths that would otherwise be accepted), a QKD secret of each length 0 to 15
    /// (MIN_SECRET_LEN is 16), and an ML-KEM secret of each length 0 to 40 other than 32. The
    /// secret bytes are symbolic; counts, mechanisms and lengths are enumerated.
    #[kani::proof]
    #[kani::unwind(42)]
    fn combine_refuses_secrets_that_do_not_match_the_policy() {
        const ALL: [Mechanism; 5] = [
            Mechanism::Qkd,
            Mechanism::MlKem512,
            Mechanism::MlKem768,
            Mechanism::MlKem1024,
            Mechanism::PreShared,
        ];
        let policy = Policy::new(&[Mechanism::Qkd, Mechanism::MlKem768]).unwrap();
        let a: [u8; 40] = kani::any();
        let b: [u8; 40] = kani::any();
        for ma in ALL {
            for mb in ALL {
                let pool = [
                    Secret::new(ma, &a[..16]),
                    Secret::new(mb, &b[..32]),
                    Secret::new(ma, &a[..16]),
                ];
                for count in 0..=3 {
                    if count == 2 && ma == Mechanism::Qkd && mb == Mechanism::MlKem768 {
                        continue;
                    }
                    assert!(policy.combine(&pool[..count], b"").is_err());
                }
            }
        }
        let mut len = 0;
        while len <= 40 {
            if len < MIN_SECRET_LEN {
                let s = [
                    Secret::new(Mechanism::Qkd, &a[..len]),
                    Secret::new(Mechanism::MlKem768, &b[..32]),
                ];
                assert!(policy.combine(&s, b"").is_err());
            }
            if len != 32 {
                let s = [
                    Secret::new(Mechanism::Qkd, &a[..16]),
                    Secret::new(Mechanism::MlKem768, &b[..len]),
                ];
                assert!(policy.combine(&s, b"").is_err());
            }
            len += 1;
        }
    }
}

/// Length checks of `sign::verification_key`, which rebuilds a public key from a private key
/// (since 0.3.1).
///
/// Same form as `length_checks`: the length and the algorithm are concrete in each call and
/// the contents are symbolic. The function checks the length before it calls the backend. A
/// key of the right length is not covered here: that is the cryptographic computation.
///
/// Each harness makes few calls: versions with 98 to 408 calls timed out at 15 minutes
/// (2026-12-06). A harness in this form for `kem::encapsulation_key` (seeds of lengths 0 to 80
/// other than 64) timed out at 10 minutes on the same day and was removed: CBMC explored the
/// ML-KEM backend (SHA-3), as it had for `kem::decapsulate`. Wrong lengths there are covered
/// by the property test `kem_encapsulation_key_from_any_seed` and the fuzz target
/// `rebuild_encapsulation_key`, which test and do not prove.
#[cfg(kani)]
mod rebuild_length_checks {
    use paraxiom_pqc::sign::{self, SignAlgorithm, SigningKey};
    use paraxiom_pqc::PqcError;

    /// `sign::verification_key` on `len` bytes (concrete) of symbolic contents, `len <= N`.
    fn rebuild<const N: usize>(
        algorithm: SignAlgorithm,
        len: usize,
    ) -> Result<sign::VerificationKey, PqcError> {
        let all: [u8; N] = kani::any();
        sign::verification_key(&SigningKey {
            algorithm,
            bytes: all[..len].to_vec(),
        })
    }

    /// An ML-DSA-65 signing key (a seed) of each length 0 to 40 other than 32 is refused with
    /// `InvalidKeySize`, whatever its contents; so are seeds of 31 and 33 bytes for ML-DSA-44
    /// and ML-DSA-87.
    #[kani::proof]
    #[kani::unwind(42)]
    fn verification_key_refuses_an_ml_dsa_seed_of_the_wrong_length() {
        let mut len = 0;
        while len <= 40 {
            if len != 32 {
                assert!(matches!(
                    rebuild::<40>(SignAlgorithm::MlDsa65, len),
                    Err(PqcError::InvalidKeySize { expected: 32, .. })
                ));
            }
            len += 1;
        }
        for algorithm in [SignAlgorithm::MlDsa44, SignAlgorithm::MlDsa87] {
            for len in [31, 33] {
                assert!(matches!(
                    rebuild::<40>(algorithm, len),
                    Err(PqcError::InvalidKeySize { expected: 32, .. })
                ));
            }
        }
    }

    /// An SLH-DSA signing key one byte shorter or longer than the right length (64 bytes for
    /// SHAKE-128f, 128 for SHAKE-256s and SHAKE-256f), empty, of the length of its own
    /// verification key, or of the other sets' length, is refused with `InvalidKeySize`,
    /// whatever its contents.
    #[kani::proof]
    #[kani::unwind(132)]
    fn verification_key_refuses_an_slh_dsa_key_of_the_wrong_length() {
        for len in [0, 32, 63, 65, 128] {
            assert!(matches!(
                rebuild::<129>(SignAlgorithm::SlhDsaShake128f, len),
                Err(PqcError::InvalidKeySize { expected: 64, .. })
            ));
        }
        for algorithm in [
            SignAlgorithm::SlhDsaShake256s,
            SignAlgorithm::SlhDsaShake256f,
        ] {
            for len in [0, 64, 127, 129] {
                assert!(matches!(
                    rebuild::<129>(algorithm, len),
                    Err(PqcError::InvalidKeySize { expected: 128, .. })
                ));
            }
        }
    }

    /// A Falcon signing key of each length 0 to 16 (the right ones are 1281 and 2305 bytes)
    /// is refused under each Falcon label, whatever its contents.
    #[kani::proof]
    #[kani::unwind(64)]
    fn verification_key_refuses_a_short_falcon_key() {
        for algorithm in [SignAlgorithm::Falcon512, SignAlgorithm::Falcon1024] {
            let mut len = 0;
            while len <= 16 {
                assert!(rebuild::<16>(algorithm, len).is_err());
                len += 1;
            }
        }
    }
}

/// What `lms::verify_lms` and `lms::verify` do with input of the wrong length or type, before
/// any hash is computed (feature `lms-verify`).
///
/// The type codes and the lengths are concrete in each loop iteration, and every other byte
/// is symbolic. With a symbolic type code or length CBMC would have to unwind the hash chains
/// (up to 265 chains of 255 hash calls), which it cannot finish. A key and a signature that
/// both have the right shape are not covered: that is the hash computation, checked by
/// tests/lms.rs and the `lms_verify` fuzz target.
///
/// Two things keep these harnesses within CBMC's reach (found on 2026-12-06, when a first
/// version timed out at 15 minutes for five harnesses of seven):
/// - The key is an array of 64 bytes on the stack, never more and never a `Vec`. CBMC follows
///   the bytes of an array one by one only up to 64 elements; in a larger array or on the
///   heap, the type codes written into the key are unknown to it again, and it goes into the
///   hash code.
/// - Each harness makes few calls (at most 124). One call is checked in about a second, but
///   the cost grows faster than the number of calls: 320 calls did not finish in 8 minutes.
#[cfg(kani)]
mod lms_parsing {
    use paraxiom_pqc::lms;

    /// Which of the four hashes (0 SHA-256, 1 SHA-256/192, 2 SHAKE256/256, 3 SHAKE256/192) an
    /// LMS type 0x05 to 0x18 and an LM-OTS type 0x01 to 0x10 use, from RFC 8554 and RFC 9858:
    /// five LMS types and four LM-OTS types per hash, in that order.
    fn lms_hash(lms_type: u32) -> u32 {
        (lms_type - 0x05) / 5
    }
    fn ots_hash(ots_type: u32) -> u32 {
        (ots_type - 0x01) / 4
    }
    /// Hash output length in bytes.
    fn output_len(hash: u32) -> usize {
        if hash % 2 == 0 {
            32
        } else {
            24
        }
    }

    /// `all` with the two type codes written over its first 8 bytes.
    fn with_types(all: &[u8; 64], lms_type: u32, ots_type: u32) -> [u8; 64] {
        let mut key = *all;
        let (l, o) = (lms_type.to_be_bytes(), ots_type.to_be_bytes());
        key[0] = l[0];
        key[1] = l[1];
        key[2] = l[2];
        key[3] = l[3];
        key[4] = o[0];
        key[5] = o[1];
        key[6] = o[2];
        key[7] = o[3];
        key
    }

    /// The smallest parameter set of each of the four hashes (height 5, width 8): LMS type,
    /// LM-OTS type.
    const SMALLEST: [(u32, u32); 4] = [(0x05, 0x04), (0x0A, 0x08), (0x0F, 0x0C), (0x14, 0x10)];

    /// `verify_lms` refuses a public key of each length 0 to 64 other than the exact one (56
    /// bytes), for LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8: lengths 0 to 7 cannot hold the
    /// types and are refused whatever they hold; from 8 on the key starts with the two types.
    /// The identifier, the root and a 16-byte signature are symbolic.
    #[kani::proof]
    #[kani::unwind(66)]
    fn verify_lms_refuses_a_key_of_the_wrong_length() {
        let all: [u8; 64] = kani::any();
        let sig: [u8; 16] = kani::any();
        let key = with_types(&all, 0x05, 0x04);
        let mut len = 0;
        while len <= 64 {
            if len < 8 {
                assert!(!lms::verify_lms(&all[..len], b"m", &sig));
            } else if len != 56 {
                assert!(!lms::verify_lms(&key[..len], b"m", &sig));
            }
            len += 1;
        }
    }

    /// The same for the smallest set of the three other hashes, at the lengths next to the
    /// two key lengths that exist: 47, 48, 49, 55, 56 and 57 bytes, the exact one left out.
    #[kani::proof]
    #[kani::unwind(8)]
    fn verify_lms_refuses_a_key_one_byte_off_or_of_the_other_length() {
        let all: [u8; 64] = kani::any();
        let sig: [u8; 16] = kani::any();
        for (lms_type, ots_type) in [SMALLEST[1], SMALLEST[2], SMALLEST[3]] {
            let key = with_types(&all, lms_type, ots_type);
            let exact = 24 + output_len(lms_hash(lms_type));
            for len in [47, 48, 49, 55, 56, 57] {
                if len != exact {
                    assert!(!lms::verify_lms(&key[..len], b"m", &sig));
                }
            }
        }
    }

    /// `verify_lms` refuses a key whose LMS type and LM-OTS type use different hashes, as
    /// SP 800-208 requires: the first LMS type of each hash with the first LM-OTS type of each
    /// other hash (12 pairs), at both key lengths that exist.
    #[kani::proof]
    #[kani::unwind(6)]
    fn verify_lms_refuses_mixed_hashes() {
        let all: [u8; 64] = kani::any();
        let sig: [u8; 16] = kani::any();
        for lms_type in [0x05, 0x0A, 0x0F, 0x14] {
            for ots_type in [0x01, 0x05, 0x09, 0x0D] {
                if lms_hash(lms_type) != ots_hash(ots_type) {
                    let key = with_types(&all, lms_type, ots_type);
                    assert!(!lms::verify_lms(&key[..48], b"m", &sig));
                    assert!(!lms::verify_lms(&key[..56], b"m", &sig));
                }
            }
        }
    }

    /// `verify_lms` refuses a key whose LMS type or LM-OTS type is not one of the RFCs' (the
    /// codes next to the valid ranges, zero, all ones, and a valid code in the wrong byte
    /// order), at both key lengths that exist, the other type being a valid one.
    #[kani::proof]
    #[kani::unwind(7)]
    fn verify_lms_refuses_an_unknown_type() {
        let all: [u8; 64] = kani::any();
        let sig: [u8; 16] = kani::any();
        for bad in [0, 0x04, 0x19, 0x0500_0000, u32::MAX] {
            let key = with_types(&all, bad, 0x04);
            assert!(!lms::verify_lms(&key[..48], b"m", &sig));
            assert!(!lms::verify_lms(&key[..56], b"m", &sig));
        }
        for bad in [0, 0x11, 0x0400_0000, u32::MAX] {
            let key = with_types(&all, 0x05, bad);
            assert!(!lms::verify_lms(&key[..48], b"m", &sig));
            assert!(!lms::verify_lms(&key[..56], b"m", &sig));
        }
    }

    /// For the smallest parameter set of each of the four hashes and a well-formed key with
    /// any identifier and root, `verify_lms` refuses a signature of each length 0 to 16 with
    /// any contents (the shortest signature there is has 780 bytes).
    #[kani::proof]
    #[kani::unwind(19)]
    fn verify_lms_refuses_a_short_signature() {
        let all: [u8; 64] = kani::any();
        let sig_all: [u8; 16] = kani::any();
        for (lms_type, ots_type) in SMALLEST {
            let key = with_types(&all, lms_type, ots_type);
            let key = &key[..24 + output_len(lms_hash(lms_type))];
            let mut len = 0;
            while len <= 16 {
                assert!(!lms::verify_lms(key, b"m", &sig_all[..len]));
                len += 1;
            }
        }
    }

    /// For the smallest parameter set of each of the four hashes (height 5, width 8) and a
    /// well-formed key with any identifier and root, `verify_lms` refuses a signature one byte
    /// shorter and one byte longer than the exact length (1292 bytes for a 32-byte hash, 780
    /// for a 24-byte one), whatever its contents: its type fields may even be the right ones.
    #[kani::proof]
    #[kani::unwind(6)]
    fn verify_lms_refuses_a_signature_one_byte_off() {
        let all: [u8; 64] = kani::any();
        let sig_all: [u8; 1293] = kani::any();
        for (lms_type, ots_type) in SMALLEST {
            let exact = if output_len(lms_hash(lms_type)) == 32 {
                1292
            } else {
                780
            };
            let key = with_types(&all, lms_type, ots_type);
            let key = &key[..24 + output_len(lms_hash(lms_type))];
            assert!(!lms::verify_lms(key, b"m", &sig_all[..exact - 1]));
            assert!(!lms::verify_lms(key, b"m", &sig_all[..exact + 1]));
        }
    }

    /// `all` as an HSS key: a level count, then the types LMS_SHA256_M32_H5 and
    /// LMOTS_SHA256_N32_W8, then symbolic bytes (60 bytes are the exact length).
    fn hss_key(all: &[u8; 64], levels: u32) -> [u8; 64] {
        let mut key = *all;
        let l = levels.to_be_bytes();
        key[0] = l[0];
        key[1] = l[1];
        key[2] = l[2];
        key[3] = l[3];
        key[4] = 0;
        key[5] = 0;
        key[6] = 0;
        key[7] = 0x05;
        key[8] = 0;
        key[9] = 0;
        key[10] = 0;
        key[11] = 0x04;
        key
    }

    /// `verify` (HSS), on a key that is a level count followed by a well-formed LMS key with
    /// any identifier and root: refuses every level count 0 to 9 with a signature of each
    /// length 0 to 11, whatever its contents; and refuses the level counts 0, 1 and 9 and the
    /// largest count with a 16-byte signature.
    #[kani::proof]
    #[kani::unwind(14)]
    fn verify_refuses_a_short_signature_at_every_level_count() {
        let all: [u8; 64] = kani::any();
        let sig_all: [u8; 16] = kani::any();
        let mut levels = 0;
        while levels <= 9 {
            let key = hss_key(&all, levels);
            let mut len = 0;
            while len <= 11 {
                assert!(!lms::verify(&key[..60], b"m", &sig_all[..len]));
                len += 1;
            }
            levels += 1;
        }
        for levels in [0, 1, 9, u32::MAX] {
            assert!(!lms::verify(&hss_key(&all, levels)[..60], b"m", &sig_all));
        }
    }

    /// `verify` refuses a one-level HSS key of each length 12 to 64 other than the exact one
    /// (60 bytes), with any identifier and root and a 16-byte signature of any contents; and
    /// a key of each length 0 to 11, too short to hold its level count and types, whatever it
    /// holds.
    #[kani::proof]
    #[kani::unwind(66)]
    fn verify_refuses_an_hss_key_of_the_wrong_length() {
        let all: [u8; 64] = kani::any();
        let sig: [u8; 16] = kani::any();
        let key = hss_key(&all, 1);
        let mut len = 0;
        while len <= 64 {
            if len < 12 {
                assert!(!lms::verify(&all[..len], b"m", &sig));
            } else if len != 60 {
                assert!(!lms::verify(&key[..len], b"m", &sig));
            }
            len += 1;
        }
    }
}
