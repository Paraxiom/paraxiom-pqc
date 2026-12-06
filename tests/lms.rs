//! LMS and HSS verification (`paraxiom_pqc::lms`, feature `lms-verify`).
//!
//! - The six test cases of RFC 8554 (Appendix F) and RFC 9858 (Appendix A) verify, and stop
//!   verifying when any part of them is changed. `tests/lms/README.md` says where they come
//!   from.
//! - Signatures made by another implementation (the `lms-signature` crate, a test dependency)
//!   verify here, for every Winternitz width, including two-level HSS signatures put together
//!   in this file.
//! - Arbitrary bytes are refused without a panic.

use std::path::Path;

use paraxiom_pqc::lms;
use proptest::prelude::*;
use serde_json::Value;

struct Case {
    name: String,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rfc_cases() -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/lms/rfc-vectors.json");
    let text = std::fs::read_to_string(path).unwrap();
    let all: Value = serde_json::from_str(&text).unwrap();
    all.as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().unwrap().to_string(),
            public_key: unhex(&c["public_key"]),
            message: unhex(&c["message"]),
            signature: unhex(&c["signature"]),
        })
        .collect()
}

#[test]
fn the_rfc_test_cases_verify() {
    let cases = rfc_cases();
    assert_eq!(cases.len(), 6);
    // (levels, LMS type, LM-OTS type) of each top-level key, as printed in the RFCs.
    let expected = [
        (2, 0x05, 0x04), // SHA-256, h = 5, w = 8
        (2, 0x06, 0x03), // SHA-256, h = 10, w = 4
        (1, 0x0A, 0x08), // SHA-256/192, h = 5, w = 8
        (1, 0x14, 0x10), // SHAKE256/192, h = 5, w = 8
        (1, 0x0F, 0x0C), // SHAKE256/256, h = 5, w = 8
        (1, 0x0D, 0x07), // SHA-256/192, h = 20, w = 4
    ];
    for (case, (levels, lms_type, ots_type)) in cases.iter().zip(expected) {
        let word = |at: usize| u32::from_be_bytes(case.public_key[at..at + 4].try_into().unwrap());
        assert_eq!(
            (word(0), word(4), word(8)),
            (levels, lms_type, ots_type),
            "{}",
            case.name
        );
        assert!(
            lms::verify(&case.public_key, &case.message, &case.signature),
            "{}",
            case.name
        );
        if levels == 1 {
            // One level: the HSS signature is a zero word and one LMS signature.
            assert!(
                lms::verify_lms(&case.public_key[4..], &case.message, &case.signature[4..]),
                "{} as bare LMS",
                case.name
            );
        }
    }
}

#[test]
fn a_changed_rfc_test_case_is_refused() {
    // Every byte in release builds; one byte in 23 in debug builds, where a full pass over
    // the six signatures takes minutes.
    let step = if cfg!(debug_assertions) { 23 } else { 1 };
    for case in rfc_cases() {
        let (pk, msg, sig) = (&case.public_key, &case.message, &case.signature);

        for at in (0..sig.len()).step_by(step) {
            let mut changed = sig.clone();
            changed[at] ^= 1 << (at % 8);
            assert!(
                !lms::verify(pk, msg, &changed),
                "{}: signature byte {at}",
                case.name
            );
        }
        for at in 0..pk.len() {
            let mut changed = pk.clone();
            changed[at] ^= 1 << (at % 8);
            assert!(
                !lms::verify(&changed, msg, sig),
                "{}: public key byte {at}",
                case.name
            );
        }
        for at in (0..msg.len()).step_by(7) {
            let mut changed = msg.clone();
            changed[at] ^= 1 << (at % 8);
            assert!(
                !lms::verify(pk, &changed, sig),
                "{}: message byte {at}",
                case.name
            );
        }

        // One byte short, one byte long, empty.
        assert!(
            !lms::verify(pk, msg, &sig[..sig.len() - 1]),
            "{}",
            case.name
        );
        assert!(
            !lms::verify(pk, msg, &[sig.as_slice(), &[0]].concat()),
            "{}",
            case.name
        );
        assert!(!lms::verify(&pk[..pk.len() - 1], msg, sig), "{}", case.name);
        assert!(
            !lms::verify(&[pk.as_slice(), &[0]].concat(), msg, sig),
            "{}",
            case.name
        );
        assert!(!lms::verify(pk, msg, &[]), "{}", case.name);
        assert!(!lms::verify(&[], msg, sig), "{}", case.name);
        assert!(!lms::verify(pk, &[], sig), "{}", case.name);
        assert!(
            !lms::verify(pk, &[msg.as_slice(), &[0]].concat(), sig),
            "{}",
            case.name
        );
    }
}

#[test]
fn a_level_of_a_two_level_signature_cannot_be_dropped_or_reused() {
    let cases = rfc_cases();
    let case = &cases[0]; // RFC 8554 test case 1: two levels, both h = 5, w = 8.
    let (pk, msg, sig) = (&case.public_key, &case.message, &case.signature);
    // q, LM-OTS signature (type, C and 34 chain values), LMS type, path of 5 nodes.
    let lms_sig_len = 4 + (4 + 32 * 35) + 4 + 32 * 5;
    assert_eq!(sig.len(), 4 + lms_sig_len + 56 + lms_sig_len);
    let top_sig = &sig[4..4 + lms_sig_len];
    let bottom_key = &sig[4 + lms_sig_len..4 + lms_sig_len + 56];
    let bottom_sig = &sig[4 + lms_sig_len + 56..];

    // The parts are what the RFC says they are.
    assert!(lms::verify_lms(&pk[4..], bottom_key, top_sig));
    assert!(lms::verify_lms(bottom_key, msg, bottom_sig));

    // The bottom key alone, presented as a one-level key, verifies its own signature: it is
    // a valid key. Under the real two-level key the same one-level signature is refused.
    let one_level_key = [&1u32.to_be_bytes()[..], bottom_key].concat();
    let one_level_sig = [&0u32.to_be_bytes()[..], bottom_sig].concat();
    assert!(lms::verify(&one_level_key, msg, &one_level_sig));
    assert!(!lms::verify(pk, msg, &one_level_sig));
    assert!(!lms::verify(&one_level_key, msg, sig));

    // The top signature is over the bottom key, not over the message.
    let top_only = [&0u32.to_be_bytes()[..], top_sig].concat();
    let top_key_as_one_level = [&1u32.to_be_bytes()[..], &pk[4..]].concat();
    assert!(!lms::verify(&top_key_as_one_level, msg, &top_only));

    // Level counts outside 1 to 8.
    for levels in [0u32, 9, u32::MAX] {
        let key = [&levels.to_be_bytes()[..], &pk[4..]].concat();
        let s = [&levels.wrapping_sub(1).to_be_bytes()[..], &sig[4..]].concat();
        assert!(!lms::verify(&key, msg, &s), "levels {levels}");
    }
}

/// Signing with the `lms-signature` crate, an implementation that shares no code with
/// `paraxiom_pqc::lms`.
mod other_implementation {
    use super::*;
    use lms_signature::lms::{LmsSha256M32H10, LmsSha256M32H5, SigningKey};
    use lms_signature::ots::{
        LmsOtsSha256N32W1, LmsOtsSha256N32W2, LmsOtsSha256N32W4, LmsOtsSha256N32W8,
    };
    use signature::RandomizedSignerMut;

    /// Reproducible bytes for the signer's randomizer `C`. Not random: a test fixture.
    struct CountingRng(u8);

    impl rand_core::TryRng for CountingRng {
        type Error = rand_core::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for byte in dst {
                self.0 = self.0.wrapping_mul(37).wrapping_add(11);
                *byte = self.0;
            }
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for CountingRng {}

    /// A key of the given mode from a fixed seed: (LMS public key bytes, signatures of the
    /// given messages in order, each using the next one-time key).
    macro_rules! sign_with {
        ($mode:ty, $lms_type:expr, $ots_type:expr, $seed:expr, $messages:expr) => {{
            let id = [$seed; 16];
            let mut sk = SigningKey::<$mode>::new_from_seed(id, [$seed ^ 0x5a; 32]).unwrap();
            let vk = sk.public();
            let mut public_key = Vec::new();
            public_key.extend_from_slice(&u32::to_be_bytes($lms_type));
            public_key.extend_from_slice(&u32::to_be_bytes($ots_type));
            public_key.extend_from_slice(vk.id().as_ref());
            public_key.extend_from_slice(vk.k());
            let mut rng = CountingRng($seed);
            let signatures: Vec<Vec<u8>> = $messages
                .iter()
                .map(|m: &Vec<u8>| Vec::from(sk.try_sign_with_rng(&mut rng, m).unwrap()))
                .collect();
            (public_key, signatures)
        }};
    }

    fn check(public_key: &[u8], messages: &[Vec<u8>], signatures: &[Vec<u8>]) {
        let hss_key = [&1u32.to_be_bytes()[..], public_key].concat();
        for (i, (m, s)) in messages.iter().zip(signatures).enumerate() {
            assert_eq!(
                u32::from_be_bytes(s[..4].try_into().unwrap()),
                i as u32,
                "q"
            );
            assert!(lms::verify_lms(public_key, m, s), "signature {i}");
            assert!(lms::verify(
                &hss_key,
                m,
                &[&0u32.to_be_bytes()[..], s].concat()
            ));
            // A signature verifies its own message only.
            let other = &messages[(i + 1) % messages.len()];
            assert!(
                !lms::verify_lms(public_key, other, s),
                "signature {i}, other message"
            );
        }
    }

    #[test]
    fn signatures_of_another_implementation_verify() {
        let messages: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"one".to_vec(),
            vec![0xa5; 300],
            b"four".to_vec(),
        ];

        let (pk, sigs) = sign_with!(LmsSha256M32H5<LmsOtsSha256N32W1>, 5, 1, 1, messages);
        check(&pk, &messages, &sigs);
        let (pk, sigs) = sign_with!(LmsSha256M32H5<LmsOtsSha256N32W2>, 5, 2, 2, messages);
        check(&pk, &messages, &sigs);
        let (pk, sigs) = sign_with!(LmsSha256M32H5<LmsOtsSha256N32W4>, 5, 3, 3, messages);
        check(&pk, &messages, &sigs);
        let (pk, sigs) = sign_with!(LmsSha256M32H5<LmsOtsSha256N32W8>, 5, 4, 4, messages);
        check(&pk, &messages, &sigs);
        let (pk, sigs) = sign_with!(LmsSha256M32H10<LmsOtsSha256N32W2>, 6, 2, 5, messages);
        check(&pk, &messages, &sigs);
        let (pk, sigs) = sign_with!(LmsSha256M32H10<LmsOtsSha256N32W4>, 6, 3, 6, messages);
        check(&pk, &messages, &sigs);
    }

    #[test]
    fn a_two_level_signature_put_together_here_verifies() {
        // Bottom tree: h = 5, w = 4. It signs the message.
        let messages = [b"signed by the bottom tree".to_vec()];
        let (bottom_key, bottom_sigs) =
            sign_with!(LmsSha256M32H5<LmsOtsSha256N32W4>, 5, 3, 7, messages);
        // Top tree: h = 10, w = 2. It signs the bottom tree's public key, twice, so that the
        // second signature (q = 1) is the one used.
        let to_sign = [b"first one-time key, used up".to_vec(), bottom_key.clone()];
        let (top_key, top_sigs) = sign_with!(LmsSha256M32H10<LmsOtsSha256N32W2>, 6, 2, 8, to_sign);

        let hss_key = [&2u32.to_be_bytes()[..], &top_key].concat();
        let hss_sig = [
            &1u32.to_be_bytes()[..],
            &top_sigs[1],
            &bottom_key,
            &bottom_sigs[0],
        ]
        .concat();
        assert!(lms::verify(&hss_key, &messages[0], &hss_sig));

        // The top tree's other signature is over something else: refused.
        let wrong = [
            &1u32.to_be_bytes()[..],
            &top_sigs[0],
            &bottom_key,
            &bottom_sigs[0],
        ]
        .concat();
        assert!(!lms::verify(&hss_key, &messages[0], &wrong));
        // Another message: refused.
        assert!(!lms::verify(&hss_key, b"another message", &hss_sig));
        // A bottom key the top tree never signed: refused, even though its signature is good.
        let (stranger_key, stranger_sigs) =
            sign_with!(LmsSha256M32H5<LmsOtsSha256N32W4>, 5, 3, 9, messages);
        let forged = [
            &1u32.to_be_bytes()[..],
            &top_sigs[1],
            &stranger_key,
            &stranger_sigs[0],
        ]
        .concat();
        assert!(!lms::verify(&hss_key, &messages[0], &forged));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Arbitrary bytes: no panic, and never accepted.
    #[test]
    fn arbitrary_bytes_are_refused(
        key in proptest::collection::vec(any::<u8>(), 0..80),
        message in proptest::collection::vec(any::<u8>(), 0..64),
        signature in proptest::collection::vec(any::<u8>(), 0..3000),
    ) {
        prop_assert!(!lms::verify(&key, &message, &signature));
        prop_assert!(!lms::verify_lms(&key, &message, &signature));
    }

    /// A well-formed key and a signature of the right length and types, with arbitrary
    /// content: parsed to the end, and refused.
    #[test]
    fn a_well_formed_forgery_is_refused(
        lms_type in 0x05u32..=0x18,
        w_index in 0u32..4,
        q in any::<u32>(),
        fill in any::<u8>(),
        message in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        // The LM-OTS type of the same hash and output length as the LMS type.
        let family = (lms_type - 5) / 5;
        let ots_type = 1 + 4 * family + w_index;
        let n: usize = if family % 2 == 0 { 32 } else { 24 };
        let h = 5 * (1 + (lms_type as usize - 5) % 5);
        let p = match (n, w_index) {
            (32, 0) => 265, (32, 1) => 133, (32, 2) => 67, (32, _) => 34,
            (_, 0) => 200, (_, 1) => 101, (_, 2) => 51, _ => 26,
        };
        let key = [&lms_type.to_be_bytes()[..], &ots_type.to_be_bytes(), &vec![fill; 16 + n]].concat();
        let q = q % (1 << h);
        let signature = [
            &q.to_be_bytes()[..],
            &ots_type.to_be_bytes(),
            &vec![fill.wrapping_add(1); n * (p + 1)],
            &lms_type.to_be_bytes(),
            &vec![fill.wrapping_add(2); n * h],
        ].concat();
        prop_assert!(!lms::verify_lms(&key, &message, &signature));
        let hss_key = [&1u32.to_be_bytes()[..], &key].concat();
        prop_assert!(!lms::verify(&hss_key, &message, &[&0u32.to_be_bytes()[..], &signature].concat()));
    }
}
