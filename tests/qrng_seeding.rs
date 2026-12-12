//! QRNG-seeded key generation (feature `qrng`). Proves the pipeline end-to-end:
//! quantum entropy source → SHAKE256-conditioned CSPRNG → real ML-DSA keypair
//! that signs and verifies. And what happens when the source is not what it should be:
//! one that delivers nothing is refused, and one that repeats itself does not decide the
//! keys alone unless the generator was made with `source_only`.
#![cfg(all(feature = "qrng", feature = "sign"))]

use paraxiom_pqc::qrng::{QrngRng, QuantumSource};
use paraxiom_pqc::sign::{self, SignAlgorithm};
use paraxiom_pqc::PqcError;

/// Deterministic stand-in for a quantum source (seeded xorshift64), for these tests only.
/// It is not cryptographic and is deliberately kept out of the library so that no build can
/// use it as an entropy source; it only lets the tests run the conditioning pipeline
/// reproducibly.
struct TestQuantumSource {
    state: u64,
}

impl TestQuantumSource {
    fn seeded(seed: u64) -> Self {
        Self {
            state: seed | 1, // avoid the zero fixed point
        }
    }
}

impl QuantumSource for TestQuantumSource {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), PqcError> {
        for chunk in dest.chunks_mut(8) {
            // xorshift64
            let mut x = self.state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.state = x;
            let bytes = x.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

#[test]
fn qrng_seeds_a_working_ml_dsa_keypair() {
    let mut rng = QrngRng::new(TestQuantumSource::seeded(0xC0FFEE)).unwrap();
    let kp = sign::keypair_qrng(SignAlgorithm::MlDsa65, &mut rng).unwrap();

    let msg = b"quantum-seeded signature";
    let sig = sign::sign(&kp.sk, msg).unwrap();
    assert!(
        sign::verify(&kp.vk, msg, &sig).unwrap(),
        "QRNG-seeded ML-DSA keypair must sign and verify"
    );
}

/// With `source_only` the generator is a function of what the source delivers, and of
/// nothing else. (Until 0.3.2 this was true of `QrngRng::new` too.)
#[test]
fn source_only_is_deterministic_in_the_source_seed() {
    let gen = |seed: u64| {
        let mut rng = QrngRng::source_only(TestQuantumSource::seeded(seed)).unwrap();
        // SigningKey clears itself on drop, so its bytes are cloned rather than moved out.
        sign::keypair_qrng(SignAlgorithm::MlDsa65, &mut rng)
            .unwrap()
            .sk
            .bytes
            .clone()
    };
    // Same quantum seed → same conditioned key material → same keypair.
    assert_eq!(gen(42), gen(42), "same source seed must yield the same key");
    // Different seed → different key (the conditioner propagates entropy).
    assert_ne!(
        gen(42),
        gen(99),
        "different source seed must yield a different key"
    );
}

#[test]
fn qrng_keygen_unsupported_alg_errors_cleanly() {
    let mut rng = QrngRng::new(TestQuantumSource::seeded(1)).unwrap();
    // SLH-DSA / Falcon aren't wired to the QRNG yet — must fail explicitly,
    // not silently fall back to the OS RNG.
    assert!(sign::keypair_qrng(SignAlgorithm::SlhDsaShake128f, &mut rng).is_err());
    assert!(sign::keypair_qrng(SignAlgorithm::Falcon512, &mut rng).is_err());
}

/// A source whose hardware is stuck: it reports success and delivers nothing.
struct Stuck;
impl QuantumSource for Stuck {
    fn fill_entropy(&mut self, _dest: &mut [u8]) -> Result<(), PqcError> {
        Ok(())
    }
}

/// A source that delivers the same block every time it is asked, on every start: a device
/// that replays, or one that somebody else controls.
struct Replays;
impl QuantumSource for Replays {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), PqcError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        Ok(())
    }
}

/// Until 0.3.2 a source that reported success and wrote nothing was accepted, and every
/// generator made on it gave the same keys.
#[test]
fn a_source_that_delivers_nothing_is_refused() {
    assert!(QrngRng::new(Stuck).is_err(), "64 identical bytes were taken as entropy");
    assert!(QrngRng::source_only(Stuck).is_err(), "64 identical bytes were taken as entropy");
}

/// Until 0.3.2 the generator was a function of the source alone: two starts on a source that
/// repeats itself gave the same signing key. `new` now hashes bytes of the operating system
/// in with the source's.
#[test]
fn a_source_that_repeats_itself_does_not_decide_the_keys_alone() {
    let key = |rng: &mut QrngRng<Replays>| {
        sign::keypair_qrng(SignAlgorithm::MlDsa65, rng).unwrap().sk.bytes.clone()
    };
    let (a, b) = (key(&mut QrngRng::new(Replays).unwrap()), key(&mut QrngRng::new(Replays).unwrap()));
    assert_ne!(a, b, "two generators on a source that repeats itself gave the same signing key");

    // `source_only` says what it does: there the source decides alone.
    let (c, d) = (
        key(&mut QrngRng::source_only(Replays).unwrap()),
        key(&mut QrngRng::source_only(Replays).unwrap()),
    );
    assert_eq!(c, d);
    assert_ne!(a, c);
}

/// A source that works a given number of times and then reports a failure for ever.
struct DiesAfter(u32);
impl QuantumSource for DiesAfter {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), PqcError> {
        if self.0 == 0 {
            return Err(PqcError::KeyGen("link down".into()));
        }
        self.0 -= 1;
        TestQuantumSource::seeded(0xD1E5 + u64::from(self.0)).fill_entropy(dest)
    }
}

/// Until 0.3.2 nothing told the caller that the source had stopped answering: the generator
/// went on, which is sound, and said nothing, which is not.
#[test]
fn a_source_that_dies_after_the_start_is_counted() {
    for mut rng in [QrngRng::new(DiesAfter(1)).unwrap(), QrngRng::source_only(DiesAfter(1)).unwrap()] {
        assert_eq!(rng.failed_reseeds(), 0);
        let mut block = [0u8; 4096];
        for _ in 0..(3 << 20) / block.len() {
            rng.fill(&mut block); // 3 MiB: three reseeds, at each MiB
        }
        assert_eq!(rng.failed_reseeds(), 3, "the generator did not count the reseeds its source failed");
        assert!(rng.reseed_now().is_err(), "a dead source was reported as answering");
        assert_eq!(rng.failed_reseeds(), 4);
        rng.fill(&mut block); // and it still works
    }
}

#[test]
fn a_source_that_answers_is_not_counted_and_can_be_asked_at_once() {
    let mut rng = QrngRng::new(TestQuantumSource::seeded(7)).unwrap();
    let mut block = [0u8; 4096];
    for _ in 0..(2 << 20) / block.len() {
        rng.fill(&mut block);
    }
    assert_eq!(rng.failed_reseeds(), 0);
    assert!(rng.reseed_now().is_ok());
    assert_eq!(rng.failed_reseeds(), 0);
}

/// The block that was delivered just before is not taken as fresh: the reseed is counted as
/// failed. With `source_only` the generator then keeps the key it has.
#[test]
fn the_same_block_twice_is_not_fresh() {
    let mut rng = QrngRng::source_only(Replays).unwrap();
    assert!(rng.reseed_now().is_err(), "a block delivered twice in a row was taken as fresh");
    assert_eq!(rng.failed_reseeds(), 1);
}
