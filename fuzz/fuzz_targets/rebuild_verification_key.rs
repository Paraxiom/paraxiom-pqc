//! `sign::verification_key` on arbitrary signing-key bytes, for every scheme except
//! SLH-DSA-SHAKE-256s (its key generation is too slow to fuzz; it is the same generic code as
//! the two SLH-DSA sets here). Never panics, and:
//!
//! 1. succeeds only for a key of the scheme's exact length; for ML-DSA, exactly then (every
//!    32-byte seed is a key);
//! 2. the rebuilt key has the label and length of its scheme, and a second call gives the same
//!    bytes;
//! 3. ML-DSA: the first 32 bytes are rho, the first 32 bytes of SHAKE256(seed || k || l),
//!    computed here with `sha3` directly (FIPS 204, algorithm 6, line 1);
//! 4. SLH-DSA: the rebuilt key is the PK.seed || PK.root stored in the signing key;
//! 5. ML-DSA and SLH-DSA: a signature made with the signing key verifies under the rebuilt
//!    key (messages up to 1024 bytes);
//! 6. Falcon: success only where Falcon signing is built, for a key with the header of the
//!    labelled degree, and the rebuilt key has the public-key header of that degree.
//!
//! Not a proof candidate as written: hedged ML-DSA signing reads the OS random source, and
//! ML-DSA samples without bound (see the README). An SLH-DSA key is accepted only when its
//! stored PK.root is the one its seeds give; the fuzzer does not find such keys by itself, so
//! that path is reached through the corpus seeds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use paraxiom_pqc::sign::{self, SignAlgorithm, SigningKey};
use paraxiom_pqc_fuzz::{bounded, split};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

#[derive(Clone, Copy)]
enum Kind {
    /// ML-DSA with its matrix dimensions (k, l).
    MlDsa(u8, u8),
    /// SLH-DSA with its n.
    SlhDsa(usize),
    /// Falcon with its secret-key and public-key header bytes.
    Falcon(u8, u8),
}

fuzz_target!(|data: &[u8]| {
    let f = split(data);
    let (alg, kind, sk_len, vk_len) = match f.selector % 7 {
        0 => (SignAlgorithm::MlDsa44, Kind::MlDsa(4, 4), 32, 1312),
        1 => (SignAlgorithm::MlDsa65, Kind::MlDsa(6, 5), 32, 1952),
        2 => (SignAlgorithm::MlDsa87, Kind::MlDsa(8, 7), 32, 2592),
        3 => (SignAlgorithm::SlhDsaShake128f, Kind::SlhDsa(16), 64, 32),
        4 => (SignAlgorithm::SlhDsaShake256f, Kind::SlhDsa(32), 128, 64),
        5 => (SignAlgorithm::Falcon512, Kind::Falcon(0x59, 0x09), 1281, 897),
        _ => (SignAlgorithm::Falcon1024, Kind::Falcon(0x5A, 0x0A), 2305, 1793),
    };
    let sk = SigningKey { algorithm: alg, bytes: f.a.to_vec() };
    let r = sign::verification_key(&sk);
    if matches!(kind, Kind::MlDsa(..)) {
        assert_eq!(r.is_ok(), f.a.len() == 32, "ML-DSA acceptance is not 'exactly 32 bytes'");
    }
    let Ok(vk) = r else { return };
    assert_eq!(f.a.len(), sk_len, "accepted a key of the wrong length");
    assert_eq!((vk.algorithm, vk.bytes.len()), (alg, vk_len));
    let again = sign::verification_key(&sk).expect("refused the second time");
    assert_eq!(again.bytes, vk.bytes);

    let msg = bounded(f.rest);
    match kind {
        Kind::MlDsa(k, l) => {
            let mut h = Shake256::default();
            h.update(f.a);
            h.update(&[k, l]);
            let mut rho = [0u8; 32];
            h.finalize_xof().read(&mut rho);
            assert_eq!(vk.bytes[..32], rho, "rho is not the one this seed gives");
        }
        Kind::SlhDsa(n) => {
            assert_eq!(vk.bytes, f.a[2 * n..], "not the public key stored in the signing key");
        }
        Kind::Falcon(sk_header, vk_header) => {
            assert!(sign::FALCON_SIGNING_AVAILABLE);
            assert_eq!((f.a[0], vk.bytes[0]), (sk_header, vk_header));
            // No round trip: a Falcon key whose polynomials decode need not be a basis that
            // signs, and the library does not promise that it is.
            return;
        }
    }
    let sig = sign::sign(&sk, msg).expect("a key whose public key was rebuilt did not sign");
    assert_eq!(
        sign::verify(&vk, msg, &sig).ok(),
        Some(true),
        "a signature does not verify under the rebuilt key"
    );
});
