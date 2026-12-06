//! `kem::encapsulation_key` on arbitrary decapsulation-key bytes: never panics, and
//!
//! 1. succeeds exactly when the key is 64 bytes (the FIPS 203 seed `d || z`);
//! 2. the rebuilt key has the label and length of its parameter set and passes the FIPS 203
//!    section 7.2 check, written independently (`ek_is_valid`);
//! 3. its last 32 bytes are rho, the first 32 bytes of SHA3-512(d || k), computed here with
//!    `sha3` directly (FIPS 203, algorithm 13, line 1): the key was built from this seed;
//! 4. a second call gives the same bytes.
//!
//! No random numbers. Not a proof candidate as written: key generation expands the matrix with
//! the unbounded sampler described in the README. That the rebuilt key is the one `keypair`
//! returns, and NIST's, is checked by tests/properties.rs and tests/acvp.rs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use paraxiom_pqc::kem::{self, DecapsulationKey, KemAlgorithm};
use paraxiom_pqc_fuzz::{ek_is_valid, split};
use sha3::{Digest, Sha3_512};

fuzz_target!(|data: &[u8]| {
    let f = split(data);
    let (alg, k) = match f.selector % 3 {
        0 => (KemAlgorithm::MlKem512, 2usize),
        1 => (KemAlgorithm::MlKem768, 3),
        _ => (KemAlgorithm::MlKem1024, 4),
    };
    let dk = DecapsulationKey { algorithm: alg, bytes: f.a.to_vec() };
    let r = kem::encapsulation_key(&dk);
    assert_eq!(r.is_ok(), f.a.len() == 64, "acceptance is not 'exactly 64 bytes'");
    if let Ok(ek) = r {
        assert_eq!(ek.algorithm, alg);
        assert_eq!(ek.bytes.len(), 384 * k + 32);
        assert!(ek_is_valid(k, &ek.bytes), "the rebuilt key fails the FIPS 203 7.2 check");
        let mut g = Sha3_512::new();
        g.update(&f.a[..32]);
        g.update([k as u8]);
        assert_eq!(ek.bytes[384 * k..], g.finalize()[..32], "rho is not the one this seed gives");
        let again = kem::encapsulation_key(&dk).expect("refused the second time");
        assert_eq!(again.bytes, ek.bytes);
    }
});
