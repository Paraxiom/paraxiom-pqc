//! LMS and HSS verification (`lms::verify_lms`, `lms::verify`) on an arbitrary public key,
//! signature and message of up to 1024 bytes. Neither panics, and:
//!
//! 1. `verify_lms` accepts only a key and signature of the shape RFC 8554 gives them (known
//!    types that use one hash, exact lengths, leaf number inside the tree), checked by
//!    `lms_shape_is_valid`, which is written from the RFC tables independently of the library.
//! 2. `verify` accepts only a key that starts with a level count L from 1 to 8, with a
//!    signature that starts with L - 1.
//! 3. For a key that says one level, `verify` is exactly `verify_lms` on the key and signature
//!    without their 4-byte prefixes, and requires the signature's prefix to be zero.
//! 4. Both give the same answer when called again.
//!
//! No random numbers, and every loop of the code reached is bounded: 265 hash chains of 255
//! steps at most, 25 tree levels, 8 HSS levels. "A changed message is refused" is not
//! asserted: it is infeasible, not impossible.
#![no_main]

use libfuzzer_sys::fuzz_target;
use paraxiom_pqc::lms;
use paraxiom_pqc_fuzz::{be32, bounded, lms_shape_is_valid, split};

fuzz_target!(|data: &[u8]| {
    let f = split(data);
    let (key, sig, msg) = (f.a, f.b, bounded(f.rest));

    // Property 1. To see it fail: in `parse_public_key`, drop `|| key.len() != ...`; the seed
    // `bare-key-one-byte-longer-*` is then accepted.
    let bare = lms::verify_lms(key, msg, sig);
    if bare {
        assert!(lms_shape_is_valid(key, sig), "accepted a malformed LMS key or signature");
    }

    // Property 2. To see it fail: in `hss_verify`, drop the comparison of the signature's
    // prefix with `levels - 1`; the seed `one-level-key-two-level-prefix-*` is then accepted.
    let hss = lms::verify(key, msg, sig);
    if hss {
        let levels = be32(key, 0).expect("accepted an HSS key shorter than its level count");
        assert!((1..=8).contains(&levels), "accepted {levels} levels");
        assert_eq!(be32(sig, 0), Some(levels - 1), "accepted another number of signed keys");
    }

    // Property 3. To see it fail: in `hss_verify`, return `Some(true)` in place of the last
    // `verify_lms`; the one-level seeds `*-other-message` then differ.
    if be32(key, 0) == Some(1) {
        let expected = be32(sig, 0) == Some(0) && lms::verify_lms(&key[4..], msg, &sig[4..]);
        assert_eq!(hss, expected, "one-level HSS differs from bare LMS");
    }

    // Property 4.
    assert_eq!(lms::verify_lms(key, msg, sig), bare);
    assert_eq!(lms::verify(key, msg, sig), hss);
});
