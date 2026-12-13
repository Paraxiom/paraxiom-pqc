use crate::{
    algebra::{BaseField, Elem, Int, NttMatrix, NttPolynomial, NttVector, Polynomial, Vector},
    crypto::{G, H},
    param::{Eta, MaskSamplingSize},
};
use hybrid_array::Array;
use module_lattice::{ArraySize, Field, Truncate};

// Algorithm 13 BytesToBits
fn bit_set(z: &[u8], i: usize) -> bool {
    let bit_index = i & 0x07;
    let byte_index = i >> 3;
    z[byte_index] & (1 << bit_index) != 0
}

// Algorithm 14 CoeffFromThreeBytes
fn coeff_from_three_bytes(b: [u8; 3]) -> Option<Elem> {
    let b0: Int = b[0].into();
    let b1: Int = b[1].into();
    let b2: Int = b[2].into();

    let b2p = if b2 > 127 { b2 - 128 } else { b2 };

    let z = (b2p << 16) + (b1 << 8) + b0;
    (z < BaseField::Q).then_some(Elem::new(z))
}

// Algorithm 15 CoeffFromHalfByte, without a branch on the half-byte
//
// The half-byte is secret when it is kept: it becomes a coefficient of s1 or
// s2. This returns the coefficient the half-byte would give and 1 if it is
// kept (`b < 15` for eta 2, `b < 9` for eta 4), 0 if it is rejected. Neither
// the value nor the test branches on `b`; only `eta`, which is public, is
// matched. A rejected half-byte's value is computed and thrown away.
fn half_byte_candidate(b: u8, eta: Eta) -> (Elem, usize) {
    let v = Int::from(b);
    match eta {
        Eta::Two => {
            // b mod 5, exact for every b < 16, without a division
            let m = v - 5 * ((v * 205) >> 10);
            (Elem::new(2) - Elem::new(m), below(b, 15))
        }
        Eta::Four => (Elem::new(4) - Elem::new(v), below(b, 9)),
    }
}

/// 1 if `b < bound`, else 0, for `b` and `bound` below 128, without a branch.
fn below(b: u8, bound: u8) -> usize {
    usize::from(b.wrapping_sub(bound) >> 7)
}

/// 1 if `j < bound`, else 0, for `j` and `bound` below `usize::MAX / 2`, without a branch.
fn below_usize(j: usize, bound: usize) -> usize {
    j.wrapping_sub(bound) >> (usize::BITS - 1)
}

// Algorithm 15 CoeffFromHalfByte, as it was from F15 (0.1.0-rc.8) until the
// rejection test became branch-free; kept to check `half_byte_candidate`.
#[cfg(test)]
fn coeff_from_half_byte(b: u8, eta: Eta) -> Option<Elem> {
    match eta {
        Eta::Two if b < 15 => {
            let b = Int::from(b);
            // b mod 5, exact for b < 15, without a division
            let m = b - 5 * ((b * 205) >> 10);
            Some(Elem::new(2) - Elem::new(m))
        }
        Eta::Four if b < 9 => Some(Elem::new(4) - Elem::new(Int::from(b))),
        _ => None,
    }
}

#[cfg(test)]
fn coeff_from_half_byte_before(b: u8, eta: Eta) -> Option<Elem> {
    match eta {
        Eta::Two if b < 15 => {
            let b = Int::from(match b {
                b if b < 5 => b,
                b if b < 10 => b - 5,
                _ => b - 10,
            });

            if b <= 2 {
                Some(Elem::new(2 - b))
            } else {
                Some(-Elem::new(b - 2))
            }
        }
        Eta::Four if b < 9 => {
            let b = Int::from(b);
            if b <= 4 {
                Some(Elem::new(4 - b))
            } else {
                Some(-Elem::new(b - 4))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
fn coeffs_from_byte(z: u8, eta: Eta) -> (Option<Elem>, Option<Elem>) {
    (
        coeff_from_half_byte(z & 0x0F, eta),
        coeff_from_half_byte(z >> 4, eta),
    )
}

// Algorithm 29 SampleInBall
//
// Constant-time hardening is unnecessary here: rho is the challenge seed
// (c_tilde), which is derived entirely from public values (the message
// and the commitment vector w1) and is transmitted inside the signature.
// Its SHAKE draw pattern is therefore public, and the rejection-sampling
// loop leaks no secret information. The reference implementation is
// maintained to preserve the exact challenge-space entropy specified by
// FIPS 204.
pub(crate) fn sample_in_ball(rho: &[u8], tau: usize) -> Polynomial {
    const ONE: Elem = Elem::new(1);
    const MINUS_ONE: Elem = Elem::new(BaseField::Q - 1);

    let mut c = Polynomial::default();
    let mut ctx = H::default().absorb(rho);

    let mut s = [0u8; 8];
    ctx.squeeze(&mut s);

    let mut j = [0u8];
    for i in (256 - tau)..256 {
        ctx.squeeze(&mut j);
        while usize::from(j[0]) > i {
            ctx.squeeze(&mut j);
        }

        let j = usize::from(j[0]);
        c.0[i] = c.0[j];
        c.0[j] = if bit_set(&s, i + tau - 256) {
            MINUS_ONE
        } else {
            ONE
        };
    }

    c
}

// Algorithm 30 RejNTTPoly
#[cfg_attr(feature = "bench", allow(unreachable_pub))]
pub(crate) fn rej_ntt_poly(rho: &[u8], r: u8, s: u8) -> NttPolynomial {
    let mut j = 0;
    let mut ctx = G::default().absorb(rho).absorb(&[s]).absorb(&[r]);

    let mut a = NttPolynomial::default();
    let mut s = [0u8; 3];
    while j < 256 {
        ctx.squeeze(&mut s);
        if let Some(x) = coeff_from_three_bytes(s) {
            a.0[j] = x;
            j += 1;
        }
    }

    a
}

// Algorithm 31 RejBoundedPoly
//
// The accept or reject test is not a branch: every candidate is written at
// place `j`, and `j` moves on by 1 if it is kept, by 0 if not. A branch here
// let the processor's branch predictor learn the accept and reject pattern of
// one key, which made signing with a key used again measurably faster than
// with a new one (ML-DSA-65 above all, where 7 half-bytes in 16 are rejected).
// What remains follows the pattern as before: the place written (`j`) and the
// number of bytes drawn from SHAKE, which FIPS 204 makes variable.
#[cfg_attr(feature = "bench", allow(unreachable_pub))]
pub(crate) fn rej_bounded_poly(rho: &[u8], eta: Eta, r: u16) -> Polynomial {
    let mut ctx = H::default().absorb(rho).absorb(&r.to_le_bytes());

    // One place more than the polynomial: with j = 255 at the start of a byte,
    // the first half-byte may be kept and the second is then written at 256.
    let mut buf = [Elem::new(0); 257];
    let mut j = 0usize;
    let mut z = [0u8];
    while j < 256 {
        ctx.squeeze(&mut z);
        for b in [z[0] & 0x0F, z[0] >> 4] {
            let (c, keep) = half_byte_candidate(b, eta);
            buf[j] = c;
            // once j is 256 it stays there for the rest of this byte
            j += keep & below_usize(j, 256);
        }
    }

    let mut a = Polynomial::default();
    a.0.copy_from_slice(&buf[..256]);
    a
}

// Algorithm 31 RejBoundedPoly as it was until the accept or reject test became
// branch-free; kept to check that the output is the same.
#[cfg(test)]
fn rej_bounded_poly_before(rho: &[u8], eta: Eta, r: u16) -> Polynomial {
    let mut j = 0;
    let mut ctx = H::default().absorb(rho).absorb(&r.to_le_bytes());

    let mut a = Polynomial::default();
    let mut z = [0u8];
    while j < 256 {
        ctx.squeeze(&mut z);
        let (z0, z1) = coeffs_from_byte(z[0], eta);

        if let Some(z) = z0 {
            a.0[j] = z;
            j += 1;
        }

        if j == 256 {
            break;
        }

        if let Some(z) = z1 {
            a.0[j] = z;
            j += 1;
        }
    }

    a
}

// Algorithm 32 ExpandA
pub(crate) fn expand_a<K: ArraySize, L: ArraySize>(rho: &[u8]) -> NttMatrix<K, L> {
    NttMatrix::new(Array::from_fn(|r| {
        NttVector::new(Array::from_fn(|s| {
            rej_ntt_poly(rho, Truncate::truncate(r), Truncate::truncate(s))
        }))
    }))
}

// Algorithm 33 ExpandS
//
// We only do half of the algorithm here, because it's inconvenient to return two vectors of
// different sizes.  So the caller has to call twice:
//
//    let s1 = Vector::<K>::expand_s(rho, 0);
//    let s2 = Vector::<L>::expand_s(rho, L::USIZE);
pub(crate) fn expand_s<K: ArraySize>(rho: &[u8], eta: Eta, base: usize) -> Vector<K> {
    Vector::new(Array::from_fn(|r| {
        let r = Truncate::truncate(r + base);
        rej_bounded_poly(rho, eta, r)
    }))
}

// Algorithm 34 ExpandMask
pub(crate) fn expand_mask<K, Gamma1>(rho: &[u8], mu: u16) -> Vector<K>
where
    K: ArraySize,
    Gamma1: MaskSamplingSize,
{
    Vector::new(Array::from_fn(|r| {
        let r: u16 = Truncate::truncate(r);
        let v = H::default()
            .absorb(rho)
            .absorb(&(mu + r).to_le_bytes())
            .squeeze_new::<Gamma1::SampleSize>();

        Gamma1::unpack(&v)
    }))
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use hybrid_array::typenum::{U16, U256};

    fn max_abs_1(p: &Polynomial) -> bool {
        p.0.iter()
            .all(|x| x.0 == 0 || x.0 == 1 || x.0 == BaseField::Q - 1)
    }

    fn hamming_weight(p: &Polynomial) -> usize {
        p.0.iter().filter(|x| x.0 != 0).count()
    }

    // Verify that SampleInBall returns a polynomial with the following properties:
    //   a. All coefficients are from {-1, 0, 1}
    //   b. Hamming weight is exactly tau
    //
    // We test 256 samples for each value of
    #[test]
    fn test_sample_in_ball() {
        for tau in 1..65 {
            for seed in 0_usize..255 {
                let rho = ((tau as u16) << 8) + (seed as u16);
                let p = sample_in_ball(&rho.to_be_bytes(), tau);
                assert_eq!(hamming_weight(&p), tau);
                assert!(max_abs_1(&p));
            }
        }
    }

    // Verify that RejNTTPoly produces samples that are in the proper range, and roughly uniform.
    // For the "roughly uniform" criterion,
    #[test]
    fn test_rej_ntt_poly() {
        let sample: Array<Array<Elem, U256>, U16> = Array::from_fn(|i| {
            let i = i as u8;
            let rho = [i; 32];
            rej_ntt_poly(&rho, i, i + 1).0
        });

        let sample = sample.as_flattened();

        let all_in_range = sample.iter().all(|x| x.0 < BaseField::Q);
        assert!(all_in_range);

        // TODO measure uniformity
    }

    #[test]
    fn test_sample_cbd() {
        let rho = [0; 32];

        // Eta = 2
        let sample = rej_bounded_poly(&rho, Eta::Two, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(2)).all(|x| x.0 < 5);
        assert!(all_in_range);
        // TODO measure uniformity

        // Eta = 4
        let sample = rej_bounded_poly(&rho, Eta::Four, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(4)).all(|x| x.0 < 9);
        assert!(all_in_range);
        // TODO measure uniformity
    }
}

#[cfg(test)]
mod sample_in_ball_guard {
    use super::*;

    /// SampleInBall is deterministic in its seed, and FIPS 204 Algorithm 29
    /// fixes exactly how bytes are drawn from the SHAKE stream: one at a time,
    /// rejecting until j <= i. Any change to the draw pattern changes the
    /// challenge polynomial, which silently makes our signatures unverifiable
    /// by every other ML-DSA implementation.
    ///
    /// This crate's own tests carry no ACVP vectors; the parent crate's
    /// tests/acvp.rs runs NIST ACVP keyGen, sigGen and sigVer vectors through
    /// this fork and would catch that too. This fingerprint is the fast check
    /// inside the fork. If it changes, either the draw pattern changed or the
    /// sampler is wrong, and the burden is on the change to prove otherwise
    /// against the ACVP vectors.
    #[test]
    fn draw_pattern_is_unchanged() {
        const ZERO: Elem = Elem::new(0);
        const PLUS: Elem = Elem::new(1);
        let mut fp: u64 = 1469598103934665603;
        for tau in [39usize, 49, 60] {
            for seed in 0u8..8 {
                let c = sample_in_ball(&[seed; 32], tau);
                for (i, e) in c.0.iter().enumerate() {
                    let code: u64 = if *e == ZERO { 0 } else if *e == PLUS { 1 } else { 2 };
                    fp ^= (i as u64).wrapping_mul(31).wrapping_add(code);
                    fp = fp.wrapping_mul(1099511628211);
                }
            }
        }
        assert_eq!(
            fp, 1_887_670_544_366_839_211,
            "SampleInBall no longer draws from SHAKE the way FIPS 204 specifies, \
             so signatures from this build will not verify against a conforming \
             implementation"
        );
    }

    /// The security of the Fiat-Shamir transform rests on the challenge being
    /// drawn from roughly C(256, tau) * 2^tau polynomials. That requires the
    /// tau nonzero coefficients to land across the whole ring.
    ///
    /// The shuffle in Algorithm 29 only moves a coefficient down to index j,
    /// so a sampler whose j collapses to a small set leaves almost every
    /// nonzero stranded in the top tau positions. The challenge space then
    /// collapses from about 2^257 to about 2^tau, which is a forgery relevant
    /// weakening that a timing audit cannot see: a function that ignores its
    /// data is perfectly constant time.
    #[test]
    fn challenge_positions_stay_spread() {
        const ZERO: Elem = Elem::new(0);
        let tau = 60usize;
        let boundary = 256 - tau;
        let mut below = 0usize;
        let mut total = 0usize;
        let mut low_indices_used = [false; 8];
        for seed in 0u8..16 {
            let c = sample_in_ball(&[seed; 32], tau);
            for (i, e) in c.0.iter().enumerate() {
                if *e != ZERO {
                    total += 1;
                    if i < boundary {
                        below += 1;
                    }
                    if i < 8 {
                        low_indices_used[i] = true;
                    }
                }
            }
        }
        // A correct sampler puts roughly three quarters of them below the
        // boundary. Half of that is a generous floor that still fails hard on
        // a collapsed shuffle target.
        assert!(
            below * 3 > total,
            "challenge coefficients collapsed into the top positions: only {below} \
             of {total} landed below index {boundary}, so the shuffle target is \
             not ranging over 0..=i"
        );
        let used = low_indices_used.iter().filter(|b| **b).count();
        assert!(
            used >= 6,
            "only {used} of the first 8 indices were ever used as a shuffle target, \
             which means j is being truncated rather than selected"
        );
    }
}

#[cfg(test)]
mod coeff_from_half_byte_is_unchanged {
    use super::*;

    /// Every possible input: the branch-free version gives what the version
    /// before it gave.
    #[test]
    fn for_every_half_byte_and_both_eta() {
        for b in 0u8..=255 {
            for eta in [Eta::Two, Eta::Four] {
                assert_eq!(
                    coeff_from_half_byte(b, eta),
                    coeff_from_half_byte_before(b, eta),
                    "b = {b}"
                );
            }
        }
    }
}

#[cfg(test)]
mod rej_bounded_poly_is_unchanged {
    use super::*;

    /// Every half-byte and both eta: kept exactly when the version before
    /// kept it, with the same coefficient.
    #[test]
    fn half_byte_candidate_for_every_input() {
        for b in 0u8..16 {
            for eta in [Eta::Two, Eta::Four] {
                let (c, keep) = half_byte_candidate(b, eta);
                match coeff_from_half_byte(b, eta) {
                    Some(before) => assert_eq!((c, keep), (before, 1), "b = {b}"),
                    None => assert_eq!(keep, 0, "b = {b}"),
                }
            }
        }
    }

    /// Many seeds, every `r` that `ExpandS` uses for ML-DSA-44, 65 and 87 (0 to
    /// 14), both eta: the same polynomial as the loop that branched.
    #[test]
    fn same_polynomials_as_the_loop_before() {
        let mut seed = [0u8; 64];
        for n in 0u32..300 {
            let mut d = H::default()
                .absorb(b"rej_bounded_poly")
                .absorb(&n.to_le_bytes());
            d.squeeze(&mut seed);
            for r in 0u16..15 {
                for eta in [Eta::Two, Eta::Four] {
                    assert_eq!(
                        rej_bounded_poly(&seed, eta, r),
                        rej_bounded_poly_before(&seed, eta, r),
                        "seed {n}, r {r}"
                    );
                }
            }
        }
    }
}
