# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0-rc.9 (unreleased)

### Changed
- RejBoundedPoly (`rej_bounded_poly`, `src/sampling.rs`), which makes the
  secret vectors s1 and s2, no longer branches on whether a half-byte is kept
  (`b < 15`, `b < 9`). Every candidate is written at place `j`, and `j` moves
  on by 1 or 0. The branch let the processor's branch predictor learn the
  accept and reject pattern of one key: signing again with the same key was
  measurably faster than with a new one, by a few microseconds on ML-DSA-65
  (7 half-bytes in 16 are rejected there). The place written and the number
  of bytes drawn from SHAKE still follow that pattern, which FIPS 204 makes
  variable; the pattern says whether a half-byte was 9 (or 15) or more, and a
  rejected half-byte is never used. This is not a claim of constant time.
  The output is the same: tests compare the new loop with the old one for
  every half-byte and for 300 seeds, every `r` from 0 to 14, both `eta`.

## 0.1.0-rc.8 (2026-12-13)

### Fixed
- The coefficients of the secret vectors s1 and s2 were computed with branches
  on their own value (`coeff_from_half_byte`, `src/sampling.rs`): one branch on
  which third of 0..15 the kept half-byte is in, and one on whether the
  coefficient is negative. This runs at every signature in a caller that keeps
  the key as a seed and re-derives it (paraxiom-pqc does). Someone who can
  observe the direction of individual branches of the signing process on the
  same machine could learn the signs of the secret coefficients. Low severity:
  no attack was built, and over a network only the total time is visible. Now
  only the rejection test (`b < 15`, `b < 9`) branches; the coefficient is
  computed without a branch. The results are the same for every input: a test
  compares the new code with the old one on all 256 byte values for both `eta`.

## 0.0.4 (2025-04-10)
- Initial release
