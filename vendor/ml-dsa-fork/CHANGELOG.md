# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
