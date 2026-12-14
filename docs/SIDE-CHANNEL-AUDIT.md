# Timing measurements: paraxiom-pqc signing and ML-KEM decapsulation

A first-pass measurement of the **timing** channel of the `paraxiom-pqc` primitives. It is an
internal measurement, not an audit; nothing in this repository has been externally audited.
Power and EM analysis are out of scope here (they need lab instrumentation, the basis for the
planned CSIT Belfast collaboration). This covers what software can measure on the target
silicon.

## Status (2026-11-04): which code these numbers describe

These results were committed on 2026-07-10 and describe the code of that date. Since then:

- From 2026-07-12 the deterministic ML-DSA path runs a fixed-round kernel (`src/dsa_ct.rs`;
  first through `sign`, and since 2026-08-19 through `sign_deterministic_dangerous`). The
  kernel has **never been measured**. The "ML-DSA-44 deterministic" rows below are upstream's
  variable-length loop, not the kernel. See `WP2_TIMING_ORACLE_MITIGATION.md`.
- Since 2026-08-19 `sign` is hedged for ML-DSA. The "randomized (hedged)" rows below describe
  the loop that `sign` runs today.
- Until 2026-10-14 the "deterministic" row of `examples/dudect_timing.rs` called `sign`, so a
  rerun between 2026-08-19 and that date measured hedged signing in both ML-DSA rows. The
  example now times `sign_deterministic_dangerous` (the kernel) and `sign` (hedged).
- Since 0.2.1 the crate builds ml-kem 0.3.3 and falcon-rs 0.3.1. The ML-KEM rows below were
  measured on ml-kem 0.3.0-rc.0, whose CBD sampling read a table at an index made of secret
  bits; 0.3.3 computes those values arithmetically instead. The Falcon rows were measured on
  falcon-rs 0.2.3; 0.3.1 checks each signature against the public key before returning it. None
  of these rows has been measured again on the new versions.

## Method

`examples/dudect_timing.rs` implements a dudect-style test (Reparaz et al., *"dude, is my code
constant time?"*). For each scheme it interleaves two measurement classes, a **fixed** secret key
and a pool of **random** keys, signs a fixed message, times only the signing call, and runs
**Welch's t-test** on the two timing populations with upper-percentile cropping (the lower
measurements are cleaner). **|t| > 4.5 means statistically significant key-dependent timing**
(about 10^-5 false positives). A |t| below 4.5 means no difference was detected at that sample
size; it does not prove constant time. SLH-DSA (hash-based) is the control that validates the
harness.

Run on two CPUs: an x86-64 host and the deployment target, an Arm **Cortex-A53** (Xilinx Kria
KR260).

## Results

**x86-64**

| Scheme / mode | \|t\| | verdict |
|---------------|------:|---------|
| SLH-DSA-128f (control) | 0.66 | no leak detected |
| Falcon-512 | 3.08 | no leak detected |
| **ML-DSA-44 deterministic (upstream loop)** | **112.8** | **leak** |
| ML-DSA-44 randomized (hedged) | 4.4 | no leak detected |

**aarch64 (Cortex-A53, target silicon)**

| Scheme / mode | \|t\| | verdict |
|---------------|------:|---------|
| SLH-DSA-128f (control) | 4.18 | no leak detected |
| Falcon-512 | 3.34 | no leak detected |
| **ML-DSA-44 deterministic (upstream loop)** | **98.7** | **leak** |
| ML-DSA-44 randomized (hedged) | 1.5 | no leak detected |

The leak, and its disappearance under hedged signing, show on both CPUs.

## 2026-12-12 and 13: hedged signing, fixed against random key, before and after the fix of 0.3.4

Measured with `dudect_more` (a test kept outside this repository for now): both classes are
pools of the same size, and a control (two pools of the same kind) runs beside each test; a
row is read only if its control is below 4.5. Scale 10. The fix is that of 0.3.4: the
secret coefficients of s1 and s2 are computed without a branch (`paraxiom-ml-dsa`
0.1.0-rc.8).

**Linux VM, aarch64, 2026-12-12 and 13** (measured during the December review, not rerun
here)

| Row | before the fix (\|t\|, three runs) | with the fix (two runs) |
|---|---|---|
| ML-DSA-44 sign (hedged) | 5.75, 5.85, 6.12 (controls quiet) | 0.95, 1.06 |
| ML-DSA-65 sign (hedged) | | 5.21, 4.66 (about 5 µs of 495; controls quiet) |

**Apple M1 Max, macOS, mains power, 2026-12-13** (bare metal, but other programs running:
load about 2 to 17 during the runs)

| Row | 0.3.3, one run: \|t\| (control) | 0.3.4, run 1 | run 2 | run 3 |
|---|---|---|---|---|
| ML-DSA-44 sign (hedged) | 0.47 (1.83) | 1.94 (0.66) | 3.12 (1.08) | 0.45 (3.87) |
| ML-DSA-65 sign (hedged) | 1.42 (0.59) | 3.89 (1.17) | 3.84 (1.00) | 3.01 (1.31) |
| ML-DSA-87 sign (hedged) | 0.66 (2.78) | 1.31 (0.12) | 1.77 (1.90) | 0.82 (0.59) |
| Falcon-512 sign | 1.27 (2.20) | 0.38 (2.95) | 1.86 (0.91) | 0.66 (3.20) |
| Falcon-1024 sign | 0.81 (4.44) | 2.32 (3.15) | 1.15 (0.66) | 2.36 (3.93) |

Reading:

- On the M1 no signing row reaches 4.5, before or after the fix. **The ML-DSA-44 difference
  seen in the VM does not show on this CPU even without the fix**, so this machine can neither
  confirm nor rule out that the fix removed it.
- ML-DSA-65 with the fix: 3.89, 3.84, 3.01, below the threshold, with the fixed key faster by
  3.4 to 4.3 µs of about 490 in each run, the same direction as in the VM. Without the fix,
  one run: 1.42. Below 4.5 is "nothing found with this many measurements", not "constant
  time"; this row stays open.
- Some rows of operations with no secret (ML-DSA verification) reached 4.9 to 8.7 in some runs
  on both versions; they come from the re-derivation of the public matrix and from a machine
  that was not idle.

## 2026-12-13, afternoon: the ML-DSA-65 row, measured with more samples (Apple M1 Max)

The runs above (100,000 measurements per row) put ML-DSA-65 below 4.5 on the M1. With 500,000
measurements per row and a new fixed key for each row, the difference shows, on both versions,
every control below 4.5:

| ML-DSA-65 sign (hedged), fixed / random key | fixed key 1 | fixed key 2 | fixed key 3 |
|---|---|---|---|
| 0.3.3 | 5.97 (-2.9 µs) | 7.10 (-3.0 µs) | 10.28 (-4.3 µs) |
| 0.3.4 | 13.06 (-6.6 µs) | 8.73 (-4.1 µs) | 13.10 (-6.4 µs) |

The fixed key is faster in every row, by 0.6 to 1.3 % of about 490 µs; the fix of 0.3.4 did not
remove it. Where it comes from, measured on the same machine with internal functions exposed in a
scratch copy (not in this repository):

- Key expansion alone (`verification_key`, which this crate runs at every signature because it
  keeps the private key as a seed), one run on 0.3.4: ML-DSA-65 fixed key faster by 4.6 µs (|t| 80
  at 10,000 measurements); ML-DSA-87 by 0.7 µs (|t| 9.9); ML-DSA-44 by 0.3 µs (|t| 4.06, below
  the threshold).
- Its public half, ExpandA (the matrix, from rho): 0.02 to 0.08 µs.
- Its secret half, ExpandS (s1 and s2, from rho'): ML-DSA-65 3.1 µs (0.3.3) and 4.1 µs (0.3.4);
  ML-DSA-44 and 87 about 0.3 µs. The control of these rows is above 4.5 by construction: each seed
  needs a different number of bytes, so two pools of 64 random seeds differ in mean time.
- ExpandS keeps a half-byte below 9 (eta 4, ML-DSA-65: 7 of 16 rejected) or below 15 (eta 2,
  ML-DSA-44 and 87: 1 of 16 rejected). FIPS 204 specifies this rejection; 0.3.4 computes the kept
  value without a branch, the rejection test still branches.
- Work against time, ML-DSA-65 ExpandS, six fixed seeds: 4,096 random seeds reject 2,191
  half-bytes on average; the six fixed seeds reject 2,145 to 2,344, three of them more than
  average, and every one runs 5.8 to 6.8 µs faster than its random pool. So the fixed key is not
  faster because it does less work; the most likely cause is that the processor learns the
  repeated accept and reject pattern of one seed (consistent with these numbers, not measured
  directly; the experiment below settles it).

Reading: the rejection test decides only whether a half-byte is 9 or more, and a rejected value is
never used, so its pattern carries no information on the values of s1 and s2 (our reasoning, not a
measurement). Each key has its own small timing offset set by that pattern.

## 2026-12-13, evening: the rejection test without a branch (0.3.5, paraxiom-ml-dsa 0.1.0-rc.9)

RejBoundedPoly now writes every candidate at place `j` and moves `j` on by 1 if the half-byte is
kept, by 0 if not; the accept or reject test is arithmetic, not a branch. In the release build for
aarch64 (rustc 1.96.0) the loop's only conditional branches are the loop bound `j < 256` (one loop
for each eta) and the choice of eta, which is public. What still follows the accept and reject
pattern: the place written (`j`) and the number of bytes drawn from SHAKE, which FIPS 204 makes
variable. This is not a claim of constant time.

Same output: keys and deterministic signatures of 0.3.4 (from crates.io) and of this version were
compared for 2,000 key seeds of each of ML-DSA-44, 65 and 87: 6,000, none different. Tests compare
the new loop with the old one for every half-byte and for 300 seeds, every `r` from 0 to 14, both
eta. ACVP and Wycheproof pass.

Same harness, same machine (Apple M1 Max, mains power, other programs running), clean copies of the
tag v0.3.4 and of this version, |t| with the fixed key's difference, every control below 4.5:

| ML-DSA-65 sign (hedged), 500,000 per row | fixed key 1 | fixed key 2 | fixed key 3 |
|---|---|---|---|
| 0.3.4 | 11.54 (-5.6 µs) | 12.62 (-5.9 µs) | 11.74 (-5.3 µs) |
| 0.3.5 | 2.29 (+1.6 µs) | 1.48 (-1.0 µs) | 0.61 (-0.4 µs) |

| Key expansion alone, 10,000 per row | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| 0.3.4 | 2.06 (-0.2 µs) | 103.19 (-4.8 µs) | 4.49 (-0.7 µs) |
| 0.3.5 | 0.77 (+0.1 µs) | 1.77 (-0.05 µs) | 0.67 (+3.1 µs) |

With 100,000 measurements per row on 0.3.5, hedged signing: ML-DSA-44 1.71, ML-DSA-65 0.78,
ML-DSA-87 3.24, every control below 4.5. The difference no longer has one sign: it is gone at this
number of measurements on this CPU, which is not a proof that nothing remains. ML-DSA-65 signing
takes about 475 µs instead of about 491 µs (3 % less) on this machine.

## Finding: deterministic ML-DSA signing leaks key-dependent timing

ML-DSA signing uses **rejection sampling**: it retries until a candidate passes the norm bounds,
and the retry count depends on the key and the message. With **deterministic** signing (the
default on 2026-07-10, upstream's `sign_deterministic`), a given key and message always take the
same number of retries, so each key has a **stable, reproducible signing time**.

Disambiguation (12 independent keys, deterministic, 3000 signatures each): the per-key mean
signing time spread **4.8 times** (319 µs to 1,536 µs). The dudect signal is real key-dependent
timing, not an artifact of one unlucky fixed key.

Whether timing *alone* allows key recovery is a deeper question (the kind a power/EM lab
answers), but a stable per-key timing fingerprint is a measurable leak that should be removed.

## Mitigation: hedged (randomized) signing

FIPS 204 §3.4 allows **hedged** signing, with fresh randomness for each signature. Since
2026-08-19 `paraxiom_pqc::sign::sign` signs ML-DSA this way (through ml-dsa's `sign_randomized`,
behind its `rand_core` feature); `sign_randomized` is the same path. Falcon is randomized by
construction. SLH-DSA is deterministic under `sign`; since 2026-11-03 `sign_randomized` and
`sign_with_context` sign it hedged (FIPS 205 `opt_rand`). No timing measurement in this document
covers SLH-DSA.

Effect: the retry count is random for each signature, so a fixed key's signing time **varies**
instead of being a fingerprint. Measured: the dudect statistic drops from **|t| 112.8 to 4.4** on
x86-64, below the detection threshold.

## ML-KEM-768 decapsulation (valid against invalid ciphertext)

ML-KEM's Fujisaki-Okamoto transform *implicitly rejects* an invalid ciphertext: it returns a
pseudorandom shared secret instead of an error. Decapsulation must take the **same time** for a
valid and a tampered ciphertext; otherwise its timing is a **validity oracle** (a known
Kyber/ML-KEM side-channel class). `examples/dudect_kem.rs` runs the dudect test over interleaved
valid and invalid (one flipped byte) ciphertexts:

| Ciphertext | decapsulation time (x86-64) |
|------------|-----------------------------|
| valid | about 137.0 µs |
| invalid (tampered) | about 137.0 µs |
| **dudect statistic** | **\|t\| = 1.3** |

**Result: no validity timing difference detected** (|t| 1.3, well below 4.5) on x86-64. The
aarch64 measurement is still to do.

- ML-KEM decapsulation timing: `measured (evidence: sidechannel-mlkem-decap-x86.txt)`

## Limits

- **Timing channel only.** Power and EM side channels are not covered and may leak where timing
  does not; that is the purpose of the CSIT lab work.
- **Hedging removes the per-key fingerprint, not the data dependence.** The *expected* retry
  count still depends on the key; |t| 4.4 is just below the threshold at about 10^4 samples and
  may rise with more samples.
- **The fixed-round kernel is unmeasured** (see the status note above).
- **Falcon showed no mean-timing difference** here, but its floating-point Gaussian sampler
  remains the classic power/EM concern; no timing signal does not mean no side channel. Falcon
  signing is built only on x86/x86_64 with SSE2 and AArch64 with NEON
  (`sign::FALCON_SIGNING_AVAILABLE`).
- The backend crates `ml-dsa` and `slh-dsa` (RustCrypto) are pre-release (rc.*). `ml-kem` was
  too (0.3.0-rc.0) when these numbers were taken; since 0.2.1 it is a release (0.3.3).

## Summary

| Primitive | timing result | notes |
|-----------|---------------|-------|
| SLH-DSA-SHAKE-128f | no leak detected | hash-based; control |
| Falcon-512 | no leak detected | floating-point sampler; power/EM not tested |
| ML-DSA, deterministic, upstream loop | **leaks** | rejection sampling; measured before 2026-07-12 |
| ML-DSA, deterministic, fixed-round kernel | **not measured** | `sign_deterministic_dangerous` |
| ML-DSA, hedged | 0.3.4: ML-DSA-65 a few µs, from the branch on the ExpandS rejection test; 0.3.5: nothing found at 500,000 per row (2026-12-13) | `sign`, the default since 2026-08-19 |
| ML-KEM-768 decapsulation | no leak detected | valid against invalid, \|t\| 1.3 |

## Next steps

1. Measure the fixed-round kernel (`sign_deterministic_dangerous`) on both CPUs, on a quiet
   machine.
2. Higher-N dudect runs to bound the residual hedged ML-DSA signal.
3. ML-KEM-768 decapsulation timing on aarch64 (x86-64 done, `examples/dudect_kem.rs`).
4. Make the kernel's acceptance step branch-free, then measure again.
5. **Power/EM trace analysis (CSIT Belfast)**, which software alone cannot do.

Reproduce: `cargo run --release --example dudect_timing`. Raw outputs are in the
`kirq-evidence` pack.
