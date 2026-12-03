# Project Wycheproof vectors for ML-KEM and ML-DSA

These 21 files are copied unchanged from Project Wycheproof, directory `testvectors_v1`:

- repository: `https://github.com/C2SP/wycheproof`
- commit: `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29)
- copied on 2026-12-03
- licence: Apache License 2.0, as stated in that repository

`tests/wycheproof.rs` runs them. They are data: nothing in them is executed.

Wycheproof has no SLH-DSA vectors at that commit. SLH-DSA is covered by the NIST vectors in
`tests/acvp/` and by the exchange with OpenSSL in `tests/openssl_interop.rs`.

The files and their test are left out of the published package (`exclude` in `Cargo.toml`)
because of their size, 18 MB.

To update: copy the same 21 file names from a newer commit, change the commit above, and run

    cargo test --release --test wycheproof -- --nocapture

The test prints, for each file, how many cases ran, passed and failed, and how many do not
apply to this library and why.
