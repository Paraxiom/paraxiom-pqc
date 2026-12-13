# Project Wycheproof vectors

`tests/wycheproof.rs` runs the ML-KEM and ML-DSA vectors of
[Project Wycheproof](https://github.com/C2SP/wycheproof), taken from the
`wycheproof` crate, version 0.7.0, a dev-dependency (it is in nothing this
crate ships; Cargo.lock pins its checksum).

| Set (for 512/768/1024 or 44/65/87) | Used | How |
|---|---|---|
| `mlkem_*_keygen_seed` | yes | the seed gives the encapsulation key of the vector (the expanded decapsulation key of the vector is not compared: this crate keeps the seed) |
| `mlkem_*_test` | yes | decapsulation gives the shared secret of the vector, including for changed ciphertexts; wrong lengths are refused |
| `mlkem_*_encaps` | in part | the encapsulation key is accepted or refused as the vector says; the ciphertext is not compared, because the API takes no randomness from the caller |
| `mlkem_*_semi_expanded_decaps` | no | these test an expanded decapsulation key, which this crate does not accept |
| `mldsa_*_verify` | yes | every case |
| `mldsa_*_sign_seed` | yes | public key of the seed; identical signature for deterministic cases without context; verification for the others; the internal interface (a prepared `mu`) is not in the API |
| `mldsa_*_sign_noseed` | no | these start from an expanded private key, which this crate does not accept |

Wycheproof has no SLH-DSA, Falcon or LMS vectors in this version.

Without optimization the tests take about 12 minutes, so a plain
`cargo test` lists them as ignored. Run them, and have CI run them, with
`cargo test --release --test wycheproof` (under a minute).
