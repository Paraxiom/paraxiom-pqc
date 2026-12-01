Example keys copied from the appendices of two RFCs, as hexadecimal DER, one per file.

- `rfc9935-*`: RFC 9935, Appendix C.1 (private keys, all from the seed 000102...3e3f) and C.2
  (public keys), for ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- `rfc9881-*`: RFC 9881, Appendix C.1 (private keys, all from the seed 000102...1e1f) and C.2
  (public keys), for ML-DSA-44, ML-DSA-65 and ML-DSA-87.

`private-seed`, `private-expanded` and `private-both` are the three forms the RFCs allow.
`tests/key_containers.rs` reads them.
