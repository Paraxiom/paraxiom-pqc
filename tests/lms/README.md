# HSS/LMS test cases from the RFCs

`tests/lms.rs` runs these. `rfc-vectors.json` holds the six test cases the two RFCs print:
for each, the HSS public key, the message and the HSS signature, in hexadecimal.

| Name | Source | Levels | Parameter sets |
|---|---|---|---|
| `rfc8554-test-case-1` | RFC 8554, Appendix F, Test Case 1 | 2 | SHA-256, h = 5, w = 8 (both levels) |
| `rfc8554-test-case-2` | RFC 8554, Appendix F, Test Case 2 | 2 | SHA-256, h = 10, w = 4, then h = 5, w = 8 |
| `rfc9858-a1` | RFC 9858, Appendix A.1 | 1 | SHA-256/192, h = 5, w = 8 |
| `rfc9858-a2` | RFC 9858, Appendix A.2 | 1 | SHAKE256/192, h = 5, w = 8 |
| `rfc9858-a3` | RFC 9858, Appendix A.3 | 1 | SHAKE256/256, h = 5, w = 8 |
| `rfc9858-a4` | RFC 9858, Appendix A.4 | 1 | SHA-256/192, h = 20, w = 4 |

The heading of Appendix A.3 in the RFC reads "Test Vector for SHA-256/256"; the type codes it
prints (LMS 0x0f, LM-OTS 0x0c) and its message are those of SHAKE256/256, and it verifies as
such.

## Where they come from

The text of the two RFCs, downloaded without credentials from `www.rfc-editor.org` on
1 December 2026:

| File | SHA-256 |
|---|---|
| `rfc8554.txt` | `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055` |
| `rfc9858.txt` | `87562eee1657467b218c448c608e4605aa1149583e4f2fbf6f3fedfbd000360d` |

`extract.py` produced the JSON file from them:

```sh
python3 tests/lms/extract.py rfc8554.txt rfc9858.txt > tests/lms/rfc-vectors.json
```

It copies the hexadecimal values of each object in order and checks nothing. The RFC texts
themselves are not kept here.

## What they do not cover

Winternitz widths 1 and 2, heights 15 and 25, and more than two HSS levels. Widths 1 and 2
are covered for SHA-256 with 32-byte output by signatures that `tests/lms.rs` makes with the
`lms-signature` crate (heights 5 and 10). For the other three hash variants at widths 1 and
2, and for height 25, there is no known-answer test.
