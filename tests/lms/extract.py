#!/usr/bin/env python3
"""Takes the HSS/LMS test cases out of the text of RFC 8554 and RFC 9858.

    python3 extract.py rfc8554.txt rfc9858.txt > rfc-vectors.json

The RFCs print each public key, message and signature as labelled lines of hexadecimal; the
bytes of one object are the hexadecimal values of its lines, in order. This script reads the
last word of each such line. It checks nothing about the values: tests/lms.rs does.
"""
import json
import re
import sys

HEX = re.compile(r"^[0-9a-f]+$")


def hex_of(lines):
    out = []
    for line in lines:
        if line.startswith("RFC ") or "[Page" in line:  # page header and footer
            continue
        line = line.split("|")[0].split("#")[0].rstrip()  # ASCII column, comments
        words = line.split()
        if not words:
            continue
        last = words[-1]
        if len(last) % 2 or len(last) > 32 or not HEX.match(last):
            continue
        # A value follows a label, or continues the line above (deep indent, no label).
        if len(words) == 1 and len(line) - len(line.lstrip()) < 12:
            continue
        out.append(last)
    return "".join(out)


def cases(path, starts):
    """`starts`: (name, source, regex of the heading that opens the test case)."""
    lines = open(path, encoding="utf-8-sig").read().split("\n")
    # Skip the table of contents: take the last line matching each heading.
    at = []
    for name, source, pattern in starts:
        hits = [i for i, l in enumerate(lines) if re.search(pattern, l)]
        at.append(hits[-1])
    at.append(len(lines))
    for (name, source, _), begin, end in zip(starts, at, at[1:]):
        body = lines[begin:end]
        pk = next(i for i, l in enumerate(body) if l.strip() == "HSS public key")
        msg = next(i for i, l in enumerate(body) if l.split()[:1] == ["Message"] and len(l.split()) > 1)
        sig = next(i for i, l in enumerate(body) if l.strip() == "HSS signature")
        msg_end = next(i for i in range(msg, len(body)) if body[i].strip().startswith("-----"))
        # Stop the signature at the references or the next appendix, whichever comes first.
        sig_end = next((i for i in range(sig, len(body))
                        if re.match(r"^(Acknowledgements|Acknowledgments|Authors' Addresses|Contributors|Appendix)", body[i])), len(body))
        yield {
            "name": name,
            "source": source,
            "public_key": hex_of(body[pk:msg]),
            "message": hex_of(body[msg:msg_end]),
            "signature": hex_of(body[sig:sig_end]),
        }


rfc8554, rfc9858 = sys.argv[1], sys.argv[2]
out = list(cases(rfc8554, [
    ("rfc8554-test-case-1", "RFC 8554, Appendix F, Test Case 1", r"^\s*Test Case 1 Public Key"),
    ("rfc8554-test-case-2", "RFC 8554, Appendix F, Test Case 2", r"^\s*Test Case 2 Private Key"),
]))
out += list(cases(rfc9858, [
    ("rfc9858-a1", "RFC 9858, Appendix A.1", r"^A\.1\.  "),
    ("rfc9858-a2", "RFC 9858, Appendix A.2", r"^A\.2\.  "),
    ("rfc9858-a3", "RFC 9858, Appendix A.3", r"^A\.3\.  "),
    ("rfc9858-a4", "RFC 9858, Appendix A.4", r"^A\.4\.  "),
]))
json.dump(out, sys.stdout, indent=1)
print()
