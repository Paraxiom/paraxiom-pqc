#!/usr/bin/env python3
"""Planted changes: does Verus refuse a broken copy of src/lms.rs?

Copies src/lms.rs, src/lms_spec.rs and this crate into a temporary directory, then applies
one change at a time to the copy and runs Verus on it. The repository's files are not
touched. Run from this directory, with Verus on the PATH (README.md):

    python3 planted_changes.py            # all of them, about ten minutes
    python3 planted_changes.py HSS FALSE  # those whose name contains a word given

Three groups:
  - a change to the code that runs, including to what is hashed and in what order, and
    changes that make it refuse a valid signature ("VALID REFUSED"): Verus must refuse it;
  - a false statement (assert(false)) put somewhere: Verus must refuse it, which shows that
    what Verus was told does not contradict itself at that point;
  - "NOT SEEN": a change inside one of the nine one-line bodies Verus does not read (the six
    calls into the hash crates and the three byte conversions). Verus is expected to accept
    these. tests/lms.rs catches them.

The script fails (exit 1) if a change of the first two groups is accepted, if one of the
third is refused, or if a pattern no longer occurs exactly once in src/lms.rs.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# (name, text in src/lms.rs that occurs exactly once, its replacement)
M = [
 ("key length check removed", " || key.len() != lms.public_key_len()", ""),
 ("hash comparison of the two types removed", "lms.hash != ots.hash || ", ""),
 ("trailing bytes after the path accepted", "signature.len() != lms_type_at + 4 + n * lms.h", "signature.len() < lms_type_at + 4 + n * lms.h"),
 ("leaf number check removed", " || u64::from(q) >= 1u64 << lms.h", ""),
 ("leaf number may equal the number of leaves", "u64::from(q) >= 1u64 << lms.h", "u64::from(q) > 1u64 << lms.h"),
 ("LM-OTS type of the signature not compared", "    if u32_at(signature, 4)? != u32_at(public_key, 4)? {\n        return None;\n    }\n", "    let _ = u32_at(signature, 4)?;\n"),
 ("LMS type of the signature not compared", "    if u32_at(signature, lms_type_at)? != u32_at(public_key, 0)? {\n        return None;\n    }\n", "    let _ = u32_at(signature, lms_type_at)?;\n"),
 ("MAX_P one too small", "const MAX_P: usize = 265;", "const MAX_P: usize = 264;"),
 ("checksum buffer one byte too small", "let mut q_and_checksum = [0u8; MAX_N + 2];", "let mut q_and_checksum = [0u8; MAX_N + 1];"),
 ("coef reads the wrong byte", "s[i / per_byte]", "s[i / w]"),
 ("coef mask one too large", "& ((1 << w) - 1)", "& (1 << w)"),
 ("LM-OTS table: 266 chains", "(0, 32) => (1, 265, 7),", "(0, 32) => (1, 266, 7),"),
 ("LM-OTS table: wrong checksum shift", "(0, _) => (1, 200, 8),", "(0, _) => (1, 200, 7),"),
 ("LM-OTS table: one more code known", "0x0D..=0x10 => (HashFn::Shake256, 24),", "0x0D..=0x11 => (HashFn::Shake256, 24),"),
 ("LMS table: wrong height", "let h = 5 * (1 + (code as usize - 5) % 5);", "let h = 5 * (1 + (code as usize - 5) % 4);"),
 ("LMS table: hash length 33", "0x05..=0x09 => (HashFn::Sha256, 32),", "0x05..=0x09 => (HashFn::Sha256, 33),"),
 ("nine HSS levels allowed", "const MAX_HSS_LEVELS: u32 = 8;", "const MAX_HSS_LEVELS: u32 = 9;"),
 ("zero HSS levels allowed", "!(1..=MAX_HSS_LEVELS).contains(&levels)", "!(0..=MAX_HSS_LEVELS).contains(&levels)"),
 ("HSS signature prefix compared with L", "u32_at(signature, 0)? != levels - 1", "u32_at(signature, 0)? != levels"),
 ("HSS: one level skipped", "for _level in 1..levels {", "for _level in 2..levels {"),
 ("HSS: signature over the next key not checked", "        if !verify_lms(key, next_key, sig) {\n            return Some(false);\n        }\n", "        let _ = verify_lms(key, next_key, sig);\n"),
 ("HSS: next key one byte longer", "let (next_key, after_key) = after.split_at_checked(next_len)?;", "let (next_key, after_key) = after.split_at_checked(next_len + 1)?;"),
 ("one chain too many", "for i in 0..ots.p {", "for i in 0..=ots.p {"),
 ("one tree level too many", "for level in 0..lms.h {", "for level in 0..=lms.h {"),
 ("one digit too many in the checksum", "for i in 0..digits {", "for i in 0..=digits {"),
 ("u32_at reads three bytes", "let (four, _) = from.split_at_checked(4)?;", "let (four, _) = from.split_at_checked(3)?;"),
 ("verify_lms accepts when parsing fails", "        None => false,\n    }\n}", "        None => true,\n    }\n}"),
 ("verify accepts when parsing fails", "hss_verify(public_key, message, signature).unwrap_or(false)", "hss_verify(public_key, message, signature).unwrap_or(true)"),
 ("C read from the wrong place", "let c = &signature[8..8 + n];", "let c = &signature[8..9 + n + signature.len()];"),
 ("chain start one element late", "tmp[..n].copy_from_slice(&y[i * n..(i + 1) * n]);", "tmp[..n].copy_from_slice(&y[(i + 1) * n..(i + 2) * n]);"),
 # The values that are then cut to 16 or 8 bits.
 ("checksum shifted one bit further", "let shifted = sum << ots.ls;", "let shifted = sum << (ots.ls + 1);"),
 ("chain steps past 255", "for j in a..max_digit {", "for j in a..max_digit + 2 {"),
 # A false statement must be refused wherever it is put.
 ("FALSE at the end of lms_root_candidate", "    Some((tmp, root))\n}", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    Some((tmp, root))\n}"),
 ("FALSE inside the chain loop", "        let a = coef(&q_and_checksum[..n + 2], i, ots.w);", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        let a = coef(&q_and_checksum[..n + 2], i, ots.w);"),
 ("FALSE inside the tree loop", "        let parent = u32_to_be(node / 2);", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        let parent = u32_to_be(node / 2);"),
 ("FALSE at the end of the HSS loop body", "        key = next_key;\n        rest = after_key;\n", "        key = next_key;\n        rest = after_key;\n        #[cfg(verus_only)]\n        proof! { assert(false); }\n"),
 ("FALSE after the HSS loop", "    Some(verify_lms(key, message, rest))\n}", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    Some(verify_lms(key, message, rest))\n}"),
 ("FALSE in coef", "    let shift = 8 - w * (i % per_byte) - w;", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    let shift = 8 - w * (i % per_byte) - w;"),
 ("FALSE in u32_at", "    Some(u32_from_be([four[0], four[1], four[2], four[3]]))", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    Some(u32_from_be([four[0], four[1], four[2], four[3]]))"),
 ("FALSE in parse_public_key", "    Some((lms, ots, &key[8..8 + ID_LEN], &key[8 + ID_LEN..]))", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    Some((lms, ots, &key[8..8 + ID_LEN], &key[8 + ID_LEN..]))"),
 ("FALSE in the checksum loop", "        sum += max_digit - coef(&q_and_checksum[..n], i, ots.w);", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        sum += max_digit - coef(&q_and_checksum[..n], i, ots.w);"),
 ("FALSE inside one chain", "            tmp = hash.digest(&[id, &q_bytes, &chain, &[j as u8], &tmp[..n]]);", "            #[cfg(verus_only)]\n            proof! { assert(false); }\n            tmp = hash.digest(&[id, &q_bytes, &chain, &[j as u8], &tmp[..n]]);"),
 ("FALSE in Ots::from_typecode", "        let (w, p, ls) = match ((code - 1) % 4, n) {", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        let (w, p, ls) = match ((code - 1) % 4, n) {"),
 ("FALSE in Ots::signature_len", "        4 + self.hash.n * (self.p + 1)\n", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        4 + self.hash.n * (self.p + 1)\n"),
 ("FALSE in Lms::from_typecode", "        let h = 5 * (1 + (code as usize - 5) % 5);", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        let h = 5 * (1 + (code as usize - 5) % 5);"),
 ("FALSE in Lms::public_key_len", "        8 + ID_LEN + self.hash.n\n", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        8 + ID_LEN + self.hash.n\n"),
 ("FALSE in lms_signature_len", "    Some(8 + ots.signature_len() + lms.hash.n * lms.h)", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    Some(8 + ots.signature_len() + lms.hash.n * lms.h)"),
 ("FALSE in verify_lms", "            candidate[..root.len()] == *root\n", "            #[cfg(verus_only)]\n            proof! { assert(false); }\n            candidate[..root.len()] == *root\n"),
 ("FALSE in verify", "    hss_verify(public_key, message, signature).unwrap_or(false)", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    hss_verify(public_key, message, signature).unwrap_or(false)"),
 ("FALSE at the start of hss_verify", "    let mut key = &public_key[4..];", "    #[cfg(verus_only)]\n    proof! { assert(false); }\n    let mut key = &public_key[4..];"),
 # What is hashed, and in what order.
 ("tree parity swapped", "tmp = if node % 2 == 1 {", "tmp = if node % 2 == 0 {"),
 ("wrong domain value for the leaf", "&u32_to_be(node), &D_LEAF, &kc[..n]", "&u32_to_be(node), &D_INTR, &kc[..n]"),
 ("chains run one step short", "for j in a..max_digit {", "for j in a + 0..max_digit - 0 {\n            if j == a { continue; }"),
 ("message hash: C and the message swapped", "&[id, &q_bytes, &D_MESG, c, message]", "&[id, &q_bytes, &D_MESG, message, c]"),
 ("message hash: wrong domain value", "&[id, &q_bytes, &D_MESG, c, message]", "&[id, &q_bytes, &D_PBLC, c, message]"),
 ("message hash: leaf number left out of order", "&[id, &q_bytes, &D_MESG, c, message]", "&[&q_bytes, id, &D_MESG, c, message]"),
 ("chain hashed under the next chain's number", "let chain = u16_to_be(i as u16);", "let chain = u16_to_be((i + 1) as u16);"),
 ("chain step numbered one too high", "&[id, &q_bytes, &chain, &[j as u8], &tmp[..n]]", "&[id, &q_bytes, &chain, &[(j + 1) as u8], &tmp[..n]]"),
 ("checksum sums the digits, not their complements", "sum += max_digit - coef(&q_and_checksum[..n], i, ots.w);", "sum += coef(&q_and_checksum[..n], i, ots.w);"),
 ("checksum not shifted", "let shifted = sum << ots.ls;", "let shifted = sum;"),
 ("digits read low bits first", "let shift = 8 - w * (i % per_byte) - w;", "let shift = w * (i % per_byte);"),
 ("chains start from the hash without its checksum", "let a = coef(&q_and_checksum[..n + 2], i, ots.w);", "let a = if i * ots.w < n * 8 { coef(&q_and_checksum[..n], i, ots.w) } else { 0 };"),
 ("candidate hashed without the last chain", "&chain_ends[..ots.p * n]", "&chain_ends[..(ots.p - 1) * n]"),
 ("leaf hashed with the leaf number, not the node number", "&[id, &u32_to_be(node), &D_LEAF, &kc[..n]]", "&[id, &q_bytes, &D_LEAF, &kc[..n]]"),
 ("parent hashed under its child's number", "let parent = u32_to_be(node / 2);", "let parent = u32_to_be(node);"),
 ("node number not halved", "        node /= 2;", "        node /= 1;"),
 ("sibling always on the left", "hash.digest(&[id, &parent, &D_INTR, &tmp[..n], sibling])", "hash.digest(&[id, &parent, &D_INTR, sibling, &tmp[..n]])"),
 ("root compared on all but its last byte", "            candidate[..root.len()] == *root\n", "            candidate[..root.len() - 1] == root[..root.len() - 1]\n"),
 ("HSS: a level signs the message, not the next key", "if !verify_lms(key, next_key, sig) {", "if !verify_lms(key, message, sig) {"),
 ("HSS: the last signature is not checked", "    Some(verify_lms(key, message, rest))\n}", "    let _ = verify_lms(key, message, rest);\n    Some(true)\n}"),
 ("HSS: the last signature is checked under the first key", "    Some(verify_lms(key, message, rest))\n}", "    Some(verify_lms(&public_key[4..], message, rest))\n}"),
 # The hash routine: which function, which parts, how the output is cut.
 ("hash: a part taken twice by SHA-256", "                    sha256_take(&mut h, part);\n", "                    sha256_take(&mut h, part);\n                    sha256_take(&mut h, part);\n"),
 ("hash: a part taken twice by SHAKE256", "                    shake256_take(&mut h, part);\n", "                    shake256_take(&mut h, part);\n                    shake256_take(&mut h, part);\n"),
 ("hash: SHA-256 output cut from its end", "&sha256_finish(h)[..self.n]", "&sha256_finish(h)[32 - self.n..]"),
 ("hash: the hasher started again before its output", "                out[..self.n].copy_from_slice(&sha256_finish(h)[..self.n]);", "                h = sha256_start();\n                out[..self.n].copy_from_slice(&sha256_finish(h)[..self.n]);"),
 ("hash: the two functions swapped",
  ("HashFn::Sha256 => {\n                let mut h = sha256_start();", "HashFn::Shake256 => {\n                let mut h = shake256_start();"),
  ("HashFn::Shake256 => {\n                let mut h = sha256_start();", "HashFn::Sha256 => {\n                let mut h = shake256_start();")),
 ("FALSE in Hash::digest", "        match self.function {\n            HashFn::Sha256 => {\n                let mut h = sha256_start();", "        #[cfg(verus_only)]\n        proof! { assert(false); }\n        match self.function {\n            HashFn::Sha256 => {\n                let mut h = sha256_start();"),
 ("FALSE inside the SHA-256 loop", "                    sha256_take(&mut h, part);\n", "                    #[cfg(verus_only)]\n                    proof! { assert(false); }\n                    sha256_take(&mut h, part);\n"),
 ("FALSE inside the SHAKE256 loop", "                    shake256_take(&mut h, part);\n", "                    #[cfg(verus_only)]\n                    proof! { assert(false); }\n                    shake256_take(&mut h, part);\n"),
 # A valid signature refused: Verus must refuse these too, since the statement goes both ways.
 ("VALID REFUSED: leaf number 7", "    let lms_type_at = 4 + ots.signature_len();", "    if q == 7 {\n        return None;\n    }\n    let lms_type_at = 4 + ots.signature_len();"),
 ("VALID REFUSED: 24-byte roots", "            candidate[..root.len()] == *root\n", "            candidate[..root.len()] == *root && root.len() == 32\n"),
 ("VALID REFUSED: seven HSS levels at most", "const MAX_HSS_LEVELS: u32 = 8;", "const MAX_HSS_LEVELS: u32 = 7;"),
 ("VALID REFUSED: long signatures at an HSS level", "        let (sig, after) = rest.split_at_checked(sig_len)?;", "        if sig_len > 5000 {\n            return None;\n        }\n        let (sig, after) = rest.split_at_checked(sig_len)?;"),
 ("VALID REFUSED: one LMS type unknown", "0x14..=0x18 => (HashFn::Shake256, 24),", "0x14..=0x17 => (HashFn::Shake256, 24),"),
 ("VALID REFUSED: trailing byte expected", "signature.len() != lms_type_at + 4 + n * lms.h", "signature.len() != lms_type_at + 5 + n * lms.h"),
 # Expected to be accepted: Verus does not read these four bodies. tests/lms.rs catches them.
 ("NOT SEEN: SHA-256 takes half of each part", "    Digest::update(h, part);", "    Digest::update(h, &part[..part.len() / 2]);"),
 ("NOT SEEN: a new SHAKE256 hasher has already taken a byte", "    Shake256::default()\n", "    let mut h = Shake256::default();\n    Update::update(&mut h, b\"x\");\n    h\n"),
 ("NOT SEEN: numbers written least significant byte first", "fn u32_to_be(v: u32) -> [u8; 4] {\n    v.to_be_bytes()", "fn u32_to_be(v: u32) -> [u8; 4] {\n    v.to_le_bytes()"),
 ("NOT SEEN: type codes read least significant byte first", "    u32::from_be_bytes(bytes)", "    u32::from_le_bytes(bytes)"),
]


def main():
    only = sys.argv[1:]
    orig = open(os.path.join(ROOT, "src", "lms.rs")).read()
    work = tempfile.mkdtemp(prefix="paraxiom-pqc-verus-")
    os.makedirs(os.path.join(work, "src"))
    os.makedirs(os.path.join(work, "verus", "src"))
    shutil.copy(os.path.join(ROOT, "src", "lms_spec.rs"), os.path.join(work, "src"))
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(HERE, name), os.path.join(work, "verus"))
    shutil.copy(os.path.join(HERE, "src", "lib.rs"), os.path.join(work, "verus", "src"))

    def run(text):
        with open(os.path.join(work, "src", "lms.rs"), "w") as f:
            f.write(text)
        crate = os.path.join(work, "verus")
        subprocess.run(["cargo", "clean", "-p", "paraxiom-pqc-verus"], cwd=crate, capture_output=True)
        r = subprocess.run(["cargo", "verus", "verify"], cwd=crate, capture_output=True, text=True)
        out = r.stdout + r.stderr
        lines = re.findall(r"verification results:: \d+ verified, \d+ errors", out)
        kinds = sorted(set(re.findall(r"^error(?:\[E\d+\])?: (.*)$", out, re.M)))
        kinds = [k for k in kinds if not k.startswith("could not compile")]
        return r.returncode != 0, (lines[-1] if lines else "no result line"), kinds

    wrong = 0
    refused, line, _ = run(orig)
    print("unchanged: " + line, flush=True)
    if refused:
        print("Verus does not accept the unchanged file; nothing else was run.")
        return 1
    for name, old, new in M:
        if only and not any(word in name for word in only):
            continue
        # One replacement, or several (a tuple of texts and a tuple of their replacements).
        olds = old if isinstance(old, tuple) else (old,)
        news = new if isinstance(new, tuple) else (new,)
        counts = [orig.count(o) for o in olds]
        if counts != [1] * len(olds):
            print("PATTERN occurs %s times, not once | %s" % (counts, name), flush=True)
            wrong += 1
            continue
        text = orig
        for o, n in zip(olds, news):
            text = text.replace(o, n)
        refused, line, kinds = run(text)
        expected = not name.startswith("NOT SEEN")
        if refused != expected:
            wrong += 1
        print(
            ("refused " if refused else "accepted")
            + ("" if refused == expected else " (UNEXPECTED)")
            + " | " + name + " | " + line + " | " + "; ".join(k[:60] for k in kinds[:2]),
            flush=True,
        )
    shutil.rmtree(work, ignore_errors=True)
    print("%d unexpected" % wrong)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
