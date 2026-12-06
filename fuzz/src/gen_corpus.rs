//! Writes a seed corpus of valid inputs (real keys, ciphertexts and signatures) for each fuzz
//! target into `corpus/<target>/`, so that fuzzing starts deep inside the parsers instead of at
//! the length checks. Run with `cargo run --bin gen_corpus` from `fuzz/`.

use paraxiom_pqc::combiner::Mechanism;
use paraxiom_pqc::kem::{self, KemAlgorithm};
use paraxiom_pqc::sign::{self, SignAlgorithm};
use paraxiom_pqc_fuzz::join;
use std::fs;

fn write(target: &str, name: &str, data: &[u8]) {
    let dir = format!("corpus/{target}");
    fs::create_dir_all(&dir).unwrap();
    fs::write(format!("{dir}/{name}"), data).unwrap();
}

fn main() {
    for (sel, alg) in [KemAlgorithm::MlKem512, KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024]
        .into_iter()
        .enumerate()
    {
        let sel = sel as u8;
        let kp = kem::keypair(alg).unwrap();
        let (ct, _) = kem::encapsulate(&kp.ek).unwrap();
        write("kem_encapsulation_key", &format!("valid-{sel}"), &join(sel, &kp.ek.bytes, b"", b""));
        let mut bad = kp.ek.bytes.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f; // first coefficient 4095 >= q
        write("kem_encapsulation_key", &format!("over-q-{sel}"), &join(sel, &bad, b"", b""));
        write("kem_decapsulate", &format!("valid-{sel}"), &join(sel, &kp.dk.bytes, &ct.bytes, b""));
        let mut modified = ct.bytes.clone();
        modified[3] ^= 0x40;
        write("kem_decapsulate", &format!("modified-{sel}"), &join(sel, &kp.dk.bytes, &modified, b""));
    }

    let msg = b"paraxiom-pqc fuzz seed";
    let sign_seed = |target: &str, sel: u8, alg: SignAlgorithm| {
        let kp = sign::keypair(alg).unwrap();
        let sig = sign::sign(&kp.sk, msg).unwrap();
        write(target, &format!("valid-{sel}"), &join(sel, &kp.vk.bytes, &sig.bytes, msg));
        kp
    };
    for (sel, alg) in [SignAlgorithm::MlDsa44, SignAlgorithm::MlDsa65, SignAlgorithm::MlDsa87]
        .into_iter()
        .enumerate()
    {
        let kp = sign_seed("ml_dsa_verify", sel as u8, alg);
        write("signing_key", &format!("ml-dsa-{sel}"), &join(sel as u8, &kp.sk.bytes, b"", msg));
    }
    let kp = sign_seed("slh_dsa_verify", 0, SignAlgorithm::SlhDsaShake128f);
    write("signing_key", "slh-dsa-128f", &join(3, &kp.sk.bytes, b"", msg));
    write("slh_dsa_signing_key", "valid-128f", &join(0, &kp.sk.bytes, b"", msg));
    let kp = sign_seed("slh_dsa_verify", 1, SignAlgorithm::SlhDsaShake256s);
    write("slh_dsa_signing_key", "valid-256s", &join(7, &kp.sk.bytes, b"", msg));
    write("slh_dsa_roundtrip", "empty", b"");
    write("slh_dsa_roundtrip", "message", msg);
    if sign::FALCON_SIGNING_AVAILABLE {
        let kp = sign_seed("falcon_verify", 0, SignAlgorithm::Falcon512);
        write("signing_key", "falcon-512", &join(4, &kp.sk.bytes, b"", msg));
        let kp = sign_seed("falcon_verify", 1, SignAlgorithm::Falcon1024);
        write("signing_key", "falcon-1024", &join(5, &kp.sk.bytes, b"", msg));
    }

    // Combiner: policy QKD + ML-KEM-768, matching secrets, a context.
    let mech = |m: Mechanism| match m {
        Mechanism::Qkd => 0u8,
        Mechanism::MlKem512 => 1,
        Mechanism::MlKem768 => 2,
        Mechanism::MlKem1024 => 3,
        _ => 4,
    };
    let policy = [mech(Mechanism::Qkd), mech(Mechanism::MlKem768)];
    let mut secrets = vec![mech(Mechanism::Qkd), 32];
    secrets.extend_from_slice(&[0x80; 32]);
    secrets.extend_from_slice(&[mech(Mechanism::MlKem768), 32]);
    secrets.extend_from_slice(&[0x40; 32]);
    write("combiner", "qkd-mlkem768", &join(2, &policy, &secrets, b"transcript"));
    let policy = [mech(Mechanism::PreShared)];
    let mut secrets = vec![mech(Mechanism::PreShared), 16];
    secrets.extend_from_slice(&[0x11; 16]);
    write("combiner", "psk", &join(1, &policy, &secrets, b""));

    rebuild_seeds(msg);
    lms_seeds();
    println!("corpus written");
}

/// Seeds for `rebuild_verification_key` and `rebuild_encapsulation_key`: a real private key per
/// scheme, the same key one byte short, and for SLH-DSA a key whose stored PK.root was changed.
fn rebuild_seeds(msg: &[u8]) {
    for (sel, alg) in [KemAlgorithm::MlKem512, KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024]
        .into_iter()
        .enumerate()
    {
        let sel = sel as u8;
        let kp = kem::keypair(alg).unwrap();
        let t = "rebuild_encapsulation_key";
        write(t, &format!("valid-{sel}"), &join(sel, &kp.dk.bytes, b"", b""));
        write(t, &format!("short-{sel}"), &join(sel, &kp.dk.bytes[..63], b"", b""));
    }
    let mut algs = vec![
        (0u8, SignAlgorithm::MlDsa44),
        (1, SignAlgorithm::MlDsa65),
        (2, SignAlgorithm::MlDsa87),
        (3, SignAlgorithm::SlhDsaShake128f),
        (4, SignAlgorithm::SlhDsaShake256f),
    ];
    if sign::FALCON_SIGNING_AVAILABLE {
        algs.extend([(5, SignAlgorithm::Falcon512), (6, SignAlgorithm::Falcon1024)]);
    }
    for (sel, alg) in algs {
        let kp = sign::keypair(alg).unwrap();
        let t = "rebuild_verification_key";
        let sk = &kp.sk.bytes;
        write(t, &format!("valid-{sel}"), &join(sel, sk, b"", msg));
        write(t, &format!("short-{sel}"), &join(sel, &sk[..sk.len() - 1], b"", msg));
        if matches!(sel, 3 | 4) {
            let mut bad = sk.clone();
            *bad.last_mut().unwrap() ^= 1;
            write(t, &format!("changed-root-{sel}"), &join(sel, &bad, b"", msg));
        }
    }
}

/// The value of `"field": "<hex>"` in one entry of the vector file.
fn hex_field(entry: &str, field: &str) -> Vec<u8> {
    let start = entry.find(&format!("\"{field}\": \"")).unwrap() + field.len() + 5;
    let hex = &entry[start..start + entry[start..].find('"').unwrap()];
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Seeds for `lms_verify`: the test cases of RFC 8554 and RFC 9858 (the file the library's own
/// tests read), each as given, with a changed message, and with one byte more on the key and
/// on the signature; the one-level cases also as bare LMS, and with a signature prefix that
/// announces a second level.
fn lms_seeds() {
    let vectors = include_str!("../../tests/lms/rfc-vectors.json");
    let t = "lms_verify";
    for entry in vectors.split("\"name\": \"").skip(1) {
        let name = &entry[..entry.find('"').unwrap()];
        let key = hex_field(entry, "public_key");
        let msg = hex_field(entry, "message");
        let sig = hex_field(entry, "signature");
        write(t, &format!("{name}"), &join(0, &key, &sig, &msg));
        write(t, &format!("{name}-other-message"), &join(0, &key, &sig, b"another message"));
        let longer = |v: &[u8]| [v, &[0u8][..]].concat();
        write(t, &format!("key-one-byte-longer-{name}"), &join(0, &longer(&key), &sig, &msg));
        write(t, &format!("sig-one-byte-longer-{name}"), &join(0, &key, &longer(&sig), &msg));
        if key[..4] == [0, 0, 0, 1] {
            let (entry_key, entry_sig) = (key.clone(), sig.clone());
            let (key, sig) = (&key[4..], &sig[4..]);
            write(t, &format!("bare-{name}"), &join(0, key, sig, &msg));
            write(t, &format!("bare-key-one-byte-longer-{name}"), &join(0, &longer(key), sig, &msg));
            let mut two_signed_keys = entry_sig.clone();
            two_signed_keys[3] = 1; // a one-level key, a signature that announces a second level
            write(t, &format!("one-level-key-two-level-prefix-{name}"), &join(0, &entry_key, &two_signed_keys, &msg));
        }
    }
}
