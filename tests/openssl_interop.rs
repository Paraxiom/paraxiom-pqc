//! Two-way exchange with OpenSSL's command line program: keys, key encapsulation and
//! signatures made on one side and used on the other, for ML-KEM, ML-DSA and SLH-DSA.
//!
//! These tests need an `openssl` program that has the post-quantum algorithms (3.5 or later).
//! They are ignored by default, so a build machine without one is not affected. To run them:
//!
//! ```text
//! cargo test --release --test openssl_interop -- --ignored --nocapture
//! PQC_OPENSSL=/path/to/openssl cargo test --release --test openssl_interop -- --ignored
//! ```
//!
//! Everything goes through the public API. Keys cross in the standard containers read and
//! written by `paraxiom_pqc::key_containers` (ML-KEM and ML-DSA). That module has no SLH-DSA
//! containers, so for SLH-DSA the raw key is taken from, and placed into, the fixed header
//! OpenSSL itself writes; the test says where.
//!
//! The private keys here are throwaway test keys, written to a temporary directory that is
//! removed when the test ends.

use paraxiom_pqc::kem::{self, Ciphertext, KemAlgorithm};
use paraxiom_pqc::key_containers::{self, ContainerError};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn openssl() -> String {
    std::env::var("PQC_OPENSSL").unwrap_or_else(|_| "openssl".to_string())
}

/// A temporary directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "paraxiom-pqc-openssl-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.path(name), bytes).unwrap();
    }
    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }
    /// Runs openssl in this directory and says whether it succeeded.
    fn try_run(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(openssl())
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", openssl()));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
    /// Runs openssl in this directory; it must succeed.
    fn run(&self, args: &[&str]) {
        let (ok, err) = self.try_run(args);
        assert!(ok, "openssl {}\n{err}", args.join(" "));
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Says which openssl is used, and stops with a clear message if it lacks the algorithms.
fn announce() {
    let version = Command::new(openssl())
        .arg("version")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", openssl()));
    let version = String::from_utf8_lossy(&version.stdout).trim().to_string();
    let list = Command::new(openssl())
        .args(["list", "-kem-algorithms"])
        .output()
        .unwrap();
    let list = String::from_utf8_lossy(&list.stdout).into_owned();
    assert!(
        list.contains("ML-KEM-768"),
        "{version} has no ML-KEM: OpenSSL 3.5 or later is needed (set PQC_OPENSSL)"
    );
    println!("OPENSSL {version}");
}

// ── ML-KEM ─────────────────────────────────────────────────────────────────

fn ml_kem_case(alg: KemAlgorithm, name: &str) {
    let d = Dir::new(name);

    // OpenSSL makes the key pair, private key in the seed form.
    d.run(&[
        "genpkey",
        "-algorithm",
        name,
        "-provparam",
        "ml-kem.output_formats=seed-only",
        "-outform",
        "DER",
        "-out",
        "o-priv.der",
    ]);
    d.run(&[
        "pkey", "-in", "o-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
        "o-pub.der",
    ]);
    let dk = key_containers::decapsulation_key_from_pkcs8(&d.read("o-priv.der"))
        .unwrap_or_else(|e| panic!("{name}: OpenSSL's private key refused: {e:?}"));
    let ek = key_containers::encapsulation_key_from_spki(&d.read("o-pub.der"))
        .unwrap_or_else(|e| panic!("{name}: OpenSSL's public key refused: {e:?}"));
    assert_eq!((dk.algorithm, ek.algorithm), (alg, alg), "{name}");

    // Our writers produce OpenSSL's files byte for byte.
    assert_eq!(
        key_containers::encapsulation_key_to_spki(&ek).unwrap(),
        d.read("o-pub.der"),
        "{name}: public key container"
    );
    assert_eq!(
        *key_containers::decapsulation_key_to_pkcs8(&dk).unwrap(),
        d.read("o-priv.der"),
        "{name}: private key container"
    );

    // We encapsulate to OpenSSL's key; OpenSSL decapsulates.
    let (ct, ss) = kem::encapsulate(&ek).unwrap();
    d.write("ct1.bin", &ct.bytes);
    d.run(&[
        "pkeyutl", "-decap", "-inkey", "o-priv.der", "-keyform", "DER", "-in", "ct1.bin",
        "-secret", "ss1.bin",
    ]);
    assert_eq!(d.read("ss1.bin"), ss.bytes, "{name}: OpenSSL decapsulates ours");

    // OpenSSL encapsulates to its key; we decapsulate with the key read from its file.
    d.run(&[
        "pkeyutl", "-encap", "-pubin", "-inkey", "o-pub.der", "-keyform", "DER", "-out",
        "ct2.bin", "-secret", "ss2.bin",
    ]);
    let ss = kem::decapsulate(
        &dk,
        &Ciphertext {
            algorithm: alg,
            bytes: d.read("ct2.bin"),
        },
    )
    .unwrap();
    assert_eq!(ss.bytes, d.read("ss2.bin"), "{name}: we decapsulate OpenSSL's");

    // We make the key pair; OpenSSL reads both containers.
    let kp = kem::keypair(alg).unwrap();
    let our_pub = key_containers::encapsulation_key_to_spki(&kp.ek).unwrap();
    d.write("p-pub.der", &our_pub);
    d.write(
        "p-priv.der",
        &key_containers::decapsulation_key_to_pkcs8(&kp.dk).unwrap(),
    );
    d.run(&[
        "pkey", "-in", "p-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
        "p-pub-by-openssl.der",
    ]);
    assert_eq!(
        d.read("p-pub-by-openssl.der"),
        our_pub,
        "{name}: OpenSSL rebuilds our public key from our private key container"
    );
    d.run(&[
        "pkeyutl", "-encap", "-pubin", "-inkey", "p-pub.der", "-keyform", "DER", "-out",
        "ct3.bin", "-secret", "ss3.bin",
    ]);
    let ss = kem::decapsulate(
        &kp.dk,
        &Ciphertext {
            algorithm: alg,
            bytes: d.read("ct3.bin"),
        },
    )
    .unwrap();
    assert_eq!(ss.bytes, d.read("ss3.bin"), "{name}: our key, OpenSSL encapsulates");
    let (ct, ss) = kem::encapsulate(&kp.ek).unwrap();
    d.write("ct4.bin", &ct.bytes);
    d.run(&[
        "pkeyutl", "-decap", "-inkey", "p-priv.der", "-keyform", "DER", "-in", "ct4.bin",
        "-secret", "ss4.bin",
    ]);
    assert_eq!(d.read("ss4.bin"), ss.bytes, "{name}: our key, OpenSSL decapsulates");

    // OpenSSL's default private key file holds the seed AND the expanded key. It is read (the
    // two are checked against each other), and the key read is the one whose public key
    // OpenSSL gives for that file. One changed byte of the expanded key and it is refused.
    d.run(&["genpkey", "-algorithm", name, "-outform", "DER", "-out", "o-default.der"]);
    d.run(&[
        "pkey", "-in", "o-default.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
        "o-default-pub.der",
    ]);
    let default_file = d.read("o-default.der");
    assert!(default_file.len() > 1000, "{name}: this is not the form with both");
    let dk = key_containers::decapsulation_key_from_pkcs8(&default_file)
        .unwrap_or_else(|e| panic!("{name}: OpenSSL's default private key file refused: {e:?}"));
    let ek = key_containers::encapsulation_key_from_spki(&d.read("o-default-pub.der")).unwrap();
    let (ct, ss) = kem::encapsulate(&ek).unwrap();
    assert_eq!(
        kem::decapsulate(&dk, &ct).unwrap().bytes,
        ss.bytes,
        "{name}: the key read from OpenSSL's default file opens what is sealed to its public key"
    );
    let mut changed = default_file.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(
        key_containers::decapsulation_key_from_pkcs8(&changed).err(),
        Some(ContainerError::SeedAndExpandedDisagree),
        "{name}: a changed expanded key"
    );
    println!("OPENSSL {name}: keys both ways, 4 key exchanges, containers byte for byte; OpenSSL's default private key file (seed and expanded together) read and checked");
}

#[test]
#[ignore = "needs an openssl program with the post-quantum algorithms (3.5 or later)"]
fn ml_kem_with_openssl() {
    announce();
    ml_kem_case(KemAlgorithm::MlKem512, "ML-KEM-512");
    ml_kem_case(KemAlgorithm::MlKem768, "ML-KEM-768");
    ml_kem_case(KemAlgorithm::MlKem1024, "ML-KEM-1024");
}

// ── Signatures ─────────────────────────────────────────────────────────────

#[cfg(feature = "sign")]
mod signatures {
    use super::*;
    use paraxiom_pqc::sign::{self, SignAlgorithm, Signature, SigningKey, VerificationKey};

    const MSG: &[u8] = b"paraxiom-pqc and OpenSSL, signed on one side and verified on the other";

    /// The contexts tried: a short one and the longest one the standards allow.
    fn contexts() -> Vec<Vec<u8>> {
        vec![vec![0x01, 0x02, 0xff], (0..255u32).map(|i| i as u8).collect()]
    }

    fn openssl_sign(d: &Dir, key: &str, out: &str, opts: &[String]) {
        let mut args = vec![
            "pkeyutl", "-sign", "-inkey", key, "-keyform", "DER", "-in", "msg.bin", "-out", out,
        ];
        for o in opts {
            args.push("-pkeyopt");
            args.push(o);
        }
        d.run(&args);
    }

    fn openssl_verifies(d: &Dir, public: &str, msg: &str, sig: &str, opts: &[String]) -> bool {
        let mut args = vec![
            "pkeyutl", "-verify", "-pubin", "-inkey", public, "-keyform", "DER", "-in", msg,
            "-sigfile", sig,
        ];
        for o in opts {
            args.push("-pkeyopt");
            args.push(o);
        }
        d.try_run(&args).0
    }

    fn we_verify(vk: &VerificationKey, msg: &[u8], sig: Vec<u8>, ctx: &[u8]) -> bool {
        matches!(
            sign::verify_with_context(
                vk,
                msg,
                &Signature {
                    algorithm: vk.algorithm,
                    bytes: sig,
                },
                ctx,
            ),
            Ok(true)
        )
    }

    /// The checks common to ML-DSA and SLH-DSA once both sides hold the same key pair:
    /// `private` and `public` are the key files OpenSSL uses, `sk` and `vk` the same keys as
    /// this library holds them.
    fn exchange_signatures(d: &Dir, name: &str, private: &str, public: &str, sk: &SigningKey, vk: &VerificationKey) {
        d.write("msg.bin", MSG);
        let mut tampered = MSG.to_vec();
        tampered[0] ^= 1;
        d.write("msg-tampered.bin", &tampered);

        // OpenSSL signs (hedged, its default); we verify, and refuse another message.
        openssl_sign(d, private, "sig-o.bin", &[]);
        assert!(we_verify(vk, MSG, d.read("sig-o.bin"), b""), "{name}: we verify OpenSSL's");
        assert!(
            !we_verify(vk, &tampered, d.read("sig-o.bin"), b""),
            "{name}: we refuse OpenSSL's signature on another message"
        );

        // We sign (hedged); OpenSSL verifies, and refuses another message.
        let ours = sign::sign_randomized(sk, MSG).unwrap();
        d.write("sig-p.bin", &ours.bytes);
        assert!(
            openssl_verifies(d, public, "msg.bin", "sig-p.bin", &[]),
            "{name}: OpenSSL verifies ours"
        );
        assert!(
            !openssl_verifies(d, public, "msg-tampered.bin", "sig-p.bin", &[]),
            "{name}: OpenSSL refuses our signature on another message"
        );

        // Under a context, both ways; a signature made under a context does not verify
        // without it, on either side.
        for ctx in contexts() {
            let opt = vec![format!("hexcontext-string:{}", hex(&ctx))];
            openssl_sign(d, private, "sig-oc.bin", &opt);
            assert!(
                we_verify(vk, MSG, d.read("sig-oc.bin"), &ctx),
                "{name}: we verify OpenSSL's, context of {} bytes",
                ctx.len()
            );
            assert!(
                !we_verify(vk, MSG, d.read("sig-oc.bin"), b""),
                "{name}: we refuse it without the context"
            );
            let ours = sign::sign_with_context(sk, MSG, &ctx).unwrap();
            d.write("sig-pc.bin", &ours.bytes);
            assert!(
                openssl_verifies(d, public, "msg.bin", "sig-pc.bin", &opt),
                "{name}: OpenSSL verifies ours, context of {} bytes",
                ctx.len()
            );
            assert!(
                !openssl_verifies(d, public, "msg.bin", "sig-pc.bin", &[]),
                "{name}: OpenSSL refuses it without the context"
            );
        }
    }

    fn ml_dsa_case(alg: SignAlgorithm, name: &str) {
        let d = Dir::new(name);

        // OpenSSL makes the key pair, private key in the seed form.
        d.run(&[
            "genpkey",
            "-algorithm",
            name,
            "-provparam",
            "ml-dsa.output_formats=seed-only",
            "-outform",
            "DER",
            "-out",
            "o-priv.der",
        ]);
        d.run(&[
            "pkey", "-in", "o-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
            "o-pub.der",
        ]);
        let sk = key_containers::signing_key_from_pkcs8(&d.read("o-priv.der"))
            .unwrap_or_else(|e| panic!("{name}: OpenSSL's private key refused: {e:?}"));
        let vk = key_containers::verification_key_from_spki(&d.read("o-pub.der"))
            .unwrap_or_else(|e| panic!("{name}: OpenSSL's public key refused: {e:?}"));
        assert_eq!((sk.algorithm, vk.algorithm), (alg, alg), "{name}");
        assert_eq!(
            key_containers::verification_key_to_spki(&vk).unwrap(),
            d.read("o-pub.der"),
            "{name}: public key container"
        );
        assert_eq!(
            *key_containers::signing_key_to_pkcs8(&sk).unwrap(),
            d.read("o-priv.der"),
            "{name}: private key container"
        );
        exchange_signatures(&d, name, "o-priv.der", "o-pub.der", &sk, &vk);

        // Deterministic signing gives the same bytes on both sides.
        openssl_sign(&d, "o-priv.der", "sig-od.bin", &["deterministic:1".to_string()]);
        let ours = sign::sign_deterministic_dangerous(&sk, MSG).unwrap();
        assert_eq!(
            ours.bytes,
            d.read("sig-od.bin"),
            "{name}: the deterministic signature, byte for byte"
        );

        // We make the key pair; OpenSSL reads both containers and rebuilds our public key.
        let kp = sign::keypair(alg).unwrap();
        let our_pub = key_containers::verification_key_to_spki(&kp.vk).unwrap();
        d.write("p-pub.der", &our_pub);
        d.write(
            "p-priv.der",
            &key_containers::signing_key_to_pkcs8(&kp.sk).unwrap(),
        );
        d.run(&[
            "pkey", "-in", "p-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
            "p-pub-by-openssl.der",
        ]);
        assert_eq!(
            d.read("p-pub-by-openssl.der"),
            our_pub,
            "{name}: OpenSSL rebuilds our public key from our private key container"
        );
        exchange_signatures(&d, name, "p-priv.der", "p-pub.der", &kp.sk, &kp.vk);

        // OpenSSL's default private key file: seed and expanded key together. Read and checked;
        // a signature by the key read verifies, here and in OpenSSL, under the public key
        // OpenSSL gives for that file. One changed byte of the expanded key and it is refused.
        d.run(&["genpkey", "-algorithm", name, "-outform", "DER", "-out", "o-default.der"]);
        d.run(&[
            "pkey", "-in", "o-default.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
            "o-default-pub.der",
        ]);
        let default_file = d.read("o-default.der");
        assert!(default_file.len() > 1000, "{name}: this is not the form with both");
        let sk = key_containers::signing_key_from_pkcs8(&default_file)
            .unwrap_or_else(|e| panic!("{name}: OpenSSL's default private key file refused: {e:?}"));
        let vk = key_containers::verification_key_from_spki(&d.read("o-default-pub.der")).unwrap();
        let ours = sign::sign_randomized(&sk, MSG).unwrap();
        d.write("sig-default.bin", &ours.bytes);
        assert!(we_verify(&vk, MSG, ours.bytes.clone(), b""), "{name}: default file, we verify");
        assert!(
            openssl_verifies(&d, "o-default-pub.der", "msg.bin", "sig-default.bin", &[]),
            "{name}: default file, OpenSSL verifies"
        );
        let mut changed = default_file.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            key_containers::signing_key_from_pkcs8(&changed).err(),
            Some(ContainerError::SeedAndExpandedDisagree),
            "{name}: a changed expanded key"
        );
        println!("OPENSSL {name}: keys both ways, signatures both ways with and without context, deterministic signature byte for byte; OpenSSL's default private key file (seed and expanded together) read and checked");
    }

    #[test]
    #[ignore = "needs an openssl program with the post-quantum algorithms (3.5 or later)"]
    fn ml_dsa_with_openssl() {
        announce();
        ml_dsa_case(SignAlgorithm::MlDsa44, "ML-DSA-44");
        ml_dsa_case(SignAlgorithm::MlDsa65, "ML-DSA-65");
        ml_dsa_case(SignAlgorithm::MlDsa87, "ML-DSA-87");
    }

    /// SLH-DSA. `key_containers` has no SLH-DSA containers, so the raw keys are cut from the
    /// end of OpenSSL's files (the private key is the last 4n bytes, the public key the last
    /// 2n), and our own keys are placed after the headers OpenSSL wrote.
    fn slh_dsa_case(alg: SignAlgorithm, name: &str, n: usize) {
        let d = Dir::new(name);
        d.run(&["genpkey", "-algorithm", name, "-outform", "DER", "-out", "o-priv.der"]);
        d.run(&[
            "pkey", "-in", "o-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
            "o-pub.der",
        ]);
        let (private, public) = (d.read("o-priv.der"), d.read("o-pub.der"));
        let (private_header, sk_bytes) = private.split_at(private.len() - 4 * n);
        let (public_header, vk_bytes) = public.split_at(public.len() - 2 * n);
        assert_eq!(&sk_bytes[2 * n..], vk_bytes, "{name}: the private key ends with the public key");
        let sk = SigningKey {
            algorithm: alg,
            bytes: sk_bytes.to_vec(),
        };
        let vk = VerificationKey {
            algorithm: alg,
            bytes: vk_bytes.to_vec(),
        };
        exchange_signatures(&d, name, "o-priv.der", "o-pub.der", &sk, &vk);

        // Deterministic signing gives the same bytes on both sides (`sign::sign` is
        // deterministic for SLH-DSA).
        openssl_sign(&d, "o-priv.der", "sig-od.bin", &["deterministic:1".to_string()]);
        assert_eq!(
            sign::sign(&sk, MSG).unwrap().bytes,
            d.read("sig-od.bin"),
            "{name}: the deterministic signature, byte for byte"
        );

        // Our key pair, behind OpenSSL's headers.
        let kp = sign::keypair(alg).unwrap();
        d.write("p-priv.der", &[private_header, kp.sk.bytes.as_slice()].concat());
        d.write("p-pub.der", &[public_header, kp.vk.bytes.as_slice()].concat());
        d.run(&[
            "pkey", "-in", "p-priv.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out",
            "p-pub-by-openssl.der",
        ]);
        assert_eq!(
            d.read("p-pub-by-openssl.der"),
            d.read("p-pub.der"),
            "{name}: OpenSSL rebuilds our public key from our private key"
        );
        exchange_signatures(&d, name, "p-priv.der", "p-pub.der", &kp.sk, &kp.vk);
        openssl_sign(&d, "p-priv.der", "sig-pd.bin", &["deterministic:1".to_string()]);
        assert_eq!(
            sign::sign(&kp.sk, MSG).unwrap().bytes,
            d.read("sig-pd.bin"),
            "{name}: our key, the deterministic signature, byte for byte"
        );
        println!("OPENSSL {name}: keys both ways (raw, behind OpenSSL's headers), signatures both ways with and without context, deterministic signature byte for byte");
    }

    #[test]
    #[ignore = "needs an openssl program with the post-quantum algorithms (3.5 or later)"]
    fn slh_dsa_with_openssl() {
        announce();
        slh_dsa_case(SignAlgorithm::SlhDsaShake128f, "SLH-DSA-SHAKE-128f", 16);
        slh_dsa_case(SignAlgorithm::SlhDsaShake256s, "SLH-DSA-SHAKE-256s", 32);
        slh_dsa_case(SignAlgorithm::SlhDsaShake256f, "SLH-DSA-SHAKE-256f", 32);
    }
}
