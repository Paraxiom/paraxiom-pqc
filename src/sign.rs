//! Digital signatures: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and Falcon (FIPS 206, still a
//! draft).
//!
//! Pure Rust. Zero C.
//!
//! Signing keys are cleared from memory when dropped. Falcon key generation and signing are
//! built only on targets where they run on hardware floating point; see
//! [`FALCON_SIGNING_AVAILABLE`].

use crate::PqcError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaShake128f,
    SlhDsaShake256s,
    Falcon512,
    Falcon1024,
    /// Added after `Falcon1024` so that the existing variants keep their positions.
    SlhDsaShake256f,
}

/// Signing key (secret).
///
/// `bytes` is cleared when the key is dropped. Because of that `Drop` impl, `bytes` cannot be
/// moved out of the key; borrow it, clone it, or take it with `std::mem::take(&mut sk.bytes)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    #[zeroize(skip)]
    pub algorithm: SignAlgorithm,
    pub bytes: Vec<u8>,
}
#[derive(Clone)]
pub struct VerificationKey {
    pub algorithm: SignAlgorithm,
    pub bytes: Vec<u8>,
}
pub struct Signature {
    pub algorithm: SignAlgorithm,
    pub bytes: Vec<u8>,
}
pub struct SignKeypair {
    pub vk: VerificationKey,
    pub sk: SigningKey,
}

pub fn keypair(alg: SignAlgorithm) -> Result<SignKeypair, PqcError> {
    match alg {
        SignAlgorithm::MlDsa44 => ml_dsa_keygen::<ml_dsa::MlDsa44>(alg, &*random_seed()?),
        SignAlgorithm::MlDsa65 => ml_dsa_keygen::<ml_dsa::MlDsa65>(alg, &*random_seed()?),
        SignAlgorithm::MlDsa87 => ml_dsa_keygen::<ml_dsa::MlDsa87>(alg, &*random_seed()?),
        SignAlgorithm::SlhDsaShake128f => slh_dsa_keygen::<slh_dsa::Shake128f>(alg, 16),
        SignAlgorithm::SlhDsaShake256s => slh_dsa_keygen::<slh_dsa::Shake256s>(alg, 32),
        SignAlgorithm::SlhDsaShake256f => slh_dsa_keygen::<slh_dsa::Shake256f>(alg, 32),
        SignAlgorithm::Falcon512 => falcon_keygen(9, alg),
        SignAlgorithm::Falcon1024 => falcon_keygen(10, alg),
    }
}

/// Generate a signing keypair seeded from a quantum entropy source (feature
/// `qrng`, default OFF).
///
/// The QRNG seeds a SHAKE256-conditioned CSPRNG ([`crate::qrng::QrngRng`]); see
/// that module for the honesty/scope notes (entropy-source *assurance*, not a
/// stronger-crypto claim). Currently wired for ML-DSA (the seed-based FIPS 204
/// path); SLH-DSA and Falcon return an explicit error until their keygen RNG is
/// parameterised.
#[cfg(feature = "qrng")]
pub fn keypair_qrng<S: crate::qrng::QuantumSource>(
    alg: SignAlgorithm,
    qrng: &mut crate::qrng::QrngRng<S>,
) -> Result<SignKeypair, PqcError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    match alg {
        SignAlgorithm::MlDsa44 => {
            qrng.fill(&mut *seed);
            ml_dsa_keygen::<ml_dsa::MlDsa44>(alg, &seed)
        }
        SignAlgorithm::MlDsa65 => {
            qrng.fill(&mut *seed);
            ml_dsa_keygen::<ml_dsa::MlDsa65>(alg, &seed)
        }
        SignAlgorithm::MlDsa87 => {
            qrng.fill(&mut *seed);
            ml_dsa_keygen::<ml_dsa::MlDsa87>(alg, &seed)
        }
        _ => Err(PqcError::KeyGen(
            "QRNG-seeded keygen is currently wired for ML-DSA only".into(),
        )),
    }
}

/// Rebuild the verification key that belongs to a signing key.
///
/// This is what a module needs when it takes in a private key that arrives with a public key
/// it did not compute itself (an import, a backup, a key migration): rebuild the public key
/// from the private one and compare it, byte for byte, with the one that was announced. The
/// result is the same bytes [`keypair`] returns as `vk` for that signing key.
///
/// - ML-DSA: `sk.bytes` is the 32-byte seed ξ, and the result is the public key of
///   ML-DSA.KeyGen_internal(ξ) (FIPS 204). This is also how to get a key pair from a seed that
///   was produced elsewhere: put the seed in a [`SigningKey`] and call this.
/// - SLH-DSA: `sk.bytes` is SK.seed || SK.prf || PK.seed || PK.root (FIPS 205). PK.root is
///   computed again from SK.seed and PK.seed, as in slh_keygen_internal, and a key whose stored
///   PK.root differs is an error: it would announce one public key and sign under another.
/// - Falcon: the public key is computed from the private polynomials. Like Falcon signing, this
///   is built only on some targets ([`FALCON_SIGNING_AVAILABLE`]); elsewhere it is an error.
///
/// A key of the wrong length for its algorithm is an error. The work is that of key generation;
/// for SLH-DSA-SHAKE-256s that takes far longer than for the other algorithms. The backend keys
/// built on the way clear themselves on drop.
pub fn verification_key(sk: &SigningKey) -> Result<VerificationKey, PqcError> {
    let bytes = match sk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_verification_key::<ml_dsa::MlDsa44>(sk)?,
        SignAlgorithm::MlDsa65 => ml_dsa_verification_key::<ml_dsa::MlDsa65>(sk)?,
        SignAlgorithm::MlDsa87 => ml_dsa_verification_key::<ml_dsa::MlDsa87>(sk)?,
        SignAlgorithm::SlhDsaShake128f => slh_dsa_verification_key::<slh_dsa::Shake128f>(sk, 16)?,
        SignAlgorithm::SlhDsaShake256s => slh_dsa_verification_key::<slh_dsa::Shake256s>(sk, 32)?,
        SignAlgorithm::SlhDsaShake256f => slh_dsa_verification_key::<slh_dsa::Shake256f>(sk, 32)?,
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 => {
            falcon_secret::verification_key(sk)?
        }
    };
    Ok(VerificationKey {
        algorithm: sk.algorithm,
        bytes,
    })
}

/// Sign a message.
///
/// ML-DSA signs in the hedged (randomized) mode of FIPS 204, through upstream ml-dsa's
/// variable-length rejection loop, with fresh OS randomness for every signature. Hedged signatures
/// are standard FIPS 204 signatures. This has been the default since 2026-08-19, after the timing
/// measurements in `docs/SIDE-CHANNEL-AUDIT.md` (dudect, Welch's t-test, about 10^4 samples per
/// class, threshold |t| 4.5): upstream's deterministic loop gave each key its own signing time
/// (|t| 112.8 on x86-64 and 98.7 on a Cortex-A53), while hedged signing measured |t| 4.4 and 1.5.
/// That is below the threshold, not proof of constant time: |t| 4.4 is close to it, and the
/// expected number of rounds still depends on the key.
///
/// SLH-DSA signs deterministically here; [`sign_randomized`] and [`sign_with_context`] sign it
/// hedged. Falcon is randomized by construction, and is built only on some targets: see
/// [`FALCON_SIGNING_AVAILABLE`].
///
/// If a protocol requires deterministic ML-DSA signatures, use [`sign_deterministic_dangerous`]
/// and read its warning first.
pub fn sign(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
    match sk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_sign_randomized::<ml_dsa::MlDsa44>(sk, msg, b""),
        SignAlgorithm::MlDsa65 => ml_dsa_sign_randomized::<ml_dsa::MlDsa65>(sk, msg, b""),
        SignAlgorithm::MlDsa87 => ml_dsa_sign_randomized::<ml_dsa::MlDsa87>(sk, msg, b""),
        SignAlgorithm::SlhDsaShake128f => slh_dsa_sign::<slh_dsa::Shake128f>(sk, msg),
        SignAlgorithm::SlhDsaShake256s => slh_dsa_sign::<slh_dsa::Shake256s>(sk, msg),
        SignAlgorithm::SlhDsaShake256f => slh_dsa_sign::<slh_dsa::Shake256f>(sk, msg),
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 => falcon_sign(sk, msg),
    }
}

/// Deterministic ML-DSA signing. Read this before using it.
///
/// For ML-DSA this runs the fixed-round kernel (`src/dsa_ct.rs`, implemented in the vendored
/// ml-dsa fork): 814 rounds of the signing loop every time, the lowest loop limit FIPS 204
/// allows, keeping the first candidate that passes the checks. The result is the standard
/// deterministic FIPS 204 signature. Its limits:
///
/// - Its timing has never been measured. The deterministic leak quoted under [`sign`] was
///   measured on upstream's variable-length loop before this kernel existed (2026-07-12). No
///   published figure describes the kernel. `cargo run --release --example dudect_timing`
///   measures it.
/// - It is not fully constant time: the round that accepts takes a branch the other rounds skip.
/// - It is slow: 814 rounds where [`sign`] runs 3.85 to 5.1 on average.
/// - With probability about 2^-315, 2^-256 and 2^-353 (ML-DSA-44, -65, -87) every round rejects
///   and this returns an error.
///
/// Use it only when a protocol requires deterministic signatures and the signer cannot be timed
/// by an adversary (no co-located processes, no remote timing, no physical access). Otherwise use
/// [`sign`]. Other algorithms delegate to [`sign`].
pub fn sign_deterministic_dangerous(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
    match sk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_sign::<ml_dsa::MlDsa44>(sk, msg),
        SignAlgorithm::MlDsa65 => ml_dsa_sign::<ml_dsa::MlDsa65>(sk, msg),
        SignAlgorithm::MlDsa87 => ml_dsa_sign::<ml_dsa::MlDsa87>(sk, msg),
        _ => sign(sk, msg),
    }
}

/// Hedged (randomized) signing, with fresh OS randomness for every signature. For ML-DSA this
/// is what [`sign`] has done since 2026-08-19; the function stays for compatibility and to make
/// the choice explicit. For SLH-DSA it is the hedged variant of FIPS 205: `opt_rand` is n fresh
/// bytes, where [`sign`] is deterministic. Falcon delegates to [`sign`], which is randomized by
/// construction.
pub fn sign_randomized(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
    match sk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_sign_randomized::<ml_dsa::MlDsa44>(sk, msg, b""),
        SignAlgorithm::MlDsa65 => ml_dsa_sign_randomized::<ml_dsa::MlDsa65>(sk, msg, b""),
        SignAlgorithm::MlDsa87 => ml_dsa_sign_randomized::<ml_dsa::MlDsa87>(sk, msg, b""),
        SignAlgorithm::SlhDsaShake128f => slh_dsa_sign_hedged::<slh_dsa::Shake128f>(sk, msg, b""),
        SignAlgorithm::SlhDsaShake256s => slh_dsa_sign_hedged::<slh_dsa::Shake256s>(sk, msg, b""),
        SignAlgorithm::SlhDsaShake256f => slh_dsa_sign_hedged::<slh_dsa::Shake256f>(sk, msg, b""),
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 => sign(sk, msg),
    }
}

/// OS-entropy RNG (getrandom-backed) for hedged signing. A failure of the operating system's
/// source is an error of the signing call, as it is in key generation: the backend takes a
/// fallible generator (`TryCryptoRng`) and gives the failure back. (Until 0.3.2 this type
/// claimed it could not fail and panicked inside `sign` when it did.)
struct OsGetRandom;

/// The operating system gave no random bytes. A type of this crate's own: whether
/// `getrandom::Error` is a `core::error::Error` depends on a feature of `getrandom` that
/// another crate of the build may or may not turn on.
#[derive(Debug)]
struct OsRandomFailed;
impl core::fmt::Display for OsRandomFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the operating system gave no random bytes")
    }
}
impl core::error::Error for OsRandomFailed {}

impl rand_core::TryRng for OsGetRandom {
    type Error = OsRandomFailed;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).map_err(|_| OsRandomFailed)
    }
}
impl rand_core::TryCryptoRng for OsGetRandom {}

/// Rebuilds the backend ML-DSA key from the 32-byte seed in `sk`. The seed is borrowed, the
/// one array copy is cleared on return, and the backend key clears itself on drop.
fn ml_dsa_signing_key<P: ml_dsa::MlDsaParams>(
    sk: &SigningKey,
) -> Result<ml_dsa::SigningKey<P>, PqcError> {
    let seed: &[u8; 32] = sk
        .bytes
        .as_slice()
        .try_into()
        .map_err(|_| PqcError::Sign("invalid seed size".into()))?;
    let b32 = Zeroizing::new(ml_dsa::B32::from(*seed));
    Ok(ml_dsa::SigningKey::<P>::from_seed(&b32))
}

fn ml_dsa_sign_randomized<P: ml_dsa::MlDsaParams>(
    sk: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Signature, PqcError> {
    let signing_key = ml_dsa_signing_key::<P>(sk)?;
    let mut rng = OsGetRandom;
    let sig = signing_key
        .sign_randomized(msg, ctx, &mut rng)
        .map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
    Ok(Signature {
        algorithm: sk.algorithm,
        bytes: sig.encode().to_vec(),
    })
}

/// Verify a signature.
///
/// Only `Ok(true)` means that the signature is valid. A signature that does not verify gives
/// `Ok(false)` or an `Err`, depending on the algorithm and on what is wrong with it: one of the
/// wrong length is an `Err` for ML-DSA and SLH-DSA and `Ok(false)` for Falcon. Test the answer
/// with `== Ok(true)` or `matches!(.., Ok(true))`, never with `is_ok()`.
pub fn verify(vk: &VerificationKey, msg: &[u8], sig: &Signature) -> Result<bool, PqcError> {
    verify_with_context(vk, msg, sig, b"")
}

/// The longest context string FIPS 204 and FIPS 205 allow, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Sign under a context string: the domain separation of FIPS 204 and FIPS 205 (pure signing,
/// external interface). A signature made under one context verifies only under that context,
/// so one key can sign several kinds of message without one standing in for another.
///
/// Hedged, like [`sign_randomized`]: ML-DSA and SLH-DSA take fresh OS randomness for every
/// signature. With an empty context the signatures are ones [`verify`] accepts.
///
/// A context longer than [`MAX_CONTEXT_LEN`] is an error. Falcon has no context string in this
/// crate: a non-empty context is an error, and an empty one signs like [`sign`].
pub fn sign_with_context(sk: &SigningKey, msg: &[u8], ctx: &[u8]) -> Result<Signature, PqcError> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(PqcError::Sign(format!(
            "context of {} bytes; at most {MAX_CONTEXT_LEN}",
            ctx.len()
        )));
    }
    match sk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_sign_randomized::<ml_dsa::MlDsa44>(sk, msg, ctx),
        SignAlgorithm::MlDsa65 => ml_dsa_sign_randomized::<ml_dsa::MlDsa65>(sk, msg, ctx),
        SignAlgorithm::MlDsa87 => ml_dsa_sign_randomized::<ml_dsa::MlDsa87>(sk, msg, ctx),
        SignAlgorithm::SlhDsaShake128f => slh_dsa_sign_hedged::<slh_dsa::Shake128f>(sk, msg, ctx),
        SignAlgorithm::SlhDsaShake256s => slh_dsa_sign_hedged::<slh_dsa::Shake256s>(sk, msg, ctx),
        SignAlgorithm::SlhDsaShake256f => slh_dsa_sign_hedged::<slh_dsa::Shake256f>(sk, msg, ctx),
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 if ctx.is_empty() => sign(sk, msg),
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 => Err(PqcError::Sign(
            "Falcon has no context string in this crate".into(),
        )),
    }
}

/// Verify a signature made under `ctx` (see [`sign_with_context`]). With an empty context this
/// is [`verify`]. A context longer than [`MAX_CONTEXT_LEN`] is an error, and so is a non-empty
/// context with Falcon.
pub fn verify_with_context(
    vk: &VerificationKey,
    msg: &[u8],
    sig: &Signature,
    ctx: &[u8],
) -> Result<bool, PqcError> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(PqcError::Verify(format!(
            "context of {} bytes; at most {MAX_CONTEXT_LEN}",
            ctx.len()
        )));
    }
    match vk.algorithm {
        SignAlgorithm::MlDsa44 => ml_dsa_verify::<ml_dsa::MlDsa44>(vk, msg, sig, ctx),
        SignAlgorithm::MlDsa65 => ml_dsa_verify::<ml_dsa::MlDsa65>(vk, msg, sig, ctx),
        SignAlgorithm::MlDsa87 => ml_dsa_verify::<ml_dsa::MlDsa87>(vk, msg, sig, ctx),
        SignAlgorithm::SlhDsaShake128f => slh_dsa_verify::<slh_dsa::Shake128f>(vk, msg, sig, ctx),
        SignAlgorithm::SlhDsaShake256s => slh_dsa_verify::<slh_dsa::Shake256s>(vk, msg, sig, ctx),
        SignAlgorithm::SlhDsaShake256f => slh_dsa_verify::<slh_dsa::Shake256f>(vk, msg, sig, ctx),
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 if ctx.is_empty() => {
            falcon_verify(vk, msg, sig)
        }
        SignAlgorithm::Falcon512 | SignAlgorithm::Falcon1024 => Err(PqcError::Verify(
            "Falcon has no context string in this crate".into(),
        )),
    }
}

// ── ML-DSA (FIPS 204) ──────────────────────────────────────────────────────

fn random_seed() -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| PqcError::KeyGen(format!("{:?}", e)))?;
    Ok(seed)
}

fn ml_dsa_keygen<P: ml_dsa::MlDsaParams + ml_dsa::KeyGen>(
    alg: SignAlgorithm,
    seed: &[u8; 32],
) -> Result<SignKeypair, PqcError> {
    let b32 = Zeroizing::new(ml_dsa::B32::from(*seed));
    let sk = ml_dsa::SigningKey::<P>::from_seed(&b32);
    let vk_enc = sk.verifying_key().encode();
    Ok(SignKeypair {
        sk: SigningKey {
            algorithm: alg,
            bytes: seed.to_vec(),
        },
        vk: VerificationKey {
            algorithm: alg,
            bytes: vk_enc.to_vec(),
        },
    })
}

/// The encoded public key of ML-DSA.KeyGen_internal on the seed in `sk`.
fn ml_dsa_verification_key<P: ml_dsa::MlDsaParams>(sk: &SigningKey) -> Result<Vec<u8>, PqcError> {
    if sk.bytes.len() != 32 {
        return Err(PqcError::InvalidKeySize {
            got: sk.bytes.len(),
            expected: 32,
        });
    }
    let signing_key = ml_dsa_signing_key::<P>(sk)?;
    Ok(signing_key.verifying_key().encode().to_vec())
}

fn ml_dsa_sign<P: ml_dsa::MlDsaParams>(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
    let signing_key = ml_dsa_signing_key::<P>(sk)?;
    let sig = crate::dsa_ct::sign_constant_time(&signing_key, msg, b"")
        .map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
    Ok(Signature {
        algorithm: sk.algorithm,
        bytes: sig.encode().to_vec(),
    })
}

fn ml_dsa_verify<P: ml_dsa::MlDsaParams>(
    vk: &VerificationKey,
    msg: &[u8],
    sig: &Signature,
    ctx: &[u8],
) -> Result<bool, PqcError> {
    // Reconstruct VK from encoded bytes
    let vk_bytes: &[u8] = &vk.bytes;
    // Use verify_internal which takes raw signature bytes
    let enc_sig = ml_dsa::EncodedSignature::<P>::try_from(sig.bytes.as_slice())
        .map_err(|_| PqcError::Verify("invalid signature size".into()))?;
    let decoded_sig = ml_dsa::Signature::<P>::decode(&enc_sig)
        .ok_or_else(|| PqcError::Verify("signature decode failed".into()))?;

    // Build VK from encoded bytes
    let enc_vk = ml_dsa::EncodedVerifyingKey::<P>::try_from(vk_bytes)
        .map_err(|_| PqcError::Verify("invalid verifying key size".into()))?;
    let verifying_key = ml_dsa::VerifyingKey::<P>::decode(&enc_vk);
    Ok(verifying_key.verify_with_context(msg, ctx, &decoded_sig))
}

// ── SLH-DSA (FIPS 205) ─────────────────────────────────────────────────────

fn slh_dsa_keygen<P: slh_dsa::ParameterSet>(
    alg: SignAlgorithm,
    n: usize,
) -> Result<SignKeypair, PqcError> {
    // Generate 3*N random bytes for sk_seed, sk_prf, pk_seed. The buffer is cleared on drop;
    // the backend key clears itself too, and its encoding moves into our SigningKey.
    let mut seed = Zeroizing::new(vec![0u8; 3 * n]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| PqcError::KeyGen(format!("{:?}", e)))?;
    let sk =
        slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..]);
    let sk_bytes = sk.to_vec();
    let vk_bytes = sk_bytes[sk_bytes.len() / 2..].to_vec();
    Ok(SignKeypair {
        sk: SigningKey {
            algorithm: alg,
            bytes: sk_bytes,
        },
        vk: VerificationKey {
            algorithm: alg,
            bytes: vk_bytes,
        },
    })
}

/// PK.seed || PK.root for the SLH-DSA key in `sk`, with PK.root computed again from SK.seed and
/// PK.seed. `n` is the security parameter of the set: the key is 4n bytes.
fn slh_dsa_verification_key<P: slh_dsa::ParameterSet>(
    sk: &SigningKey,
    n: usize,
) -> Result<Vec<u8>, PqcError> {
    if sk.bytes.len() != 4 * n {
        return Err(PqcError::InvalidKeySize {
            got: sk.bytes.len(),
            expected: 4 * n,
        });
    }
    let rebuilt = slh_dsa::SigningKey::<P>::slh_keygen_internal(
        &sk.bytes[..n],
        &sk.bytes[n..2 * n],
        &sk.bytes[2 * n..3 * n],
    );
    // The rebuilt encoding holds SK.seed and SK.prf again; cleared on drop. PK.root is public,
    // so an ordinary comparison is enough.
    let rebuilt = Zeroizing::new(rebuilt.to_vec());
    if rebuilt[3 * n..] != sk.bytes[3 * n..] {
        return Err(PqcError::Verify(
            "the PK.root stored in this SLH-DSA signing key is not the one its seeds give".into(),
        ));
    }
    Ok(rebuilt[2 * n..].to_vec())
}

/// Deterministic SLH-DSA signing with an empty context: what [`sign`] does.
fn slh_dsa_sign<P: slh_dsa::ParameterSet>(
    sk: &SigningKey,
    msg: &[u8],
) -> Result<Signature, PqcError> {
    slh_dsa_sign_with::<P>(sk, msg, b"", false)
}

/// Hedged SLH-DSA signing: `opt_rand` is n fresh bytes from the OS, cleared on drop.
fn slh_dsa_sign_hedged<P: slh_dsa::ParameterSet>(
    sk: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Signature, PqcError> {
    slh_dsa_sign_with::<P>(sk, msg, ctx, true)
}

fn slh_dsa_sign_with<P: slh_dsa::ParameterSet>(
    sk: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
    hedged: bool,
) -> Result<Signature, PqcError> {
    let signing_key = slh_dsa::SigningKey::<P>::try_from(sk.bytes.as_slice())
        .map_err(|_| PqcError::Sign("invalid signing key".into()))?;
    // A key that parses is 4n bytes (SK.seed, SK.prf, PK.seed, PK.root), so n comes from the
    // key itself and `opt_rand` always has the length FIPS 205 requires for its parameter set.
    let opt_rand = if hedged {
        let mut r = Zeroizing::new(vec![0u8; sk.bytes.len() / 4]);
        getrandom::fill(r.as_mut_slice()).map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
        Some(r)
    } else {
        None
    };
    let sig = signing_key
        .try_sign_with_context(msg, ctx, opt_rand.as_deref().map(Vec::as_slice))
        .map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
    Ok(Signature {
        algorithm: sk.algorithm,
        bytes: sig.to_vec(),
    })
}

fn slh_dsa_verify<P: slh_dsa::ParameterSet>(
    vk: &VerificationKey,
    msg: &[u8],
    sig: &Signature,
    ctx: &[u8],
) -> Result<bool, PqcError> {
    let verifying_key = slh_dsa::VerifyingKey::<P>::try_from(vk.bytes.as_slice())
        .map_err(|_| PqcError::Verify("invalid verifying key".into()))?;
    let signature = slh_dsa::Signature::<P>::try_from(sig.bytes.as_slice())
        .map_err(|_| PqcError::Verify("invalid signature".into()))?;
    match verifying_key.try_verify_with_context(msg, ctx, &signature) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

// ── Falcon (pending FIPS 206) ───────────────────────────────────────────────

/// `true` when Falcon key generation and signing are built for this target.
///
/// falcon-rs 0.3.1, built without its opt-in `fpemu` feature (this crate does not turn it on),
/// computes key generation and signing in native `f64` on secret values (`src/fpr/native.rs`)
/// and takes square roots of secret values with `libm::sqrt`. All of it runs as
/// hardware instructions on two families of targets only: x86 and x86_64 with SSE2, and AArch64
/// with NEON. There the compiler emits FPU instructions for `f64`, and libm 0.2 uses the hardware
/// square root. On any other target part of it runs in software: the compiler's soft-float
/// routines where there is no FPU, and libm's table-based square root everywhere else. Those
/// routines take a time that depends on their operands, which are secret here, and falcon-rs
/// itself does not refuse such a target.
///
/// On those other targets this is `false`. The Falcon key generation and signing code is then not
/// compiled, and [`keypair`], [`sign`], [`sign_randomized`] and [`sign_deterministic_dangerous`]
/// return an error for Falcon. Verification uses integer arithmetic only and works on every
/// target. A crate that needs Falcon signing can turn a wrong target into a build error:
///
/// ```
/// const _: () = assert!(
///     paraxiom_pqc::sign::FALCON_SIGNING_AVAILABLE,
///     "Falcon signing needs x86/x86_64 with SSE2 or AArch64 with NEON"
/// );
/// ```
///
/// The guard only rules out software floating point. It does not show that Falcon signing is
/// constant time where it is allowed: the only timing data is a mean-timing (dudect) run on
/// Falcon-512 (`docs/SIDE-CHANNEL-AUDIT.md`), and on some x86 processors the division and
/// square root instructions have operand-dependent latency.
pub const FALCON_SIGNING_AVAILABLE: bool = falcon_secret::AVAILABLE;

// Falcon key generation and signing. The condition is libm 0.2's own condition for using the
// hardware square root, restricted to targets where `f64` arithmetic is hardware as well.
#[cfg(any(
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ),
    all(target_arch = "aarch64", target_feature = "neon"),
))]
mod falcon_secret {
    use super::{SignAlgorithm, SignKeypair, Signature, SigningKey, VerificationKey};
    use crate::PqcError;
    use falcon::safe_api::{DomainSeparation, FnDsaKeyPair};

    pub(super) const AVAILABLE: bool = true;

    pub(super) fn keygen(logn: u32, alg: SignAlgorithm) -> Result<SignKeypair, PqcError> {
        let kp = FnDsaKeyPair::generate(logn).map_err(|e| PqcError::KeyGen(format!("{:?}", e)))?;
        Ok(SignKeypair {
            sk: SigningKey {
                algorithm: alg,
                bytes: kp.private_key().to_vec(),
            },
            vk: VerificationKey {
                algorithm: alg,
                bytes: kp.public_key().to_vec(),
            },
        })
    }

    /// The key must be of the labelled degree: header 0x50 + logn and that degree's length.
    fn is_of_labelled_degree(sk: &SigningKey) -> bool {
        let logn = super::falcon_logn(sk.algorithm);
        let len = if logn == 10 { 2305 } else { 1281 };
        sk.bytes.len() == len && sk.bytes[0] == 0x50 + logn as u8
    }

    /// The public key computed from the private polynomials of `sk`.
    pub(super) fn verification_key(sk: &SigningKey) -> Result<Vec<u8>, PqcError> {
        if !is_of_labelled_degree(sk) {
            return Err(PqcError::KeyGen(
                "invalid Falcon signing key for this algorithm".into(),
            ));
        }
        FnDsaKeyPair::public_key_from_private(&sk.bytes)
            .map_err(|e| PqcError::KeyGen(format!("{:?}", e)))
    }

    pub(super) fn sign(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
        if !is_of_labelled_degree(sk) {
            return Err(PqcError::Sign(
                "invalid Falcon signing key for this algorithm".into(),
            ));
        }
        let kp = FnDsaKeyPair::from_private_key(&sk.bytes)
            .map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
        let sig = kp
            .sign(msg, &DomainSeparation::None)
            .map_err(|e| PqcError::Sign(format!("{:?}", e)))?;
        Ok(Signature {
            algorithm: sk.algorithm,
            bytes: sig.to_bytes().to_vec(),
        })
    }
}

// Every other target: no Falcon secret-key code is compiled, and both operations refuse.
#[cfg(not(any(
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ),
    all(target_arch = "aarch64", target_feature = "neon"),
)))]
mod falcon_secret {
    use super::{falcon_refusal, SignAlgorithm, SignKeypair, Signature, SigningKey};
    use crate::PqcError;

    pub(super) const AVAILABLE: bool = false;

    pub(super) fn keygen(_logn: u32, _alg: SignAlgorithm) -> Result<SignKeypair, PqcError> {
        Err(PqcError::KeyGen(falcon_refusal("key generation")))
    }

    pub(super) fn sign(_sk: &SigningKey, _msg: &[u8]) -> Result<Signature, PqcError> {
        Err(PqcError::Sign(falcon_refusal("signing")))
    }

    pub(super) fn verification_key(_sk: &SigningKey) -> Result<Vec<u8>, PqcError> {
        Err(PqcError::KeyGen(falcon_refusal(
            "rebuilding a public key from a private key",
        )))
    }
}

/// Error text for Falcon key generation or signing on a target where they are not built.
// Called by the refusing module, which exists only on such targets, and by the tests.
#[allow(dead_code)]
fn falcon_refusal(operation: &str) -> String {
    format!(
        "Falcon {operation} is not built for this target ({arch}): falcon-rs computes on secret \
         values in floating point, and only x86/x86_64 with SSE2 and AArch64 with NEON run all \
         of it in hardware. Use ML-DSA or SLH-DSA on this target; Falcon verification still \
         works (see paraxiom_pqc::sign::FALCON_SIGNING_AVAILABLE)",
        arch = std::env::consts::ARCH
    )
}

fn falcon_keygen(logn: u32, alg: SignAlgorithm) -> Result<SignKeypair, PqcError> {
    falcon_secret::keygen(logn, alg)
}

fn falcon_sign(sk: &SigningKey, msg: &[u8]) -> Result<Signature, PqcError> {
    falcon_secret::sign(sk, msg)
}

/// log2 of the Falcon degree for a Falcon label: 9 for Falcon-512, 10 for Falcon-1024.
fn falcon_logn(alg: SignAlgorithm) -> u32 {
    match alg {
        SignAlgorithm::Falcon1024 => 10,
        _ => 9,
    }
}

/// A key labelled Falcon-512 must be a Falcon-512 key, and likewise for Falcon-1024: a key of the
/// other degree is refused (`Ok(false)`), as is any key `falcon::verify` refuses.
fn falcon_verify(vk: &VerificationKey, msg: &[u8], sig: &Signature) -> Result<bool, PqcError> {
    if crate::falcon::public_key_logn(&vk.bytes) != Some(falcon_logn(vk.algorithm)) {
        return Ok(false);
    }
    Ok(crate::falcon::verify(&vk.bytes, msg, &sig.bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ml_dsa_44() {
        let kp = keypair(SignAlgorithm::MlDsa44).unwrap();
        let sig = sign(&kp.sk, b"FIPS 204").unwrap();
        assert!(verify(&kp.vk, b"FIPS 204", &sig).unwrap());
    }
    #[test]
    fn test_ml_dsa_65() {
        let kp = keypair(SignAlgorithm::MlDsa65).unwrap();
        let sig = sign(&kp.sk, b"ML-DSA-65").unwrap();
        assert!(verify(&kp.vk, b"ML-DSA-65", &sig).unwrap());
    }
    #[test]
    fn test_ml_dsa_87() {
        let kp = keypair(SignAlgorithm::MlDsa87).unwrap();
        let sig = sign(&kp.sk, b"ML-DSA-87").unwrap();
        assert!(verify(&kp.vk, b"ML-DSA-87", &sig).unwrap());
    }
    #[test]
    fn test_ml_dsa_tampered() {
        let kp = keypair(SignAlgorithm::MlDsa65).unwrap();
        let sig = sign(&kp.sk, b"original").unwrap();
        assert!(!verify(&kp.vk, b"tampered", &sig).unwrap());
    }
    #[test]
    fn test_slh_dsa_shake_128f() {
        let kp = keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        let sig = sign(&kp.sk, b"FIPS 205").unwrap();
        assert!(verify(&kp.vk, b"FIPS 205", &sig).unwrap());
    }
    #[test]
    fn test_slh_dsa_shake_256s() {
        let kp = keypair(SignAlgorithm::SlhDsaShake256s).unwrap();
        let sig = sign(&kp.sk, b"SLH-DSA-256s").unwrap();
        assert!(verify(&kp.vk, b"SLH-DSA-256s", &sig).unwrap());
    }
    #[test]
    fn test_slh_dsa_shake_256f() {
        let kp = keypair(SignAlgorithm::SlhDsaShake256f).unwrap();
        assert_eq!((kp.sk.bytes.len(), kp.vk.bytes.len()), (128, 64));
        let sig = sign(&kp.sk, b"SLH-DSA-256f").unwrap();
        assert_eq!(sig.bytes.len(), 49_856);
        assert!(verify(&kp.vk, b"SLH-DSA-256f", &sig).unwrap());
        assert!(!verify(&kp.vk, b"SLH-DSA-256F", &sig).unwrap());
    }
    /// A signature made under one context verifies only under that context, never under
    /// another, an empty one or plain `verify`; plain `sign` is the empty context.
    #[test]
    fn contexts_separate_signatures() {
        for alg in [
            SignAlgorithm::MlDsa44,
            SignAlgorithm::MlDsa65,
            SignAlgorithm::MlDsa87,
            SignAlgorithm::SlhDsaShake128f,
            SignAlgorithm::SlhDsaShake256f,
        ] {
            let kp = keypair(alg).unwrap();
            let msg = b"block header hash";
            let s = sign_with_context(&kp.sk, msg, b"qh-seal-v1").unwrap();
            assert!(
                verify_with_context(&kp.vk, msg, &s, b"qh-seal-v1").unwrap(),
                "{alg:?}"
            );
            assert!(
                !verify_with_context(&kp.vk, msg, &s, b"qh-vote-v1").unwrap(),
                "{alg:?}"
            );
            assert!(
                !verify_with_context(&kp.vk, msg, &s, b"").unwrap(),
                "{alg:?}"
            );
            assert!(!verify(&kp.vk, msg, &s).unwrap(), "{alg:?}");
            let plain = sign(&kp.sk, msg).unwrap();
            assert!(
                verify_with_context(&kp.vk, msg, &plain, b"").unwrap(),
                "{alg:?}"
            );
            assert!(
                !verify_with_context(&kp.vk, msg, &plain, b"qh-seal-v1").unwrap(),
                "{alg:?}"
            );
        }
    }
    #[test]
    fn context_longer_than_255_bytes_is_an_error() {
        let kp = keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        let longest = [7u8; MAX_CONTEXT_LEN];
        let s = sign_with_context(&kp.sk, b"m", &longest).unwrap();
        assert!(verify_with_context(&kp.vk, b"m", &s, &longest).unwrap());
        let too_long = [7u8; MAX_CONTEXT_LEN + 1];
        assert!(sign_with_context(&kp.sk, b"m", &too_long).is_err());
        assert!(verify_with_context(&kp.vk, b"m", &s, &too_long).is_err());
    }
    /// SLH-DSA: `sign` is deterministic, `sign_randomized` and `sign_with_context` are hedged
    /// (two signatures of one message differ) and still verify. Policy for these unit tests: a
    /// test that signs a SHAKE-256 set more than twice runs it in release builds only (a
    /// SHAKE-256f signature takes seconds in a debug build, a SHAKE-256s one about a minute).
    /// This one signs six times per set; debug builds cover the shared code path with
    /// SHAKE-128f.
    #[test]
    fn slh_dsa_hedged_signing() {
        let mut algs = vec![SignAlgorithm::SlhDsaShake128f];
        if !cfg!(debug_assertions) {
            algs.extend([
                SignAlgorithm::SlhDsaShake256s,
                SignAlgorithm::SlhDsaShake256f,
            ]);
        }
        for alg in algs {
            let kp = keypair(alg).unwrap();
            let msg = b"entropy message";
            assert_eq!(
                sign(&kp.sk, msg).unwrap().bytes,
                sign(&kp.sk, msg).unwrap().bytes
            );
            let (a, b) = (
                sign_randomized(&kp.sk, msg).unwrap(),
                sign_randomized(&kp.sk, msg).unwrap(),
            );
            assert_ne!(a.bytes, b.bytes, "{alg:?}");
            assert!(verify(&kp.vk, msg, &a).unwrap() && verify(&kp.vk, msg, &b).unwrap());
            let (c, d) = (
                sign_with_context(&kp.sk, msg, b"ctx").unwrap(),
                sign_with_context(&kp.sk, msg, b"ctx").unwrap(),
            );
            assert_ne!(c.bytes, d.bytes, "{alg:?}");
            assert!(verify_with_context(&kp.vk, msg, &c, b"ctx").unwrap());
            assert!(verify_with_context(&kp.vk, msg, &d, b"ctx").unwrap());
        }
    }
    /// Falcon has no context string here. A non-empty context is refused with that reason (not
    /// a key or signature parse error); an empty one signs and verifies like `sign`/`verify`.
    #[test]
    fn falcon_refuses_a_context() {
        let refused = |e: PqcError| format!("{e}").contains("no context string");
        let vk = VerificationKey {
            algorithm: SignAlgorithm::Falcon512,
            bytes: vec![0; 897],
        };
        let sig = Signature {
            algorithm: SignAlgorithm::Falcon512,
            bytes: vec![0; 666],
        };
        assert!(refused(
            verify_with_context(&vk, b"m", &sig, b"ctx").expect_err("refused")
        ));
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        let kp = keypair(SignAlgorithm::Falcon512).unwrap();
        assert!(refused(
            sign_with_context(&kp.sk, b"m", b"ctx")
                .err()
                .expect("refused")
        ));
        let s = sign_with_context(&kp.sk, b"m", b"").unwrap();
        assert!(verify_with_context(&kp.vk, b"m", &s, b"").unwrap());
        assert!(verify(&kp.vk, b"m", &s).unwrap());
        assert!(refused(
            verify_with_context(&kp.vk, b"m", &s, b"ctx").expect_err("refused")
        ));
    }
    #[test]
    fn test_slh_dsa_tampered() {
        let kp = keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        let sig = sign(&kp.sk, b"original").unwrap();
        assert!(!verify(&kp.vk, b"tampered", &sig).unwrap());
    }
    // The three Falcon round trips need key generation and signing, which exist only where
    // FALCON_SIGNING_AVAILABLE holds; falcon_secret_key_operations_follow_the_guard covers the
    // other targets.
    #[test]
    fn test_falcon512() {
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        let kp = keypair(SignAlgorithm::Falcon512).unwrap();
        let sig = sign(&kp.sk, b"Falcon-512").unwrap();
        assert!(verify(&kp.vk, b"Falcon-512", &sig).unwrap());
    }
    #[test]
    fn test_falcon1024() {
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        let kp = keypair(SignAlgorithm::Falcon1024).unwrap();
        let sig = sign(&kp.sk, b"Falcon-1024").unwrap();
        assert!(verify(&kp.vk, b"Falcon-1024", &sig).unwrap());
    }
    #[test]
    fn test_falcon_tampered() {
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        let kp = keypair(SignAlgorithm::Falcon512).unwrap();
        let sig = sign(&kp.sk, b"original").unwrap();
        assert!(!verify(&kp.vk, b"tampered", &sig).unwrap());
    }

    // ── Falcon target guard ─────────────────────────────────────────────────

    /// The guard holds exactly on x86/x86_64 with SSE2 and on AArch64 with NEON. This restates
    /// the condition independently of the cfg attributes on the two `falcon_secret` modules.
    #[test]
    fn falcon_signing_available_only_with_hardware_float() {
        let expected = (cfg!(any(target_arch = "x86", target_arch = "x86_64"))
            && cfg!(target_feature = "sse2"))
            || (cfg!(target_arch = "aarch64") && cfg!(target_feature = "neon"));
        assert_eq!(FALCON_SIGNING_AVAILABLE, expected);
    }

    /// Where the guard allows Falcon, key generation and signing work. Elsewhere every
    /// secret-key entry point refuses with the guard's error, including a key made elsewhere.
    /// Verification is covered on every target by tests/falcon_verify.rs.
    #[test]
    fn falcon_secret_key_operations_follow_the_guard() {
        for (alg, sk_len) in [
            (SignAlgorithm::Falcon512, 1281),
            (SignAlgorithm::Falcon1024, 2305),
        ] {
            let generated = keypair(alg);
            if FALCON_SIGNING_AVAILABLE {
                let kp = generated.unwrap();
                assert_eq!(kp.sk.bytes.len(), sk_len);
                for sig in [
                    sign(&kp.sk, b"guard").unwrap(),
                    sign_randomized(&kp.sk, b"guard").unwrap(),
                    sign_deterministic_dangerous(&kp.sk, b"guard").unwrap(),
                ] {
                    assert!(verify(&kp.vk, b"guard", &sig).unwrap());
                }
            } else {
                let refused = |e: Option<PqcError>| {
                    e.expect("Falcon must be refused on this target")
                        .to_string()
                        .contains("not built for this target")
                };
                assert!(refused(generated.err()));
                let foreign = SigningKey {
                    algorithm: alg,
                    bytes: vec![0x50 | if sk_len == 1281 { 9 } else { 10 }; sk_len],
                };
                assert!(refused(sign(&foreign, b"guard").err()));
                assert!(refused(sign_randomized(&foreign, b"guard").err()));
                assert!(refused(
                    sign_deterministic_dangerous(&foreign, b"guard").err()
                ));
            }
        }
    }

    // ── verification_key: the public key rebuilt from the private key ──────────────────────

    /// For every algorithm, `verification_key` gives back the verification key `keypair` made
    /// with that signing key. Falcon where it is built; elsewhere it must refuse.
    #[test]
    fn verification_key_is_the_one_keypair_made() {
        for alg in [
            SignAlgorithm::MlDsa44,
            SignAlgorithm::MlDsa65,
            SignAlgorithm::MlDsa87,
            SignAlgorithm::SlhDsaShake128f,
            SignAlgorithm::SlhDsaShake256s,
            SignAlgorithm::SlhDsaShake256f,
        ] {
            let kp = keypair(alg).unwrap();
            let rebuilt = verification_key(&kp.sk).unwrap();
            assert_eq!(rebuilt.algorithm, alg);
            assert_eq!(rebuilt.bytes, kp.vk.bytes, "{alg:?}");
        }
        for alg in [SignAlgorithm::Falcon512, SignAlgorithm::Falcon1024] {
            if FALCON_SIGNING_AVAILABLE {
                let kp = keypair(alg).unwrap();
                assert_eq!(
                    verification_key(&kp.sk).unwrap().bytes,
                    kp.vk.bytes,
                    "{alg:?}"
                );
            } else {
                let foreign = SigningKey {
                    algorithm: alg,
                    bytes: vec![0u8; 1281],
                };
                assert!(matches!(
                    verification_key(&foreign),
                    Err(PqcError::KeyGen(_))
                ));
            }
        }
    }

    /// A signing key of the wrong length is refused with the length that was expected.
    #[test]
    fn verification_key_refuses_a_key_of_the_wrong_length() {
        for (alg, expected) in [
            (SignAlgorithm::MlDsa44, 32),
            (SignAlgorithm::MlDsa65, 32),
            (SignAlgorithm::MlDsa87, 32),
            (SignAlgorithm::SlhDsaShake128f, 64),
            (SignAlgorithm::SlhDsaShake256s, 128),
            (SignAlgorithm::SlhDsaShake256f, 128),
        ] {
            for got in [0, expected - 1, expected + 1] {
                let sk = SigningKey {
                    algorithm: alg,
                    bytes: vec![1u8; got],
                };
                match verification_key(&sk) {
                    Err(PqcError::InvalidKeySize {
                        got: g,
                        expected: e,
                    }) => assert_eq!((g, e), (got, expected), "{alg:?}"),
                    other => panic!("{alg:?}, {got} bytes: {:?}", other.map(|vk| vk.bytes.len())),
                }
            }
        }
    }

    /// An ML-DSA seed under another ML-DSA label gives that other parameter set's key, not the
    /// original one: the label is part of the key.
    #[test]
    fn verification_key_follows_the_label() {
        let kp = keypair(SignAlgorithm::MlDsa44).unwrap();
        let relabelled = SigningKey {
            algorithm: SignAlgorithm::MlDsa87,
            bytes: kp.sk.bytes.clone(),
        };
        let other = verification_key(&relabelled).unwrap();
        assert_eq!(other.algorithm, SignAlgorithm::MlDsa87);
        assert_ne!(other.bytes, kp.vk.bytes);
        assert_eq!(other.bytes.len(), 2592);
    }

    /// An SLH-DSA signing key whose stored PK.root is not the one its seeds give is refused,
    /// whichever part was changed.
    #[test]
    fn verification_key_refuses_an_inconsistent_slh_dsa_key() {
        let kp = keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        // One byte in each part: SK.seed, PK.seed, PK.root. (SK.prf does not enter the root.)
        for at in [0usize, 32, 48, 63] {
            let mut bytes = kp.sk.bytes.clone();
            bytes[at] ^= 0x80;
            let sk = SigningKey {
                algorithm: SignAlgorithm::SlhDsaShake128f,
                bytes,
            };
            assert!(
                matches!(verification_key(&sk), Err(PqcError::Verify(_))),
                "byte {at}"
            );
        }
        // SK.prf is not bound to the public key: changing it changes no public value.
        let mut bytes = kp.sk.bytes.clone();
        bytes[16] ^= 0x80;
        let sk = SigningKey {
            algorithm: SignAlgorithm::SlhDsaShake128f,
            bytes,
        };
        assert_eq!(verification_key(&sk).unwrap().bytes, kp.vk.bytes);
    }

    /// A Falcon signing key under the label of the other degree is refused.
    #[test]
    fn verification_key_refuses_a_falcon_key_of_the_other_degree() {
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        let kp = keypair(SignAlgorithm::Falcon512).unwrap();
        let relabelled = SigningKey {
            algorithm: SignAlgorithm::Falcon1024,
            bytes: kp.sk.bytes.clone(),
        };
        assert!(matches!(
            verification_key(&relabelled),
            Err(PqcError::KeyGen(_))
        ));
    }

    /// A Falcon key of the other degree is refused under a label: a Falcon-512 key does not sign
    /// or verify as Falcon-1024, and the reverse.
    #[test]
    fn falcon_label_must_match_the_key_degree() {
        if !FALCON_SIGNING_AVAILABLE {
            return;
        }
        for (alg, other) in [
            (SignAlgorithm::Falcon512, SignAlgorithm::Falcon1024),
            (SignAlgorithm::Falcon1024, SignAlgorithm::Falcon512),
        ] {
            let kp = keypair(alg).unwrap();
            let sig = sign(&kp.sk, b"label").unwrap();
            assert!(verify(&kp.vk, b"label", &sig).unwrap());
            let relabelled_sk = SigningKey {
                algorithm: other,
                bytes: kp.sk.bytes.clone(),
            };
            assert!(
                sign(&relabelled_sk, b"label").is_err(),
                "{alg:?} as {other:?}"
            );
            let relabelled_vk = VerificationKey {
                algorithm: other,
                bytes: kp.vk.bytes.clone(),
            };
            let relabelled_sig = Signature {
                algorithm: other,
                bytes: sig.bytes.clone(),
            };
            assert!(!verify(&relabelled_vk, b"label", &relabelled_sig).unwrap());
        }
    }

    /// The refusal names the reason, the allowed targets and the way out.
    #[test]
    fn falcon_refusal_explains_itself() {
        let text = falcon_refusal("signing");
        assert!(text.starts_with("Falcon signing is not built for this target"));
        assert!(text.contains(std::env::consts::ARCH));
        assert!(text.contains("SSE2") && text.contains("NEON"));
        assert!(text.contains("Use ML-DSA or SLH-DSA"));
        assert!(text.contains("verification still works"));
    }

    // ── ML-DSA deterministic-mode fence (after the timing measurements, 2026-08-19) ─

    /// The default `sign` MUST be hedged for ML-DSA: two signatures over the
    /// same (key, msg) differ (fresh per-signature randomness), and both verify.
    #[test]
    fn ml_dsa_default_sign_is_hedged() {
        let kp = keypair(SignAlgorithm::MlDsa44).unwrap();
        let s1 = sign(&kp.sk, b"audit msg").unwrap();
        let s2 = sign(&kp.sk, b"audit msg").unwrap();
        assert_ne!(
            s1.bytes, s2.bytes,
            "default ML-DSA signing must be hedged (randomized), not deterministic"
        );
        assert!(verify(&kp.vk, b"audit msg", &s1).unwrap());
        assert!(verify(&kp.vk, b"audit msg", &s2).unwrap());
    }

    /// The fenced deterministic path still works and is byte-stable, for the
    /// rare protocol that requires it (and accepts the limits in its docs).
    #[test]
    fn ml_dsa_deterministic_dangerous_is_stable_and_valid() {
        let kp = keypair(SignAlgorithm::MlDsa44).unwrap();
        let s1 = sign_deterministic_dangerous(&kp.sk, b"audit msg").unwrap();
        let s2 = sign_deterministic_dangerous(&kp.sk, b"audit msg").unwrap();
        assert_eq!(s1.bytes, s2.bytes, "deterministic mode must be byte-stable");
        assert!(verify(&kp.vk, b"audit msg", &s1).unwrap());
    }

    /// Non-ML-DSA algorithms delegate through the fence unchanged.
    #[test]
    fn deterministic_dangerous_delegates_for_non_ml_dsa() {
        let kp = keypair(SignAlgorithm::SlhDsaShake128f).unwrap();
        let sig = sign_deterministic_dangerous(&kp.sk, b"delegate").unwrap();
        assert!(verify(&kp.vk, b"delegate", &sig).unwrap());
    }

    // ── Zeroization ─────────────────────────────────────────────────────────

    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// Compile-time check: our signing key and every backend key the signing paths build
    /// clear themselves on drop. Fails to build if the derive or a backend `zeroize` feature
    /// is removed. falcon-rs keeps its private key in `Zeroizing` unconditionally.
    /// tests/zeroize.rs checks the heap buffers themselves.
    #[test]
    fn secret_types_zeroize_on_drop() {
        zeroize_on_drop::<SigningKey>();
        zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
        zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
        zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
        zeroize_on_drop::<ml_dsa::KeyPair<ml_dsa::MlDsa65>>();
        zeroize_on_drop::<slh_dsa::SigningKey<slh_dsa::Shake128f>>();
        zeroize_on_drop::<slh_dsa::SigningKey<slh_dsa::Shake256s>>();
        zeroize_on_drop::<slh_dsa::SigningKey<slh_dsa::Shake256f>>();
    }

    #[test]
    fn zeroize_clears_signing_key_bytes() {
        let mut kp = keypair(SignAlgorithm::MlDsa65).unwrap();
        assert_eq!(kp.sk.bytes.len(), 32);
        kp.sk.zeroize();
        assert!(kp.sk.bytes.is_empty());
        assert_eq!(kp.sk.algorithm, SignAlgorithm::MlDsa65);
    }
}
