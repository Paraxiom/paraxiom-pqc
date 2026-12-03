//! Standard containers for ML-KEM and ML-DSA keys.
//!
//! A public key travels as a SubjectPublicKeyInfo, a private key as a PKCS #8 OneAsymmetricKey.
//! These functions write and read both for ML-KEM (RFC 9935) and ML-DSA (RFC 9881), so that a
//! key made here can be handed to another implementation and a key made elsewhere taken in.
//!
//! Private keys are written in the **seed form** only: the 64-byte seed `d || z` for ML-KEM, the
//! 32-byte seed ξ for ML-DSA. That is the form this crate keeps in memory
//! ([`crate::kem::DecapsulationKey`], `sign::SigningKey`), so nothing is converted.
//!
//! Of the three forms the RFCs allow, two are read:
//!
//! - the seed form;
//! - the form carrying both a seed and an expanded key, which is what OpenSSL writes by
//!   default. The two can disagree, and a reader that kept one and ignored the other would
//!   accept an inconsistent key without noticing. So the expanded key is rebuilt from the seed
//!   and compared with the one in the container: if they differ in any byte the key is refused
//!   ([`ContainerError::SeedAndExpandedDisagree`]). What is kept is the seed.
//!
//! The expanded form on its own is refused, because this crate has no key type for it.
//!
//! Reading is strict. The input must be exactly one DER value with nothing after it, lengths
//! in their shortest form, version 0, no algorithm parameters, no attributes, no embedded public
//! key, and a key of the length its parameter set requires. A key read from the seed form or
//! from a public key container is therefore the only encoding of that key: writing it again
//! gives the same bytes. A key read from the form with both is written back in the seed form.
//!
//! SLH-DSA and Falcon keys are not handled here.
//!
//! A private key container holds the seed. The functions that write one return it in a buffer
//! that is cleared when dropped; the bytes you copy out of it are yours to protect.

use crate::kem::{DecapsulationKey, EncapsulationKey, KemAlgorithm};
#[cfg(feature = "sign")]
use crate::sign::{SignAlgorithm, SigningKey, VerificationKey};
use zeroize::{Zeroize, Zeroizing};

/// Why a key container was not written or not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContainerError {
    /// The bytes are not the DER structure expected at that place.
    #[error("malformed key container: {0}")]
    Malformed(&'static str),

    /// The algorithm identifier is not one this function handles.
    #[error("the container holds a key of another algorithm than this function reads")]
    OtherAlgorithm,

    /// A private key in the expanded form, without its seed.
    #[error("private key form not accepted: {0}")]
    FormNotAccepted(&'static str),

    /// A private key container with both a seed and an expanded key, where the expanded key is
    /// not the one the seed produces.
    #[error("the seed and the expanded key in the container do not belong together")]
    SeedAndExpandedDisagree,

    /// The key is not of the length its parameter set requires.
    #[error("invalid key size: got {got}, expected {expected}")]
    InvalidKeySize { got: usize, expected: usize },

    /// The key's algorithm has no container defined here (SLH-DSA, Falcon).
    #[error("no standard container is written here for this algorithm")]
    AlgorithmNotHandled,
}

// The algorithm identifiers are 2.16.840.1.101.3.4.4.n for ML-KEM and 2.16.840.1.101.3.4.3.n for
// ML-DSA (NIST's arcs for key encapsulation and for signatures). Only the last two bytes differ.
const OID_STEM: [u8; 7] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
const ARC_KEM: u8 = 4;
#[cfg(feature = "sign")]
const ARC_SIG: u8 = 3;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0] IMPLICIT OCTET STRING`: the seed alternative of the private key CHOICE.
const TAG_SEED: u8 = 0x80;

const KEM_SEED_LEN: usize = 64;
#[cfg(feature = "sign")]
const SIG_SEED_LEN: usize = 32;

fn kem_arc(algorithm: KemAlgorithm) -> (u8, usize) {
    match algorithm {
        KemAlgorithm::MlKem512 => (1, 800),
        KemAlgorithm::MlKem768 => (2, 1184),
        KemAlgorithm::MlKem1024 => (3, 1568),
    }
}

fn kem_from_arc(last: u8) -> Option<KemAlgorithm> {
    match last {
        1 => Some(KemAlgorithm::MlKem512),
        2 => Some(KemAlgorithm::MlKem768),
        3 => Some(KemAlgorithm::MlKem1024),
        _ => None,
    }
}

#[cfg(feature = "sign")]
fn sig_arc(algorithm: SignAlgorithm) -> Result<(u8, usize), ContainerError> {
    match algorithm {
        SignAlgorithm::MlDsa44 => Ok((17, 1312)),
        SignAlgorithm::MlDsa65 => Ok((18, 1952)),
        SignAlgorithm::MlDsa87 => Ok((19, 2592)),
        _ => Err(ContainerError::AlgorithmNotHandled),
    }
}

#[cfg(feature = "sign")]
fn sig_from_arc(last: u8) -> Option<SignAlgorithm> {
    match last {
        17 => Some(SignAlgorithm::MlDsa44),
        18 => Some(SignAlgorithm::MlDsa65),
        19 => Some(SignAlgorithm::MlDsa87),
        _ => None,
    }
}

// ---------------------------------------------------------------- writing

fn push_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        // Every key handled here is far below 65536 bytes.
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
}

/// `AlgorithmIdentifier` with the parameters absent, as both RFCs require.
fn algorithm_identifier(arc: u8, last: u8) -> Vec<u8> {
    let mut oid = OID_STEM.to_vec();
    oid.extend_from_slice(&[arc, last]);
    let mut inner = Vec::with_capacity(11);
    push_tlv(&mut inner, TAG_OID, &oid);
    let mut out = Vec::with_capacity(13);
    push_tlv(&mut out, TAG_SEQUENCE, &inner);
    out
}

fn write_spki(arc: u8, last: u8, key: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(key.len() + 1);
    bits.push(0); // no unused bits
    bits.extend_from_slice(key);
    let mut inner = algorithm_identifier(arc, last);
    push_tlv(&mut inner, TAG_BIT_STRING, &bits);
    let mut out = Vec::with_capacity(inner.len() + 4);
    push_tlv(&mut out, TAG_SEQUENCE, &inner);
    out
}

fn write_pkcs8_seed(arc: u8, last: u8, seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut choice = Zeroizing::new(Vec::with_capacity(seed.len() + 2));
    push_tlv(&mut choice, TAG_SEED, seed);
    let mut inner = Zeroizing::new(Vec::with_capacity(seed.len() + 20));
    push_tlv(&mut inner, TAG_INTEGER, &[0]);
    inner.extend_from_slice(&algorithm_identifier(arc, last));
    push_tlv(&mut inner, TAG_OCTET_STRING, &choice);
    let mut out = Zeroizing::new(Vec::with_capacity(inner.len() + 2));
    push_tlv(&mut out, TAG_SEQUENCE, &inner);
    out
}

// ---------------------------------------------------------------- reading

/// Take one value with the expected tag from the front of `input`. Returns (content, rest).
/// The length must be in its shortest form.
fn take<'a>(input: &'a [u8], tag: u8, what: &'static str) -> Result<(&'a [u8], &'a [u8]), ContainerError> {
    let (&found, rest) = input.split_first().ok_or(ContainerError::Malformed(what))?;
    if found != tag {
        return Err(ContainerError::Malformed(what));
    }
    let (&first, rest) = rest.split_first().ok_or(ContainerError::Malformed(what))?;
    let (len, rest) = match first {
        n if n < 0x80 => (n as usize, rest),
        0x81 => {
            let (&n, rest) = rest.split_first().ok_or(ContainerError::Malformed(what))?;
            if n < 0x80 {
                return Err(ContainerError::Malformed("length not in its shortest form"));
            }
            (n as usize, rest)
        }
        0x82 => {
            if rest.len() < 2 {
                return Err(ContainerError::Malformed(what));
            }
            let n = ((rest[0] as usize) << 8) | rest[1] as usize;
            if n <= 0xff {
                return Err(ContainerError::Malformed("length not in its shortest form"));
            }
            (n, &rest[2..])
        }
        _ => return Err(ContainerError::Malformed("length form not accepted")),
    };
    if rest.len() < len {
        return Err(ContainerError::Malformed("value shorter than its length"));
    }
    Ok(rest.split_at(len))
}

/// The whole of `input` must be one value with the expected tag.
fn take_all<'a>(input: &'a [u8], tag: u8, what: &'static str) -> Result<&'a [u8], ContainerError> {
    let (content, rest) = take(input, tag, what)?;
    if !rest.is_empty() {
        return Err(ContainerError::Malformed("bytes after the end of the value"));
    }
    Ok(content)
}

/// Read an `AlgorithmIdentifier` on the given arc with absent parameters. Returns (last arc, rest).
fn read_algorithm(input: &[u8], arc: u8) -> Result<(u8, &[u8]), ContainerError> {
    let (alg, rest) = take(input, TAG_SEQUENCE, "algorithm identifier")?;
    let (oid, params) = take(alg, TAG_OID, "algorithm object identifier")?;
    if oid.len() != OID_STEM.len() + 2 || oid[..OID_STEM.len()] != OID_STEM || oid[OID_STEM.len()] != arc {
        return Err(ContainerError::OtherAlgorithm);
    }
    if !params.is_empty() {
        return Err(ContainerError::Malformed("algorithm parameters must be absent"));
    }
    Ok((oid[OID_STEM.len() + 1], rest))
}

/// Read a SubjectPublicKeyInfo on the given arc. Returns (last arc, key bytes).
fn read_spki(der: &[u8], arc: u8) -> Result<(u8, &[u8]), ContainerError> {
    let body = take_all(der, TAG_SEQUENCE, "SubjectPublicKeyInfo")?;
    let (last, rest) = read_algorithm(body, arc)?;
    let bits = take_all(rest, TAG_BIT_STRING, "subjectPublicKey")?;
    match bits.split_first() {
        Some((0, key)) => Ok((last, key)),
        _ => Err(ContainerError::Malformed("subjectPublicKey must have no unused bits")),
    }
}

/// The private key as its container gives it.
enum PrivateForm<'a> {
    Seed(&'a [u8]),
    /// `SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`. The two are not yet compared.
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

/// Read a OneAsymmetricKey on the given arc. Returns (last arc, the private key as given).
fn read_pkcs8(der: &[u8], arc: u8) -> Result<(u8, PrivateForm<'_>), ContainerError> {
    let body = take_all(der, TAG_SEQUENCE, "OneAsymmetricKey")?;
    let (version, rest) = take(body, TAG_INTEGER, "version")?;
    if version != [0] {
        return Err(ContainerError::Malformed("version must be 0"));
    }
    let (last, rest) = read_algorithm(rest, arc)?;
    // Nothing may follow the private key: no attributes, no embedded public key.
    let private_key = take_all(rest, TAG_OCTET_STRING, "privateKey")?;
    match private_key.first() {
        Some(&TAG_SEED) => Ok((last, PrivateForm::Seed(take_all(private_key, TAG_SEED, "seed")?))),
        Some(&TAG_OCTET_STRING) => Err(ContainerError::FormNotAccepted("expanded key without its seed")),
        Some(&TAG_SEQUENCE) => {
            let both = take_all(private_key, TAG_SEQUENCE, "seed and expanded key")?;
            let (seed, rest) = take(both, TAG_OCTET_STRING, "seed")?;
            let expanded = take_all(rest, TAG_OCTET_STRING, "expanded key")?;
            Ok((last, PrivateForm::Both { seed, expanded }))
        }
        _ => Err(ContainerError::Malformed("privateKey is none of the three forms")),
    }
}

/// The seed of a private key container, once the expanded key (if the container has one) has
/// been found to be the one that seed produces. `expand` rebuilds the expanded key of a seed.
fn agreed_seed<'a>(
    form: PrivateForm<'a>,
    seed_len: usize,
    expand: impl FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, ContainerError>,
) -> Result<&'a [u8], ContainerError> {
    match form {
        PrivateForm::Seed(seed) => {
            check_len(seed.len(), seed_len)?;
            Ok(seed)
        }
        PrivateForm::Both { seed, expanded } => {
            check_len(seed.len(), seed_len)?;
            let rebuilt = expand(seed)?;
            check_len(expanded.len(), rebuilt.len())?;
            // Every byte is compared, whatever the first difference.
            let differing = rebuilt.iter().zip(expanded).fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if differing != 0 {
                return Err(ContainerError::SeedAndExpandedDisagree);
            }
            Ok(seed)
        }
    }
}

/// The expanded ML-KEM decapsulation key (FIPS 203 encoding) of a 64-byte seed, built the way
/// [`crate::kem::decapsulate`] builds its key. Only used to check a container that carries both.
#[allow(deprecated)] // the expanded encoding is deprecated in ml-kem; it is what the container holds
fn kem_expanded_from_seed(algorithm: KemAlgorithm, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    use ml_kem::{ExpandedKeyEncoding, KeyInit, MlKem1024, MlKem512, MlKem768, Seed};

    let seed: &Seed = seed
        .try_into()
        .map_err(|_| ContainerError::InvalidKeySize { got: seed.len(), expected: KEM_SEED_LEN })?;
    macro_rules! expand {
        ($P:ty) => {{
            let dk = ml_kem::DecapsulationKey::<$P>::new(seed);
            let mut bytes = dk.to_expanded_bytes();
            let out = Zeroizing::new(bytes.to_vec());
            bytes.as_mut_slice().zeroize();
            out
        }};
    }
    Ok(match algorithm {
        KemAlgorithm::MlKem512 => expand!(MlKem512),
        KemAlgorithm::MlKem768 => expand!(MlKem768),
        KemAlgorithm::MlKem1024 => expand!(MlKem1024),
    })
}

/// The expanded ML-DSA signing key (FIPS 204 encoding) of a 32-byte seed, built the way
/// `sign::sign` builds its key. Only used to check a container that carries both.
#[cfg(feature = "sign")]
#[allow(deprecated)] // the expanded encoding is deprecated in ml-dsa; it is what the container holds
fn sig_expanded_from_seed(algorithm: SignAlgorithm, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    fn expand<P: ml_dsa::MlDsaParams>(seed: &[u8; SIG_SEED_LEN]) -> Zeroizing<Vec<u8>> {
        let b32 = Zeroizing::new(ml_dsa::B32::from(*seed));
        let sk = ml_dsa::SigningKey::<P>::from_seed(&b32);
        let mut bytes = sk.to_expanded();
        let out = Zeroizing::new(bytes.to_vec());
        bytes.as_mut_slice().zeroize();
        out
    }

    let seed: &[u8; SIG_SEED_LEN] = seed
        .try_into()
        .map_err(|_| ContainerError::InvalidKeySize { got: seed.len(), expected: SIG_SEED_LEN })?;
    match algorithm {
        SignAlgorithm::MlDsa44 => Ok(expand::<ml_dsa::MlDsa44>(seed)),
        SignAlgorithm::MlDsa65 => Ok(expand::<ml_dsa::MlDsa65>(seed)),
        SignAlgorithm::MlDsa87 => Ok(expand::<ml_dsa::MlDsa87>(seed)),
        _ => Err(ContainerError::AlgorithmNotHandled),
    }
}

fn check_len(got: usize, expected: usize) -> Result<(), ContainerError> {
    if got != expected {
        return Err(ContainerError::InvalidKeySize { got, expected });
    }
    Ok(())
}

// ---------------------------------------------------------------- ML-KEM

/// Write an ML-KEM encapsulation key as a SubjectPublicKeyInfo (RFC 9935).
pub fn encapsulation_key_to_spki(ek: &EncapsulationKey) -> Result<Vec<u8>, ContainerError> {
    let (last, len) = kem_arc(ek.algorithm);
    check_len(ek.bytes.len(), len)?;
    Ok(write_spki(ARC_KEM, last, &ek.bytes))
}

/// Read an ML-KEM encapsulation key from a SubjectPublicKeyInfo (RFC 9935).
///
/// The length is checked against the parameter set. The key's content is not: a key that is
/// not a valid ML-KEM encapsulation key is refused later, by [`crate::kem::encapsulate`].
pub fn encapsulation_key_from_spki(der: &[u8]) -> Result<EncapsulationKey, ContainerError> {
    let (last, key) = read_spki(der, ARC_KEM)?;
    let algorithm = kem_from_arc(last).ok_or(ContainerError::OtherAlgorithm)?;
    check_len(key.len(), kem_arc(algorithm).1)?;
    Ok(EncapsulationKey { algorithm, bytes: key.to_vec() })
}

/// Write an ML-KEM decapsulation key as a PKCS #8 OneAsymmetricKey in the seed form (RFC 9935).
pub fn decapsulation_key_to_pkcs8(dk: &DecapsulationKey) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    check_len(dk.bytes.len(), KEM_SEED_LEN)?;
    Ok(write_pkcs8_seed(ARC_KEM, kem_arc(dk.algorithm).0, &dk.bytes))
}

/// Read an ML-KEM decapsulation key from a PKCS #8 OneAsymmetricKey (RFC 9935).
///
/// The seed form is read as it is. The form with both a seed and an expanded key is read when
/// the expanded key is the one the seed produces, and refused with
/// [`ContainerError::SeedAndExpandedDisagree`] otherwise. The expanded form on its own is
/// refused. See the module documentation.
pub fn decapsulation_key_from_pkcs8(der: &[u8]) -> Result<DecapsulationKey, ContainerError> {
    let (last, form) = read_pkcs8(der, ARC_KEM)?;
    let algorithm = kem_from_arc(last).ok_or(ContainerError::OtherAlgorithm)?;
    let seed = agreed_seed(form, KEM_SEED_LEN, |seed| kem_expanded_from_seed(algorithm, seed))?;
    Ok(DecapsulationKey { algorithm, bytes: seed.to_vec() })
}

// ---------------------------------------------------------------- ML-DSA

/// Write an ML-DSA verification key as a SubjectPublicKeyInfo (RFC 9881).
#[cfg(feature = "sign")]
pub fn verification_key_to_spki(vk: &VerificationKey) -> Result<Vec<u8>, ContainerError> {
    let (last, len) = sig_arc(vk.algorithm)?;
    check_len(vk.bytes.len(), len)?;
    Ok(write_spki(ARC_SIG, last, &vk.bytes))
}

/// Read an ML-DSA verification key from a SubjectPublicKeyInfo (RFC 9881).
///
/// The length is checked against the parameter set; the key's content is checked when it is
/// used, by [`crate::sign::verify`].
#[cfg(feature = "sign")]
pub fn verification_key_from_spki(der: &[u8]) -> Result<VerificationKey, ContainerError> {
    let (last, key) = read_spki(der, ARC_SIG)?;
    let algorithm = sig_from_arc(last).ok_or(ContainerError::OtherAlgorithm)?;
    check_len(key.len(), sig_arc(algorithm)?.1)?;
    Ok(VerificationKey { algorithm, bytes: key.to_vec() })
}

/// Write an ML-DSA signing key as a PKCS #8 OneAsymmetricKey in the seed form (RFC 9881).
#[cfg(feature = "sign")]
pub fn signing_key_to_pkcs8(sk: &SigningKey) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    let (last, _) = sig_arc(sk.algorithm)?;
    check_len(sk.bytes.len(), SIG_SEED_LEN)?;
    Ok(write_pkcs8_seed(ARC_SIG, last, &sk.bytes))
}

/// Read an ML-DSA signing key from a PKCS #8 OneAsymmetricKey (RFC 9881).
///
/// The seed form is read as it is. The form with both a seed and an expanded key is read when
/// the expanded key is the one the seed produces, and refused with
/// [`ContainerError::SeedAndExpandedDisagree`] otherwise. The expanded form on its own is
/// refused. See the module documentation.
#[cfg(feature = "sign")]
pub fn signing_key_from_pkcs8(der: &[u8]) -> Result<SigningKey, ContainerError> {
    let (last, form) = read_pkcs8(der, ARC_SIG)?;
    let algorithm = sig_from_arc(last).ok_or(ContainerError::OtherAlgorithm)?;
    let seed = agreed_seed(form, SIG_SEED_LEN, |seed| sig_expanded_from_seed(algorithm, seed))?;
    Ok(SigningKey { algorithm, bytes: seed.to_vec() })
}
