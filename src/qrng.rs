//! Optional quantum RNG entropy source (feature `qrng`, off by default).
//!
//! Seeds post-quantum key generation from a pluggable *quantum* entropy source.
//! The crate ships no source: callers implement [`QuantumSource`] over their QKD
//! or QRNG hardware. The test suite uses a deterministic, non-cryptographic
//! stand-in that lives in `tests/qrng_seeding.rs` and is not part of the library,
//! so it cannot be picked up by mistake:
//!
//! ```compile_fail
//! use paraxiom_pqc::qrng::TestQuantumSource; // removed from the library in 0.2.0
//! ```
//!
//! ## Honesty & scope (read before quoting this anywhere)
//! - This is **entropy-source assurance and defense-in-depth**, *not* a claim
//!   that quantum-random keys are cryptographically stronger. A well-seeded
//!   classical CSPRNG is already sufficient; NIST does **not** require quantum
//!   entropy, and ML-KEM/ML-DSA security does not improve because the seed came
//!   from a photon. The value is for buyers who will not trust the *OS* RNG
//!   (compromised host, thin-entropy VM, certification requirements).
//! - Raw quantum output is **never used directly**. It seeds a SHAKE256-
//!   conditioned CSPRNG ([`QrngRng`]). Production should validate the
//!   conditioner against NIST SP 800-90B and consider a certified SP 800-90A
//!   DRBG; the construction here is a vetted-XOF (SHAKE256) conditioner.
//! - [`QrngRng::new`] hashes bytes of the operating system together with the
//!   bytes of the source, so the generator is at least as good as the better
//!   of the two: a source that is stuck, wrongly wired or controlled by
//!   someone else no longer decides the keys alone. [`QrngRng::source_only`]
//!   keeps the generator a function of the source alone, for a system whose
//!   policy forbids the operating system's generator, and for tests; with it,
//!   a source that repeats itself gives the same keys again.
//! - Two checks are made on every block the source delivers: 64 identical
//!   bytes are refused, and so is the block that was delivered just before.
//!   They catch a dead device. They are not the health tests of SP 800-90B.

use crate::error::PqcError;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

const KEY_LEN: usize = 32;
const RAW_LEN: usize = 64; // bytes asked of the source, and of the operating system, at a time
const RESEED_INTERVAL: usize = 1 << 20; // reseed after ~1 MiB of output

/// A raw quantum entropy source, implemented by the caller over QKD/QRNG
/// hardware. Output is conditioned by [`QrngRng`] and never consumed raw.
pub trait QuantumSource {
    /// Fill `dest` with raw quantum entropy. May fail (hardware / link down).
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), PqcError>;
}

/// A CSPRNG seeded (and periodically reseeded) from a [`QuantumSource`] and,
/// unless made with [`QrngRng::source_only`], from the operating system too,
/// conditioned through SHAKE256. Infallible once constructed. Implements
/// rand_core's `Rng`/`CryptoRng` (via `TryRng<Error = Infallible>`), so it drops
/// straight into the `*_qrng` key-generation APIs and hedged signing.
pub struct QrngRng<S: QuantumSource> {
    source: S,
    key: [u8; KEY_LEN],
    counter: u64,
    bytes_since_reseed: usize,
    /// Whether bytes of the operating system are hashed in with the source's.
    with_os: bool,
    /// SHAKE256 of the last block the source delivered (not the block itself), to notice a
    /// block that comes twice in a row.
    last_block: [u8; KEY_LEN],
}

/// SHAKE256 of a block of the source under a label of its own: what is kept to compare the
/// next block with. The block itself is never kept.
fn fingerprint(raw: &[u8; RAW_LEN]) -> [u8; KEY_LEN] {
    let mut h = Shake256::default();
    h.update(b"paraxiom-pqc/qrng/v2/block");
    h.update(raw);
    let mut out = [0u8; KEY_LEN];
    h.finalize_xof().read(&mut out);
    out
}

fn os_bytes(dest: &mut [u8; RAW_LEN]) -> Result<(), PqcError> {
    getrandom::fill(dest).map_err(|e| PqcError::KeyGen(format!("the operating system gave no random bytes: {e}")))
}

impl<S: QuantumSource> QrngRng<S> {
    /// Seed a fresh DRBG from the quantum source and from the operating system, hashed
    /// together. Fails if the source fails, if it delivers 64 identical bytes, or if the
    /// operating system gives no random bytes.
    pub fn new(source: S) -> Result<Self, PqcError> {
        Self::seed(source, true)
    }

    /// Seed a fresh DRBG from the quantum source alone: the generator is then a function of
    /// what the source delivers, and a source that repeats itself gives the same keys again.
    /// For a system whose policy forbids the operating system's generator, and for tests.
    /// Fails if the source fails or delivers 64 identical bytes.
    pub fn source_only(source: S) -> Result<Self, PqcError> {
        Self::seed(source, false)
    }

    fn seed(mut source: S, with_os: bool) -> Result<Self, PqcError> {
        let mut raw = [0u8; RAW_LEN];
        if let Err(e) = source.fill_entropy(&mut raw) {
            raw.zeroize();
            return Err(e);
        }
        if raw.iter().all(|b| *b == raw[0]) {
            raw.zeroize();
            return Err(PqcError::KeyGen("the quantum source delivered 64 identical bytes".into()));
        }
        let mut os = [0u8; RAW_LEN];
        if with_os {
            if let Err(e) = os_bytes(&mut os) {
                raw.zeroize();
                return Err(e);
            }
        }
        let mut key = [0u8; KEY_LEN];
        let mut h = Shake256::default();
        if with_os {
            h.update(b"paraxiom-pqc/qrng/v2/seed");
            h.update(&raw);
            h.update(&os);
        } else {
            h.update(b"paraxiom-pqc/qrng/v1/seed");
            h.update(&raw);
        }
        h.finalize_xof().read(&mut key);
        let last_block = fingerprint(&raw);
        raw.zeroize();
        os.zeroize();
        Ok(Self {
            source,
            key,
            counter: 0,
            bytes_since_reseed: 0,
            with_os,
            last_block,
        })
    }

    /// Fill `dest` with conditioned quantum-seeded pseudorandom bytes.
    pub fn fill(&mut self, dest: &mut [u8]) {
        let mut h = Shake256::default();
        h.update(b"paraxiom-pqc/qrng/v1/gen");
        h.update(&self.key);
        h.update(&self.counter.to_le_bytes());
        h.finalize_xof().read(dest);
        self.counter = self.counter.wrapping_add(1);
        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(dest.len());
        if self.bytes_since_reseed >= RESEED_INTERVAL {
            self.reseed();
        }
    }

    fn reseed(&mut self) {
        // Best-effort: mix fresh entropy into the key. A CSPRNG stays secure without
        // reseeding, so a failure here is non-fatal.
        let _ = self.mix_fresh();
        self.bytes_since_reseed = 0;
    }

    /// Hashes the key with a fresh block of the source and, unless the generator is
    /// source-only, fresh bytes of the operating system. What arrived is mixed in even when
    /// the other did not. The answer says whether the SOURCE delivered a usable block: one it
    /// reported as delivered, that is not 64 identical bytes, and not the block before.
    fn mix_fresh(&mut self) -> Result<(), PqcError> {
        let mut raw = [0u8; RAW_LEN];
        let from_source = match self.source.fill_entropy(&mut raw) {
            Err(e) => Err(e),
            Ok(()) if raw.iter().all(|b| *b == raw[0]) => {
                Err(PqcError::KeyGen("the quantum source delivered 64 identical bytes".into()))
            }
            Ok(()) => {
                let print = fingerprint(&raw);
                if print == self.last_block {
                    Err(PqcError::KeyGen("the quantum source delivered the same block twice".into()))
                } else {
                    self.last_block = print;
                    Ok(())
                }
            }
        };
        let mut os = [0u8; RAW_LEN];
        let from_os = self.with_os && os_bytes(&mut os).is_ok();
        if from_source.is_ok() || from_os {
            let mut h = Shake256::default();
            if self.with_os {
                h.update(b"paraxiom-pqc/qrng/v2/reseed");
                h.update(&self.key);
                h.update(&[from_source.is_ok() as u8, from_os as u8]);
                if from_source.is_ok() {
                    h.update(&raw);
                }
                if from_os {
                    h.update(&os);
                }
            } else {
                h.update(b"paraxiom-pqc/qrng/v1/reseed");
                h.update(&self.key);
                h.update(&raw);
            }
            let mut nk = [0u8; KEY_LEN];
            h.finalize_xof().read(&mut nk);
            self.key.zeroize();
            self.key = nk;
            nk.zeroize();
        }
        raw.zeroize();
        os.zeroize();
        from_source
    }
}

impl<S: QuantumSource> Drop for QrngRng<S> {
    fn drop(&mut self) {
        self.key.zeroize();
        self.last_block.zeroize();
    }
}

// rand_core 0.10: implementing `TryRng` with `Error = Infallible` yields
// `Rng`/`CryptoRng`/`TryCryptoRng` via the blanket impls (same pattern as the
// getrandom-backed `OsGetRandom` in `sign.rs`).
impl<S: QuantumSource> rand_core::TryRng for QrngRng<S> {
    type Error = rand_core::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}
impl<S: QuantumSource> rand_core::TryCryptoRng for QrngRng<S> {}
