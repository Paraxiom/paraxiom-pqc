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
//!   bytes of the source, so its output is unpredictable as long as one of
//!   the two is (SHAKE256 modelled as a random oracle): a source that is
//!   stuck, wrongly wired or controlled by someone else no longer decides
//!   the keys alone. [`QrngRng::source_only`]
//!   keeps the generator a function of the source alone, for a system whose
//!   policy forbids the operating system's generator, and for tests; with it,
//!   a source that repeats itself gives the same keys again.
//! - Two checks are made on every block the source delivers: 64 identical
//!   bytes are refused, and so is the block that was delivered just before.
//!   They catch a dead device. They are not the health tests of SP 800-90B.
//! - The generator's key is replaced after every call, from the same SHAKE256
//!   output and after the bytes that were given out: the key that is in
//!   memory now does not give what was produced before. The hash state of a
//!   call lives on the stack for the time of the call and is not cleared,
//!   like the other stack copies this crate does not cover (`SECURITY.md`).
//! - A source that fails after the start does not stop the generator, which
//!   stays sound on what it has. It is counted:
//!   [`QrngRng::failed_reseeds`] says how many reseeds got nothing usable
//!   from the source, and [`QrngRng::reseed_now`] asks the source at once and
//!   answers with its error.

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
    /// Reseeds at which the source delivered nothing usable.
    failed_reseeds: u64,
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
            failed_reseeds: 0,
        })
    }

    /// Fill `dest` with conditioned quantum-seeded pseudorandom bytes.
    pub fn fill(&mut self, dest: &mut [u8]) {
        let mut h = Shake256::default();
        h.update(b"paraxiom-pqc/qrng/v1/gen");
        h.update(&self.key);
        h.update(&self.counter.to_le_bytes());
        let mut output = h.finalize_xof();
        output.read(dest);
        // The next key is the 32 bytes that follow what was given out. Whoever reads the key
        // afterwards cannot compute `dest` from it: that would mean running SHAKE256 backwards.
        let mut next = [0u8; KEY_LEN];
        output.read(&mut next);
        self.key.zeroize();
        self.key = next;
        next.zeroize();
        self.counter = self.counter.wrapping_add(1);
        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(dest.len());
        if self.bytes_since_reseed >= RESEED_INTERVAL {
            self.reseed();
        }
    }

    fn reseed(&mut self) {
        // Best-effort: mix fresh entropy into the key. A CSPRNG stays secure without
        // reseeding, so a failure here is non-fatal. It is counted, since `fill` cannot say it.
        if self.mix_fresh().is_err() {
            self.failed_reseeds = self.failed_reseeds.saturating_add(1);
        }
        self.bytes_since_reseed = 0;
    }

    /// How many reseeds got nothing usable from the source since this generator was made:
    /// the source reported a failure, delivered 64 identical bytes, or delivered the block it
    /// had delivered just before. The generator reseeds by itself after about 1 MiB of
    /// output; a caller that must know whether its device still answers reads this, or calls
    /// [`QrngRng::reseed_now`].
    pub fn failed_reseeds(&self) -> u64 {
        self.failed_reseeds
    }

    /// Asks the source for a fresh block now and hashes it into the key (with fresh bytes of
    /// the operating system, unless the generator is source-only). The error is the source's,
    /// or says that the block was not usable; the generator goes on working either way, and
    /// the failure is counted in [`QrngRng::failed_reseeds`].
    pub fn reseed_now(&mut self) -> Result<(), PqcError> {
        let answer = self.mix_fresh();
        if answer.is_err() {
            self.failed_reseeds = self.failed_reseeds.saturating_add(1);
        } else {
            self.bytes_since_reseed = 0;
        }
        answer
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Counting(u8);
    impl QuantumSource for Counting {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), PqcError> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn output_of(key: &[u8; KEY_LEN], counter: u64, len: usize) -> Vec<u8> {
        let mut h = Shake256::default();
        h.update(b"paraxiom-pqc/qrng/v1/gen");
        h.update(key);
        h.update(&counter.to_le_bytes());
        let mut out = vec![0u8; len];
        h.finalize_xof().read(&mut out);
        out
    }

    /// Until 0.3.2 the key stayed the same between two reseeds, so the key read from memory
    /// gave back everything produced since the last reseed.
    #[test]
    fn the_key_in_memory_does_not_give_what_was_produced_before() {
        for with_os in [false, true] {
            let mut rng = QrngRng::seed(Counting(1), with_os).unwrap();
            let key_at_start = rng.key;
            let (mut first, mut second) = ([0u8; 48], [0u8; 48]);
            rng.fill(&mut first);
            let key_after_one = rng.key;
            rng.fill(&mut second);

            // The construction, said once: a call gives the first bytes of SHAKE256(key, counter).
            assert_eq!(first.to_vec(), output_of(&key_at_start, 0, 48));
            // The key was replaced, twice.
            assert_ne!(key_at_start, key_after_one);
            assert_ne!(key_after_one, rng.key);
            // With the key that is in memory now, no counter gives back what was produced.
            for counter in 0..4 {
                let again = output_of(&rng.key, counter, 48);
                assert_ne!(again, first.to_vec());
                assert_ne!(again, second.to_vec());
            }
            assert_ne!(output_of(&key_after_one, 0, 48), first.to_vec());
        }
    }

    #[test]
    fn two_calls_do_not_give_the_same_bytes() {
        let mut rng = QrngRng::source_only(Counting(9)).unwrap();
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        rng.fill(&mut a);
        rng.fill(&mut b);
        assert_ne!(a, b);
    }
}
