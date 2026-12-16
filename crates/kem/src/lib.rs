//! ML-KEM-768 and ML-KEM-1024 via RustCrypto `ml-kem`.
//!
//! Keygen is FIPS 203 `KeyGen_internal(d, z)`. [`Kem::encapsulate`] is `Encaps_internal(ek, m)`:
//! the 32-byte seed is the message `m`, so a fixture that pins `(ek, m)` pins `(ct, ss)`.
//! [`Kem::encapsulate_random`] is the public `ML-KEM.Encaps(ek)` (FIPS 203 Algorithm 20): `m`
//! from the operating system's CSPRNG, then `Encaps_internal`. Decapsulation is ordinary
//! `Decapsulate`.

use ml_kem::{
    Decapsulate, DecapsulationKey768, DecapsulationKey1024, EncapsulationKey768,
    EncapsulationKey1024, Key, KeyExport, KeyInit, Seed, TryKeyInit,
};
use pqsa_core::{Bytes32, Error};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// KEM with seeded and random encapsulation. Sizes from FIPS 203 (`tools/derive_sizes.py`).
pub trait Kem {
    /// Encapsulation-key length (1 184 for ML-KEM-768; 1 568 for ML-KEM-1024).
    const EK_BYTES: usize;
    /// Ciphertext length (1 088 for ML-KEM-768; 1 568 for ML-KEM-1024).
    const CT_BYTES: usize;
    /// Keygen seed length: 64-byte `(d, z)`, not an expanded `dk`. §2.1.
    const KEYGEN_SEED_BYTES: usize;
    /// Encapsulation seed length: 32-byte message `m`.
    const ENCAP_SEED_BYTES: usize;

    /// `(ek, dk_seed)` from a seed of length [`Self::KEYGEN_SEED_BYTES`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length.
    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error>;

    /// `(ct, ss)` from `ek` and message `m` = `seed`. Deterministic.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length; [`Error::Kem`] if `ek` fails
    /// ML-KEM's encapsulation-key checks.
    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error>;

    /// `ML-KEM.Encaps(ek)`: [`Self::encapsulate`] with `m` from the operating system's CSPRNG.
    /// The sender's encapsulation. §2.4.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's RNG fails; [`Error::Kem`] if `ek` fails
    /// ML-KEM's encapsulation-key checks.
    fn encapsulate_random(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let mut m = Zeroizing::new(vec![0u8; Self::ENCAP_SEED_BYTES]);
        pqsa_core::os_random(&mut m)?;
        Self::encapsulate(ek, &m)
    }

    /// Decapsulate `ct` under the 64-byte `(d, z)` seed.
    ///
    /// Implicit rejection: a well-formed ciphertext for someone else returns a pseudorandom
    /// secret, not an error. §2.5.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `dk_seed` has the wrong length, [`Error::Kem`] if `ct` has the
    /// wrong length.
    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error>;
}

/// ML-KEM-768 as in FIPS 203.
pub struct MlKem768;

impl Kem for MlKem768 {
    const EK_BYTES: usize = 1_184;
    const CT_BYTES: usize = 1_088;
    const KEYGEN_SEED_BYTES: usize = 64;
    const ENCAP_SEED_BYTES: usize = 32;

    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let dk = DecapsulationKey768::new_from_slice(seed).map_err(|_| Error::Malformed)?;
        let ek = dk.encapsulation_key().to_bytes();
        debug_assert_eq!(ek.len(), Self::EK_BYTES);
        Ok((ek.to_vec(), Zeroizing::new(seed.to_vec())))
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let m = seed.try_into().map_err(|_| Error::Malformed)?;
        let ek = EncapsulationKey768::new_from_slice(ek).map_err(|_| Error::Kem)?;
        let (ct, ss) = ek.encapsulate_deterministic(m);
        debug_assert_eq!(ct.len(), Self::CT_BYTES);
        Ok((ct.to_vec(), Zeroizing::new(ss.into())))
    }

    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let seed: &Seed = dk_seed.try_into().map_err(|_| Error::Malformed)?;
        let ct = ct.try_into().map_err(|_| Error::Kem)?;
        let dk = DecapsulationKey768::new(seed);
        Ok(Zeroizing::new(dk.decapsulate(ct).into()))
    }
}

/// ML-KEM-1024 as in FIPS 203.
pub struct MlKem1024;

/// Expanded ML-KEM-1024 key for scanning multiple announcements.
/// The combiner needs the serialized public key on every scan.
#[derive(Clone)]
pub struct MlKem1024DecapsulationKey {
    dk: DecapsulationKey1024,
    ek: Key<EncapsulationKey1024>,
}

impl ZeroizeOnDrop for MlKem1024DecapsulationKey where DecapsulationKey1024: ZeroizeOnDrop {}

impl MlKem1024DecapsulationKey {
    /// Expand a 64-byte `(d, z)` seed.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the seed has the wrong length.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let dk = DecapsulationKey1024::new_from_slice(seed).map_err(|_| Error::Malformed)?;
        let ek = dk.encapsulation_key().to_bytes();
        Ok(Self { dk, ek })
    }

    /// Public `ek` for the registry comparison and the payment combiner.
    #[must_use]
    pub fn encapsulation_key(&self) -> &[u8] {
        self.ek.as_slice()
    }

    /// Decapsulate with the same implicit rejection as [`Kem::decapsulate`].
    ///
    /// # Errors
    ///
    /// [`Error::Kem`] if `ct` has the wrong length.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let ct = ct.try_into().map_err(|_| Error::Kem)?;
        Ok(Zeroizing::new(self.dk.decapsulate(ct).into()))
    }
}

impl Kem for MlKem1024 {
    const EK_BYTES: usize = 1_568;
    const CT_BYTES: usize = 1_568;
    const KEYGEN_SEED_BYTES: usize = 64;
    const ENCAP_SEED_BYTES: usize = 32;

    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let key = MlKem1024DecapsulationKey::from_seed(seed)?;
        debug_assert_eq!(key.ek.len(), Self::EK_BYTES);
        Ok((key.ek.to_vec(), Zeroizing::new(seed.to_vec())))
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let m = seed.try_into().map_err(|_| Error::Malformed)?;
        let ek = EncapsulationKey1024::new_from_slice(ek).map_err(|_| Error::Kem)?;
        let (ct, ss) = ek.encapsulate_deterministic(m);
        debug_assert_eq!(ct.len(), Self::CT_BYTES);
        Ok((ct.to_vec(), Zeroizing::new(ss.into())))
    }

    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let seed: &Seed = dk_seed.try_into().map_err(|_| Error::Malformed)?;
        let ct = ct.try_into().map_err(|_| Error::Kem)?;
        let dk = DecapsulationKey1024::new(seed);
        Ok(Zeroizing::new(dk.decapsulate(ct).into()))
    }
}

#[cfg(test)]
mod acvp;
