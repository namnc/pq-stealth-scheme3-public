//! ML-KEM-1024 via RustCrypto `ml-kem`.

use ml_kem::{
    Decapsulate, DecapsulationKey1024, EncapsulationKey1024, Key, KeyExport, KeyInit, Seed,
    TryKeyInit,
};
use pqsa_core::{Bytes32, Error};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// ML-KEM-1024 as in FIPS 203.
pub struct MlKem1024;

impl MlKem1024 {
    /// Encapsulation key length in bytes.
    pub const EK_BYTES: usize = 1_568;
    /// Ciphertext length in bytes.
    pub const CT_BYTES: usize = 1_568;
    /// Length of the keygen seed `(d, z)` in bytes. §2.1.
    pub const KEYGEN_SEED_BYTES: usize = 64;
    /// Length of the encapsulation input `m` in bytes.
    pub const ENCAP_SEED_BYTES: usize = 32;

    /// Return `ek` and the original 64-byte seed `(d, z)` for decapsulation.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length.
    pub fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let key = MlKem1024DecapsulationKey::from_seed(seed)?;
        debug_assert_eq!(key.ek.len(), Self::EK_BYTES);
        Ok((key.ek.to_vec(), Zeroizing::new(seed.to_vec())))
    }

    /// Deterministic `Encaps_internal(ek, m)` with `seed` as the 32-byte message `m`.
    /// Senders should use [`Self::encapsulate_random`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length; [`Error::Kem`] if `ek` fails
    /// ML-KEM's encapsulation-key checks.
    pub fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let m = seed.try_into().map_err(|_| Error::Malformed)?;
        let ek = EncapsulationKey1024::new_from_slice(ek).map_err(|_| Error::Kem)?;
        let (ct, ss) = ek.encapsulate_deterministic(m);
        debug_assert_eq!(ct.len(), Self::CT_BYTES);
        Ok((ct.to_vec(), Zeroizing::new(ss.into())))
    }

    /// Encapsulate with fresh randomness from the operating system. §2.4.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's RNG fails; [`Error::Kem`] if `ek` fails
    /// ML-KEM's encapsulation-key checks.
    pub fn encapsulate_random(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let mut m = Zeroizing::new(vec![0u8; Self::ENCAP_SEED_BYTES]);
        pqsa_core::os_random(&mut m)?;
        Self::encapsulate(ek, &m)
    }

    /// Decapsulate `ct` under the 64-byte `(d, z)` seed.
    ///
    /// A well-formed ciphertext for someone else returns a pseudorandom secret. §2.5.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `dk_seed` has the wrong length, [`Error::Kem`] if `ct` has the
    /// wrong length.
    pub fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let seed: &Seed = dk_seed.try_into().map_err(|_| Error::Malformed)?;
        let ct = ct.try_into().map_err(|_| Error::Kem)?;
        let dk = DecapsulationKey1024::new(seed);
        Ok(Zeroizing::new(dk.decapsulate(ct).into()))
    }
}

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

    /// Decapsulate with the same implicit rejection as [`MlKem1024::decapsulate`].
    ///
    /// # Errors
    ///
    /// [`Error::Kem`] if `ct` has the wrong length.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let ct = ct.try_into().map_err(|_| Error::Kem)?;
        Ok(Zeroizing::new(self.dk.decapsulate(ct).into()))
    }
}

#[cfg(test)]
mod acvp;
