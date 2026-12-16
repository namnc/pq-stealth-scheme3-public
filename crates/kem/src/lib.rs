//! ML-KEM-768 and ML-KEM-1024 via RustCrypto `ml-kem`, derandomised.
//!
//! Keygen is FIPS 203 `KeyGen_internal(d, z)`. [`Kem::encapsulate`] is `Encaps_internal(ek, m)`:
//! the 32-byte seed is the message `m`, so a fixture that pins `(ek, m)` pins `(ct, ss)`.
//! [`Kem::encapsulate_random`] is the public `ML-KEM.Encaps(ek)` (FIPS 203 Algorithm 20): `m`
//! from the operating system's CSPRNG, then `Encaps_internal`. Decapsulation is ordinary
//! `Decapsulate`.

use ml_kem::kem::Kem as MlKemTrait;
use ml_kem::{
    Decapsulate, KeyExport, MlKem768 as MlKem768Params, MlKem1024 as MlKem1024Params, Seed,
};
use pqsa_core::{Bytes32, Error};
use zeroize::Zeroizing;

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
    /// [`Error::Malformed`] if `dk_seed` has the wrong length; [`Error::Kem`] if `ct` has the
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

    /// Returns `(ek, dk_seed)` with `dk_seed` the 64-byte input, not the expanded key.
    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let dz = Zeroizing::new(Seed::try_from(seed).map_err(|_| Error::Malformed)?);
        let dk = <MlKem768Params as MlKemTrait>::DecapsulationKey::from_seed(*dz);
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(ek.len(), Self::EK_BYTES);
        Ok((ek, Zeroizing::new(dz.to_vec())))
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let m = Zeroizing::new(ml_kem::B32::try_from(seed).map_err(|_| Error::Malformed)?);
        let key = ml_kem::Key::<<MlKem768Params as MlKemTrait>::EncapsulationKey>::try_from(ek)
            .map_err(|_| Error::Kem)?;
        let ek =
            <MlKem768Params as MlKemTrait>::EncapsulationKey::new(&key).map_err(|_| Error::Kem)?;
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let ss = Zeroizing::new(ss);
        debug_assert_eq!(ct.len(), Self::CT_BYTES);
        Ok((
            ct.to_vec(),
            Zeroizing::new(ss.as_slice().try_into().map_err(|_| Error::Kem)?),
        ))
    }

    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let dz = Zeroizing::new(Seed::try_from(dk_seed).map_err(|_| Error::Malformed)?);
        let ct = ml_kem::Ciphertext::<MlKem768Params>::try_from(ct).map_err(|_| Error::Kem)?;
        let dk = <MlKem768Params as MlKemTrait>::DecapsulationKey::from_seed(*dz);
        // Implicit rejection: a foreign well-formed ciphertext returns a pseudorandom secret.
        let ss = Zeroizing::new(dk.decapsulate(&ct));
        Ok(Zeroizing::new(
            ss.as_slice().try_into().map_err(|_| Error::Kem)?,
        ))
    }
}

/// ML-KEM-1024 as in FIPS 203.
pub struct MlKem1024;

impl Kem for MlKem1024 {
    const EK_BYTES: usize = 1_568;
    const CT_BYTES: usize = 1_568;
    const KEYGEN_SEED_BYTES: usize = 64;
    const ENCAP_SEED_BYTES: usize = 32;

    /// Returns `(ek, dk_seed)` with `dk_seed` the 64-byte input, not the expanded key.
    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let dz = Zeroizing::new(Seed::try_from(seed).map_err(|_| Error::Malformed)?);
        let dk = <MlKem1024Params as MlKemTrait>::DecapsulationKey::from_seed(*dz);
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(ek.len(), Self::EK_BYTES);
        Ok((ek, Zeroizing::new(dz.to_vec())))
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error> {
        let m = Zeroizing::new(ml_kem::B32::try_from(seed).map_err(|_| Error::Malformed)?);
        let key = ml_kem::Key::<<MlKem1024Params as MlKemTrait>::EncapsulationKey>::try_from(ek)
            .map_err(|_| Error::Kem)?;
        let ek =
            <MlKem1024Params as MlKemTrait>::EncapsulationKey::new(&key).map_err(|_| Error::Kem)?;
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let ss = Zeroizing::new(ss);
        debug_assert_eq!(ct.len(), Self::CT_BYTES);
        Ok((
            ct.to_vec(),
            Zeroizing::new(ss.as_slice().try_into().map_err(|_| Error::Kem)?),
        ))
    }

    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Bytes32>, Error> {
        let dz = Zeroizing::new(Seed::try_from(dk_seed).map_err(|_| Error::Malformed)?);
        let ct = ml_kem::Ciphertext::<MlKem1024Params>::try_from(ct).map_err(|_| Error::Kem)?;
        let dk = <MlKem1024Params as MlKemTrait>::DecapsulationKey::from_seed(*dz);
        // Implicit rejection: a foreign well-formed ciphertext returns a pseudorandom secret.
        let ss = Zeroizing::new(dk.decapsulate(&ct));
        Ok(Zeroizing::new(
            ss.as_slice().try_into().map_err(|_| Error::Kem)?,
        ))
    }
}

#[cfg(test)]
mod acvp;
