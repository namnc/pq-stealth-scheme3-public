//! ML-KEM-1024 via RustCrypto `ml-kem`, and the [`Kem`] trait a hybrid suite plugs in.
//!
//! [`MlKem1024`] keeps its own methods and also implements [`Kem`]. [`Pair`] puts two KEMs
//! side by side, which is how a suite combines KEMs from different families: keys,
//! ciphertexts, seeds and shared secrets are each the first KEM's followed by the second's.

use ml_kem::{
    Decapsulate, DecapsulationKey1024, EncapsulationKey1024, Key, KeyExport, KeyInit, Seed,
    TryKeyInit,
};
use pqsa_core::{Bytes32, Error, bare_kem_id};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// KEM with seeded and random encapsulation, as a hybrid suite uses it.
pub trait Kem {
    /// Encapsulation-key length (1 568 for ML-KEM-1024).
    const EK_BYTES: usize;
    /// Ciphertext length (1 568 for ML-KEM-1024).
    const CT_BYTES: usize;
    /// Shared-secret length (32 for ML-KEM-1024).
    const SS_BYTES: usize;
    /// Keygen seed length: ML-KEM's 64-byte `(d, z)`. [`Self::keygen`] returns this seed as
    /// `dk_seed`, so it is also what a tracking key stores. §2.1.
    const KEYGEN_SEED_BYTES: usize;
    /// Encapsulation seed length: ML-KEM's 32-byte message `m`.
    const ENCAP_SEED_BYTES: usize;

    /// Decapsulation key expanded from `dk_seed`, for a scanner to hold rather than rebuild
    /// for every ciphertext.
    type DecapsulationKey: Clone;

    /// `u64be(|name|) || name` for a bare KEM, or the components' ids in order for a
    /// composite. Not from the ERC: it separates the seed streams of `pqsa_core::SenderState`.
    fn id() -> Vec<u8>;

    /// `(ek, dk_seed)` from a seed of length [`Self::KEYGEN_SEED_BYTES`]. `dk_seed` is the seed.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length.
    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error>;

    /// `(ct, ss)` from `ek` and an encapsulation seed. Deterministic.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `seed` has the wrong length; [`Error::Kem`] if `ek` fails the
    /// KEM's encapsulation-key checks.
    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error>;

    /// [`Self::encapsulate`] with the seed from the operating system's CSPRNG. §2.4.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's RNG fails; [`Error::Kem`] if `ek` fails the
    /// KEM's encapsulation-key checks.
    fn encapsulate_random(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let mut m = Zeroizing::new(vec![0u8; Self::ENCAP_SEED_BYTES]);
        pqsa_core::os_random(&mut m)?;
        Self::encapsulate(ek, &m)
    }

    /// Expand `dk_seed` into the decapsulation key.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `dk_seed` has the wrong length.
    fn decapsulation_key(dk_seed: &[u8]) -> Result<Self::DecapsulationKey, Error>;

    /// The encapsulation key that belongs to `dk`.
    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Vec<u8>;

    /// Decapsulate `ct` with an expanded key.
    ///
    /// Implicit rejection: a well-formed ciphertext for someone else returns a pseudorandom
    /// secret, not an error. §2.5.
    ///
    /// # Errors
    ///
    /// [`Error::Kem`] if `ct` has the wrong length.
    fn decapsulate_with(
        dk: &Self::DecapsulationKey,
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error>;

    /// Decapsulate `ct` under `dk_seed`: [`Self::decapsulation_key`], then
    /// [`Self::decapsulate_with`]. A scanner should expand once and keep the key instead.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `dk_seed` has the wrong length; [`Error::Kem`] if `ct` has the
    /// wrong length.
    fn decapsulate(dk_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Self::decapsulate_with(&Self::decapsulation_key(dk_seed)?, ct)
    }
}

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

/// ML-KEM-1024 through the [`Kem`] trait, by way of the methods above.
impl Kem for MlKem1024 {
    const EK_BYTES: usize = MlKem1024::EK_BYTES;
    const CT_BYTES: usize = MlKem1024::CT_BYTES;
    const SS_BYTES: usize = 32;
    const KEYGEN_SEED_BYTES: usize = MlKem1024::KEYGEN_SEED_BYTES;
    const ENCAP_SEED_BYTES: usize = MlKem1024::ENCAP_SEED_BYTES;

    type DecapsulationKey = MlKem1024DecapsulationKey;

    /// `u64be(11) || "ML-KEM-1024"`, 19 bytes.
    fn id() -> Vec<u8> {
        bare_kem_id(b"ML-KEM-1024")
    }

    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        MlKem1024::keygen(seed)
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let (ct, ss) = MlKem1024::encapsulate(ek, seed)?;
        Ok((ct, Zeroizing::new(ss.to_vec())))
    }

    fn decapsulation_key(dk_seed: &[u8]) -> Result<MlKem1024DecapsulationKey, Error> {
        MlKem1024DecapsulationKey::from_seed(dk_seed)
    }

    fn encapsulation_key(dk: &MlKem1024DecapsulationKey) -> Vec<u8> {
        dk.encapsulation_key().to_vec()
    }

    fn decapsulate_with(
        dk: &MlKem1024DecapsulationKey,
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(dk.decapsulate(ct)?.to_vec()))
    }
}

/// Two KEMs side by side: every key, ciphertext, seed and shared secret is `A`'s followed by
/// `B`'s. A suite that hedges across KEM families uses one, and the hybrid combiner binds both
/// ciphertexts and both keys, so the combined secret stays secret while either KEM holds.
pub struct Pair<A, B>(core::marker::PhantomData<(A, B)>);

/// Split `bytes` at `at`, or `error` if it is not `at + rest` bytes long.
fn split(bytes: &[u8], at: usize, rest: usize, error: Error) -> Result<(&[u8], &[u8]), Error> {
    if bytes.len() != at + rest {
        return Err(error);
    }
    Ok(bytes.split_at(at))
}

fn concat(a: &[u8], b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

impl<A: Kem, B: Kem> Kem for Pair<A, B> {
    const EK_BYTES: usize = A::EK_BYTES + B::EK_BYTES;
    const CT_BYTES: usize = A::CT_BYTES + B::CT_BYTES;
    const SS_BYTES: usize = A::SS_BYTES + B::SS_BYTES;
    const KEYGEN_SEED_BYTES: usize = A::KEYGEN_SEED_BYTES + B::KEYGEN_SEED_BYTES;
    const ENCAP_SEED_BYTES: usize = A::ENCAP_SEED_BYTES + B::ENCAP_SEED_BYTES;

    type DecapsulationKey = (A::DecapsulationKey, B::DecapsulationKey);

    fn id() -> Vec<u8> {
        [A::id(), B::id()].concat()
    }

    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let (a, b) = split(
            seed,
            A::KEYGEN_SEED_BYTES,
            B::KEYGEN_SEED_BYTES,
            Error::Malformed,
        )?;
        let (ek_a, dk_a) = A::keygen(a)?;
        let (ek_b, dk_b) = B::keygen(b)?;
        Ok(([ek_a, ek_b].concat(), concat(&dk_a, &dk_b)))
    }

    fn encapsulate(ek: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let (ek_a, ek_b) = split(ek, A::EK_BYTES, B::EK_BYTES, Error::Kem)?;
        let (m_a, m_b) = split(
            seed,
            A::ENCAP_SEED_BYTES,
            B::ENCAP_SEED_BYTES,
            Error::Malformed,
        )?;
        let (ct_a, ss_a) = A::encapsulate(ek_a, m_a)?;
        let (ct_b, ss_b) = B::encapsulate(ek_b, m_b)?;
        Ok(([ct_a, ct_b].concat(), concat(&ss_a, &ss_b)))
    }

    fn decapsulation_key(dk_seed: &[u8]) -> Result<Self::DecapsulationKey, Error> {
        let (a, b) = split(
            dk_seed,
            A::KEYGEN_SEED_BYTES,
            B::KEYGEN_SEED_BYTES,
            Error::Malformed,
        )?;
        Ok((A::decapsulation_key(a)?, B::decapsulation_key(b)?))
    }

    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Vec<u8> {
        [A::encapsulation_key(&dk.0), B::encapsulation_key(&dk.1)].concat()
    }

    fn decapsulate_with(
        dk: &Self::DecapsulationKey,
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (ct_a, ct_b) = split(ct, A::CT_BYTES, B::CT_BYTES, Error::Kem)?;
        let ss_a = A::decapsulate_with(&dk.0, ct_a)?;
        let ss_b = B::decapsulate_with(&dk.1, ct_b)?;
        Ok(concat(&ss_a, &ss_b))
    }
}

#[cfg(test)]
mod acvp;

#[cfg(test)]
mod pair {
    use super::*;

    type Two = Pair<MlKem1024, MlKem1024>;

    fn seed(len: usize, salt: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29) ^ salt)
            .collect()
    }

    /// Through the trait, ML-KEM-1024 gives what its own methods give.
    #[test]
    fn the_trait_is_ml_kem_1024s_own_methods() {
        let (k, m) = (seed(64, 1), seed(32, 2));
        let (ek, dk_seed) = <MlKem1024 as Kem>::keygen(&k).unwrap();
        assert_eq!(
            (ek.clone(), dk_seed.clone()),
            MlKem1024::keygen(&k).unwrap()
        );
        let (ct, ss) = <MlKem1024 as Kem>::encapsulate(&ek, &m).unwrap();
        let (ct_own, ss_own) = MlKem1024::encapsulate(&ek, &m).unwrap();
        assert_eq!(
            (ct.as_slice(), ss.as_slice()),
            (ct_own.as_slice(), ss_own.as_slice())
        );
        let dk = <MlKem1024 as Kem>::decapsulation_key(&dk_seed).unwrap();
        assert_eq!(<MlKem1024 as Kem>::encapsulation_key(&dk), ek);
        assert_eq!(<MlKem1024 as Kem>::decapsulate_with(&dk, &ct).unwrap(), ss);
        assert_eq!(<MlKem1024 as Kem>::decapsulate(&dk_seed, &ct).unwrap(), ss);
        assert_eq!(<MlKem1024 as Kem>::id().len(), 19);
    }

    /// Each half is exactly what the component KEM gives on its half of the input.
    #[test]
    fn a_pair_is_its_components_side_by_side() {
        let (k, m) = (
            seed(Two::KEYGEN_SEED_BYTES, 1),
            seed(Two::ENCAP_SEED_BYTES, 2),
        );
        let (ek, dk_seed) = Two::keygen(&k).unwrap();
        let (ek_a, _) = MlKem1024::keygen(&k[..64]).unwrap();
        let (ek_b, _) = MlKem1024::keygen(&k[64..]).unwrap();
        assert_eq!(ek, [ek_a.clone(), ek_b.clone()].concat());
        assert_eq!(
            dk_seed.as_slice(),
            k.as_slice(),
            "dk_seed is the keygen seed"
        );

        let (ct, ss) = Two::encapsulate(&ek, &m).unwrap();
        let (ct_a, ss_a) = MlKem1024::encapsulate(&ek_a, &m[..32]).unwrap();
        let (ct_b, ss_b) = MlKem1024::encapsulate(&ek_b, &m[32..]).unwrap();
        assert_eq!(ct, [ct_a, ct_b].concat());
        assert_eq!(ss.as_slice(), [ss_a.as_slice(), ss_b.as_slice()].concat());
        assert_eq!(ss.len(), Two::SS_BYTES);

        assert_eq!(Two::decapsulate(&dk_seed, &ct).unwrap(), ss);
        let dk = Two::decapsulation_key(&dk_seed).unwrap();
        assert_eq!(Two::decapsulate_with(&dk, &ct).unwrap(), ss);
        assert_eq!(Two::encapsulation_key(&dk), ek);
        assert_eq!(Two::id(), [MlKem1024::id(), MlKem1024::id()].concat());
    }

    /// A ciphertext for someone else is implicit rejection in both halves, not an error.
    #[test]
    fn a_foreign_ciphertext_is_rejected_implicitly_in_both_halves() {
        let (_, ours) = Two::keygen(&seed(128, 3)).unwrap();
        let (their_ek, their_dk) = Two::keygen(&seed(128, 4)).unwrap();
        let (ct, their_ss) = Two::encapsulate(&their_ek, &seed(64, 5)).unwrap();
        assert_eq!(Two::decapsulate(&their_dk, &ct).unwrap(), their_ss);
        let our_ss = Two::decapsulate(&ours, &ct).expect("implicit rejection");
        assert_ne!(our_ss[..32], their_ss[..32]);
        assert_ne!(our_ss[32..], their_ss[32..]);
    }

    /// Every length is checked against the sum, so a half-length input cannot be split wrong.
    #[test]
    fn a_pair_checks_every_length() {
        let (ek, dk_seed) = Two::keygen(&seed(128, 6)).unwrap();
        let (ct, _) = Two::encapsulate(&ek, &seed(64, 7)).unwrap();
        assert_eq!(Two::keygen(&seed(127, 6)).unwrap_err(), Error::Malformed);
        assert_eq!(
            Two::encapsulate(&ek[1..], &seed(64, 7)).unwrap_err(),
            Error::Kem
        );
        assert_eq!(
            Two::encapsulate(&ek, &seed(63, 7)).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Two::decapsulate(&dk_seed[1..], &ct).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Two::decapsulate(&dk_seed, &ct[1..]).unwrap_err(),
            Error::Kem
        );
    }
}
