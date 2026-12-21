//! Shared scheme interface: [`StealthScheme`], errors, seed derivation, the delegation guard.
//!
//! Protocol: `spec/ERC-8441-schemeid3.md` (§1 vocabulary). This crate does not implement a
//! scheme.
//!
//! **THE SEED DERIVATION IN THIS MODULE IS NOT SPECIFIED BY THE ERC**, and every item below
//! that derives a seed from a master key -- [`keygen_seed`], [`SenderState`], `announce_seed`,
//! [`bare_kem_id`], and their three domain separators -- is this implementation's choice rather than
//! a normative requirement. What the ERC states is the keygen seed's SHAPE and the
//! REQUIREMENTS its derivation must meet (§2.1), and that each announcement's randomness is
//! drawn from a CSPRNG (§2.4).
//!
//! The sender §2.4 describes is [`StealthScheme::announce_random`], which draws from the
//! operating system through [`os_random`]. [`SenderState`] is NOT that sender: it is a
//! deterministic generator, here because the vectors, the demonstration and the payment
//! harness need a reproducible source of announce seeds -- a receipt is only falsifiable if a
//! reader can reproduce its input. Reusing one of its seeds repeats the KEM ciphertext and the
//! stealth address.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

/// 32-byte array (seed, scalar, shared secret, or hash).
pub type Bytes32 = [u8; 32];

/// Domain separator for the sender-entropy derivation. Not from the ERC -- see the module note.
const DS_SENDER: &[u8] = b"pq-stealth/sender-seed/v1";

/// View-tag width in bytes. §1.
pub const VIEW_TAG_BYTES: usize = 1;

/// Recoverable failure. A scan miss is [`Option::None`], because `announce()` is
/// permissionless and an error path would be a DoS (§2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Wrong length, tag, or field layout. §1.
    Malformed,
    /// A value that must be a valid secp256k1 scalar is 0 or at least `n`: a keygen seed half
    /// (§2.1) or §1's offset. Nothing reduces it mod `n`.
    NoValidScalar,
    /// A 32-byte component of the tracking key equals the spending seed. §2.1.
    SpendingKeyDelegated,
    /// Sender counter would wrap. Wrapping reuses a seed, which §2.4 forbids.
    CounterExhausted,
    /// The operating system's random number generator failed, or gave 64 unusable draws in a
    /// row, which a working one does with probability below 2⁻⁸⁰⁰⁰. §2.4.
    Rng,
    /// KEM rejected a malformed key or ciphertext. [`StealthScheme::scan`] maps this to [`None`].
    Kem,
    /// This announce seed is unusable; draw the next index. The only error a sender should retry.
    ///
    /// [`Self::NoValidScalar`] also comes from keygen. Looping on that would retry a
    /// permanently broken key. schemeId 3 returns this when the first 32 bytes of the announce
    /// seed are not a valid secp256k1 scalar, or when the offset they lead to is out of range
    /// (§1), each with probability about 2⁻¹²⁸ per draw.
    SeedRejected,
    /// Tracking key does not match the meta-address: recomputed `ek` (and on schemeId 3 the
    /// viewing point) differs from the registry. §1. A bit-flipped `(d, z)` expands to a
    /// consistent keypair for a different key, so FIPS 203's own checks pass and only this
    /// comparison notices. A stranger cannot trigger it.
    TrackingKeyMismatch,
    /// `master` and `Match` are well-formed but the spending scalar does not control
    /// the match's stealth address. §2.6.
    MasterKeyMismatch,
    /// Unused in this tree.
    AddressMappingOpen,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed input",
            Self::NoValidScalar => "invalid secp256k1 scalar",
            Self::SpendingKeyDelegated => "spending key is present in the tracking key",
            Self::CounterExhausted => "sender counter exhausted",
            Self::Rng => "random number generation failed",
            Self::Kem => "KEM operation failed",
            Self::SeedRejected => "announce seed rejected",
            Self::TrackingKeyMismatch => "tracking key does not match the meta-address",
            Self::MasterKeyMismatch => "master key does not control the stealth address",
            Self::AddressMappingOpen => "address mapping is unresolved",
        })
    }
}

impl core::error::Error for Error {}

/// [`StealthScheme::keygen`] output: `(Meta, Master, Tracking)` in that order.
pub type Keys<S> = (
    <S as StealthScheme>::Meta,
    <S as StealthScheme>::Master,
    <S as StealthScheme>::Tracking,
);

/// One stealth-address scheme. Vocabulary §1; wire §3, registry §2.2.
///
/// Associated types vary by scheme. Keygen is deterministic in its seed. Only
/// [`Self::announce_random`] draws randomness. The `SCHEME_ID` values in this tree are proposals, not reserved with ERC-5564.
pub trait StealthScheme {
    /// ERC-5564 `schemeId` this scheme claims. Not reserved.
    const SCHEME_ID: u64;

    /// Stable protocol/domain-separation name, also used in vectors and logs. Never parsed,
    /// but changing it changes the announce-seed stream.
    const NAME: &'static str;

    /// Keygen seed length. Other lengths are [`Error::Malformed`].
    const KEYGEN_SEED_BYTES: usize;

    /// Announce seed length for [`Self::announce`]. Not from the ERC; schemeId 3 uses 64
    /// bytes, `esk ‖ m`.
    const ANNOUNCE_SEED_BYTES: usize;

    /// The scheme's KEM, as [`SenderState`] binds it into announce seeds: [`bare_kem_id`] of
    /// its name, or the components' in order for a composite. Not from the ERC.
    fn kem_id() -> Vec<u8>;

    /// Published via ERC-6538.
    type Meta;
    /// Recipient spending secret. Never delegated.
    type Master;
    /// May be handed to a scanning service. §2.1. A delegated scanner sees the whole payment
    /// graph (Security Considerations).
    type Tracking;
    /// Published via ERC-5564 `announce()`.
    type Announcement;
    /// Successful scan; input to [`Self::spend_key`].
    type Match;
    /// Output of [`Self::bind`]: tracking checked against a meta-address, plus values
    /// [`Self::scan`] reuses.
    type Scanner;
    /// One-time spending key. A secp256k1 scalar for schemeId 3.
    type SpendKey;

    /// Derive `(meta, master, tracking)` from `seed` of length [`Self::KEYGEN_SEED_BYTES`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong length, [`Error::NoValidScalar`] if a seed half is not a
    /// valid scalar (§2.1), [`Error::SpendingKeyDelegated`] if §2.1's guard fires.
    fn keygen(seed: &[u8]) -> Result<Keys<Self>, Error>
    where
        Self: Sized;

    /// Announce a payment to `meta` with randomness from the operating system's CSPRNG. §2.4.
    ///
    /// This is the sender for real payments. An ephemeral scalar that is not valid is
    /// discarded and drawn again.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a meta-address this scheme does not accept, [`Error::Kem`] on
    /// encapsulation failure, [`Error::Rng`] if the operating system's RNG fails.
    fn announce_random(meta: &Self::Meta) -> Result<Self::Announcement, Error>;

    /// Announce a payment to `meta` with the randomness fixed by `seed`. Deterministic.
    ///
    /// For test vectors and reproducible fixtures, with `seed` from [`SenderState::draw_seed`].
    /// Real payments use [`Self::announce_random`]: §2.4 requires CSPRNG randomness, and the
    /// same seed twice yields the same announcement and stealth address.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a meta-address this scheme does not accept, [`Error::Kem`] on
    /// encapsulation failure, [`Error::SeedRejected`] if this seed's derived material is
    /// unusable (retry with the next index).
    fn announce(meta: &Self::Meta, seed: &[u8]) -> Result<Self::Announcement, Error>;

    /// Check `tracking` against `meta` and cache what [`Self::scan`] reuses.
    ///
    /// Recomputes `ek` from `(d, z)` and compares it to the registered key; schemeId 3 also
    /// compares the viewing point. A bit-flipped tracking seed is otherwise silent.
    ///
    /// # Errors
    ///
    /// [`Error::TrackingKeyMismatch`] if a delegated component does not match the registry.
    /// [`Error::Malformed`] if the shapes are not this scheme's.
    fn bind(tracking: &Self::Tracking, meta: &Self::Meta) -> Result<Self::Scanner, Error>;

    /// Whether this announcement is ours.
    ///
    /// Returns [`Option`], never [`Result`]. Malformed, foreign, and KEM-failure cases are
    /// all [`None`] (`announce()` is permissionless, §2.5).
    ///
    /// `scanner` comes from [`Self::bind`]. Stateless: the same input always yields the same
    /// match. Deduplicating replays (same stealth address twice) is the caller's job and
    /// must persist across batches (§2.5).
    fn scan(scanner: &Self::Scanner, ann: &Self::Announcement) -> Option<Self::Match>;

    /// One-time spending key for a match.
    ///
    /// Call only after [`Self::scan`] returned [`Some`] for this announcement. SchemeId 3
    /// returns [`Error::MasterKeyMismatch`] if `master`'s spending scalar does not
    /// control the match's stealth address (§2.6).
    ///
    /// # Errors
    ///
    /// [`Error::NoValidScalar`] if the derived scalar is invalid;
    /// [`Error::MasterKeyMismatch`] if the key would not spend at the match address.
    fn spend_key(master: &Self::Master, m: &Self::Match) -> Result<Self::SpendKey, Error>;

    /// Stealth address of this match. For generic code that cannot read [`Self::Match`]
    /// fields; §2.5 compares it to the announced address.
    fn match_address(m: &Self::Match) -> [u8; 20];

    /// Serialise a meta-address for ERC-6538 `registerKeys`. §2.2.
    fn meta_to_bytes(meta: &Self::Meta) -> Vec<u8>;

    /// Parse a registry blob. [`None`] if it is not this scheme's.
    fn meta_from_bytes(bytes: &[u8]) -> Option<Self::Meta>;

    /// ERC-5564 payload: `(stealthAddress, ephemeralPubKey, metadata)`.
    ///
    /// The address is the one this announcement's payment derives (§2.4). `schemeId` is a
    /// separate argument of `announce()` and is not part of this triple.
    fn announcement_to_bytes(ann: &Self::Announcement) -> ([u8; 20], Vec<u8>, Vec<u8>);

    /// Parse an ERC-5564 event. [`None`] if it is not this scheme's.
    ///
    /// `stealth_address` is required. `[0u8; 20]` is a valid Ethereum address, so it cannot
    /// stand in for "missing"; a parser that filled zeros would make §2.5 reject every payment.
    fn announcement_from_bytes(
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self::Announcement>;
}

/// Spend key as bytes for a secp256k1 ECDSA signer.
pub trait ExportableSpendKey: StealthScheme {
    /// One-time spending key as bytes.
    fn spend_key_bytes(k: &Self::SpendKey) -> &[u8];
}

/// Domain separator for the keygen-seed derivation, distinct from the announce seed's. Not
/// from the ERC -- see the module note.
const DS_KEYGEN: &[u8] = b"pq-stealth/keygen/v1";

/// Keygen-seed derivation from a 32-byte master. NOT SPECIFIED BY THE ERC; §2.1 states only
/// that the seed is 128 bytes and that its components are independent, which disjoint parts
/// of one HKDF output are.
///
/// ```text
/// HKDF-SHA256(
///     ikm  = keygen_master,
///     salt = absent,          // RFC 5869: HashLen zero bytes, not "skip Extract"
///     info = "pq-stealth/keygen/v1" ‖ u64be(schemeId) ‖ u64be(|scheme_name|) ‖ scheme_name ‖ u64be(j),
///     L    = KEYGEN_SEED_BYTES)
/// ```
///
/// Running Expand alone (treating `ikm` as a PRK) yields a different seed. `j` starts at 0
/// and advances on rejection. This function only derives; the caller stores `j`.
///
/// # Errors
///
/// [`Error::Malformed`] if `master` is not 32 bytes, or if `length` is 0 or > 255 × 32.
pub fn keygen_seed(
    master: &[u8],
    scheme_id: u64,
    scheme_name: &[u8],
    j: u64,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if master.len() != 32 || length == 0 || length > 255 * 32 {
        return Err(Error::Malformed);
    }
    let mut info = Vec::with_capacity(DS_KEYGEN.len() + 24 + scheme_name.len());
    info.extend_from_slice(DS_KEYGEN);
    info.extend_from_slice(&scheme_id.to_be_bytes());
    info.extend_from_slice(&(scheme_name.len() as u64).to_be_bytes());
    info.extend_from_slice(scheme_name);
    info.extend_from_slice(&j.to_be_bytes());

    // RFC 5869 absent salt = HashLen zeros. `None` and `Some(&[0u8; 32])` agree; a test pins it.
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, master);
    let mut out = Zeroizing::new(vec![0u8; length]);
    hk.expand(&info, &mut out).map_err(|_| Error::Malformed)?;
    Ok(out)
}

/// Deterministic announce-seed generator: master and next unused index. Not from the ERC,
/// and not the sender §2.4 describes, which draws from a CSPRNG
/// ([`StealthScheme::announce_random`]). It makes the vectors and the gas harness's fixture
/// reproducible.
///
/// Persist both. Losing the counter and continuing reuses an index, which repeats a stealth
/// address. [`StealthScheme::announce`] still accepts any `&[u8]`. Two `SenderState` values
/// resumed at the same counter also collide.
pub struct SenderState {
    _master: Zeroizing<Bytes32>,
    _counter: u64,
}

impl SenderState {
    /// Resume from a persisted pair. `counter` is the **next unused** index, not the last used.
    ///
    /// `resume(m, 42)` consumes 42 on the next [`Self::draw_seed`]. Passing the last-used
    /// index after restart repeats a seed. There is no `new()`: a fresh sender is
    /// `resume(master, 0)`.
    #[must_use]
    pub fn resume(master: &Bytes32, counter: u64) -> Self {
        Self {
            _master: Zeroizing::new(*master),
            _counter: counter,
        }
    }

    /// The next unused index, to persist alongside `master`. Store this after every
    /// [`Self::draw_seed`], not the value passed to [`Self::resume`].
    #[must_use]
    pub fn counter(&self) -> u64 {
        self._counter
    }

    /// Draw the next announce seed for scheme `S` and advance the counter.
    ///
    /// The seed binds [`StealthScheme::SCHEME_ID`], [`StealthScheme::NAME`] and
    /// [`StealthScheme::kem_id`].
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if the index would wrap.
    pub fn draw_seed<S: StealthScheme>(&mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.draw(S::SCHEME_ID, S::NAME, &S::kem_id(), S::ANNOUNCE_SEED_BYTES)
    }

    /// Draw seeds until `attempt` accepts one. The draw is inside the loop so a rejection
    /// advances the index. Other errors stop immediately.
    ///
    /// ```no_run
    /// # use pqsa_core::{SenderState, StealthScheme, Error};
    /// # fn f<S: StealthScheme>(meta: &S::Meta, sender: &mut SenderState)
    /// #     -> Result<S::Announcement, Error> {
    /// sender.announce_retrying::<S, _, _>(4, |seed| S::announce(meta, seed))
    /// # }
    /// ```
    ///
    /// `tries == 0` is treated as 1 (`tries.max(1)`).
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if an index would wrap; [`Error::SeedRejected`] if every
    /// attempt rejects its seed; otherwise the first non-rejection error from `attempt`.
    pub fn announce_retrying<S, T, F>(&mut self, tries: u32, mut attempt: F) -> Result<T, Error>
    where
        S: StealthScheme,
        F: FnMut(&[u8]) -> Result<T, Error>,
    {
        for _ in 0..tries.max(1) {
            // Draw inside the loop: hoisting it retries the same rejected index.
            let seed = self.draw_seed::<S>()?;
            match attempt(&seed) {
                Err(Error::SeedRejected) => continue,
                other => return other,
            }
        }
        Err(Error::SeedRejected)
    }

    /// Counter-advancing draw without a [`StealthScheme`] bound (tests and [`Self::draw_seed_untyped`]).
    fn draw(
        &mut self,
        scheme_id: u64,
        scheme_name: &str,
        kem_id: &[u8],
        n: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let i = self._counter;
        // Do not wrap: a wrapped counter reuses index 0.
        self._counter = i.checked_add(1).ok_or(Error::CounterExhausted)?;
        Ok(announce_seed(
            &self._master,
            scheme_id,
            scheme_name.as_bytes(),
            kem_id,
            i,
            n,
        ))
    }

    /// Untyped draw. A wrong `scheme_name`, `kem_id` or `n` silently selects a different seed
    /// stream and still advances the counter. Prefer [`Self::draw_seed`].
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if the index would wrap.
    pub fn draw_seed_untyped(
        &mut self,
        scheme_id: u64,
        scheme_name: &str,
        kem_id: &[u8],
        n: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.draw(scheme_id, scheme_name, kem_id, n)
    }

    #[cfg(test)]
    fn draw_seed_for(&mut self, scheme_id: u64, scheme_name: &str, n: usize) -> Zeroizing<Vec<u8>> {
        self.draw(scheme_id, scheme_name, &tests::ml_kem_1024_id(), n)
            .expect("the counter is not exhausted")
    }
}

/// Fill `dest` from the operating system's CSPRNG. §2.4.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's RNG fails.
pub fn os_random(dest: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(dest).map_err(|_| Error::Rng)
}

/// Reject a keygen seed that would put the spending scalar in the delegated object. §2.1.
///
/// Compares `spending_seed` with each 32-byte **component** of the delegated bytes, which the
/// caller concatenates in wire order: `viewing_ec_seed ‖ d ‖ z` on schemeId 3. That catches
/// the realistic mistake -- one 32-byte secret copied into several slots, as ERC-5564's
/// single-key meta-address invites. It does not catch a derived relation such as
/// `viewing_ec_seed = H(spending_seed)`; §2.1's independence requirement covers that, and no
/// check on the seed bytes can.
///
/// # Errors
///
/// [`Error::SpendingKeyDelegated`] if any component equals `spending_seed`.
pub fn reject_if_spending_key_is_delegated(
    spending_seed: &Bytes32,
    delegated: &[u8],
) -> Result<(), Error> {
    if delegated
        .chunks(32)
        .any(|component| component == spending_seed.as_slice())
    {
        return Err(Error::SpendingKeyDelegated);
    }
    Ok(())
}

/// Announce seed. Integers are u64be; `i` sits immediately after `master`. Not from the ERC.
///
/// ```text
/// SHAKE256(DS || master(32) || u64be(i)
///          || u64be(schemeId) || u64be(|scheme_name|) || scheme_name
///          || u64be(|kem_id|) || kem_id, n)
/// ```
fn announce_seed(
    master: &Bytes32,
    scheme_id: u64,
    scheme_name: &[u8],
    kem_id: &[u8],
    i: u64,
    n: usize,
) -> Zeroizing<Vec<u8>> {
    let mut h = Shake256::default();
    h.update(DS_SENDER);
    h.update(master);
    h.update(&i.to_be_bytes());
    h.update(&scheme_id.to_be_bytes());
    h.update(&(scheme_name.len() as u64).to_be_bytes());
    h.update(scheme_name);
    h.update(&(kem_id.len() as u64).to_be_bytes());
    h.update(kem_id);
    let mut out = Zeroizing::new(vec![0u8; n]);
    let mut reader = h.finalize_xof();
    reader.read(&mut out);
    out
}

/// `kem_id` for a bare KEM: `u64be(|name|) || name`. 19 bytes for `"ML-KEM-1024"`. A
/// composite KEM's is its components' in order. Not from the ERC.
#[must_use]
pub fn bare_kem_id(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + name.len());
    out.extend_from_slice(&(name.len() as u64).to_be_bytes());
    out.extend_from_slice(name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let mut sender = SenderState::resume(&[0x5a; 32], 0);
        assert_zeroize_on_drop(&sender._master);
        assert_zeroize_on_drop(
            &sender
                .draw_seed_untyped(3, "test", &ml_kem_1024_id(), 64)
                .unwrap(),
        );
        assert_zeroize_on_drop(&keygen_seed(&[0x5a; 32], 3, b"test", 0, 128).unwrap());
    }

    /// Stand-in so the derivation can be tested without a scheme crate. `NAME` is bound in.
    ///
    /// **`keygen_seed` / `announce_seed` are not in the ERC.** §2.1 and §2.4 state requirements
    /// for seed production, not a construction. The golden bytes below are regression pins for
    /// this crate's KDF, not rows from `vectors/`. The harness does not use it.
    struct SeedFixture;

    impl SeedFixture {
        const SCHEME_ID: u64 = 42;
        const NAME: &'static str = "test fixture alpha";
        const ANNOUNCE_SEED_BYTES: usize = 32;
    }

    /// schemeId 3's `kem_id`, which every golden value below was drawn with.
    pub(super) fn ml_kem_1024_id() -> Vec<u8> {
        bare_kem_id(b"ML-KEM-1024")
    }

    fn seed(scheme_id: u64, scheme_name: &str, i: u64, n: usize) -> Zeroizing<Vec<u8>> {
        let master: Bytes32 = [0xA5; 32];
        announce_seed(
            &master,
            scheme_id,
            scheme_name.as_bytes(),
            &ml_kem_1024_id(),
            i,
            n,
        )
    }

    /// Regression pin for [`announce_seed`]. Not an ERC vector.
    #[test]
    fn announce_seed_golden() {
        assert_eq!(
            hexlify(&seed(
                SeedFixture::SCHEME_ID,
                SeedFixture::NAME,
                0,
                SeedFixture::ANNOUNCE_SEED_BYTES
            )),
            "819b8d8e4d55f217ee2e0d5beed93c4edc02585f9a9dbf9f6ccdb124852b3a7e",
            "fixture stream, index 0"
        );
        assert_eq!(
            hexlify(&seed(
                SeedFixture::SCHEME_ID,
                SeedFixture::NAME,
                1,
                SeedFixture::ANNOUNCE_SEED_BYTES
            )),
            "959d7c6a3476895c38894a79e53e881defd70d65f230e85dac42eb104ca41d73",
            "fixture stream, index 1"
        );
        assert_eq!(
            hexlify(&seed(3, "schemeId 3 (direct KEM, hybrid)", 0, 64)),
            concat!(
                "50d5d408686fe5b2497d5bca6f1494dfbfc903871cc536120d8161f74561ece1",
                "df9f2624d8b6b0978a81c37fc9521cfceaadbafd41f4de0cfc69ef5d4517ae48"
            ),
            "schemeId 3 draws 64 bytes: ephemeral_seed(32) || encap_seed(32)"
        );
    }

    /// `kem_id` is `u64be(|name|) || name` (19 bytes for `"ML-KEM-1024"`).
    #[test]
    fn kem_id_is_length_prefixed_and_19_bytes() {
        let id = ml_kem_1024_id();
        assert_eq!(id.len(), 19);
        assert_eq!(hexlify(&id), "000000000000000b4d4c2d4b454d2d31303234");
        assert_eq!(
            &id[..8],
            &11u64.to_be_bytes(),
            "the prefix is u64be, not a single byte"
        );
    }

    /// Guard compares whole components: offsets 0, 32 and 64 of the 96-byte object.
    #[test]
    fn the_guard_compares_each_component() {
        let spending: Bytes32 = [0x11; 32];
        for offset in [0usize, 32, 64] {
            let mut delegated = vec![0x44u8; 96];
            delegated[offset..offset + 32].copy_from_slice(&spending);
            assert!(
                matches!(
                    reject_if_spending_key_is_delegated(&spending, &delegated),
                    Err(Error::SpendingKeyDelegated)
                ),
                "component at offset {offset} must be rejected"
            );
        }
        let clean = vec![0x44u8; 96];
        assert!(reject_if_spending_key_is_delegated(&spending, &clean).is_ok());
    }

    /// A straddling window is not a component, so it is not the guard's business. §2.1
    /// requires independent seeds, and a seed that straddles is already not independent.
    #[test]
    fn the_guard_ignores_a_straddling_window() {
        let spending: Bytes32 = [0x11; 32];
        let mut delegated = vec![0x44u8; 96];
        delegated[17..49].copy_from_slice(&spending);
        assert!(reject_if_spending_key_is_delegated(&spending, &delegated).is_ok());
    }

    /// `resume` takes the next unused index; drawing consumes it.
    #[test]
    fn the_counter_is_next_unused() {
        let mut st = SenderState::resume(&[0xA5; 32], 0);
        assert_eq!(st.counter(), 0);
        let first = st.draw_seed_for(SeedFixture::SCHEME_ID, SeedFixture::NAME, 32);
        assert_eq!(st.counter(), 1, "drawing consumes the index it was given");
        let second = st.draw_seed_for(SeedFixture::SCHEME_ID, SeedFixture::NAME, 32);
        assert_ne!(first, second, "two draws must not give one seed");
        assert_eq!(
            hexlify(&first),
            "819b8d8e4d55f217ee2e0d5beed93c4edc02585f9a9dbf9f6ccdb124852b3a7e",
            "the first draw is index 0, matching announce_seed_golden"
        );
    }

    /// Wrapping the counter would reuse index 0. [`Error::CounterExhausted`] is the stop.
    #[test]
    fn draw_at_u64_max_is_counter_exhausted() {
        let mut st = SenderState::resume(&[0xA5; 32], u64::MAX);
        assert_eq!(st.counter(), u64::MAX);
        assert!(matches!(
            st.draw_seed_untyped(
                SeedFixture::SCHEME_ID,
                SeedFixture::NAME,
                &ml_kem_1024_id(),
                SeedFixture::ANNOUNCE_SEED_BYTES
            ),
            Err(Error::CounterExhausted)
        ));
        assert_eq!(
            st.counter(),
            u64::MAX,
            "a failed draw must not consume or wrap the index"
        );
    }

    /// `NAME` is bound in: two schemes with the same id must not share a seed stream.
    #[test]
    fn the_scheme_name_is_bound_not_only_the_id() {
        let a = seed(SeedFixture::SCHEME_ID, "test fixture alpha", 0, 32);
        let b = seed(SeedFixture::SCHEME_ID, "test fixture beta", 0, 32);
        assert_ne!(a, b);
    }

    fn hexlify(b: &[u8]) -> String {
        hex::encode(b)
    }

    /// Rejection advances the index; a non-rejection error stops; exhausting `tries` reports SeedRejected.
    #[test]
    fn a_rejected_seed_advances_the_index_and_is_never_reused() {
        struct Fake;
        impl StealthScheme for Fake {
            const SCHEME_ID: u64 = 42;
            const NAME: &'static str = "test fixture rejector";
            const KEYGEN_SEED_BYTES: usize = 128;
            const ANNOUNCE_SEED_BYTES: usize = 32;
            type Meta = ();
            type Master = ();
            type Tracking = ();
            type Announcement = ();
            type Match = ();
            type Scanner = ();
            type SpendKey = Bytes32;
            fn kem_id() -> Vec<u8> {
                ml_kem_1024_id()
            }
            fn keygen(_: &[u8]) -> Result<Keys<Self>, Error> {
                Err(Error::Malformed)
            }
            fn announce_random(_: &()) -> Result<(), Error> {
                Err(Error::Malformed)
            }
            fn announce(_: &(), _: &[u8]) -> Result<(), Error> {
                Err(Error::Malformed)
            }
            fn bind(_: &(), _: &()) -> Result<(), Error> {
                Err(Error::Malformed)
            }
            fn scan(_: &(), _: &()) -> Option<()> {
                None
            }
            fn spend_key(_: &(), _: &()) -> Result<Bytes32, Error> {
                Err(Error::Malformed)
            }
            fn match_address(_: &()) -> [u8; 20] {
                [0; 20]
            }
            fn meta_to_bytes(_: &()) -> Vec<u8> {
                Vec::new()
            }
            fn meta_from_bytes(_: &[u8]) -> Option<()> {
                None
            }
            fn announcement_to_bytes(_: &()) -> ([u8; 20], Vec<u8>, Vec<u8>) {
                ([0; 20], Vec::new(), Vec::new())
            }
            fn announcement_from_bytes(_: &[u8; 20], _: &[u8], _: &[u8]) -> Option<()> {
                None
            }
        }

        let mut state = SenderState::resume(&[0x11; 32], 0);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let out = state.announce_retrying::<Fake, _, _>(4, |seed| {
            seen.push(seed.to_vec());
            if seen.len() < 3 {
                Err(Error::SeedRejected)
            } else {
                Ok(seen.len())
            }
        });
        assert_eq!(out, Ok(3), "the third attempt is accepted");
        assert_eq!(seen.len(), 3);
        assert_ne!(seen[0], seen[1], "a rejected index MUST NOT be retried");
        assert_ne!(seen[1], seen[2]);
        assert_eq!(
            state.counter(),
            3,
            "and the index advanced once per attempt"
        );

        // Non-rejection errors are not retried.
        let mut state = SenderState::resume(&[0x11; 32], 0);
        let mut calls = 0;
        let out = state.announce_retrying::<Fake, usize, _>(4, |_| {
            calls += 1;
            Err(Error::Malformed)
        });
        assert_eq!(out, Err(Error::Malformed));
        assert_eq!(calls, 1, "a non-rejection error is not retried");

        // Exhausting tries reports SeedRejected.
        let mut state = SenderState::resume(&[0x11; 32], 0);
        let out = state.announce_retrying::<Fake, usize, _>(2, |_| Err(Error::SeedRejected));
        assert_eq!(out, Err(Error::SeedRejected));
        assert_eq!(state.counter(), 2, "and it drew a fresh index for each try");
    }

    const MASTER: [u8; 32] = [0xa5; 32];
    const FIXTURE_SCHEME_ID: u64 = 42;
    const FIXTURE_SCHEME_NAME: &[u8] = b"test fixture alpha";
    const SCHEME_3: &[u8] = b"schemeId 3 (direct KEM, hybrid)";

    /// Regression pin for [`keygen_seed`]. Not an ERC vector.
    #[test]
    fn keygen_seed_golden() {
        let fixture = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96).unwrap();
        assert_eq!(
            hexlify(&fixture),
            concat!(
                "1941630080a71bb7c09dfe4650744dae8559f0575157b231f299447b5c6b5a0e",
                "b97aa68ce3627fa5a37d558589bb5bce06b2a19fe50406a0e2ac900221769c23",
                "66d5d279a64c4c7a0ab0b2f5d6eb1fc63c7b5d33bdba8d4fdc21607eec2c3100"
            )
        );
        let s3 = keygen_seed(&MASTER, 3, SCHEME_3, 0, 128).unwrap();
        assert_eq!(
            hexlify(&s3),
            concat!(
                "42bd3c7fd29ccc42e9f8a655995fbfd4699b7f53daf62c9142f591908ccbb03d",
                "a9c53cfc18d95955ed3222013bce036a8e6d2fe790d614f3ab86b8cb187c4b89",
                "447412f0c3d2978d6b1c1b1830907c82c214f889af40478f2b84efe79e9d15e1",
                "a4cb056acf428e47138a6520c4494ec7b3c244082e7d31f44ad1f24327a2fd6c"
            )
        );
    }

    /// Short `L` is a prefix of long `L`; the scheme name is bound into `info`.
    #[test]
    fn keygen_seed_info_binds() {
        let right = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96).unwrap();

        // HKDF-Expand: shorter L is a prefix of longer L for the same info.
        let fixed_l = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 32).unwrap();
        assert_eq!(
            fixed_l[..],
            right[..32],
            "a short L is a prefix, not a different seed"
        );
        assert_ne!(fixed_l.len(), right.len(), "so LENGTH is the entire signal");

        let short_name = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, b"test fixture", 0, 96).unwrap();
        assert_eq!(
            hexlify(&short_name),
            concat!(
                "15a110fc06e7df246fef74d361b7418e43bd358edbfd29d38538756b5f070749",
                "9a9b2812dac3a86a42a289ebc1df9ac9d632842ce3e5e8edd20870d5a81c37c6",
                "beb2ad3423d5b4912a332a4128677ff9ce118ca7594af5c721a469dd8fc77684"
            )
        );
        assert_ne!(right, short_name);

        let no_scheme = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, b"", 0, 96).unwrap();
        assert_eq!(
            hexlify(&no_scheme),
            concat!(
                "c470ba1e827aff7b14b3b2f098efe28c726d3c8b3e12fc89f0d80a42b25a4b73",
                "a5c6f31af116ba5b0e35b96411582af7179a7ea3fb82ea289d4fed8d6e0708c8",
                "c4f9c4f511eeb3080b98aeb78327a2d8e5be958c931e9d2921018a0b05bc2912"
            )
        );
        assert_ne!(right, no_scheme);
    }

    /// Advancing `j` for one (schemeId, scheme_name) pair leaves the others alone.
    #[test]
    fn keygen_seed_index_moves_one_scheme() {
        let a0 = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96).unwrap();
        let a1 = keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 1, 96).unwrap();
        let b0 = keygen_seed(&MASTER, 3, SCHEME_3, 0, 128).unwrap();

        assert_eq!(
            hexlify(&a1),
            concat!(
                "87a7948c815cf0861ef150fd89739068dec0ac8e566a10b72e6f2a5368858894",
                "e771feea8129b5c672f88a4fe991ba0931e6d8f2b88b1f0ba54b5a763907ffc6",
                "abea2dcddde792dcaa13455df155869f9f9a4b00757caea07bec7af72d6ac931"
            )
        );
        assert_ne!(a0, a1, "the index moved the seed");
        assert_eq!(b0, keygen_seed(&MASTER, 3, SCHEME_3, 0, 128).unwrap());
        assert_ne!(b0[..96], a1[..], "and the two schemes never collide");
    }

    /// `Hkdf::new(None, …)` equals `Some(&[0u8; 32])`.
    #[test]
    fn keygen_seed_matches_an_explicit_zero_salt() {
        let info_free =
            keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96).unwrap();
        let explicit = {
            let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&[0u8; 32]), &MASTER);
            let mut info = Vec::new();
            info.extend_from_slice(DS_KEYGEN);
            info.extend_from_slice(&FIXTURE_SCHEME_ID.to_be_bytes());
            info.extend_from_slice(&(FIXTURE_SCHEME_NAME.len() as u64).to_be_bytes());
            info.extend_from_slice(FIXTURE_SCHEME_NAME);
            info.extend_from_slice(&0u64.to_be_bytes());
            let mut out = vec![0u8; 96];
            hk.expand(&info, &mut out).unwrap();
            out
        };
        assert_eq!(info_free.as_slice(), explicit.as_slice());
    }

    /// `L = 0`, `L > 255*32`, and a master other than 32 bytes are `Malformed`.
    #[test]
    fn keygen_seed_rejects_out_of_range_inputs() {
        assert!(matches!(
            keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 0),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            keygen_seed(
                &MASTER,
                FIXTURE_SCHEME_ID,
                FIXTURE_SCHEME_NAME,
                0,
                255 * 32 + 1
            ),
            Err(Error::Malformed)
        ));
        assert!(keygen_seed(&MASTER, FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 255 * 32).is_ok());
        assert!(matches!(
            keygen_seed(&[0xa5; 31], FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            keygen_seed(&[0xa5; 33], FIXTURE_SCHEME_ID, FIXTURE_SCHEME_NAME, 0, 96),
            Err(Error::Malformed)
        ));
    }
}
