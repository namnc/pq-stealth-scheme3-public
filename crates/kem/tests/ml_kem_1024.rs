//! Public seed-wrapper checks. These round trips are not independent known-answer tests.

use pqsa_core::Error;
use pqsa_kem::{MlKem1024, MlKem1024DecapsulationKey};

#[test]
fn deterministic_encapsulation_and_seed_decapsulation() {
    assert_eq!(MlKem1024::EK_BYTES, 1568);
    assert_eq!(MlKem1024::CT_BYTES, 1568);
    assert_eq!(MlKem1024::KEYGEN_SEED_BYTES, 64);
    assert_eq!(MlKem1024::ENCAP_SEED_BYTES, 32);

    let seed = [0x11; 64];
    let (ek, dk_seed) = MlKem1024::keygen(&seed).unwrap();
    assert_eq!(ek.len(), MlKem1024::EK_BYTES);
    assert_eq!(dk_seed.as_slice(), seed);
    assert_eq!(
        MlKem1024::keygen(&seed).unwrap(),
        (ek.clone(), dk_seed.clone())
    );

    let m = [0x33; 32];
    let (ct, ss) = MlKem1024::encapsulate(&ek, &m).unwrap();
    assert_eq!(ct.len(), MlKem1024::CT_BYTES);
    assert_eq!(ss.len(), 32);
    assert_eq!(
        MlKem1024::encapsulate(&ek, &m).unwrap(),
        (ct.clone(), ss.clone())
    );
    assert_eq!(MlKem1024::decapsulate(&dk_seed, &ct).unwrap(), ss);
}

#[test]
fn random_encapsulation_round_trips_and_is_fresh() {
    let (ek, dk_seed) = MlKem1024::keygen(&[0x11; 64]).unwrap();
    let (ct_a, ss_a) = MlKem1024::encapsulate_random(&ek).unwrap();
    let (ct_b, ss_b) = MlKem1024::encapsulate_random(&ek).unwrap();
    assert_eq!(ct_a.len(), MlKem1024::CT_BYTES);
    assert_eq!(ct_b.len(), MlKem1024::CT_BYTES);
    assert_eq!(MlKem1024::decapsulate(&dk_seed, &ct_a).unwrap(), ss_a);
    assert_eq!(MlKem1024::decapsulate(&dk_seed, &ct_b).unwrap(), ss_b);
    assert_ne!(ct_a, ct_b, "a repeated ciphertext means a repeated m");
    for len in [1184, 1567] {
        assert!(matches!(
            MlKem1024::encapsulate_random(&ek[..len]),
            Err(Error::Kem)
        ));
    }
}

#[test]
fn wrong_lengths_are_errors() {
    let (ek, dk_seed) = MlKem1024::keygen(&[0x11; 64]).unwrap();
    let dk = MlKem1024DecapsulationKey::from_seed(&dk_seed).unwrap();
    let (ct, _) = MlKem1024::encapsulate(&ek, &[0x33; 32]).unwrap();
    assert_eq!(MlKem1024::decapsulate(&[], &[]), Err(Error::Malformed));
    assert_eq!(MlKem1024::encapsulate(&[], &[]), Err(Error::Malformed));
    // The seed API must also reject the 3 168-byte expanded ML-KEM-1024 dk.
    for len in [0, 32, 63, 65, 96, 2400, 3168] {
        assert!(matches!(
            MlKem1024DecapsulationKey::from_seed(&vec![0; len]),
            Err(Error::Malformed)
        ));
        assert!(
            matches!(MlKem1024::keygen(&vec![0; len]), Err(Error::Malformed)),
            "keygen seed length {len}"
        );
        assert!(
            matches!(
                MlKem1024::decapsulate(&vec![0; len], &ct),
                Err(Error::Malformed)
            ),
            "decapsulation seed length {len}"
        );
    }
    for len in [0, 31, 33, 64] {
        assert!(
            matches!(
                MlKem1024::encapsulate(&ek, &vec![0; len]),
                Err(Error::Malformed)
            ),
            "encapsulation message length {len}"
        );
    }
    for len in [0, 1184, 1567, 1569] {
        assert!(
            matches!(
                MlKem1024::encapsulate(&vec![0; len], &[0; 32]),
                Err(Error::Kem)
            ),
            "encapsulation key length {len}"
        );
    }
    for len in [0, 1088, 1567, 1569] {
        assert!(
            matches!(
                MlKem1024::decapsulate(&dk_seed, &vec![0; len]),
                Err(Error::Kem)
            ),
            "ciphertext length {len}"
        );
        assert_eq!(dk.decapsulate(&vec![0; len]), Err(Error::Kem));
    }
}

#[test]
fn encapsulation_rejects_noncanonical_key_coefficients() {
    let (mut ek, seed) = MlKem1024::keygen(&[0x11; 64]).unwrap();
    // Two 12-bit coefficients of 4095 fail the modulus check despite the correct length.
    ek[..3].fill(0xff);
    assert!(matches!(
        MlKem1024::encapsulate(&ek, &[0x33; 32]),
        Err(Error::Kem)
    ));
    assert!(matches!(
        MlKem1024::encapsulate_random(&ek),
        Err(Error::Kem)
    ));

    // ML-KEM-1024 ciphertexts have the same length as ek, but no modulus check.
    let dk = MlKem1024DecapsulationKey::from_seed(&seed).unwrap();
    let rejected = MlKem1024::decapsulate(&seed, &ek).expect("implicit rejection");
    assert_eq!(dk.decapsulate(&ek).unwrap(), rejected);
}

#[test]
fn implicit_rejection_uses_seed_z() {
    let seed = [0x11; 64];
    let mut other_z = seed;
    other_z[32..].fill(0x22);
    let (ek, dk_seed) = MlKem1024::keygen(&seed).unwrap();
    let (same_ek, other_dk_seed) = MlKem1024::keygen(&other_z).unwrap();
    assert_eq!(ek, same_ek, "z does not affect the encapsulation key");

    let (mut ct, ss) = MlKem1024::encapsulate(&ek, &[0x33; 32]).unwrap();
    assert_eq!(MlKem1024::decapsulate(&dk_seed, &ct).unwrap(), ss);
    assert_eq!(MlKem1024::decapsulate(&other_dk_seed, &ct).unwrap(), ss);

    // Successful round trips cannot catch a wrapper that discards z.
    ct[0] ^= 1;
    let rejected = MlKem1024::decapsulate(&dk_seed, &ct).expect("implicit rejection");
    let other_rejected = MlKem1024::decapsulate(&other_dk_seed, &ct).unwrap();
    assert_ne!(rejected, ss);
    assert_ne!(other_rejected, ss);
    assert_ne!(rejected, other_rejected, "rejection depends on z");
    assert_eq!(MlKem1024::decapsulate(&dk_seed, &ct).unwrap(), rejected);

    // A scanner keeps using the same key after a foreign announcement.
    let cached = MlKem1024DecapsulationKey::from_seed(&dk_seed).unwrap();
    assert_eq!(cached.decapsulate(&ct).unwrap(), rejected);
    ct[0] ^= 1;
    assert_eq!(cached.decapsulate(&ct).unwrap(), ss);
}

#[test]
fn decapsulating_a_foreign_ciphertext_does_not_fail() {
    let (_, ours) = MlKem1024::keygen(&[0x11; 64]).unwrap();
    let (ek_theirs, theirs) = MlKem1024::keygen(&[0x5a; 64]).unwrap();
    let (ct, their_ss) = MlKem1024::encapsulate(&ek_theirs, &[0x33; 32]).unwrap();
    let our_ss = MlKem1024::decapsulate(&ours, &ct).expect("implicit rejection");
    assert_eq!(MlKem1024::decapsulate(&theirs, &ct).unwrap(), their_ss);
    assert_ne!(our_ss, their_ss);
    assert_ne!(*our_ss, [0u8; 32]);
}

#[test]
fn secret_types_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    fn assert_zeroize_on_drop_type<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop_type::<ml_kem::DecapsulationKey1024>();
    let (ek, seed) = MlKem1024::keygen(&[0x11; 64]).unwrap();
    assert_zeroize_on_drop(&MlKem1024DecapsulationKey::from_seed(&seed).unwrap());
    let (ct, ss) = MlKem1024::encapsulate(&ek, &[0x33; 32]).unwrap();
    assert_zeroize_on_drop(&seed);
    assert_zeroize_on_drop(&ss);
    assert_zeroize_on_drop(&MlKem1024::decapsulate(&seed, &ct).unwrap());
    assert_zeroize_on_drop(&MlKem1024::encapsulate_random(&ek).unwrap().1);
}
