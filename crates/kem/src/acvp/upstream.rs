//! FIPS 203 cases from NIST. See `tests/acvp/SHA256SUMS` for the source revision.

use super::{hx, keygen_dz, tc_id};
use crate::{Kem, MlKem768, MlKem1024, MlKem1024DecapsulationKey};
use ml_kem::{Decapsulate, Kem as MlKemTrait};
use pqsa_core::Error;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

fn projection(mode: &str) -> Value {
    let path = format!("tests/acvp/{mode}.json");
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let doc: Value = serde_json::from_slice(&data).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(doc["algorithm"], "ML-KEM");
    assert_eq!(doc["revision"], "FIPS203");
    assert_eq!(doc["mode"], mode);
    doc
}

// NIST can renumber cases or reuse a tcId with different inputs between revisions.
fn cases(set: &str, operation: &str) -> BTreeMap<u64, &'static Value> {
    static KEYGEN: LazyLock<Value> = LazyLock::new(|| projection("keyGen"));
    static ENCAP_DECAP: LazyLock<Value> = LazyLock::new(|| projection("encapDecap"));
    let doc = if operation == "keyGen" {
        &KEYGEN
    } else {
        &ENCAP_DECAP
    };
    let mut rows = BTreeMap::new();
    for group in doc["testGroups"].as_array().expect("ACVP testGroups") {
        if group["parameterSet"] != set {
            continue;
        }
        if operation != "keyGen" && group["function"] != operation {
            continue;
        }
        for case in group["tests"].as_array().expect("ACVP tests") {
            let id = tc_id(case);
            assert!(
                rows.insert(id, case).is_none(),
                "{set} {operation}: duplicate tcId {id}"
            );
        }
    }
    assert!(!rows.is_empty(), "{set} {operation}: no ACVP cases");
    rows
}

fn check_keygen<K: Kem>(set: &str) {
    for (id, case) in cases(set, "keyGen") {
        let dz = keygen_dz(case);
        let (ek, dk_seed) = K::keygen(&dz).unwrap_or_else(|e| panic!("{set} tcId {id}: {e}"));
        assert_eq!(dk_seed.as_slice(), dz, "{set} tcId {id}: seed");
        assert_eq!(ek, hx(case, "ek"), "{set} tcId {id}: full ek");
    }
}

fn check_encapsulation<K: Kem>(set: &str) {
    for (id, case) in cases(set, "encapsulation") {
        let (ct, ss) = K::encapsulate(&hx(case, "ek"), &hx(case, "m"))
            .unwrap_or_else(|e| panic!("{set} tcId {id}: {e}"));
        assert_eq!(ct, hx(case, "c"), "{set} tcId {id}: full ct");
        assert_eq!(ss.as_slice(), hx(case, "k"), "{set} tcId {id}: ss");
    }
}

fn check_encapsulation_keys<K: Kem>(set: &str) {
    for (id, case) in cases(set, "encapsulationKeyCheck") {
        let passed = case["testPassed"].as_bool().expect("ACVP testPassed");
        let result = K::encapsulate(&hx(case, "ek"), &[0; 32]);
        if passed {
            assert!(result.is_ok(), "{set} tcId {id}: NIST accepts this ek");
        } else {
            assert!(
                matches!(result, Err(Error::Kem)),
                "{set} tcId {id}: NIST rejects this ek"
            );
        }
    }
}

// ACVP supplies expanded dk without (d, z). RustCrypto consumes these keys
// directly, while the public seed API must reject even a valid expanded key.
#[allow(deprecated)]
fn check_expanded_decapsulation<K: Kem, P: MlKemTrait>(set: &str)
where
    P::DecapsulationKey: ml_kem::ExpandedKeyEncoding + Decapsulate,
{
    use ml_kem::ExpandedKeyEncoding;
    let mut rejections = 0;
    for (id, case) in cases(set, "decapsulation") {
        let dk = hx(case, "dk");
        let expanded = dk
            .as_slice()
            .try_into()
            .unwrap_or_else(|_| panic!("{set} tcId {id}: dk length"));
        let key = P::DecapsulationKey::from_expanded_bytes(expanded)
            .unwrap_or_else(|_| panic!("{set} tcId {id}: invalid expanded dk"));
        let c = hx(case, "c");
        let ct = ml_kem::Ciphertext::<P>::try_from(c.as_slice())
            .unwrap_or_else(|_| panic!("{set} tcId {id}: ct length"));
        assert!(
            matches!(K::decapsulate(&dk, &c), Err(Error::Malformed)),
            "{set} tcId {id}: expanded dk passed to seed API"
        );
        // A modified ciphertext still has an exact expected shared secret.
        let ss = key.decapsulate(&ct);
        assert_eq!(ss.as_slice(), hx(case, "k"), "{set} tcId {id}: ss");
        if case["reason"] == "modified ciphertext" {
            rejections += 1;
        }
    }
    assert!(rejections > 0, "{set}: no implicit rejection cases");
}

#[test]
fn keygen_matches_nist() {
    check_keygen::<MlKem768>("ML-KEM-768");
    check_keygen::<MlKem1024>("ML-KEM-1024");
}

#[test]
#[allow(deprecated)] // NIST keyGen cases include the expanded dk.
fn scanner_key_matches_nist() {
    use ml_kem::ExpandedKeyEncoding;

    for (id, case) in cases("ML-KEM-1024", "keyGen") {
        let key = MlKem1024DecapsulationKey::from_seed(&keygen_dz(case))
            .unwrap_or_else(|e| panic!("tcId {id}: {e}"));
        assert_eq!(key.encapsulation_key(), hx(case, "ek"), "tcId {id}: ek");
        assert_eq!(
            key.dk.to_expanded_bytes().as_slice(),
            hx(case, "dk"),
            "tcId {id}: full dk"
        );
    }
}

#[test]
fn encapsulation_matches_nist() {
    check_encapsulation::<MlKem768>("ML-KEM-768");
    check_encapsulation::<MlKem1024>("ML-KEM-1024");
}

#[test]
fn encapsulation_key_checks_match_nist() {
    check_encapsulation_keys::<MlKem768>("ML-KEM-768");
    check_encapsulation_keys::<MlKem1024>("ML-KEM-1024");
}

#[test]
fn expanded_dk_decapsulation_matches_nist() {
    check_expanded_decapsulation::<MlKem768, ml_kem::MlKem768>("ML-KEM-768");
    check_expanded_decapsulation::<MlKem1024, ml_kem::MlKem1024>("ML-KEM-1024");
}
