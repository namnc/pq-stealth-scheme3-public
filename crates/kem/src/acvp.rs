//! ML-KEM-1024 cases from NIST. See `tests/acvp/SHA256SUMS` for the source revision.

use crate::{MlKem1024, MlKem1024DecapsulationKey};
use ml_kem::{Decapsulate, DecapsulationKey1024};
use pqsa_core::Error;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

static KEYGEN: LazyLock<Value> = LazyLock::new(|| projection("keyGen", "FIPS203"));
static ENCAP_DECAP: LazyLock<Value> = LazyLock::new(|| projection("encapDecap", "FIPS203"));
static TR1: LazyLock<Value> = LazyLock::new(|| projection("encapDecap", "FIPS203-tr1"));

fn projection(mode: &str, revision: &str) -> Value {
    let suffix = revision.strip_prefix("FIPS203").unwrap();
    let path = format!("tests/acvp/{mode}{suffix}.json");
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let doc: Value = serde_json::from_slice(&data).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(doc["algorithm"], "ML-KEM");
    assert_eq!(doc["revision"], revision);
    assert_eq!(doc["mode"], mode);
    doc
}

// NIST can renumber cases or reuse a tcId with different inputs between revisions.
fn cases<'a>(doc: &'a Value, operation: &str) -> BTreeMap<u64, &'a Value> {
    let mut rows = BTreeMap::new();
    for group in doc["testGroups"].as_array().expect("ACVP testGroups") {
        if group["parameterSet"] != "ML-KEM-1024" {
            continue;
        }
        // Both tr1 decapsulation groups carry d, z and dk. Only keyFormat selects the input.
        let function = group
            .get("function")
            .unwrap_or(&doc["mode"])
            .as_str()
            .unwrap();
        let kind = match (function, group["keyFormat"].as_str()) {
            ("decapsulation", Some("seed")) => "seedDecapsulation",
            ("decapsulation" | "decapsulationKeyCheck", Some("expanded"))
            | ("encapsulation" | "encapsulationKeyCheck", Some("none")) => function,
            (_, None) if doc["revision"] == "FIPS203" => function,
            other => panic!("unsupported ACVP group {other:?}"),
        };
        if kind != operation {
            continue;
        }
        for case in group["tests"].as_array().expect("ACVP tests") {
            let id = case["tcId"].as_u64().expect("every ACVP case has tcId");
            assert!(
                rows.insert(id, case).is_none(),
                "ML-KEM-1024 {operation}: duplicate tcId {id}"
            );
        }
    }
    assert!(!rows.is_empty(), "ML-KEM-1024 {operation}: no ACVP cases");
    rows
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("ACVP field {key}"));
    hex::decode(s).unwrap_or_else(|e| panic!("{key}: {e}"))
}

fn keygen_dz(case: &Value) -> Vec<u8> {
    let mut dz = hx(case, "d");
    dz.extend_from_slice(&hx(case, "z"));
    dz
}

#[test]
fn keygen_matches_nist() {
    for (id, case) in cases(&KEYGEN, "keyGen") {
        let dz = keygen_dz(case);
        let (ek, dk_seed) = MlKem1024::keygen(&dz).unwrap_or_else(|e| panic!("tcId {id}: {e}"));
        assert_eq!(dk_seed.as_slice(), dz, "tcId {id}: seed");
        assert_eq!(ek, hx(case, "ek"), "tcId {id}: full ek");
    }
}

#[test]
#[allow(deprecated)] // NIST keyGen cases include the expanded dk.
fn scanner_key_matches_nist() {
    use ml_kem::ExpandedKeyEncoding;

    for (id, case) in cases(&KEYGEN, "keyGen") {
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
    for doc in [&*ENCAP_DECAP, &*TR1] {
        for (id, case) in cases(doc, "encapsulation") {
            let (ct, ss) = MlKem1024::encapsulate(&hx(case, "ek"), &hx(case, "m"))
                .unwrap_or_else(|e| panic!("tcId {id}: {e}"));
            assert_eq!(ct, hx(case, "c"), "tcId {id}: full ct");
            assert_eq!(ss.as_slice(), hx(case, "k"), "tcId {id}: ss");
        }
    }
}

#[test]
fn encapsulation_key_checks_match_nist() {
    for doc in [&*ENCAP_DECAP, &*TR1] {
        for (id, case) in cases(doc, "encapsulationKeyCheck") {
            let passed = case["testPassed"].as_bool().expect("ACVP testPassed");
            let result = MlKem1024::encapsulate(&hx(case, "ek"), &[0; 32]);
            if passed {
                assert!(result.is_ok(), "tcId {id}: NIST accepts this ek");
            } else {
                assert!(
                    matches!(result, Err(Error::Kem)),
                    "tcId {id}: NIST rejects this ek"
                );
            }
        }
    }
}

#[test]
#[allow(deprecated)] // RustCrypto accepts expanded keys. The public seed API rejects them.
fn expanded_dk_decapsulation_matches_nist() {
    use ml_kem::ExpandedKeyEncoding;

    for doc in [&*ENCAP_DECAP, &*TR1] {
        let revision = doc["revision"].as_str().unwrap();
        let mut rejections = 0;
        for (id, case) in cases(doc, "decapsulation") {
            let dk = hx(case, "dk");
            let expanded = dk
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| panic!("{revision} tcId {id}: dk length"));
            let key = DecapsulationKey1024::from_expanded_bytes(expanded)
                .unwrap_or_else(|_| panic!("{revision} tcId {id}: invalid expanded dk"));
            let c = hx(case, "c");
            let ct = ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(c.as_slice())
                .unwrap_or_else(|_| panic!("{revision} tcId {id}: ct length"));
            assert!(
                matches!(MlKem1024::decapsulate(&dk, &c), Err(Error::Malformed)),
                "{revision} tcId {id}: expanded dk passed to seed API"
            );
            // A modified ciphertext still has an exact expected shared secret.
            let ss = key.decapsulate(&ct);
            assert_eq!(ss.as_slice(), hx(case, "k"), "{revision} tcId {id}: ss");
            if case["reason"] == "modified ciphertext" {
                rejections += 1;
            }
        }
        assert!(rejections > 0, "{revision}: no implicit rejection cases");
    }
}

#[test]
#[allow(deprecated)] // NIST checks the H(ek) stored in the expanded key.
fn decapsulation_key_checks_match_nist() {
    use ml_kem::ExpandedKeyEncoding;

    for doc in [&*ENCAP_DECAP, &*TR1] {
        for (id, case) in cases(doc, "decapsulationKeyCheck") {
            let dk = hx(case, "dk");
            let expanded = dk.as_slice().try_into().expect("ML-KEM-1024 dk length");
            let key = DecapsulationKey1024::from_expanded_bytes(expanded);
            let passed = case["testPassed"].as_bool().expect("ACVP testPassed");
            assert_eq!(key.is_ok(), passed, "tcId {id}: dk check");
        }
    }
}

#[test]
fn seed_decapsulation_matches_nist() {
    let rows = cases(&TR1, "seedDecapsulation");
    assert!(rows.values().any(|c| c["reason"] == "modified ciphertext"));
    assert!(
        rows.values()
            .any(|c| c["reason"] == "decrypt pass decapsulation fail")
    );
    for (id, case) in rows {
        let seed = keygen_dz(case);
        let ct = hx(case, "c");
        let expected = hx(case, "k");
        let ss = MlKem1024::decapsulate(&seed, &ct).unwrap();
        assert_eq!(ss.as_slice(), expected, "tcId {id}: seed");

        let key = MlKem1024DecapsulationKey::from_seed(&seed).unwrap();
        assert_eq!(key.encapsulation_key(), hx(case, "ek"), "tcId {id}: ek");
        let ss = key.decapsulate(&ct).unwrap();
        assert_eq!(ss.as_slice(), expected, "tcId {id}: scanner");
    }
}
