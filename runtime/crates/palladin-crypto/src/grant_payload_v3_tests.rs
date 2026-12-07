use super::*;

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../contracts/grant-payload/v3/vectors.json"
    ))
    .unwrap()
}

fn field_ids(plaintext: &Value) -> Vec<String> {
    plaintext["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn shared_v3_vectors_deliver_custom_field_labels() {
    use sha2::{Digest, Sha256};
    for vector in fixture()["vectors"].as_array().unwrap() {
        let bytes = vector["plaintextCanonical"].as_str().unwrap().as_bytes();
        assert_eq!(hex::encode(bytes), vector["plaintextHex"].as_str().unwrap());
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            vector["plaintextSha256"].as_str().unwrap()
        );
        let ids = field_ids(&vector["plaintext"]);
        let normalized = normalize_grant_payload(bytes, &ids, 1).expect("v3 vector");
        let normalized: Value = serde_json::from_slice(&normalized.plaintext).unwrap();
        let delivered = normalized["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|field| field["id"] != "credential.totp")
            .map(|field| field["label"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let expected = vector["plaintext"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|field| field["label"].as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(delivered, expected, "{}", vector["id"]);
    }
}

#[test]
fn shared_v3_invalid_payloads_fail_closed() {
    for invalid in fixture()["invalidPayloads"].as_array().unwrap() {
        let plaintext = &invalid["plaintext"];
        let bytes = serde_json::to_vec(plaintext).unwrap();
        assert!(
            normalize_grant_payload(&bytes, &field_ids(plaintext), 1).is_err(),
            "{}",
            invalid["id"]
        );
    }
}
