use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_crypto::{
    PinnedSigningKey, SIGNING_KEY_KINDS, SignatureSuite, SignatureSuiteError,
    SigningKeyPublication, sign_with_suite, signing_public_key, verify_with_suite,
};
use secrecy::SecretSlice;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const REGISTRY: &str = include_str!("../../../contracts/signature-suite/v1/registry.json");
const VECTORS: &str = include_str!("../../../contracts/signature-suite/v1/vectors.json");
const HYBRID_SUITE: &str =
    include_str!("../../../contracts/signature-suite/v1/suites/palladin-ed25519-mldsa65-v1.json");
const CLASSIC_SUITE: &str =
    include_str!("../../../contracts/signature-suite/v1/suites/palladin-ed25519-v1.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    signature_suite_id: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    name: String,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    private_key_hex: Option<String>,
    #[serde(default)]
    signature_suite_id: Option<String>,
    #[serde(default)]
    publication: Option<Value>,
    #[serde(default)]
    pinned: Option<Value>,
    #[serde(default)]
    envelope: Option<Envelope>,
    context: String,
    message_hex: String,
    #[serde(default)]
    expected_error: Option<String>,
}

fn vectors(kind: &str) -> Vec<Vector> {
    let document: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    serde_json::from_value(document[kind].clone()).expect("vector list parses")
}

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("fixture hex")
}

fn secret(hex: &str) -> SecretSlice<u8> {
    SecretSlice::from(bytes(hex))
}

/// Contract `publication.unknownFields = reject`: any extra field is a malformed publication.
fn publication(value: &Value) -> Result<SigningKeyPublication, SignatureSuiteError> {
    serde_json::from_value(value.clone()).map_err(|_| SignatureSuiteError::MalformedPublication)
}

fn pinned(value: &Value) -> PinnedSigningKey {
    serde_json::from_value(value.clone()).expect("pinned anchor parses")
}

fn verify(vector: &Vector) -> Result<(), SignatureSuiteError> {
    let envelope = vector
        .envelope
        .as_ref()
        .expect("verify vector has an envelope");
    verify_with_suite(
        &pinned(vector.pinned.as_ref().expect("pinned")),
        &publication(vector.publication.as_ref().expect("publication"))?,
        &envelope.signature_suite_id,
        &envelope.signature,
        &vector.context,
        &bytes(&vector.message_hex),
    )
}

#[test]
fn registry_and_suite_specifications_match_the_implementation() {
    let registry: Value = serde_json::from_str(REGISTRY).expect("registry parses");
    assert_eq!(registry["protocolVersion"], 2);
    let kinds: Vec<u64> = registry["signingKeyKinds"]
        .as_array()
        .expect("kinds")
        .iter()
        .filter_map(|kind| kind["id"].as_u64())
        .collect();
    assert_eq!(kinds, SIGNING_KEY_KINDS.map(u64::from));
    for (json, suite) in [
        (CLASSIC_SUITE, SignatureSuite::Ed25519V1),
        (HYBRID_SUITE, SignatureSuite::Ed25519MlDsa65V1),
    ] {
        let specification: Value = serde_json::from_str(json).expect("suite parses");
        assert_eq!(specification["id"], suite.id());
        assert_eq!(
            specification["signingKey"]["publicKeyBytes"].as_u64(),
            Some(suite.public_key_bytes() as u64)
        );
        assert_eq!(
            specification["signingKey"]["privateKeyBytes"].as_u64(),
            Some(suite.private_key_bytes() as u64)
        );
        assert_eq!(
            specification["signature"]["signatureBytes"].as_u64(),
            Some(suite.signature_bytes() as u64)
        );
        assert_eq!(SignatureSuite::from_id(suite.id()), Ok(suite));
    }
    let errors: Vec<&str> = registry["errors"]
        .as_array()
        .expect("errors")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for error in [
        SignatureSuiteError::UnsupportedSuite,
        SignatureSuiteError::SuiteNotWritable,
        SignatureSuiteError::MalformedPublication,
        SignatureSuiteError::SignerMismatch,
        SignatureSuiteError::SuiteMismatch,
        SignatureSuiteError::InvalidContext,
        SignatureSuiteError::MalformedSignature,
        SignatureSuiteError::VerificationFailed,
    ] {
        assert!(errors.contains(&error.code()), "{}", error.code());
    }
}

#[test]
fn positive_vectors_derive_their_publication_and_verify() {
    let positive = vectors("positive");
    assert_eq!(positive.len(), 10);
    for vector in &positive {
        let envelope = vector.envelope.as_ref().expect("envelope");
        let publication = publication(vector.publication.as_ref().expect("publication"))
            .expect("publication parses");
        let private_key = secret(vector.private_key_hex.as_deref().expect("private key"));
        assert_eq!(
            URL_SAFE_NO_PAD.encode(
                signing_public_key(&envelope.signature_suite_id, &private_key).expect("public key")
            ),
            publication.public_key,
            "{}",
            vector.name
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(publication.fingerprint().expect("fingerprint")),
            pinned(vector.pinned.as_ref().expect("pinned")).fingerprint,
            "{}",
            vector.name
        );
        if envelope.signature_suite_id == SignatureSuite::Ed25519V1.id() {
            assert_eq!(
                sign_with_suite(
                    &envelope.signature_suite_id,
                    &private_key,
                    &vector.context,
                    &bytes(&vector.message_hex)
                ),
                Ok(envelope.signature.clone()),
                "{}",
                vector.name
            );
        }
        assert_eq!(verify(vector), Ok(()), "{}", vector.name);
    }
}

#[test]
fn hedged_hybrid_signatures_differ_and_verify() {
    let vector = vectors("positive")
        .into_iter()
        .find(|vector| vector.name.starts_with("palladin-ed25519-mldsa65-v1"))
        .expect("hybrid vector");
    let envelope = vector.envelope.as_ref().expect("envelope");
    let private_key = secret(vector.private_key_hex.as_deref().expect("private key"));
    let message = bytes(&vector.message_hex);
    let first = sign_with_suite(
        &envelope.signature_suite_id,
        &private_key,
        &vector.context,
        &message,
    )
    .expect("signs");
    let second = sign_with_suite(
        &envelope.signature_suite_id,
        &private_key,
        &vector.context,
        &message,
    )
    .expect("signs");
    assert_ne!(first, second);
    assert_ne!(first, envelope.signature);
    for signature in [first, second] {
        assert_eq!(
            verify_with_suite(
                &pinned(vector.pinned.as_ref().expect("pinned")),
                &publication(vector.publication.as_ref().expect("publication")).expect("parses"),
                &envelope.signature_suite_id,
                &signature,
                &vector.context,
                &message,
            ),
            Ok(())
        );
    }
}

#[test]
fn negative_vectors_fail_closed_with_their_exact_code() {
    let negative = vectors("negative");
    assert_eq!(negative.len(), 35);
    for vector in &negative {
        let result = if vector.operation.as_deref() == Some("sign") {
            sign_with_suite(
                vector.signature_suite_id.as_deref().expect("suite"),
                &secret(vector.private_key_hex.as_deref().expect("private key")),
                &vector.context,
                &bytes(&vector.message_hex),
            )
            .map(|_| ())
        } else {
            verify(vector)
        };
        assert_eq!(
            result.err().map(SignatureSuiteError::code),
            vector.expected_error.as_deref(),
            "{}",
            vector.name
        );
    }
}

#[test]
fn vendored_contract_files_match_pinned_digests() {
    let digest = |bytes: &str| hex::encode(Sha256::digest(bytes.as_bytes()));
    assert_eq!(
        digest(REGISTRY),
        "8509233f9aa0d445ff78529e1715b99309cd5af97c2b3aceef7d0a02dbf7b83d"
    );
    assert_eq!(
        digest(VECTORS),
        "082a520bf9b3d1bf3dbba6e8346815844ec0f1435ead38a32e6f90be0ec3ed00"
    );
    assert_eq!(
        digest(HYBRID_SUITE),
        "71c9cd02420d6d6adbd6d605df500e8e0e9f3b881b9f092d47fe5ac6dbf6aa11"
    );
    assert_eq!(
        digest(CLASSIC_SUITE),
        "ce30fd585d5011b204ffaaa8d175a993988ee1333a16faa918d7f8e47a4f4479"
    );
}
