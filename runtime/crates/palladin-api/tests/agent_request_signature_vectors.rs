//! palladin-protocol `contracts/agent-request-signature/v2`: the runtime reproduces the hybrid
//! signing key, both continuity statements and signatures, and every request transcript, and the
//! hybrid request signatures verify.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use palladin_api::{canonical_request, canonical_request_v2};
use palladin_crypto::{
    Ed25519Identity, HybridSigningIdentity, PinnedSigningKey, SIGNATURE_SUITE_ED25519_MLDSA65_V1,
    SigningKeyPublication, signing_key_continuity_statement, verify_with_suite,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../../contracts/agent-request-signature/v2/fixture.json");
const CONTRACT: &str = include_str!("../../../contracts/agent-request-signature/v2/contract.json");
const CONTEXT: &str = "PLDNV2SIG:AGENT-REQUEST:";

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().expect(key)
}

fn identities(fixture: &Value) -> (Ed25519Identity, HybridSigningIdentity) {
    (
        Ed25519Identity::from_seed(hex::decode(text(fixture, "ed25519SeedHex")).expect("seed"))
            .expect("Ed25519"),
        HybridSigningIdentity::from_secure_storage(
            hex::decode(text(fixture, "hybridPrivateKeyHex")).expect("hybrid"),
        )
        .expect("hybrid"),
    )
}

#[test]
fn vendored_files_match_pinned_digests() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURE.as_bytes())),
        "a78682cc646cff71c63c043e38c1fb671f9ece65fdeddb82dc860e4c263e3dd4"
    );
    assert_eq!(
        hex::encode(Sha256::digest(CONTRACT.as_bytes())),
        "9de6229dd945a399127ce8d13f20779c63299c1760900e948c43a2f61b2b6515"
    );
}

#[test]
fn runtime_reproduces_the_hybrid_key_and_both_continuity_proofs() {
    let fixture = fixture();
    let (ed25519, hybrid) = identities(&fixture);
    assert_eq!(
        text(&fixture, "ed25519PublicKey"),
        STANDARD.encode(ed25519.public_key())
    );
    let publication: SigningKeyPublication =
        serde_json::from_value(fixture["hybridSigningKey"].clone()).expect("publication");
    assert_eq!(publication, hybrid.publication());
    for case in ["rotation", "pairing"] {
        let case = &fixture[case];
        let subject = Uuid::parse_str(text(case, "subjectId")).expect("subject");
        let statement = signing_key_continuity_statement(
            subject.as_bytes(),
            ed25519.public_key(),
            &publication,
        )
        .expect("statement");
        assert_eq!(hex::encode(&statement), text(case, "statementHex"));
        let signature = ed25519
            .sign_signing_key_continuity(subject.as_bytes(), &hybrid)
            .expect("continuity");
        assert_eq!(
            URL_SAFE_NO_PAD.encode(signature),
            text(&case["successor"], "continuitySignature")
        );
        assert_eq!(
            text(&case["successor"], "publicKey"),
            publication.public_key
        );
    }
}

#[test]
fn runtime_transcripts_match_and_hybrid_request_signatures_verify() {
    let fixture = fixture();
    let (ed25519, hybrid) = identities(&fixture);
    let publication = hybrid.publication();
    let pinned = PinnedSigningKey {
        signature_suite_id: publication.signature_suite_id.clone(),
        key_kind: publication.key_kind,
        key_version: publication.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(publication.fingerprint().expect("fingerprint")),
    };
    for request in fixture["requests"].as_array().expect("requests") {
        let timestamp = request["timestamp"].as_u64().expect("timestamp");
        let (method, path, nonce, body) = (
            text(request, "method"),
            text(request, "pathWithQuery"),
            text(request, "nonce"),
            text(request, "body").as_bytes(),
        );
        let headers = &request["headers"];
        if headers.get("version").is_none() {
            let transcript =
                canonical_request(method, path, timestamp, nonce, body).expect("legacy");
            assert_eq!(transcript, text(request, "transcript"));
            VerifyingKey::from_bytes(ed25519.public_key())
                .expect("key")
                .verify(
                    transcript.as_bytes(),
                    &Signature::from_slice(
                        &STANDARD.decode(text(headers, "signature")).expect("b64"),
                    )
                    .expect("signature"),
                )
                .expect("legacy signature");
            continue;
        }
        let subject = Uuid::parse_str(text(request, "subjectId")).expect("subject");
        let transcript = canonical_request_v2(
            SIGNATURE_SUITE_ED25519_MLDSA65_V1,
            &subject,
            method,
            path,
            timestamp,
            nonce,
            body,
        )
        .expect("transcript");
        assert_eq!(
            transcript,
            text(request, "transcript"),
            "{}",
            text(request, "name")
        );
        verify_with_suite(
            &pinned,
            &publication,
            text(headers, "suite"),
            text(headers, "signature"),
            CONTEXT,
            transcript.as_bytes(),
        )
        .expect("hybrid request signature");
    }
}
