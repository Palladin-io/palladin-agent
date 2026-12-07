//! Interop fixture for X-Agent-Signature v2 and the Agent signing key continuity statement. The
//! backend verifies the same file (net-backend `tests/Fixtures/AgentRequestSignature`).

use std::path::PathBuf;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use palladin_crypto::{
    Ed25519Identity, HybridSigningIdentity, PinnedSigningKey, SIGNATURE_SUITE_ED25519_MLDSA65_V1,
    SigningKeyPublication, canonical_request_v2, sign_request_v2, signing_key_continuity_statement,
    verify_with_suite,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Fixture {
    note: String,
    agent_id: String,
    ed25519_public_key: String,
    hybrid_signing_key: SigningKeyPublication,
    continuity_statement_hex: String,
    continuity_signature: String,
    request: Request,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    method: String,
    path_with_query: String,
    timestamp: u64,
    nonce: String,
    body: String,
    signature_suite_id: String,
    transcript: String,
    signature: String,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/agent-request-signature/v2/fixture.json")
}

fn identities() -> (Ed25519Identity, HybridSigningIdentity) {
    (
        Ed25519Identity::from_seed(vec![0x21; 32]).expect("Ed25519"),
        HybridSigningIdentity::from_secure_storage(vec![0x42; 64]).expect("hybrid"),
    )
}

#[test]
fn fixture_reproduces_transcripts_and_verifies() {
    let fixture: Fixture =
        serde_json::from_slice(&std::fs::read(fixture_path()).expect("fixture")).expect("json");
    let (ed25519, hybrid) = identities();
    let agent_id = Uuid::parse_str(&fixture.agent_id).expect("agent id");
    assert_eq!(
        fixture.ed25519_public_key,
        STANDARD.encode(ed25519.public_key())
    );
    assert_eq!(fixture.hybrid_signing_key, hybrid.publication());

    let statement = signing_key_continuity_statement(
        agent_id.as_bytes(),
        ed25519.public_key(),
        &fixture.hybrid_signing_key,
    )
    .expect("statement");
    assert_eq!(fixture.continuity_statement_hex, hex::encode(&statement));
    assert_eq!(
        fixture.continuity_signature,
        URL_SAFE_NO_PAD.encode(
            ed25519
                .sign_signing_key_continuity(agent_id.as_bytes(), &hybrid)
                .expect("continuity")
        )
    );

    let request = &fixture.request;
    let transcript = canonical_request_v2(
        &request.signature_suite_id,
        &agent_id,
        &request.method,
        &request.path_with_query,
        request.timestamp,
        &request.nonce,
        request.body.as_bytes(),
    )
    .expect("transcript");
    assert_eq!(request.transcript, transcript);
    let publication = &fixture.hybrid_signing_key;
    let pinned = PinnedSigningKey {
        signature_suite_id: publication.signature_suite_id.clone(),
        key_kind: publication.key_kind,
        key_version: publication.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(publication.fingerprint().expect("fingerprint")),
    };
    verify_with_suite(
        &pinned,
        publication,
        &request.signature_suite_id,
        &request.signature,
        "PLDNV2SIG:AGENT-REQUEST:",
        transcript.as_bytes(),
    )
    .expect("request signature");
    assert!(
        verify_with_suite(
            &pinned,
            publication,
            &request.signature_suite_id,
            &request.signature,
            "PLDNV2SIG:AGENT-REQUEST:",
            transcript
                .replace("/api/agent/signing-key", "/api/agent/signing-kez")
                .as_bytes(),
        )
        .is_err()
    );
}

/// Regenerates the fixture: `cargo test -p palladin-crypto --test agent_request_signature_vectors -- --ignored`.
#[test]
#[ignore = "writes the committed fixture"]
fn write_fixture() {
    let (ed25519, hybrid) = identities();
    let agent_id = Uuid::parse_str("0193a1f2-7b5c-7d4e-9f00-5a1b2c3d4e5f").expect("agent id");
    let publication = hybrid.publication();
    let statement =
        signing_key_continuity_statement(agent_id.as_bytes(), ed25519.public_key(), &publication)
            .expect("statement");
    let continuity_signature = URL_SAFE_NO_PAD.encode(
        ed25519
            .sign_signing_key_continuity(agent_id.as_bytes(), &hybrid)
            .expect("continuity"),
    );
    let body = serde_json::json!({
        "signingKey": {
            "signatureSuiteId": publication.signature_suite_id,
            "keyVersion": publication.key_version,
            "publicKey": publication.public_key,
            "continuitySignature": continuity_signature,
        }
    })
    .to_string();
    let (method, path, timestamp, nonce) = (
        "POST",
        "/api/agent/signing-key",
        1_796_688_000_u64,
        STANDARD.encode([0x5a; 16]),
    );
    let signed = sign_request_v2(
        &agent_id,
        &hybrid,
        method,
        path,
        timestamp,
        &nonce,
        body.as_bytes(),
    )
    .expect("sign");
    assert_eq!(
        signed.signature_suite_id,
        SIGNATURE_SUITE_ED25519_MLDSA65_V1
    );
    let fixture = Fixture {
        note: "Synthetic test data. Keys derive from fixed seeds (Ed25519 0x21*32, hybrid 0x42*64) and must never be used outside tests.".to_owned(),
        agent_id: agent_id.to_string(),
        ed25519_public_key: STANDARD.encode(ed25519.public_key()),
        hybrid_signing_key: publication,
        continuity_statement_hex: hex::encode(&statement),
        continuity_signature,
        request: Request {
            method: method.to_owned(),
            path_with_query: path.to_owned(),
            timestamp,
            nonce: nonce.clone(),
            body: body.clone(),
            signature_suite_id: signed.signature_suite_id.to_owned(),
            transcript: canonical_request_v2(
                signed.signature_suite_id,
                &agent_id,
                method,
                path,
                timestamp,
                &nonce,
                body.as_bytes(),
            )
            .expect("transcript"),
            signature: signed.signature_base64url,
        },
    };
    let path = fixture_path();
    std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
    std::fs::write(
        path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&fixture).expect("json")
        ),
    )
    .expect("write");
}
