//! palladin-protocol `contracts/agent-structure-signatures/v1`: the runtime reproduces every
//! hybrid transcript, the fixture signatures verify only against the Agent's registered key, and
//! the submission parser rejects the malformed and mismatched vectors.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_crypto::{
    AgentEntrySubmission, AgentSigningAuthority, Ed25519Identity, HybridSigningIdentity,
    PinnedSigningKey, SigningKeyPublication, encrypted_reason_signature_transcript,
    encryption_key_rotation_statement_v2, verify_with_suite,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../../contracts/agent-structure-signatures/v1/fixture.json");
const CONTRACT: &str =
    include_str!("../../../contracts/agent-structure-signatures/v1/contract.json");
const REASON_CONTEXT: &str = "PLDNV2SIG:ENCRYPTED-REASON:";
const ROTATION_CONTEXT: &str = "PLDNV2SIG:AGENT-ENCRYPTION-KEY-ROTATION:";

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().expect(key)
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(value, key)).expect(key)
}

fn array32(value: &Value, key: &str) -> [u8; 32] {
    bytes(value, key).try_into().expect("32 bytes")
}

struct Keys {
    ed25519: [u8; 32],
    hybrid: SigningKeyPublication,
}

impl Keys {
    fn hybrid(&self) -> AgentSigningAuthority<'_> {
        AgentSigningAuthority {
            ed25519: &self.ed25519,
            hybrid: Some(&self.hybrid),
        }
    }

    fn frozen(&self) -> AgentSigningAuthority<'_> {
        AgentSigningAuthority {
            ed25519: &self.ed25519,
            hybrid: None,
        }
    }
}

fn keys(fixture: &Value) -> Keys {
    let ed25519 = Ed25519Identity::from_seed(hex::decode(text(fixture, "ed25519SeedHex")).unwrap())
        .expect("Ed25519");
    let hybrid = HybridSigningIdentity::from_secure_storage(
        hex::decode(text(fixture, "hybridPrivateKeyHex")).unwrap(),
    )
    .expect("hybrid");
    let publication: SigningKeyPublication =
        serde_json::from_value(fixture["keys"]["hybrid"].clone()).expect("publication");
    assert_eq!(publication, hybrid.publication());
    assert_eq!(
        bytes(&fixture["keys"]["ed25519"], "publicKey"),
        ed25519.public_key()
    );
    Keys {
        ed25519: *ed25519.public_key(),
        hybrid: publication,
    }
}

fn vector<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(fixture["negative"].as_array().unwrap())
        .find(|vector| vector["name"] == name)
        .unwrap_or_else(|| panic!("{name}"))
}

fn verify_hybrid(keys: &Keys, signature: &str, context: &str, transcript: &[u8]) -> bool {
    let pinned = PinnedSigningKey {
        signature_suite_id: keys.hybrid.signature_suite_id.clone(),
        key_kind: keys.hybrid.key_kind,
        key_version: keys.hybrid.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(keys.hybrid.fingerprint().unwrap()),
    };
    verify_with_suite(
        &pinned,
        &keys.hybrid,
        &keys.hybrid.signature_suite_id,
        signature,
        context,
        transcript,
    )
    .is_ok()
}

#[test]
fn vendored_files_match_pinned_digests() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURE.as_bytes())),
        "20fa045ca82b0ecfe0b650adde336c7b137f842922d9c747a7887638dd31de43"
    );
    assert_eq!(
        hex::encode(Sha256::digest(CONTRACT.as_bytes())),
        "ced36b05d073ce1f165ec964238052f7415237e806358a25d7b4b28eacd24388"
    );
}

#[test]
fn v3_submission_round_trips_and_verifies_only_with_the_registered_hybrid_key() {
    let fixture = fixture();
    let keys = keys(&fixture);
    let value = &vector(&fixture, "submission-v3-hybrid")["submission"];
    let submission = AgentEntrySubmission::from_value(value).expect("v3");
    assert_eq!(submission.to_value(), *value);
    assert_eq!(
        submission.signing_key(),
        Some(("palladin-ed25519-mldsa65-v1", 2))
    );
    submission
        .verify_agent_signature(keys.hybrid())
        .expect("hybrid signature");
    assert!(submission.verify_agent_signature(keys.frozen()).is_err());

    let frozen = &vector(&fixture, "submission-v2-ed25519-before-rotation")["submission"];
    let frozen = AgentEntrySubmission::from_value(frozen).expect("v2");
    assert_eq!(frozen.signing_key(), None);
    frozen
        .verify_agent_signature(keys.frozen())
        .expect("Ed25519 signature");
}

#[test]
fn submission_negative_vectors_fail_closed() {
    let fixture = fixture();
    let keys = keys(&fixture);
    let rejected_by_parser = [
        "submission-v3-ed25519-suite",
        "submission-v3-unknown-suite",
        "submission-v3-stripped-ed25519-component",
        "submission-v3-ed25519-signature-length",
        "submission-v3-padded-signature",
        "submission-v3-schema-swapped-to-v2",
    ];
    for name in rejected_by_parser {
        assert!(
            AgentEntrySubmission::from_value(&vector(&fixture, name)["submission"]).is_err(),
            "{name}"
        );
    }
    for name in [
        "submission-v3-from-ed25519-agent",
        "submission-v3-ed25519-key-version",
        "submission-v3-signed-by-another-agent",
        "submission-v3-tampered-payload",
    ] {
        let vector = vector(&fixture, name);
        let submission = AgentEntrySubmission::from_value(&vector["submission"]).expect(name);
        let authority = if vector["currentKey"] == "hybrid" {
            keys.hybrid()
        } else {
            keys.frozen()
        };
        assert!(
            submission.verify_agent_signature(authority).is_err(),
            "{name}"
        );
    }
}

#[test]
fn reason_transcripts_are_reproduced_and_bound_to_the_hybrid_key() {
    let fixture = fixture();
    let keys = keys(&fixture);
    let parts = &fixture["reasonParts"];
    let transcript = |signing_key: Option<(&str, u32)>, wrapper_suite: &str| {
        encrypted_reason_signature_transcript(
            signing_key,
            &hex::decode(text(parts, "descriptorAadHex")).unwrap(),
            &bytes(parts, "encodedSuitePayload"),
            wrapper_suite,
            &bytes(parts, "encodedSealedKeyPackage"),
        )
        .unwrap()
    };
    let hybrid = vector(&fixture, "reason-hybrid");
    let versioned = Some(("palladin-ed25519-mldsa65-v1", 2));
    let signed = transcript(versioned, text(parts, "wrapperSuiteId"));
    assert_eq!(hex::encode(&signed), text(hybrid, "transcriptHex"));
    let signature = text(&hybrid["reason"], "agentSignature");
    assert!(verify_hybrid(&keys, signature, REASON_CONTEXT, &signed));
    assert!(!verify_hybrid(
        &keys,
        signature,
        REASON_CONTEXT,
        &transcript(versioned, "palladin-x25519-sealed-box-v1")
    ));
    assert!(!verify_hybrid(
        &keys,
        signature,
        REASON_CONTEXT,
        &transcript(None, text(parts, "wrapperSuiteId"))
    ));
    let other = text(
        &vector(&fixture, "reason-signed-by-another-agent")["reason"],
        "agentSignature",
    );
    assert!(!verify_hybrid(&keys, other, REASON_CONTEXT, &signed));
}

#[test]
fn rotation_statement_is_reproduced_and_bound_to_agent_and_keys() {
    let fixture = fixture();
    let keys = keys(&fixture);
    let statement = &fixture["rotationStatement"];
    let agent_id = *Uuid::parse_str(text(statement, "agentId"))
        .unwrap()
        .as_bytes();
    let build = |agent_id: &[u8; 16], next: [u8; 32]| {
        encryption_key_rotation_statement_v2(
            "palladin-ed25519-mldsa65-v1",
            2,
            agent_id,
            &array32(statement, "previousFingerprint"),
            "palladin-xwing-v1",
            &next,
        )
        .unwrap()
    };
    let hybrid = vector(&fixture, "rotation-hybrid");
    let signed = build(&agent_id, array32(statement, "nextFingerprint"));
    assert_eq!(hex::encode(&signed), text(hybrid, "transcriptHex"));
    let signature = text(&hybrid["request"], "keyBindingSignature");
    assert!(verify_hybrid(&keys, signature, ROTATION_CONTEXT, &signed));
    assert!(!verify_hybrid(
        &keys,
        signature,
        ROTATION_CONTEXT,
        &build(&[1; 16], array32(statement, "nextFingerprint"))
    ));
    assert!(!verify_hybrid(
        &keys,
        signature,
        ROTATION_CONTEXT,
        &build(&agent_id, array32(statement, "previousFingerprint"))
    ));
    let replayed = text(
        &vector(&fixture, "reason-hybrid")["reason"],
        "agentSignature",
    );
    assert!(!verify_hybrid(&keys, replayed, ROTATION_CONTEXT, &signed));
}
