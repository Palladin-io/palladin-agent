//! palladin-protocol `contracts/client-signing-keys/v1`: the runtime reproduces every transcript,
//! accepts every positive vector and rejects every negative vector with its contract error.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_crypto::{
    AgentIdentityBinding, AgentSigningKeyPins, AgentWrappedVaultKey, ClientSigningKeyError,
    CryptoError, OrganizationApproverManifest, PinnedApproverTrust, PinnedSigningKey,
    PinnedVaultTrust, RecipientPublicKey, ScriptExecutionEncryptedPackage, SignatureProfile,
    SignatureSuite, SigningKeyPublication, SubmissionError, VaultManifestV2,
    VaultSigningKeyChainItem, pin_signing_key, vault_manifest_transcript,
    vault_signing_key_continuity_transcript, verify_agent_wrapped_vault_key_producer,
    verify_approver_manifest_chain, verify_current_manifest, verify_vault_manifest,
    verify_vault_producer_signature, walk_vault_signing_key_chain,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../../contracts/client-signing-keys/v1/fixture.json");
const CONTRACT: &str = include_str!("../../../contracts/client-signing-keys/v1/contract.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture")
}

fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).expect("fixture shape")
}

fn uuid(value: &Value) -> Uuid {
    Uuid::parse_str(value.as_str().expect("uuid")).expect("uuid")
}

fn scope(fixture: &Value) -> (Uuid, Uuid) {
    (
        uuid(&fixture["scope"]["organizationId"]),
        uuid(&fixture["scope"]["vaultId"]),
    )
}

fn vault_key(fixture: &Value, vector: &Value) -> SigningKeyPublication {
    let version = vector["vaultKeyVersion"]
        .as_u64()
        .expect("version")
        .to_string();
    parse(&fixture["vaultKeys"][version])
}

fn pin(publication: &Value) -> PinnedSigningKey {
    pin_signing_key(&parse(publication)).expect("pin")
}

/// Agent keys as the runtime holds them: the previous generation only with a continuity proof.
fn agent_keys(fixture: &Value, vector: &Value) -> ([u8; 32], AgentSigningKeyPins) {
    let set = &fixture["agentKeySets"][vector["agentKeys"].as_str().expect("set")];
    let ed25519: SigningKeyPublication = parse(&set["ed25519"]);
    let previous = (set["previousHasContinuity"] == true).then(|| pin(&set["previous"]));
    (
        ed25519.fingerprint().expect("Ed25519 fingerprint"),
        AgentSigningKeyPins {
            current: pin(&set["current"]),
            previous,
        },
    )
}

fn without(object: &Value, field: &str) -> Vec<u8> {
    let mut object = object.as_object().expect("object").clone();
    object.remove(field);
    serde_jcs::to_vec(&Value::Object(object)).expect("canonical")
}

fn walk(fixture: &Value, vector: &Value) -> Result<SigningKeyPublication, ClientSigningKeyError> {
    let chain: Vec<VaultSigningKeyChainItem> =
        parse(vector.get("chain").unwrap_or(&fixture["vaultChain"]));
    let (organization_id, vault_id) = scope(fixture);
    walk_vault_signing_key_chain(
        &parse(&vector["pin"]),
        &chain,
        organization_id,
        vault_id,
        u32::try_from(vector["targetVersion"].as_u64().expect("target")).expect("u32"),
    )
}

fn verify_manifest(fixture: &Value, vector: &Value) -> Result<(), ClientSigningKeyError> {
    let (ed25519, pins) = agent_keys(fixture, vector);
    verify_vault_manifest(
        &vault_key(fixture, vector),
        &ed25519,
        &pins,
        &parse(&vector["manifest"]),
    )
}

fn producer(kind: &str) -> SignatureProfile {
    match kind {
        "agentWrappedVaultKey" => SignatureProfile::AgentWrappedVaultKey,
        "scriptExecutionPackage" => SignatureProfile::ScriptExecutionPackage,
        other => panic!("unknown producer kind {other}"),
    }
}

fn verify_producer(fixture: &Value, vector: &Value) -> Result<(), ClientSigningKeyError> {
    let object = &vector["object"];
    let text = |field: &str| object[field].as_str().expect(field);
    verify_vault_producer_signature(
        &vault_key(fixture, vector),
        producer(vector["kind"].as_str().expect("kind")),
        object["signatureSuiteId"].as_str(),
        u32::try_from(object["vaultSigningKeyVersion"].as_u64().expect("version")).expect("u32"),
        text("vaultSigningKeyFingerprint"),
        text("producerSignature"),
        &without(object, "producerSignature"),
    )
}

fn approver_pin(vector: &Value) -> PinnedApproverTrust {
    let pin = &vector["pin"];
    let first = &vector["manifests"][0];
    let decode = |value: &Value| {
        URL_SAFE_NO_PAD
            .decode(value.as_str().expect("base64url"))
            .expect("base64url")
    };
    let message_public_key = RecipientPublicKey::new(
        first["messageKeySuiteId"].as_str().expect("message suite"),
        decode(&first["messagePublicKey"]),
    )
    .expect("message key");
    let pinned = PinnedApproverTrust {
        organization_id: uuid(&first["organizationId"]),
        key_version: u32::try_from(pin["keyVersion"].as_u64().expect("version")).expect("u32"),
        manifest_revision: pin["manifestRevision"]
            .as_str()
            .expect("revision")
            .parse()
            .expect("revision"),
        signing_key_suite: SignatureSuite::from_id(
            pin["signatureSuiteId"].as_str().expect("suite"),
        )
        .expect("suite"),
        signing_public_key: decode(&pin["signingPublicKey"]),
        message_public_key,
    };
    assert_eq!(
        URL_SAFE_NO_PAD.encode(pinned.message_key_fingerprint()),
        pin["messageKeyFingerprint"]
            .as_str()
            .expect("message fingerprint")
    );
    pinned
}

/// The production chain, including the message key binding the fixture now satisfies.
fn verify_approvers(vector: &Value) -> Result<PinnedApproverTrust, SubmissionError> {
    let pin = approver_pin(vector);
    let manifests = vector["manifests"]
        .as_array()
        .expect("manifests")
        .iter()
        .map(OrganizationApproverManifest::from_value)
        .collect::<Result<Vec<_>, _>>()?;
    verify_approver_manifest_chain(&manifests, pin.organization_id, Some(&pin))
        .map(|pin| pin.expect("pinned"))
}

/// The submission runtime's own error vocabulary for each contract code.
fn approver_codes(contract_code: &str) -> &'static [&'static str] {
    match contract_code {
        "malformed-object" => &[
            "invalid-field",
            "unknown-field",
            "missing-field",
            "unsupported-version",
        ],
        "malformed-publication" => &["invalid-field"],
        "unsupported-suite" => &["manifest-unsupported-suite"],
        "suite-mismatch" => &["manifest-suite-mismatch"],
        "signer-mismatch" => &[
            "manifest-fingerprint-mismatch",
            "manifest-signature-invalid",
        ],
        "malformed-signature" | "verification-failed" => &["manifest-signature-invalid"],
        "legacy-format-rejected" => &["manifest-legacy-format-rejected"],
        "continuity-invalid" => &["manifest-continuity-invalid"],
        "continuity-missing" => &["manifest-key-version-skip"],
        "reintroduction-required" => &["manifest-reintroduction-required"],
        "rollback-revision" => &["manifest-rollback"],
        "key-reuse" => &["manifest-key-reuse"],
        other => panic!("unmapped contract code {other}"),
    }
}

/// The identity a runtime with the vector's Agent keys holds for the manifest's scope.
fn manifest_identity(
    fixture: &Value,
    vector: &Value,
    manifest: &VaultManifestV2,
) -> AgentIdentityBinding {
    let (ed25519_fingerprint, signing_keys) = agent_keys(fixture, vector);
    AgentIdentityBinding {
        organization_id: Uuid::parse_str(&manifest.organization_id).expect("organization"),
        agent_id: Uuid::parse_str(&manifest.agent_id).expect("agent"),
        encryption_fingerprint: URL_SAFE_NO_PAD
            .decode(&manifest.agent_x25519_fingerprint)
            .expect("fingerprint")
            .try_into()
            .expect("32 bytes"),
        previous_encryption_fingerprint: None,
        ed25519_fingerprint,
        signing_keys,
    }
}

#[test]
fn vendored_files_match_pinned_digests() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURE.as_bytes())),
        "2e41c13dc141face025b88d76fcfa5ee0ed233b4ecfdb0c22daedfe2dd2c39f4"
    );
    assert_eq!(
        hex::encode(Sha256::digest(CONTRACT.as_bytes())),
        "4fe42dad64b99627a7ba0354a6175ac3237d222385aa915f7ef6bb27a4c7b58c"
    );
}

#[test]
fn every_positive_vector_verifies_and_reproduces_its_transcript() {
    let fixture = fixture();
    let vectors = fixture["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 17);
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        match vector["kind"].as_str().expect("kind") {
            "vaultChain" => {
                let reached =
                    walk(&fixture, vector).unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(
                    reached,
                    parse::<SigningKeyPublication>(&vector["expected"]),
                    "{name}"
                );
                if let Some(expected) = vector["continuityTranscriptHex"].as_str() {
                    let generation = |version: u32| -> SigningKeyPublication {
                        parse::<Vec<VaultSigningKeyChainItem>>(&fixture["vaultChain"])
                            .into_iter()
                            .find(|item| item.key_version == version)
                            .expect("generation")
                            .publication()
                    };
                    let (organization_id, vault_id) = scope(&fixture);
                    let transcript = vault_signing_key_continuity_transcript(
                        organization_id,
                        vault_id,
                        &generation(reached.key_version - 1),
                        &reached,
                    )
                    .expect("transcript");
                    assert_eq!(hex::encode(&transcript), expected, "{name}");
                }
            }
            "manifest" => {
                verify_manifest(&fixture, vector).unwrap_or_else(|error| panic!("{name}: {error}"));
                let manifest: VaultManifestV2 = parse(&vector["manifest"]);
                let anchor = PinnedVaultTrust::new(
                    Uuid::parse_str(&manifest.vault_id).expect("vault"),
                    vault_key(&fixture, vector),
                    1,
                    1,
                )
                .expect("anchor");
                verify_current_manifest(
                    &manifest,
                    &manifest_identity(&fixture, vector, &manifest),
                    &anchor,
                    &[],
                )
                .unwrap_or_else(|error| panic!("{name}: production path {error}"));
                if let Some(expected) = vector["transcriptHex"].as_str() {
                    let manifest: VaultManifestV2 = parse(&vector["manifest"]);
                    assert_eq!(
                        hex::encode(vault_manifest_transcript(&manifest).expect("transcript")),
                        expected,
                        "{name}"
                    );
                }
            }
            "approverChain" => {
                let reached =
                    verify_approvers(vector).unwrap_or_else(|error| panic!("{name}: {error}"));
                let last = vector["manifests"]
                    .as_array()
                    .expect("manifests")
                    .last()
                    .expect("last");
                assert_eq!(
                    reached.signing_key_suite,
                    SignatureSuite::Ed25519MlDsa65V1,
                    "{name}"
                );
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(reached.signing_key_fingerprint()),
                    last["signingKeyFingerprint"].as_str().expect("fingerprint"),
                    "{name}"
                );
                if let Some(expected) = vector["transcriptHex"].as_str() {
                    let mut transcript = b"PLDNSUB1SIG:APPROVER-MANIFEST:".to_vec();
                    transcript.extend_from_slice(&2_u16.to_be_bytes());
                    let mut unsigned = vector["manifests"][0]
                        .as_object()
                        .expect("manifest")
                        .clone();
                    unsigned.remove("signature");
                    unsigned.remove("continuitySignature");
                    transcript.extend_from_slice(
                        &serde_jcs::to_vec(&Value::Object(unsigned)).expect("canonical"),
                    );
                    assert_eq!(hex::encode(transcript), expected, "{name}");
                }
            }
            kind => {
                verify_producer(&fixture, vector).unwrap_or_else(|error| panic!("{name}: {error}"));
                if let Some(expected) = vector["transcriptHex"].as_str() {
                    let context = match kind {
                        "agentWrappedVaultKey" => "PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:",
                        _ => "PLDNV2SIG:SCRIPT-EXECUTION-PACKAGE:",
                    };
                    let mut transcript = context.as_bytes().to_vec();
                    transcript.extend_from_slice(&2_u16.to_be_bytes());
                    transcript.extend_from_slice(&without(&vector["object"], "producerSignature"));
                    assert_eq!(hex::encode(&transcript), expected, "{name}");
                }
            }
        }
    }
}

#[test]
fn every_negative_vector_fails_with_its_contract_error() {
    let fixture = fixture();
    let negatives = fixture["negative"].as_array().expect("negative");
    assert_eq!(negatives.len(), 58);
    for vector in negatives {
        let name = vector["name"].as_str().expect("name");
        let expected = vector["expectedError"].as_str().expect("error");
        match vector["kind"].as_str().expect("kind") {
            "approverChain" => {
                let error = verify_approvers(vector).expect_err(name);
                assert!(
                    approver_codes(expected).contains(&error.code()),
                    "{name}: {} is not {expected}",
                    error.code()
                );
            }
            kind => {
                let error = match kind {
                    "vaultChain" => walk(&fixture, vector).map(|_| ()),
                    "manifest" => verify_manifest(&fixture, vector),
                    _ => verify_producer(&fixture, vector),
                }
                .expect_err(name);
                assert_eq!(error.to_string(), expected, "{name}");
            }
        }
    }
}

/// The transport package carries `signatureSuiteId` as a direct field, so the typed package
/// serializes to exactly the signed object and its transport AAD covers the suite.
#[test]
fn hybrid_script_package_round_trips_the_signed_transport_fields() {
    let fixture = fixture();
    let vector = fixture["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|vector| vector["name"] == "scriptExecutionPackage-hybrid")
        .expect("vector");
    let package: ScriptExecutionEncryptedPackage = parse(&vector["object"]);
    assert_eq!(
        package.signature_suite_id.as_deref(),
        Some("palladin-ed25519-mldsa65-v1")
    );
    assert_eq!(
        serde_json::to_value(&package).expect("package"),
        vector["object"]
    );
}

fn named<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .chain(fixture["negative"].as_array().expect("negative"))
        .find(|vector| vector["name"] == name)
        .unwrap_or_else(|| panic!("{name}"))
}

/// A pinned Ed25519 Vault signing key reaches a manifest signed two generations later only
/// through the complete chain, and re-pins to that generation; a missing middle link fails closed.
#[test]
fn anchored_manifest_walks_the_chain_and_a_missing_link_fails_closed() {
    let fixture = fixture();
    let vector = named(&fixture, "manifest-hybrid-after-k-plus-2");
    let manifest: VaultManifestV2 = parse(&vector["manifest"]);
    let identity = manifest_identity(&fixture, vector, &manifest);
    let (_, vault_id) = scope(&fixture);
    let anchor = PinnedVaultTrust::new(vault_id, parse(&fixture["vaultKeys"]["1"]), 14, 6)
        .expect("Ed25519 anchor");
    let chain: Vec<VaultSigningKeyChainItem> = parse(&fixture["vaultChain"]);

    let advanced =
        verify_current_manifest(&manifest, &identity, &anchor, &chain).expect("k to k + 2");
    assert_eq!(
        advanced.signing_key,
        parse::<SigningKeyPublication>(&fixture["vaultKeys"]["3"])
    );
    assert_eq!(advanced.manifest_signing_key_version(), 3);
    assert_eq!(advanced.manifest_revision, 15);
    verify_current_manifest(&manifest, &identity, &advanced, &[]).expect("re-pinned key");

    let without_middle = [chain[0].clone(), chain[2].clone()];
    assert_eq!(
        verify_current_manifest(&manifest, &identity, &anchor, &without_middle),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify_current_manifest(&manifest, &identity, &anchor, &[]),
        Err(CryptoError::AuthenticationFailed)
    );

    // After the pin moved to the hybrid key, the frozen format is never current input again.
    let mut downgraded: VaultManifestV2 =
        parse(&named(&fixture, "manifest-frozen-before-migration")["manifest"]);
    downgraded.manifest_revision = "16".to_owned();
    downgraded.manifest_signing_key_version = 3;
    assert_eq!(
        verify_current_manifest(&downgraded, &identity, &advanced, &chain),
        Err(CryptoError::AuthenticationFailed)
    );
}

/// The production wrapper type omits every absent descriptor field and unselected scope
/// identifier exactly as real producers sign it (key-wrapper v1 `absentFields`).
#[test]
fn agent_wrapped_vault_key_vectors_verify_through_the_production_type() {
    let fixture = fixture();
    for name in [
        "agentWrappedVaultKey-hybrid",
        "agentWrappedVaultKey-frozen-before-migration",
    ] {
        let vector = named(&fixture, name);
        let wrapped: AgentWrappedVaultKey = parse(&vector["object"]);
        verify_agent_wrapped_vault_key_producer(&wrapped, &vault_key(&fixture, vector))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    for vector in fixture["negative"]
        .as_array()
        .expect("negative")
        .iter()
        .filter(|vector| vector["kind"] == "agentWrappedVaultKey")
    {
        let name = vector["name"].as_str().expect("name");
        let rejected = serde_json::from_value::<AgentWrappedVaultKey>(vector["object"].clone())
            .map_or(true, |wrapped| {
                verify_agent_wrapped_vault_key_producer(&wrapped, &vault_key(&fixture, vector))
                    .is_err()
            });
        assert!(rejected, "{name}");
    }

    let hybrid = &named(&fixture, "agentWrappedVaultKey-hybrid")["object"];
    for (path, field) in [
        ("/wrappedVaultKey/descriptor", "memberKeyGeneration"),
        ("/wrappedVaultKey/descriptor", "parentDescriptorHash"),
        ("/wrappedVaultKey/descriptor/scope", "entryId"),
        ("/wrappedVaultKey/descriptor/scope", "memberId"),
        ("", "signatureSuiteId"),
    ] {
        let mut explicit_null = hybrid.clone();
        explicit_null
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .expect("object")
            .insert(field.to_owned(), Value::Null);
        assert!(
            serde_json::from_value::<AgentWrappedVaultKey>(explicit_null).is_err(),
            "explicit null {field} must be malformed"
        );
    }
}
