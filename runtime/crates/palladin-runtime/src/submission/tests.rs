use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey};
use palladin_api::{ApiClient, SigningContext};
use palladin_core::host::ApiHost;
use palladin_core::public_store::{
    PUBLIC_SCHEMA_VERSION, PublicAgentEntry, PublicDiscoveryCacheCommitment, PublicProfileConfig,
    PublicVaultTrustAnchor,
};
use palladin_core::secret::OrganizationApiKey;
use palladin_credential::generator::{CharacterClass, PasswordPolicy};
use palladin_crypto::{
    AgentEncryptionKeys, AgentSigningIdentity, Ed25519Identity, EncryptionIdentity,
    compute_key_fingerprint, verify_rewrap,
};
use palladin_platform::secure_store::{OperationAuthorization, OperationLease, OperationScope};
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::discovery::LocalDiscoveryIndex;
use crate::{ManifestRevisionPersistence, RuntimeOperation};

mod mcp;

const FIXTURE: &str = include_str!("../../../../contracts/agent-submission/v1/fixture.json");
const ORGANIZATION_ID: &str = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a";
const AGENT_ID: &str = "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b";
const FIXTURE_SUBMISSION_ID: &str = "0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d";

type Handler = Box<dyn FnOnce(&str) -> (u16, String) + Send>;
const DROP_CONNECTION: u16 = 0;
type TrustCase = (
    Vec<Handler>,
    Option<PublicApproverTrustAnchor>,
    Option<&'static str>,
    SubmissionNotSaved,
);

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture")
}

fn seed(name: &str) -> [u8; 32] {
    hex::decode(fixture()["deterministicInputs"][name].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The fixture's pre-suite X25519 key for `name`.
fn legacy_identity(name: &str) -> EncryptionIdentity {
    EncryptionIdentity::from_legacy_storage(Sha512::digest(seed(name))[..32].to_vec()).unwrap()
}

/// A deterministic X-Wing key standing in for the fixture key `name` after migration.
fn box_identity(name: &str) -> EncryptionIdentity {
    let mut stored = b"PLDNEK01".to_vec();
    stored.push(17);
    stored.extend_from_slice(b"palladin-xwing-v1");
    stored.extend_from_slice(&seed(name));
    EncryptionIdentity::from_secure_storage(&stored).unwrap()
}

fn agent_signing() -> Ed25519Identity {
    Ed25519Identity::from_seed(seed("agentEd25519Seed").to_vec()).unwrap()
}

/// Fixture approver manifest `index` re-published as a v2 successor with an X-Wing message key,
/// keeping its signing key and rotation continuity.
fn manifest(index: usize) -> Value {
    let mut manifest = fixture()["approverManifests"][index].clone();
    let version = index + 1;
    let message_key = box_identity(&format!("approverV{version}X25519Seed"));
    let object = manifest.as_object_mut().unwrap();
    let continuity = object.remove("continuitySignature").is_some();
    object.remove("signature");
    object.insert(
        "schema".into(),
        json!("palladin.organization-approver-manifest.v2"),
    );
    object.insert("messageKeySuiteId".into(), json!(message_key.suite_id()));
    object.insert(
        "messagePublicKey".into(),
        json!(URL_SAFE_NO_PAD.encode(message_key.public_key())),
    );
    object.insert(
        "messageKeyFingerprint".into(),
        json!(URL_SAFE_NO_PAD.encode(
            message_key.fingerprint(palladin_crypto::RecipientKeyKind::OrganizationApproverMessage)
        )),
    );
    let canonical = serde_jcs::to_vec(&manifest).unwrap();
    let sign = |domain: &[u8], signer: &str| {
        let mut input = domain.to_vec();
        input.extend_from_slice(&canonical);
        json!(
            URL_SAFE_NO_PAD.encode(
                SigningKey::from_bytes(&seed(signer))
                    .sign(&input)
                    .to_bytes()
            )
        )
    };
    manifest["signature"] = sign(
        b"PLDNSUB1SIG:APPROVER-MANIFEST:\x00\x02",
        &format!("approverV{version}Ed25519Seed"),
    );
    if continuity {
        manifest["continuitySignature"] = sign(
            b"PLDNSUB1SIG:APPROVER-CONTINUITY:\x00\x02",
            &format!("approverV{}Ed25519Seed", version - 1),
        );
    }
    manifest
}

fn manifests_response(manifests: &[Value]) -> String {
    json!({
        "organizationId": ORGANIZATION_ID,
        "agentKeyVersion": 4,
        "agentAccessEpoch": "4",
        "manifests": manifests,
    })
    .to_string()
}

/// Approver-manifest read used as the authority for the Agent's current access.
fn current_access(agent_key_version: u32, agent_access_epoch: &str) -> Handler {
    respond(
        200,
        json!({
            "organizationId": ORGANIZATION_ID,
            "agentKeyVersion": agent_key_version,
            "agentAccessEpoch": agent_access_epoch,
            "manifests": [],
        })
        .to_string(),
    )
}

fn respond(status: u16, body: String) -> Handler {
    Box::new(move |_| (status, body))
}

fn accept_post() -> Handler {
    Box::new(|request| {
        let body = request_body(request);
        (
            201,
            json!({
                "submissionId": body["submissionId"],
                "state": "pending",
                "submissionRevision": "1",
            })
            .to_string(),
        )
    })
}

fn request_body(request: &str) -> Value {
    serde_json::from_str(request.split_once("\r\n\r\n").expect("body").1).expect("JSON body")
}

async fn server(handlers: Vec<Handler>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    tokio::spawn(async move {
        for handler in handlers {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            let (status, body) = handler(&request);
            captured.lock().unwrap().push(request);
            if status == DROP_CONNECTION {
                // Simulates a network failure after the request reached the server.
                continue;
            }
            let response = format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.expect("write");
        }
    });
    (format!("http://{address}"), requests)
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.expect("read");
        assert!(read > 0, "request ended early");
        bytes.extend_from_slice(&buffer[..read]);
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |value| value.trim().parse::<usize>().unwrap());
            if bytes.len() >= end + 4 + length {
                break;
            }
        }
    }
    String::from_utf8(bytes).expect("UTF-8 request")
}

#[derive(Default)]
struct RecordingPersistence {
    anchors: Mutex<Vec<(Option<PublicApproverTrustAnchor>, PublicApproverTrustAnchor)>>,
}

impl ManifestRevisionPersistence for RecordingPersistence {
    fn persist_approver_anchor(
        &self,
        _identity_id: &str,
        expected: Option<&PublicApproverTrustAnchor>,
        next: &PublicApproverTrustAnchor,
        _signing: &AgentSigningIdentity,
        _lease: &OperationLease,
    ) -> Result<(), RuntimeError> {
        self.anchors
            .lock()
            .unwrap()
            .push((expected.cloned(), next.clone()));
        Ok(())
    }

    fn persist_manifest_batch(
        &self,
        _: &str,
        _: &[PublicVaultTrustAnchor],
        _: &[PublicVaultTrustAnchor],
        _: &AgentSigningIdentity,
        _: &OperationLease,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::IntegrityViolation)
    }

    fn load_discovery_cache(
        &self,
        _: &str,
        _: &str,
        _: Option<&PublicDiscoveryCacheCommitment>,
        _: &AgentEncryptionKeys,
    ) -> Result<LocalDiscoveryIndex, RuntimeError> {
        Err(RuntimeError::IntegrityViolation)
    }

    fn persist_discovery_batch(
        &self,
        _: &str,
        _: &str,
        _: &[PublicVaultTrustAnchor],
        _: &[PublicVaultTrustAnchor],
        _: Option<&PublicDiscoveryCacheCommitment>,
        _: &PublicDiscoveryCacheCommitment,
        _: &[u8],
        _: &AgentSigningIdentity,
        _: &OperationLease,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::IntegrityViolation)
    }
}

fn lease() -> OperationLease {
    let scope = OperationScope::new(
        "11111111111111111111111111111111",
        std::iter::empty::<String>(),
    )
    .unwrap();
    OperationAuthorization::for_current_platform(&scope, b"submission-test-operation")
        .unwrap()
        .into_lease()
        .unwrap()
}

fn anchor_from_manifest(manifest: &Value) -> PublicApproverTrustAnchor {
    PublicApproverTrustAnchor {
        organization_id: ORGANIZATION_ID.to_owned(),
        key_version: u32::try_from(manifest["keyVersion"].as_u64().unwrap()).unwrap(),
        manifest_revision: manifest["manifestRevision"].as_str().unwrap().to_owned(),
        signing_key_suite_id: None,
        signing_public_key: manifest["signingPublicKey"].as_str().unwrap().to_owned(),
        message_public_key: manifest["messagePublicKey"].as_str().unwrap().to_owned(),
        message_key_suite_id: manifest["messageKeySuiteId"].as_str().map(str::to_owned),
    }
}

fn test_session<'a>(
    host: &str,
    operation: RuntimeOperation,
    persistence: &'a RecordingPersistence,
    approver_anchor: Option<PublicApproverTrustAnchor>,
    vault_organization: Option<&str>,
) -> RuntimeSession<'a> {
    // Migrated Agent: X-Wing current key, the fixture's X25519 key still opens v1 submissions.
    let encryption = AgentEncryptionKeys::new(
        box_identity("agentX25519Seed"),
        Some(legacy_identity("agentX25519Seed")),
    )
    .unwrap();
    let api = ApiClient::new(
        ApiHost::parse(host).unwrap(),
        OrganizationApiKey::new("pl_submission_fixture".to_owned()),
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            encryption.previous().unwrap().public_key(),
        ),
        "fixture-host",
        Some(SigningContext {
            agent_id: AGENT_ID.to_owned(),
            identity: AgentSigningIdentity::new(agent_signing(), None),
        }),
    )
    .unwrap();
    RuntimeSession {
        profile: PublicAgentEntry {
            name: "fixture".to_owned(),
            identity_id: "11111111111111111111111111111111".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            agent_type: None,
            config_digest: None,
        },
        config: PublicProfileConfig {
            schema_version: PUBLIC_SCHEMA_VERSION,
            identity_id: "11111111111111111111111111111111".to_owned(),
            host: host.to_owned(),
            organization_credential_id: "22222222222222222222222222222222".to_owned(),
            retired_organization_credential_ids: Vec::new(),
            agent_id: Some(AGENT_ID.to_owned()),
            agent_active: true,
            encryption_public_key: None,
            previous_encryption_public_key: None,
            registration_public_key: None,
            signing_public_key: None,
            vault_trust_anchors: vault_organization
                .map(|organization_id| PublicVaultTrustAnchor {
                    organization_id: organization_id.to_owned(),
                    vault_id: "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e".to_owned(),
                    agent_access_epoch: 4,
                    vault_signing_key_suite_id: None,
                    vault_signing_public_key: "A".repeat(43),
                    vault_signing_key_fingerprint: "A".repeat(43),
                    manifest_revision: "1".to_owned(),
                    manifest_signing_key_version: 1,
                    vdk_version: 1,
                })
                .into_iter()
                .collect(),
            discovery_cache: None,
            approver_trust_anchor: approver_anchor,
            signing_key: None,
            binding_signature: String::new(),
        },
        api: std::sync::Arc::new(api),
        encryption,
        lease: lease(),
        operation,
        consumed: AtomicBool::new(false),
        discovery: Arc::new(tokio::sync::Mutex::new(LocalDiscoveryIndex::new())),
        manifest_persistence: Some(persistence),
        profile_signing: Some(AgentSigningIdentity::new(agent_signing(), None)),
        profile_root: std::path::PathBuf::new(),
        mcp_network: palladin_mcp_upstream::Network::public(),
        approver_anchor: Mutex::new(None),
    }
}

fn new_credential_request() -> SubmissionRequest<'static> {
    SubmissionRequest {
        target: SubmissionRequestTarget::New {
            suggested_vault_id: Some("0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e"),
        },
        entry_type: Some(SubmissionEntryType::Credential),
        label: Some("Example Account"),
        url: Some("https://example.invalid/login"),
        username: Some("agent@example.invalid"),
    }
}

fn policy() -> PasswordPolicy {
    PasswordPolicy {
        length: 40,
        ..PasswordPolicy::default()
    }
}

/// Opens a captured POST/PUT body as the approver group and returns the submitted password.
fn approver_password(body: &Value, approver_seed: &str, key_version: u32) -> String {
    let submission = AgentEntrySubmission::from_value(body).expect("strict transport");
    let signing = agent_signing();
    let approver = box_identity(approver_seed);
    let opened = palladin_crypto::open_agent_submission(
        &submission,
        &SubmissionAuthority {
            organization_id: Uuid::parse_str(ORGANIZATION_ID).unwrap(),
            agent_id: Uuid::parse_str(AGENT_ID).unwrap(),
            agent_signing: palladin_crypto::AgentSigningAuthority {
                ed25519: signing.public_key(),
                hybrid: None,
            },
            recipient: SubmissionRecipient::ApproverGroup {
                key_version,
                identity: &approver,
            },
        },
    )
    .expect("approver opens the submitted payload");
    match opened.content {
        SubmissionContent::Credential { password, .. } => password.expose_secret().to_owned(),
        SubmissionContent::Key { value, .. } => value.expose_secret().to_owned(),
    }
}

#[tokio::test]
async fn generated_submission_is_pinned_encrypted_saved_and_never_leaks_the_secret() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        Some(ORGANIZATION_ID),
    );

    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .expect("submission");

    let saved = result.outcome.as_ref().expect("saved");
    assert_eq!(saved.state, "pending");
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /api/agent/approver-manifests HTTP/1.1"));
    assert!(requests[1].starts_with("POST /api/agent/submissions HTTP/1.1"));
    let body = request_body(&requests[1]);
    assert_eq!(
        body["submissionId"].as_str(),
        result.submission_id.as_deref()
    );
    assert_eq!(body["submissionRevision"], "1");
    assert_eq!(body["agentKeyVersion"], 4);
    assert_eq!(body["agentAccessEpoch"], "4");
    assert_eq!(body["approverKeyVersion"], 1);
    assert_eq!(
        body["target"]["suggestedVaultId"],
        "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e"
    );

    let password = approver_password(&body, "approverV1X25519Seed", 1);
    assert_eq!(password.len(), 40);
    for class in [
        CharacterClass::Lowercase,
        CharacterClass::Uppercase,
        CharacterClass::Digit,
    ] {
        assert!(password.chars().any(|character| match class {
            CharacterClass::Lowercase => character.is_ascii_lowercase(),
            CharacterClass::Uppercase => character.is_ascii_uppercase(),
            _ => character.is_ascii_digit(),
        }));
    }
    for request in requests.iter() {
        assert!(
            !request.contains(&password),
            "plaintext never leaves the runtime"
        );
    }
    assert!(!format!("{result:?}").contains(&password));

    let anchors = persistence.anchors.lock().unwrap();
    assert_eq!(*anchors, vec![(None, anchor_from_manifest(&manifest(0)))]);
}

#[tokio::test]
async fn unsatisfiable_policy_is_rejected_before_any_request() {
    let (host, requests) = server(Vec::new()).await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(PasswordPolicy {
                length: 2,
                ..PasswordPolicy::default()
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::PasswordPolicyUnsatisfiable)
    );
    assert!(result.submission_id.is_none());
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invalid_new_requests_are_rejected_before_any_request() {
    let base = new_credential_request();
    let cases = [
        SubmissionRequest {
            url: Some(" "),
            ..base
        },
        SubmissionRequest {
            username: None,
            ..base
        },
        SubmissionRequest {
            label: Some("  "),
            ..base
        },
        SubmissionRequest {
            entry_type: Some(SubmissionEntryType::Key),
            ..base
        },
        SubmissionRequest {
            target: SubmissionRequestTarget::New {
                suggested_vault_id: Some("not-a-uuid"),
            },
            ..base
        },
        SubmissionRequest {
            target: SubmissionRequestTarget::Update {
                vault_id: "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
                entry_id: "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f",
            },
            entry_type: None,
            ..base
        },
    ];
    for request in cases {
        let (host, requests) = server(Vec::new()).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_entry(request, SubmissionSecret::Generate(policy()))
            .await
            .unwrap();
        assert_eq!(
            result.outcome,
            Err(SubmissionNotSaved::InvalidInput),
            "{request:?}"
        );
        assert!(requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn approver_trust_failures_stop_before_secret_generation_or_upload() {
    let mut forged = manifest(1);
    let attacker = SigningKey::from_bytes(&[0x99; 32]);
    forged["signingPublicKey"] = json!(URL_SAFE_NO_PAD.encode(attacker.verifying_key().as_bytes()));
    forged["signingKeyFingerprint"] = json!(URL_SAFE_NO_PAD.encode(compute_key_fingerprint(
        attacker.verifying_key().as_bytes(),
        palladin_crypto::RecipientKeyKind::OrganizationApproverSigning,
    )));
    let mut unsigned = forged.as_object().unwrap().clone();
    unsigned.remove("signature");
    unsigned.remove("continuitySignature");
    let mut input = b"PLDNSUB1SIG:APPROVER-MANIFEST:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&Value::Object(unsigned.clone())).unwrap());
    forged["signature"] = json!(URL_SAFE_NO_PAD.encode(attacker.sign(&input).to_bytes()));
    let mut continuity = b"PLDNSUB1SIG:APPROVER-CONTINUITY:\x00\x02".to_vec();
    continuity.extend(serde_jcs::to_vec(&Value::Object(unsigned)).unwrap());
    forged["continuitySignature"] =
        json!(URL_SAFE_NO_PAD.encode(attacker.sign(&continuity).to_bytes()));

    let cases: Vec<TrustCase> = vec![
        (
            vec![respond(404, json!({ "code": "no-approvers" }).to_string())],
            None,
            None,
            SubmissionNotSaved::NoApprovers,
        ),
        (
            vec![respond(200, manifests_response(&[forged]))],
            Some(anchor_from_manifest(&manifest(0))),
            None,
            SubmissionNotSaved::ApproverKeyUntrusted,
        ),
        (
            vec![respond(200, manifests_response(&[manifest(0)]))],
            Some(anchor_from_manifest(&manifest(1))),
            None,
            SubmissionNotSaved::ApproverKeyUntrusted,
        ),
        (
            vec![respond(200, manifests_response(&[manifest(0)]))],
            None,
            Some("1a1a1a1a-1a1a-4a1a-8a1a-1a1a1a1a1a1a"),
            SubmissionNotSaved::ApproverKeyUntrusted,
        ),
        (
            vec![respond(200, manifests_response(&[]))],
            None,
            None,
            SubmissionNotSaved::ApproverKeyUnavailable,
        ),
        (
            vec![
                respond(503, String::new()),
                respond(503, String::new()),
                respond(503, String::new()),
            ],
            None,
            None,
            SubmissionNotSaved::ServiceUnavailable,
        ),
    ];
    for (handlers, anchor, vault_organization, expected) in cases {
        let count = handlers.len();
        let (host, requests) = server(handlers).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            anchor,
            vault_organization,
        );
        let result = session
            .submit_entry(
                new_credential_request(),
                SubmissionSecret::Generate(policy()),
            )
            .await
            .unwrap();
        assert_eq!(result.outcome, Err(expected));
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), count, "{expected:?}");
        assert!(requests.iter().all(|request| !request.starts_with("POST")));
        assert!(
            persistence.anchors.lock().unwrap().is_empty(),
            "{expected:?}"
        );
    }
}

#[tokio::test]
async fn rotated_approver_key_is_verified_by_continuity_and_the_submission_is_rebuilt_once() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[])),
        respond(409, json!({ "code": "approver-key-rotated" }).to_string()),
        respond(200, manifests_response(&[manifest(1)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let v1 = anchor_from_manifest(&manifest(0));
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        Some(v1.clone()),
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Provided(SecretString::from("human-Provided-Secret-1".to_owned())),
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap();
    assert!(requests[0].starts_with("GET /api/agent/approver-manifests?afterRevision=1 "));
    assert!(requests[2].starts_with("GET /api/agent/approver-manifests?afterRevision=1 "));
    let first = request_body(&requests[1]);
    let second = request_body(&requests[3]);
    assert_eq!(first["approverKeyVersion"], 1);
    assert_eq!(second["approverKeyVersion"], 2);
    assert_eq!(first["submissionId"], second["submissionId"]);
    assert_eq!(
        approver_password(&second, "approverV2X25519Seed", 2),
        "human-Provided-Secret-1"
    );
    assert_eq!(
        *persistence.anchors.lock().unwrap(),
        vec![(Some(v1), anchor_from_manifest(&manifest(1)))]
    );
}

#[tokio::test]
async fn backend_rejections_map_to_value_free_not_saved_codes() {
    for (status, code, expected) in [
        (
            403,
            "update-not-granted",
            SubmissionNotSaved::UpdateNotGranted,
        ),
        (
            409,
            "submission-conflict",
            SubmissionNotSaved::SubmissionConflict,
        ),
        (404, "no-approvers", SubmissionNotSaved::NoApprovers),
        (400, "invalid-input", SubmissionNotSaved::InvalidInput),
        (
            400,
            "unsupported-entry-type",
            SubmissionNotSaved::UnsupportedEntryType,
        ),
        (
            409,
            "agent-key-mismatch",
            SubmissionNotSaved::ServiceUnavailable,
        ),
        (
            409,
            "approver-key-unavailable",
            SubmissionNotSaved::ServiceUnavailable,
        ),
        (
            403,
            "agent-not-active",
            SubmissionNotSaved::ServiceUnavailable,
        ),
    ] {
        let (host, _) = server(vec![
            respond(200, manifests_response(&[manifest(0)])),
            respond(status, json!({ "code": code }).to_string()),
        ])
        .await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_entry(
                new_credential_request(),
                SubmissionSecret::Generate(policy()),
            )
            .await
            .unwrap();
        assert_eq!(result.outcome, Err(expected));
    }
}

#[tokio::test]
async fn ambiguous_post_is_reconciled_by_id_and_never_resent() {
    let reconciled = Arc::new(Mutex::new(String::new()));
    let seen = Arc::clone(&reconciled);
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        Box::new(move |request| {
            *seen.lock().unwrap() = request_body(request)["submissionId"]
                .as_str()
                .unwrap()
                .to_owned();
            (500, String::new())
        }),
        Box::new(move |_| {
            let id = reconciled.lock().unwrap().clone();
            (
                200,
                json!({ "items": [{
                    "submissionId": id, "submissionKind": 1, "entryType": 1,
                    "target": { "kind": "new" }, "state": "pending", "agentUseSuspended": false,
                    "submissionRevision": "1", "approverKeyVersion": 1,
                    "currentApproverKeyVersion": 1, "createdAt": "2026-10-29T08:00:00Z"
                }]})
                .to_string(),
            )
        }),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(result.outcome.unwrap().state, "pending");
    let posts = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.starts_with("POST"))
        .count();
    assert_eq!(posts, 1);

    let (host, _) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(502, String::new()),
        respond(200, json!({ "items": [] }).to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(result.outcome, Err(SubmissionNotSaved::ServiceUnavailable));
    assert!(
        result.submission_id.is_some(),
        "the operator can check the unconfirmed ID"
    );
}

#[tokio::test]
async fn submit_requires_its_exact_operation_authorization() {
    let (host, requests) = server(Vec::new()).await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::GetCredential,
        &persistence,
        None,
        None,
    );
    assert!(matches!(
        session
            .submit_entry(
                new_credential_request(),
                SubmissionSecret::Generate(policy())
            )
            .await,
        Err(RuntimeError::OperationAuthorizationMismatch)
    ));
    assert!(requests.lock().unwrap().is_empty());
}

fn summary(id: &str, approver_key_version: u32, current: u32, state: &str) -> Value {
    json!({
        "submissionId": id, "submissionKind": 2, "entryType": 1,
        "target": { "kind": "update", "vaultId": "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
                    "entryId": "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f", "expectedEntryRevision": "7" },
        "state": state, "agentUseSuspended": false, "submissionRevision": "1",
        "approverKeyVersion": approver_key_version, "currentApproverKeyVersion": current,
        "createdAt": "2026-10-29T08:00:00Z"
    })
}

#[tokio::test]
async fn status_rewraps_pending_submissions_for_a_continuity_verified_rotated_key() {
    let stored = fixture()["submissions"][0].clone();
    let (host, requests) = server(vec![
        respond(
            200,
            json!({ "items": [
                summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending"),
                summary("1d1d1d1d-1d1d-4d1d-8d1d-1d1d1d1d1d1d", 1, 2, "approved"),
            ]})
            .to_string(),
        ),
        respond(200, manifests_response(&[manifest(1)])),
        respond(200, stored.to_string()),
        Box::new(|request| {
            let body = request_body(request);
            (
                200,
                json!({
                    "submissionId": body["submissionId"],
                    "state": "pending",
                    "submissionRevision": body["submissionRevision"],
                })
                .to_string(),
            )
        }),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.expect("status");
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0].rewrap,
        RewrapOutcome::Rewrapped {
            submission_revision: 2
        }
    );
    assert_eq!(items[1].rewrap, RewrapOutcome::NotRequired);
    let requests = requests.lock().unwrap();
    assert!(requests[3].starts_with(&format!(
        "PUT /api/agent/submissions/{FIXTURE_SUBMISSION_ID}/wrap HTTP/1.1"
    )));
    let candidate = AgentEntrySubmission::from_value(&request_body(&requests[3])).unwrap();
    verify_rewrap(
        &AgentEntrySubmission::from_value(&stored).unwrap(),
        &candidate,
        2,
    )
    .expect("re-wrap keeps the payload and advances the revision");
    assert_eq!(
        approver_password(&request_body(&requests[3]), "approverV2X25519Seed", 2),
        "synthetic-Fixture-Only-9!q"
    );
}

#[tokio::test]
async fn submission_inject_delivers_only_a_verified_fresh_own_submission() {
    let stored = fixture()["submissions"][0].clone();
    let (host, requests) = server(vec![
        current_access(4, "4"),
        respond(200, stored.to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::InjectCredential,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let delivered = session
        .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
        .await
        .expect("delivery");
    assert_eq!(delivered.grant_id, FIXTURE_SUBMISSION_ID);
    assert_eq!(delivered.entry_id, "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f");
    assert_eq!(delivered.entry_revision(), 7);
    assert_eq!(delivered.authenticated_domain(), Some("example.invalid"));
    assert_eq!(
        delivered.authenticated_field("credential.username"),
        Some("synthetic-user@example.invalid")
    );
    let plaintext: Value =
        serde_json::from_slice(delivered.expose_for_authorized_operation()).unwrap();
    assert_eq!(plaintext["password"], "synthetic-Fixture-Only-9!q");
    assert!(!format!("{delivered:?}").contains("synthetic-Fixture"));
    let requests = requests.lock().unwrap();
    assert!(requests[0].starts_with("GET /api/agent/approver-manifests?afterRevision=1 "));
    assert!(requests[1].starts_with(&format!(
        "GET /api/agent/submissions/{FIXTURE_SUBMISSION_ID} HTTP/1.1"
    )));
}

#[tokio::test]
async fn submission_inject_rejects_unusable_substituted_or_tampered_submissions() {
    let stored = fixture()["submissions"][0].clone();
    let mut tampered = stored.clone();
    tampered["target"]["entryId"] = json!("1f1f1f1f-1f1f-4f1f-8f1f-1f1f1f1f1f1f");
    let cases: Vec<(String, Handler, &str)> = vec![
        (
            FIXTURE_SUBMISSION_ID.to_owned(),
            respond(403, json!({ "code": "submission-not-usable" }).to_string()),
            "not-usable",
        ),
        (
            "1d1d1d1d-1d1d-4d1d-8d1d-1d1d1d1d1d1d".to_owned(),
            respond(200, stored.to_string()),
            "context-mismatch",
        ),
        (
            FIXTURE_SUBMISSION_ID.to_owned(),
            respond(200, tampered.to_string()),
            "invalid-agent-signature",
        ),
    ];
    for (id, handler, expected) in cases {
        let (host, _) = server(vec![current_access(4, "4"), handler]).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::InjectCredential,
            &persistence,
            Some(anchor_from_manifest(&manifest(0))),
            None,
        );
        let error = session
            .deliver_submission_for_inject(&id)
            .await
            .expect_err(expected);
        match (expected, error) {
            ("not-usable", RuntimeError::SubmissionNotUsable) => {}
            (code, RuntimeError::Submission(error)) if error.code() == code => {}
            (expected, error) => panic!("expected {expected}, got {error:?}"),
        }
    }

    for operation in [
        RuntimeOperation::GetCredential,
        RuntimeOperation::ExecWithCredential,
    ] {
        let (host, requests) = server(Vec::new()).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            operation,
            &persistence,
            Some(anchor_from_manifest(&manifest(0))),
            None,
        );
        assert!(matches!(
            session
                .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
                .await,
            Err(RuntimeError::OperationAuthorizationMismatch)
        ));
        assert!(requests.lock().unwrap().is_empty());
    }
}

#[test]
fn request_digest_binds_every_non_secret_field_and_the_secret_source() {
    let base = new_credential_request();
    let digest = base.digest(true);
    assert_ne!(digest, base.digest(false));
    for changed in [
        SubmissionRequest {
            label: Some("Other"),
            ..base
        },
        SubmissionRequest {
            url: Some("https://other.invalid"),
            ..base
        },
        SubmissionRequest {
            username: Some("other"),
            ..base
        },
        SubmissionRequest {
            entry_type: Some(SubmissionEntryType::Key),
            ..base
        },
        SubmissionRequest {
            target: SubmissionRequestTarget::New {
                suggested_vault_id: None,
            },
            ..base
        },
    ] {
        assert_ne!(changed.digest(true), digest, "{changed:?}");
    }
}

const VAULT_ID: &str = "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e";
const ENTRY_ID: &str = "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f";

fn submission_target(entry_revision: &str) -> String {
    json!({
        "vaultId": VAULT_ID,
        "entryId": ENTRY_ID,
        "entryRevision": entry_revision,
    })
    .to_string()
}

fn update_request<'a>(
    entry_type: SubmissionEntryType,
    label: Option<&'a str>,
    url: Option<&'a str>,
    username: Option<&'a str>,
) -> SubmissionRequest<'a> {
    SubmissionRequest {
        target: SubmissionRequestTarget::Update {
            vault_id: VAULT_ID,
            entry_id: ENTRY_ID,
        },
        entry_type: Some(entry_type),
        label,
        url,
        username,
    }
}

/// Opens an uploaded body as the approver and returns the exact decrypted `{label?, content}`.
fn approver_payload(body: &Value) -> Value {
    let submission = AgentEntrySubmission::from_value(body).expect("strict transport");
    let signing = agent_signing();
    let approver = box_identity("approverV1X25519Seed");
    let opened = palladin_crypto::open_agent_submission(
        &submission,
        &SubmissionAuthority {
            organization_id: Uuid::parse_str(ORGANIZATION_ID).unwrap(),
            agent_id: Uuid::parse_str(AGENT_ID).unwrap(),
            agent_signing: palladin_crypto::AgentSigningAuthority {
                ed25519: signing.public_key(),
                hybrid: None,
            },
            recipient: SubmissionRecipient::ApproverGroup {
                key_version: 1,
                identity: &approver,
            },
        },
    )
    .expect("approver opens");
    let mut content = serde_json::Map::new();
    match opened.content {
        SubmissionContent::Credential {
            username,
            password,
            url,
            notes,
        } => {
            content.insert("password".into(), json!(password.expose_secret()));
            if let Some(username) = username {
                content.insert("username".into(), json!(username.expose_secret()));
            }
            if let Some(url) = url {
                content.insert("url".into(), json!(url));
            }
            assert!(notes.is_none());
        }
        SubmissionContent::Key { value, url, notes } => {
            content.insert("value".into(), json!(value.expose_secret()));
            if let Some(url) = url {
                content.insert("url".into(), json!(url));
            }
            assert!(notes.is_none());
        }
    }
    json!({ "label": opened.label, "content": content })
}

fn assert_never_requested_credential_delivery(requests: &[String]) {
    for request in requests {
        let line = request.lines().next().unwrap_or_default();
        assert!(
            !line.contains("/credential") && !line.contains("/request-access"),
            "{line}"
        );
    }
}

#[tokio::test]
async fn update_with_generated_secret_uploads_only_the_new_password() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(200, submission_target("7")),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            update_request(SubmissionEntryType::Credential, None, None, None),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(result.kind, SubmissionKind::Update);
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET /api/agent/approver-manifests "));
    assert!(requests[1].starts_with(&format!(
        "GET /api/agent/vaults/{VAULT_ID}/entries/{ENTRY_ID}/submission-target HTTP/1.1"
    )));
    assert!(requests[2].starts_with("POST /api/agent/submissions "));
    assert_never_requested_credential_delivery(&requests);

    let body = request_body(&requests[2]);
    assert_eq!(body["submissionKind"], 2);
    assert_eq!(body["entryType"], 1);
    assert_eq!(
        body["target"],
        json!({ "kind": "update", "vaultId": VAULT_ID, "entryId": ENTRY_ID, "expectedEntryRevision": "7" })
    );
    let payload = approver_payload(&body);
    let password = payload["content"]["password"].as_str().unwrap().to_owned();
    assert_eq!(password.len(), 40);
    assert_eq!(
        payload,
        json!({ "label": null, "content": { "password": password } }),
        "an update carries exactly the changed password"
    );
    for request in &requests {
        assert!(!request.contains(&password));
    }
}

#[tokio::test]
async fn update_with_prompted_secret_carries_only_the_provided_optional_fields() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(200, submission_target("12")),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            update_request(
                SubmissionEntryType::Credential,
                Some("Renamed Account"),
                Some("https://example.invalid/new-login"),
                Some("renamed@example.invalid"),
            ),
            SubmissionSecret::Provided(SecretString::from("human-Provided-Secret-2".to_owned())),
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap().clone();
    assert_never_requested_credential_delivery(&requests);
    let body = request_body(&requests[2]);
    assert_eq!(body["target"]["expectedEntryRevision"], "12");
    assert_eq!(
        approver_payload(&body),
        json!({
            "label": "Renamed Account",
            "content": {
                "password": "human-Provided-Secret-2",
                "username": "renamed@example.invalid",
                "url": "https://example.invalid/new-login",
            }
        })
    );
}

#[tokio::test]
async fn update_of_a_key_uses_the_asserted_type() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(200, submission_target("3")),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            update_request(SubmissionEntryType::Key, None, None, None),
            SubmissionSecret::Provided(SecretString::from("new-api-token".to_owned())),
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let body = request_body(&requests.lock().unwrap()[2]);
    assert_eq!(body["entryType"], 0);
    assert_eq!(
        approver_payload(&body),
        json!({ "label": null, "content": { "value": "new-api-token" } })
    );
}

#[tokio::test]
async fn update_target_failures_never_upload_or_deliver_a_credential() {
    let cases: Vec<(
        Vec<Handler>,
        SubmissionRequest<'static>,
        Result<(), SubmissionNotSaved>,
    )> = vec![
        (
            vec![respond(
                403,
                json!({ "code": "update-not-granted" }).to_string(),
            )],
            update_request(SubmissionEntryType::Credential, None, None, None),
            Err(SubmissionNotSaved::UpdateNotGranted),
        ),
        (
            Vec::new(),
            update_request(SubmissionEntryType::Key, None, None, Some("not-for-a-key")),
            Err(SubmissionNotSaved::InvalidInput),
        ),
        (
            Vec::new(),
            SubmissionRequest {
                entry_type: None,
                ..update_request(SubmissionEntryType::Credential, None, None, None)
            },
            Err(SubmissionNotSaved::InvalidInput),
        ),
    ];
    for (handlers, request, expected) in cases {
        let mut all = vec![respond(200, manifests_response(&[manifest(0)]))];
        all.extend(handlers);
        let (host, requests) = server(all).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_entry(request, SubmissionSecret::Generate(policy()))
            .await
            .unwrap();
        assert_eq!(result.outcome.map(|_| ()), expected);
        let requests = requests.lock().unwrap().clone();
        assert!(requests.iter().all(|request| !request.starts_with("POST")));
        assert_never_requested_credential_delivery(&requests);
    }

    let mut other = serde_json::from_str::<Value>(&submission_target("4")).unwrap();
    other["entryId"] = json!("1f1f1f1f-1f1f-4f1f-8f1f-1f1f1f1f1f1f");
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(200, other.to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    assert!(matches!(
        session
            .submit_entry(
                update_request(SubmissionEntryType::Credential, None, None, None),
                SubmissionSecret::Generate(policy())
            )
            .await,
        Err(RuntimeError::Api(ApiError::InvalidResponse))
    ));
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.starts_with("POST")),
        "a target for another Entry is never used"
    );
}

/// The fixture's v2 key re-bootstrapped: same key, no continuity from v1.
fn re_bootstrap_manifest() -> Value {
    let mut manifest = manifest(1);
    let object = manifest.as_object_mut().unwrap();
    for field in [
        "signature",
        "continuitySignature",
        "previousSigningKeyFingerprint",
    ] {
        object.remove(field);
    }
    let mut input = b"PLDNSUB1SIG:APPROVER-MANIFEST:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&manifest).unwrap());
    let signer = SigningKey::from_bytes(&seed("approverV2Ed25519Seed"));
    manifest["signature"] = json!(URL_SAFE_NO_PAD.encode(signer.sign(&input).to_bytes()));
    manifest
}

fn short_fingerprint(manifest: &Value) -> String {
    palladin_core::terminal::shorten_identifier(manifest["signingKeyFingerprint"].as_str().unwrap())
}

#[tokio::test]
async fn re_bootstrapped_approver_key_is_never_accepted_automatically() {
    let (host, requests) = server(vec![respond(
        200,
        manifests_response(&[re_bootstrap_manifest()]),
    )])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::ApproverKeyUntrusted)
    );
    assert_eq!(
        result.hints,
        vec![SubmissionHint::ApproverReintroduction {
            signing_key_fingerprint: short_fingerprint(&re_bootstrap_manifest()),
        }]
    );
    assert_eq!(requests.lock().unwrap().len(), 1, "no upload");
    assert!(persistence.anchors.lock().unwrap().is_empty(), "no re-pin");
}

#[tokio::test]
async fn explicit_re_trust_pins_only_the_confirmed_re_bootstrap() {
    let v1 = anchor_from_manifest(&manifest(0));
    let fingerprint = short_fingerprint(&re_bootstrap_manifest());

    let rejected: [(Value, &str); 3] = [
        (re_bootstrap_manifest(), "AAAAAAAA…AAAAAA"),
        (manifest(1), fingerprint.as_str()),
        (manifest(1), &short_fingerprint(&manifest(1))),
    ];
    for (offered, confirmed) in rejected {
        let (host, _) = server(vec![respond(200, manifests_response(&[offered]))]).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::TrustApprovers,
            &persistence,
            Some(v1.clone()),
            None,
        );
        assert!(matches!(
            session.trust_approvers(confirmed).await,
            Err(RuntimeError::ApproverReintroductionNotPending)
        ));
        assert!(persistence.anchors.lock().unwrap().is_empty());
    }

    let (host, requests) = server(vec![respond(
        200,
        manifests_response(&[re_bootstrap_manifest()]),
    )])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::TrustApprovers,
        &persistence,
        Some(v1.clone()),
        None,
    );
    let key = session
        .trust_approvers(&fingerprint)
        .await
        .expect("re-trust");
    assert_eq!(key.key_version, 2);
    assert_eq!(key.signing_key_fingerprint, fingerprint);
    assert!(
        requests.lock().unwrap()[0]
            .starts_with("GET /api/agent/approver-manifests?afterRevision=1 ")
    );
    assert_eq!(
        *persistence.anchors.lock().unwrap(),
        vec![(Some(v1), anchor_from_manifest(&re_bootstrap_manifest()))]
    );

    let (host, requests) = server(Vec::new()).await;
    let persistence = RecordingPersistence::default();
    for (operation, anchor) in [
        (RuntimeOperation::TrustApprovers, None),
        (
            RuntimeOperation::SubmitEntry,
            Some(anchor_from_manifest(&manifest(0))),
        ),
    ] {
        let session = test_session(&host, operation, &persistence, anchor, None);
        assert!(matches!(
            session.trust_approvers(&fingerprint).await,
            Err(RuntimeError::ApproverReintroductionNotPending
                | RuntimeError::OperationAuthorizationMismatch)
        ));
    }
    assert!(
        requests.lock().unwrap().is_empty(),
        "first introduction is automatic and other operations cannot re-trust"
    );
}

#[tokio::test]
async fn status_after_re_trust_rewraps_pending_submissions_for_the_new_key() {
    let stored = fixture()["submissions"][0].clone();
    let (host, requests) = server(vec![
        respond(
            200,
            json!({ "items": [summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending")] }).to_string(),
        ),
        respond(200, manifests_response(&[])),
        respond(200, stored.to_string()),
        Box::new(|request| {
            let body = request_body(request);
            (
                200,
                json!({
                    "submissionId": body["submissionId"],
                    "state": "pending",
                    "submissionRevision": body["submissionRevision"],
                })
                .to_string(),
            )
        }),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&re_bootstrap_manifest())),
        None,
    );
    let items = session.submission_status(None).await.expect("status");
    assert_eq!(
        items[0].rewrap,
        RewrapOutcome::Rewrapped {
            submission_revision: 2
        }
    );
    let body = request_body(&requests.lock().unwrap()[3]);
    assert_eq!(
        approver_password(&body, "approverV2X25519Seed", 2),
        "synthetic-Fixture-Only-9!q",
        "the Agent's own DEK wrap re-encrypts nothing and regenerates no secret"
    );
}

#[tokio::test]
async fn update_without_username_carries_an_autofill_hint() {
    for (username, expected) in [
        (None, vec![SubmissionHint::UsernameNeededForAutofill]),
        (Some("agent@example.invalid"), Vec::new()),
    ] {
        let (host, _) = server(vec![
            respond(200, manifests_response(&[manifest(0)])),
            respond(200, submission_target("7")),
            accept_post(),
        ])
        .await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_entry(
                update_request(SubmissionEntryType::Credential, None, None, username),
                SubmissionSecret::Generate(policy()),
            )
            .await
            .unwrap();
        assert!(result.outcome.is_ok());
        assert_eq!(result.hints, expected);
    }
}

const ENTRY_ID_OTHER: &str = "1f1f1f1f-1f1f-4f1f-8f1f-1f1f1f1f1f1f";

fn list_response(items: &[Value]) -> String {
    json!({ "items": items }).to_string()
}

fn new_summary(id: &str) -> Value {
    json!({
        "submissionId": id, "submissionKind": 1, "entryType": 1,
        "target": { "kind": "new" }, "state": "pending", "agentUseSuspended": false,
        "submissionRevision": "1", "approverKeyVersion": 1,
        "createdAt": "2026-10-29T08:00:00Z"
    })
}

fn posted_ids(requests: &[String]) -> Vec<String> {
    requests
        .iter()
        .filter(|request| request.starts_with("POST"))
        .map(|request| {
            request_body(request)["submissionId"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn network_failure_after_post_is_reconciled_without_a_second_submission() {
    let posted = Arc::new(Mutex::new(String::new()));
    let seen = Arc::clone(&posted);
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        Box::new(move |request| {
            *seen.lock().unwrap() = request_body(request)["submissionId"]
                .as_str()
                .unwrap()
                .to_owned();
            (DROP_CONNECTION, String::new())
        }),
        Box::new(move |_| (200, list_response(&[new_summary(&posted.lock().unwrap())]))),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(result.outcome.unwrap().state, "pending");
    let requests = requests.lock().unwrap().clone();
    let ids = posted_ids(&requests);
    assert_eq!(ids.len(), 1, "a dropped POST is never resent");
    assert_eq!(result.submission_id.as_deref(), Some(ids[0].as_str()));
    assert!(requests[2].starts_with("GET /api/agent/submissions HTTP/1.1"));
}

#[tokio::test]
async fn server_echo_of_another_submission_id_is_never_reported_as_saved() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(
            201,
            json!({
                "submissionId": "1d1d1d1d-1d1d-4d1d-8d1d-1d1d1d1d1d1d",
                "state": "pending",
                "submissionRevision": "1",
            })
            .to_string(),
        ),
        respond(
            200,
            list_response(&[new_summary("1d1d1d1d-1d1d-4d1d-8d1d-1d1d1d1d1d1d")]),
        ),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(result.outcome, Err(SubmissionNotSaved::ServiceUnavailable));
    let requests = requests.lock().unwrap().clone();
    assert_eq!(
        result.submission_id.as_deref(),
        Some(posted_ids(&requests)[0].as_str()),
        "the locally chosen ID is the authority, not the server echo"
    );
    assert_eq!(posted_ids(&requests).len(), 1);
}

#[tokio::test]
async fn manifests_for_another_organization_than_the_pin_are_untrusted() {
    let (host, requests) = server(vec![respond(
        200,
        json!({
            "organizationId": "1a1a1a1a-1a1a-4a1a-8a1a-1a1a1a1a1a1a",
            "agentKeyVersion": 4,
            "agentAccessEpoch": "4",
            "manifests": [],
        })
        .to_string(),
    )])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::ApproverKeyUntrusted)
    );
    assert_eq!(requests.lock().unwrap().len(), 1, "no upload");
    assert!(persistence.anchors.lock().unwrap().is_empty());
}

#[tokio::test]
async fn approver_key_rotation_is_retried_once_with_the_same_id_and_never_loops() {
    let rotated = || respond(409, json!({ "code": "approver-key-rotated" }).to_string());
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        rotated(),
        respond(200, manifests_response(&[manifest(1)])),
        rotated(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::ApproverKeyUnavailable)
    );
    let requests = requests.lock().unwrap().clone();
    let ids = posted_ids(&requests);
    assert_eq!(ids.len(), 2);
    assert_eq!(
        ids[0], ids[1],
        "the retry reuses the Agent-chosen submission ID"
    );
    let passwords = requests
        .iter()
        .filter(|request| request.starts_with("POST"))
        .zip([("approverV1X25519Seed", 1), ("approverV2X25519Seed", 2)])
        .map(|(request, (seed, version))| approver_password(&request_body(request), seed, version))
        .collect::<Vec<_>>();
    assert_eq!(
        passwords[0], passwords[1],
        "the retry never regenerates the secret"
    );

    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        rotated(),
        respond(200, manifests_response(&[])),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::ApproverKeyUnavailable)
    );
    assert_eq!(posted_ids(&requests.lock().unwrap()).len(), 1);
}

#[tokio::test]
async fn status_reports_every_state_and_rewraps_only_pending_submissions_behind_the_key() {
    let mut suspended = summary("2d2d2d2d-2d2d-4d2d-8d2d-2d2d2d2d2d2d", 1, 1, "pending");
    suspended["agentUseSuspended"] = json!(true);
    let mut approved = summary("3d3d3d3d-3d3d-4d3d-8d3d-3d3d3d3d3d3d", 1, 2, "approved");
    approved["decision"] = json!({ "vaultId": VAULT_ID, "entryId": ENTRY_ID });
    approved["decidedAt"] = json!("2026-10-30T08:00:00Z");
    let (host, requests) = server(vec![respond(
        200,
        list_response(&[
            summary("4d4d4d4d-4d4d-4d4d-8d4d-4d4d4d4d4d4d", 1, 1, "pending"),
            suspended,
            approved,
            summary("5d5d5d5d-5d5d-4d5d-8d5d-5d5d5d5d5d5d", 1, 2, "trashed"),
            summary("6d6d6d6d-6d6d-4d6d-8d6d-6d6d6d6d6d6d", 1, 2, "purged"),
        ]),
    )])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.unwrap();
    assert_eq!(
        items
            .iter()
            .map(|item| item.summary.state.as_str())
            .collect::<Vec<_>>(),
        ["pending", "pending", "approved", "trashed", "purged"]
    );
    assert!(
        items
            .iter()
            .all(|item| item.rewrap == RewrapOutcome::NotRequired)
    );
    assert_eq!(
        requests.lock().unwrap().len(),
        1,
        "current, decided, trashed and purged submissions are never fetched or re-wrapped"
    );

    let filtered_host = server(vec![respond(
        200,
        list_response(&[
            summary("4d4d4d4d-4d4d-4d4d-8d4d-4d4d4d4d4d4d", 1, 1, "pending"),
            summary(FIXTURE_SUBMISSION_ID, 1, 1, "trashed"),
        ]),
    )])
    .await
    .0;
    let session = test_session(
        &filtered_host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        None,
        None,
    );
    let items = session
        .submission_status(Some(FIXTURE_SUBMISSION_ID))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].summary.state, "trashed");
}

#[tokio::test]
async fn status_rewrap_failures_are_reported_without_touching_the_payload() {
    let stored = fixture()["submissions"][0].clone();
    let cases: Vec<(Vec<Handler>, &str)> = vec![
        (
            vec![
                respond(200, stored.to_string()),
                respond(409, json!({ "code": "approver-key-rotated" }).to_string()),
            ],
            "approver-key-rotated",
        ),
        (
            vec![respond(
                200,
                fixture()["submissions"][1].to_string().replace(
                    FIXTURE_SUBMISSION_ID,
                    "1d1d1d1d-1d1d-4d1d-8d1d-1d1d1d1d1d1d",
                ),
            )],
            "context-mismatch",
        ),
        (
            vec![respond(
                200,
                stored
                    .to_string()
                    .replace("0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f", ENTRY_ID_OTHER),
            )],
            "invalid-agent-signature",
        ),
    ];
    for (handlers, expected) in cases {
        let mut all = vec![
            respond(
                200,
                list_response(&[summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending")]),
            ),
            respond(200, manifests_response(&[manifest(1)])),
        ];
        all.extend(handlers);
        let (host, _) = server(all).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmissionStatus,
            &persistence,
            Some(anchor_from_manifest(&manifest(0))),
            None,
        );
        let items = session.submission_status(None).await.unwrap();
        assert_eq!(items[0].rewrap, RewrapOutcome::Failed(expected));
    }
}

#[tokio::test]
async fn every_submission_inject_fetches_the_submission_fresh() {
    let stored = fixture()["submissions"][0].clone();
    let (host, requests) = server(vec![
        current_access(4, "4"),
        respond(200, stored.to_string()),
        current_access(4, "4"),
        respond(403, json!({ "code": "submission-not-usable" }).to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let anchor = Some(anchor_from_manifest(&manifest(0)));
    let first = test_session(
        &host,
        RuntimeOperation::InjectCredential,
        &persistence,
        anchor.clone(),
        None,
    );
    first
        .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
        .await
        .expect("first use");
    let second = test_session(
        &host,
        RuntimeOperation::InjectCredential,
        &persistence,
        anchor,
        None,
    );
    assert!(matches!(
        second
            .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
            .await,
        Err(RuntimeError::SubmissionNotUsable)
    ));
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with("GET /api/agent/submissions/"))
            .count(),
        2,
        "a trashed or suspended submission stops working immediately; nothing is cached"
    );
}

#[tokio::test]
async fn contract_field_limits_are_named_and_enforced_before_any_request() {
    let base = new_credential_request();
    let long_label = "l".repeat(257);
    let cases: Vec<(SubmissionRequest<'_>, SubmissionSecret, &str)> = vec![
        (
            SubmissionRequest {
                label: Some(&long_label),
                ..base
            },
            SubmissionSecret::Generate(policy()),
            "label",
        ),
        (
            base,
            SubmissionSecret::Provided(SecretString::from("p".repeat(4097))),
            "password",
        ),
        (
            SubmissionRequest {
                entry_type: Some(SubmissionEntryType::Key),
                username: None,
                ..base
            },
            SubmissionSecret::Provided(SecretString::from("k".repeat(16_385))),
            "value",
        ),
        (
            SubmissionRequest {
                url: Some(""),
                ..base
            },
            SubmissionSecret::Generate(policy()),
            "url",
        ),
        (
            update_request(SubmissionEntryType::Credential, None, None, Some(" ")),
            SubmissionSecret::Generate(policy()),
            "username",
        ),
    ];
    for (request, secret, field) in cases {
        let (host, requests) = server(Vec::new()).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session.submit_entry(request, secret).await.unwrap();
        assert_eq!(
            result.outcome,
            Err(SubmissionNotSaved::InvalidInput),
            "{field}"
        );
        assert!(
            matches!(result.hints.as_slice(), [SubmissionHint::InvalidInput { field: named, .. }] if *named == field),
            "{field}: {:?}",
            result.hints
        );
        assert!(requests.lock().unwrap().is_empty(), "{field}");
    }

    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let at_limit = session
        .submit_entry(
            SubmissionRequest {
                label: Some(&"l".repeat(256)),
                ..base
            },
            SubmissionSecret::Provided(SecretString::from("p".repeat(4096))),
        )
        .await
        .unwrap();
    assert!(at_limit.outcome.is_ok(), "exact limits are accepted");
    assert_eq!(
        approver_password(
            &request_body(&requests.lock().unwrap()[1]),
            "approverV1X25519Seed",
            1
        )
        .len(),
        4096
    );
}

#[tokio::test]
async fn noncanonical_server_encodings_that_bind_a_submission_are_rejected() {
    for revision in ["07", "0", "+7", "18446744073709551616"] {
        let (host, requests) = server(vec![
            respond(200, manifests_response(&[manifest(0)])),
            respond(200, submission_target(revision)),
        ])
        .await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_entry(
                update_request(SubmissionEntryType::Credential, None, None, None),
                SubmissionSecret::Generate(policy()),
            )
            .await;
        assert!(
            matches!(result, Err(RuntimeError::Api(ApiError::InvalidResponse))),
            "{revision}: {result:?}"
        );
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .all(|request| !request.starts_with("POST"))
        );
    }

    for (organization, epoch) in [
        ("0A0A0A0A-0A0A-4A0A-8A0A-0A0A0A0A0A0A", "4"),
        (ORGANIZATION_ID, "04"),
        (ORGANIZATION_ID, "0"),
    ] {
        let (host, requests) = server(vec![respond(
            200,
            json!({
                "organizationId": organization,
                "agentKeyVersion": 4,
                "agentAccessEpoch": epoch,
                "manifests": [manifest(0)],
            })
            .to_string(),
        )])
        .await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        assert!(matches!(
            session
                .submit_entry(
                    new_credential_request(),
                    SubmissionSecret::Generate(policy())
                )
                .await,
            Err(RuntimeError::Api(ApiError::InvalidResponse))
        ));
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert!(
            persistence.anchors.lock().unwrap().is_empty(),
            "nothing is pinned"
        );
    }

    let mut noncanonical = fixture()["submissions"][0].clone();
    noncanonical["agentKeyFingerprint"] = json!(format!(
        "{}=",
        noncanonical["agentKeyFingerprint"].as_str().unwrap()
    ));
    let (host, _) = server(vec![
        current_access(4, "4"),
        respond(200, noncanonical.to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::InjectCredential,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    assert!(matches!(
        session
            .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
            .await,
        Err(RuntimeError::Submission(SubmissionError::InvalidField))
    ));
}

#[tokio::test]
async fn own_submission_with_an_invalid_payload_is_never_injected() {
    // Validly signed and encrypted by this Agent, but the payload breaks the contract rules.
    let stored = fixture()["submissions"][0].clone();
    let parsed = AgentEntrySubmission::from_value(&stored).unwrap();
    let mut payload = fixture()["expectedPlaintext"].clone();
    payload["content"]["url"] = json!(42);
    let dek: [u8; 32] = seed("submissionDek");
    let nonce: [u8; 24] = hex::decode(
        fixture()["deterministicInputs"]["payloadNonce"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    use chacha20poly1305::{
        KeyInit,
        aead::{Aead, Payload},
    };
    let ciphertext = chacha20poly1305::XChaCha20Poly1305::new(&dek.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &serde_jcs::to_vec(&payload).unwrap(),
                aad: &parsed.identity.payload_aad().unwrap(),
            },
        )
        .unwrap();
    let mut tampered = stored.clone();
    tampered["encodedPayload"] =
        json!(URL_SAFE_NO_PAD.encode([nonce.as_slice(), &ciphertext].concat()));
    tampered.as_object_mut().unwrap().remove("agentSignature");
    let mut input = b"PLDNSUB1SIG:AGENT-SUBMISSION:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&tampered).unwrap());
    let signer = SigningKey::from_bytes(&seed("agentEd25519Seed"));
    tampered["agentSignature"] = json!(URL_SAFE_NO_PAD.encode(signer.sign(&input).to_bytes()));

    let (host, _) = server(vec![
        current_access(4, "4"),
        respond(200, tampered.to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::InjectCredential,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    assert!(matches!(
        session
            .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
            .await,
        Err(RuntimeError::Submission(SubmissionError::InvalidField))
    ));
}

#[tokio::test]
async fn submission_inject_requires_the_current_access_epoch_and_agent_key() {
    let stored = fixture()["submissions"][0].clone();
    for (current, expected) in [
        (current_access(4, "5"), "stale-access-epoch"),
        // The previous key is valid only for submissions older than the current key version.
        (current_access(3, "4"), "recipient-key-mismatch"),
    ] {
        let (host, _) = server(vec![current, respond(200, stored.to_string())]).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::InjectCredential,
            &persistence,
            Some(anchor_from_manifest(&manifest(0))),
            None,
        );
        match session
            .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
            .await
        {
            Err(RuntimeError::Submission(error)) => assert_eq!(error.code(), expected),
            other => panic!("expected {expected}, got {other:?}"),
        }
    }

    for unverifiable in [
        respond(404, json!({ "code": "no-approvers" }).to_string()),
        respond(200, manifests_response(&[re_bootstrap_manifest()])),
    ] {
        let (host, requests) = server(vec![unverifiable]).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::InjectCredential,
            &persistence,
            Some(anchor_from_manifest(&manifest(0))),
            None,
        );
        assert!(matches!(
            session
                .deliver_submission_for_inject(FIXTURE_SUBMISSION_ID)
                .await,
            Err(RuntimeError::SubmissionAccessUnverified)
        ));
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "the submission is never fetched"
        );
    }
}

#[tokio::test]
async fn status_never_rewraps_a_submission_from_an_earlier_access_epoch() {
    let stored = fixture()["submissions"][0].clone();
    let (host, requests) = server(vec![
        respond(
            200,
            list_response(&[summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending")]),
        ),
        respond(
            200,
            json!({
                "organizationId": ORGANIZATION_ID,
                "agentKeyVersion": 4,
                "agentAccessEpoch": "5",
                "manifests": [manifest(1)],
            })
            .to_string(),
        ),
        respond(200, stored.to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.unwrap();
    assert_eq!(items[0].rewrap, RewrapOutcome::Failed("stale-access-epoch"));
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.starts_with("PUT")),
        "nothing is uploaded"
    );
}

#[tokio::test]
async fn non_nfc_values_are_rejected_by_name_and_never_normalized() {
    let base = new_credential_request();
    let decomposed = "Cafe\u{301}";
    let url = "https://example.invalid/Cafe\u{301}";
    let cases: Vec<(SubmissionRequest<'_>, SubmissionSecret, &str)> = vec![
        (
            base,
            SubmissionSecret::Provided(SecretString::from(decomposed.to_owned())),
            "password",
        ),
        (
            SubmissionRequest {
                entry_type: Some(SubmissionEntryType::Key),
                username: None,
                ..base
            },
            SubmissionSecret::Provided(SecretString::from(decomposed.to_owned())),
            "value",
        ),
        (
            SubmissionRequest {
                username: Some(decomposed),
                ..base
            },
            SubmissionSecret::Generate(policy()),
            "username",
        ),
        (
            SubmissionRequest {
                url: Some(url),
                ..base
            },
            SubmissionSecret::Generate(policy()),
            "url",
        ),
        (
            SubmissionRequest {
                label: Some(decomposed),
                ..base
            },
            SubmissionSecret::Generate(policy()),
            "label",
        ),
        (
            update_request(SubmissionEntryType::Credential, None, None, None),
            SubmissionSecret::Provided(SecretString::from(decomposed.to_owned())),
            "password",
        ),
    ];
    for (request, secret, field) in cases {
        let (host, requests) = server(Vec::new()).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session.submit_entry(request, secret).await.unwrap();
        assert_eq!(
            result.outcome,
            Err(SubmissionNotSaved::InvalidInput),
            "{field}"
        );
        assert_eq!(
            result.hints,
            vec![SubmissionHint::InvalidInput {
                field,
                rule: "must be NFC-normalized Unicode",
            }],
            "{field}"
        );
        assert!(
            requests.lock().unwrap().is_empty(),
            "{field}: no request of any kind"
        );
    }

    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let composed = "Caf\u{e9}-NFC-9!q";
    let result = session
        .submit_entry(
            base,
            SubmissionSecret::Provided(SecretString::from(composed.to_owned())),
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    assert_eq!(
        approver_password(
            &request_body(&requests.lock().unwrap()[1]),
            "approverV1X25519Seed",
            1
        ),
        composed,
        "an NFC value is uploaded byte for byte"
    );
}

#[tokio::test]
async fn same_version_manifest_cannot_substitute_the_pinned_message_key() {
    let mut substituted = manifest(0);
    let object = substituted.as_object_mut().unwrap();
    object.remove("signature");
    object.insert("manifestRevision".into(), json!("2"));
    object.insert("approverSetRevision".into(), json!("2"));
    object.insert(
        "messagePublicKey".into(),
        manifest(1)["messagePublicKey"].clone(),
    );
    object.insert(
        "messageKeyFingerprint".into(),
        manifest(1)["messageKeyFingerprint"].clone(),
    );
    let mut input = b"PLDNSUB1SIG:APPROVER-MANIFEST:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&substituted).unwrap());
    let signer = SigningKey::from_bytes(&seed("approverV1Ed25519Seed"));
    substituted["signature"] = json!(URL_SAFE_NO_PAD.encode(signer.sign(&input).to_bytes()));

    let (host, requests) = server(vec![respond(200, manifests_response(&[substituted]))]).await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let result = session
        .submit_entry(
            new_credential_request(),
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        Err(SubmissionNotSaved::ApproverKeyUntrusted)
    );
    assert!(
        result.hints.is_empty(),
        "this is not a re-bootstrap that re-trust could accept"
    );
    assert_eq!(
        requests.lock().unwrap().len(),
        1,
        "no upload to the substituted key"
    );
    assert!(
        persistence.anchors.lock().unwrap().is_empty(),
        "the pin is unchanged"
    );
}

fn rewrap_accepted() -> Handler {
    Box::new(|request| {
        let body = request_body(request);
        (
            200,
            json!({
                "submissionId": body["submissionId"],
                "state": "pending",
                "submissionRevision": body["submissionRevision"],
            })
            .to_string(),
        )
    })
}

#[tokio::test]
async fn suspended_pending_submission_is_rewrapped_from_rewrap_source_for_a_rotated_key() {
    let stored = fixture()["submissions"][0].clone();
    let mut suspended = summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending");
    suspended["agentUseSuspended"] = json!(true);
    let (host, requests) = server(vec![
        respond(200, list_response(&[suspended])),
        respond(200, manifests_response(&[manifest(1)])),
        respond(200, stored.to_string()),
        rewrap_accepted(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.unwrap();
    assert_eq!(
        items[0].rewrap,
        RewrapOutcome::Rewrapped {
            submission_revision: 2
        },
        "a restored, suspended submission stays decidable after rotation"
    );
    let requests = requests.lock().unwrap();
    assert!(requests[2].starts_with(&format!(
        "GET /api/agent/submissions/{FIXTURE_SUBMISSION_ID}/rewrap-source HTTP/1.1"
    )));
    assert!(requests[3].starts_with(&format!(
        "PUT /api/agent/submissions/{FIXTURE_SUBMISSION_ID}/wrap HTTP/1.1"
    )));
    let candidate = request_body(&requests[3]);
    assert_eq!(candidate["submissionRevision"], "2");
    assert_eq!(candidate["approverKeyVersion"], 2);
    assert_eq!(
        approver_password(&candidate, "approverV2X25519Seed", 2),
        "synthetic-Fixture-Only-9!q"
    );
}

#[tokio::test]
async fn rewrap_needs_only_the_dek_and_never_opens_the_payload() {
    // The stored payload ciphertext is corrupted yet validly signed: only a DEK-only re-wrap can
    // succeed, and it must carry the ciphertext forward unchanged.
    let mut stored = fixture()["submissions"][0].clone();
    let mut payload = URL_SAFE_NO_PAD
        .decode(stored["encodedPayload"].as_str().unwrap())
        .unwrap();
    let last = payload.len() - 1;
    payload[last] ^= 1;
    stored["encodedPayload"] = json!(URL_SAFE_NO_PAD.encode(&payload));
    stored.as_object_mut().unwrap().remove("agentSignature");
    let mut input = b"PLDNSUB1SIG:AGENT-SUBMISSION:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&stored).unwrap());
    let signer = SigningKey::from_bytes(&seed("agentEd25519Seed"));
    stored["agentSignature"] = json!(URL_SAFE_NO_PAD.encode(signer.sign(&input).to_bytes()));

    let (host, requests) = server(vec![
        respond(
            200,
            list_response(&[summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending")]),
        ),
        respond(200, manifests_response(&[manifest(1)])),
        respond(200, stored.to_string()),
        rewrap_accepted(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.unwrap();
    assert_eq!(
        items[0].rewrap,
        RewrapOutcome::Rewrapped {
            submission_revision: 2
        }
    );
    let candidate = request_body(&requests.lock().unwrap()[3]);
    assert_eq!(candidate["encodedPayload"], stored["encodedPayload"]);
}

#[tokio::test]
async fn rewrap_source_refusal_is_reported_once_without_retry() {
    let (host, requests) = server(vec![
        respond(
            200,
            list_response(&[summary(FIXTURE_SUBMISSION_ID, 1, 2, "pending")]),
        ),
        respond(200, manifests_response(&[manifest(1)])),
        respond(403, json!({ "code": "submission-not-usable" }).to_string()),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmissionStatus,
        &persistence,
        Some(anchor_from_manifest(&manifest(0))),
        None,
    );
    let items = session.submission_status(None).await.unwrap();
    assert_eq!(
        items[0].rewrap,
        RewrapOutcome::Failed("submission-not-usable")
    );
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("/rewrap-source "))
            .count(),
        1
    );
    assert!(requests.iter().all(|request| !request.starts_with("PUT")));
}

#[tokio::test]
async fn detailed_submission_keeps_every_field_and_any_address() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        Some(ORGANIZATION_ID),
    );
    let custom = |label: &str, value| SubmissionCustomField {
        label: label.to_owned(),
        value,
    };
    let totp = r#"{"algorithm":"SHA1","digits":6,"period":30,"secret":"MZXW6YTB"}"#;
    let result = session
        .submit_detailed_entry(
            SubmissionRequest {
                url: Some("192.0.2.1:8291"),
                ..new_credential_request()
            },
            SubmissionSecret::Provided(SecretString::from("synthetic-password".to_owned())),
            SubmissionDetails {
                description: Some("Router in the studio"),
                notes: Some("Fallback on ether5"),
                custom_fields: vec![
                    custom("Port", SubmissionCustomValue::Text("8291".to_owned())),
                    custom(
                        "PIN",
                        SubmissionCustomValue::Concealed(SecretString::from("1234".to_owned())),
                    ),
                    custom(
                        "Code",
                        SubmissionCustomValue::Totp(SecretString::from(totp.to_owned())),
                    ),
                ],
            },
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap();
    let opened = open_extended_body(&request_body(&requests[1]), true);
    assert_eq!(opened.description.as_deref(), Some("Router in the studio"));
    let content = opened.content;
    assert_eq!(content.url.unwrap().expose_secret(), "192.0.2.1:8291");
    assert_eq!(content.notes.unwrap().expose_secret(), "Fallback on ether5");
    assert!(content.password.unwrap().expose_secret() == "synthetic-password");
    let fields: Vec<_> = content
        .custom_fields
        .iter()
        .map(|field| (field.label.as_deref().unwrap(), field.field_type.as_str()))
        .collect();
    assert_eq!(
        fields,
        [("Port", "text"), ("PIN", "concealed"), ("Code", "totp")]
    );
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("Router in the studio"))
    );
}

#[tokio::test]
async fn an_address_that_is_not_https_is_saved_without_other_details() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        Some(ORGANIZATION_ID),
    );
    let result = session
        .submit_entry(
            SubmissionRequest {
                url: Some("vnc://192.0.2.1"),
                ..new_credential_request()
            },
            SubmissionSecret::Generate(policy()),
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap();
    let opened = open_extended_body(&request_body(&requests[1]), true);
    assert_eq!(
        opened.content.url.unwrap().expose_secret(),
        "vnc://192.0.2.1"
    );
}

#[tokio::test]
async fn invalid_details_are_named_and_never_dropped() {
    let long = "d".repeat(4097);
    for (details, field) in [
        (
            SubmissionDetails {
                description: Some(&long),
                ..SubmissionDetails::default()
            },
            "description",
        ),
        (
            SubmissionDetails {
                notes: Some(" "),
                ..SubmissionDetails::default()
            },
            "notes",
        ),
        (
            SubmissionDetails {
                custom_fields: vec![SubmissionCustomField {
                    label: " ".to_owned(),
                    value: SubmissionCustomValue::Text("value".to_owned()),
                }],
                ..SubmissionDetails::default()
            },
            "custom field name",
        ),
    ] {
        let (host, requests) = server(Vec::new()).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let result = session
            .submit_detailed_entry(
                new_credential_request(),
                SubmissionSecret::Generate(policy()),
                details,
            )
            .await
            .unwrap();
        assert_eq!(result.outcome, Err(SubmissionNotSaved::InvalidInput));
        assert!(matches!(
            result.hints.as_slice(),
            [SubmissionHint::InvalidInput { field: named, .. }] if *named == field
        ));
        assert!(requests.lock().unwrap().is_empty());
    }
}

fn captured_content() -> palladin_crypto::SubmissionContentV2 {
    palladin_crypto::SubmissionContentV2 {
        entry_type: SubmissionEntryType::Credential,
        username: Some(SecretString::from(
            "captured-user@example.invalid".to_owned(),
        )),
        password: Some(SecretString::from("captured-synthetic-password".to_owned())),
        value: None,
        url: Some(SecretString::from(
            "https://example.invalid/captured".to_owned(),
        )),
        notes: None,
        custom_fields: vec![palladin_crypto::SubmissionCustomFieldV2 {
            id: "custom:11112222-4333-8444-9555-666677778888".to_owned(),
            label: Some("Captured custom label".to_owned()),
            field_type: "concealed".to_owned(),
            value: SecretString::from("captured-synthetic-custom".to_owned()),
        }],
    }
}

fn open_captured_body(body: &Value) -> palladin_crypto::OpenedSubmissionV2 {
    open_extended_body(body, false)
}

fn open_extended_body(body: &Value, v4: bool) -> palladin_crypto::OpenedSubmissionV2 {
    let submission = AgentEntrySubmission::from_value(body).unwrap();
    let signing = agent_signing();
    let approver = box_identity("approverV1X25519Seed");
    let open = if v4 {
        palladin_crypto::open_agent_submission_v4
    } else {
        palladin_crypto::open_agent_submission_v2
    };
    open(
        &submission,
        &SubmissionAuthority {
            organization_id: Uuid::parse_str(ORGANIZATION_ID).unwrap(),
            agent_id: Uuid::parse_str(AGENT_ID).unwrap(),
            agent_signing: palladin_crypto::AgentSigningAuthority {
                ed25519: signing.public_key(),
                hybrid: None,
            },
            recipient: SubmissionRecipient::ApproverGroup {
                key_version: 1,
                identity: &approver,
            },
        },
    )
    .unwrap()
}

#[tokio::test]
async fn captured_submission_encrypts_every_value_and_description_without_returning_plaintext() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        Some(ORGANIZATION_ID),
    );
    let request = SubmissionRequest {
        username: None,
        url: None,
        ..new_credential_request()
    };
    let result = session
        .submit_captured_entry(request, Some("Captured description"), captured_content())
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let opened = open_captured_body(&request_body(&requests[1]));
    assert_eq!(opened.description.as_deref(), Some("Captured description"));
    assert!(
        opened.content.username.unwrap().expose_secret() == "captured-user@example.invalid",
        "captured value differs from synthetic fixture"
    );
    assert!(
        opened.content.password.unwrap().expose_secret() == "captured-synthetic-password",
        "captured value differs from synthetic fixture"
    );
    assert!(
        opened.content.custom_fields[0].value.expose_secret() == "captured-synthetic-custom",
        "captured value differs from synthetic fixture"
    );
    assert_eq!(
        opened.content.custom_fields[0].label.as_deref(),
        Some("Captured custom label")
    );
    for plaintext in [
        "captured-user@example.invalid",
        "captured-synthetic-password",
        "captured-synthetic-custom",
        "Captured custom label",
        "Captured description",
    ] {
        assert!(requests.iter().all(|request| !request.contains(plaintext)));
        assert!(!format!("{result:?}").contains(plaintext));
    }
}

#[tokio::test]
async fn captured_sparse_update_does_not_synthesize_password_or_custom_fields() {
    let (host, requests) = server(vec![
        respond(200, manifests_response(&[manifest(0)])),
        respond(200, submission_target("9")),
        accept_post(),
    ])
    .await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let content = palladin_crypto::SubmissionContentV2 {
        password: None,
        url: None,
        custom_fields: vec![],
        ..captured_content()
    };
    let result = session
        .submit_captured_entry(
            update_request(SubmissionEntryType::Credential, None, None, None),
            None,
            content,
        )
        .await
        .unwrap();
    assert!(result.outcome.is_ok());
    let requests = requests.lock().unwrap();
    let body = request_body(&requests[2]);
    assert_eq!(body["target"]["expectedEntryRevision"], "9");
    let opened = open_captured_body(&body);
    assert!(opened.content.password.is_none());
    assert!(opened.content.url.is_none());
    assert!(opened.content.notes.is_none());
    assert!(opened.content.custom_fields.is_empty());
    assert!(opened.description.is_none());
    assert!(opened.label.is_none());
    assert!(
        opened.content.username.unwrap().expose_secret() == "captured-user@example.invalid",
        "captured value differs from synthetic fixture"
    );
    assert_never_requested_credential_delivery(&requests);
}

#[tokio::test]
async fn captured_update_requires_grant_and_rejects_agent_literal_values() {
    for literal in [false, true] {
        let handlers = if literal {
            Vec::new()
        } else {
            vec![
                respond(200, manifests_response(&[manifest(0)])),
                respond(403, json!({"code":"update-not-granted"}).to_string()),
            ]
        };
        let (host, requests) = server(handlers).await;
        let persistence = RecordingPersistence::default();
        let session = test_session(
            &host,
            RuntimeOperation::SubmitEntry,
            &persistence,
            None,
            None,
        );
        let request = update_request(
            SubmissionEntryType::Credential,
            None,
            None,
            literal.then_some("agent-literal"),
        );
        let result = session
            .submit_captured_entry(request, None, captured_content())
            .await
            .unwrap();
        assert_eq!(
            result.outcome,
            Err(if literal {
                SubmissionNotSaved::InvalidInput
            } else {
                SubmissionNotSaved::UpdateNotGranted
            })
        );
        let requests = requests.lock().unwrap();
        assert!(requests.iter().all(|request| !request.starts_with("POST")));
        assert_never_requested_credential_delivery(&requests);
    }
}

#[tokio::test]
async fn captured_submission_requires_available_trusted_approvers() {
    let (host, requests) = server(vec![respond(200, manifests_response(&[]))]).await;
    let persistence = RecordingPersistence::default();
    let session = test_session(
        &host,
        RuntimeOperation::SubmitEntry,
        &persistence,
        None,
        None,
    );
    let request = SubmissionRequest {
        username: None,
        url: None,
        ..new_credential_request()
    };
    let result = session
        .submit_captured_entry(request, None, captured_content())
        .await
        .unwrap();
    assert!(result.outcome.is_err());
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| !request.starts_with("POST"))
    );
}

/// The persisted approver pin keeps an Ed25519 key without a suite field and round-trips a
/// hybrid pin with its suite and exact key length.
#[test]
fn approver_pin_persists_its_signing_key_suite() {
    let message_public_key = EncryptionIdentity::generate()
        .expect("message key")
        .recipient_public_key();
    let ed25519 = PinnedApproverTrust {
        organization_id: Uuid::parse_str(ORGANIZATION_ID).expect("organization"),
        key_version: 2,
        manifest_revision: 8,
        signing_key_suite: SignatureSuite::Ed25519V1,
        signing_public_key: vec![7; 32],
        message_public_key,
    };
    let anchor = public_approver_anchor(&ed25519);
    assert_eq!(anchor.signing_key_suite_id, None);
    assert!(
        serde_json::to_value(&anchor)
            .expect("anchor JSON")
            .get("signingKeySuiteId")
            .is_none()
    );
    assert_eq!(pinned_approver(&anchor).expect("Ed25519 pin"), ed25519);

    let hybrid = PinnedApproverTrust {
        key_version: 3,
        signing_key_suite: SignatureSuite::Ed25519MlDsa65V1,
        signing_public_key: vec![9; SignatureSuite::Ed25519MlDsa65V1.public_key_bytes()],
        ..ed25519
    };
    let anchor = public_approver_anchor(&hybrid);
    assert_eq!(
        anchor.signing_key_suite_id.as_deref(),
        Some("palladin-ed25519-mldsa65-v1")
    );
    assert_eq!(pinned_approver(&anchor).expect("hybrid pin"), hybrid);

    let mut truncated = anchor;
    truncated.signing_public_key = URL_SAFE_NO_PAD.encode([9_u8; 32]);
    assert!(pinned_approver(&truncated).is_err());
}
