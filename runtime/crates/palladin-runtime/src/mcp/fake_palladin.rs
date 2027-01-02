//! A Palladin API with one Vault and one MCP server, built from the shared protocol keys. It
//! seals real material, so the runtime under test verifies and opens everything as in
//! production.

use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use palladin_core::host::ApiHost;
use palladin_core::secret::OrganizationApiKey;
use palladin_crypto::mcp_access::McpAccessPackage;
use palladin_crypto::mcp_access_producer::{
    McpAccessGrant, McpKeyEntry, SealBasis, SealMcpAccessInput, SealedCopy, VaultSigner,
    reseal_package, seal_package,
};
use palladin_crypto::mcp_call_details::{ExpectedMcpCallDetails, open_mcp_call_details};
use palladin_crypto::mcp_objects::{self, GrantScopeRecipient, McpEntryScope, McpObjectContext};
use palladin_crypto::vault_entry::seal_vault_derived_envelope;
use palladin_crypto::vault_plaintext::encode_member_secret;
use palladin_crypto::{
    AgentEncryptionKeys, AgentSigningIdentity, AgentWrappedVaultKey, CryptoError, Ed25519Identity,
    EncodedSuitePayload, EncryptionIdentity, EnvelopeBinding, EnvelopeDescriptor, EnvelopePurpose,
    EnvelopeScope, HybridSigningIdentity, RecipientKeyKind, SIGNATURE_SUITE_ED25519_MLDSA65_V1,
    SigningKeyPublication, VaultManifestV2, WrapperContext, WrapperPurpose, XChaChaVaultSuite,
    pin_signing_key, sign_with_suite, vault_manifest_transcript,
};
use palladin_mcp_fake::{Reply, Request, serve_plain};
use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../../../contracts/mcp-access/v1/fixture.json");
pub(super) const LABEL: &str = "analytics";
pub(super) const EPOCH: u32 = 2;
const MANIFEST_DOMAIN: &str = "PLDNV2SIG:VAULT-MANIFEST:";
const VAULT_KEY_DOMAIN: &str = "PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:";
const XCHACHA: &str = "palladin-vault-xchacha-v1";
const VAULT_KEY: [u8; 32] = [41; 32];
const ENTRY_KEY: [u8; 32] = [42; 32];
const DISCOVERY_KEY: [u8; 32] = [43; 32];

/// What the API currently serves. Tests change it between or during calls.
pub(super) struct Served {
    pub member_secret: Value,
    pub key_entry_secret: Value,
    pub key_revision: u64,
    pub grant_scope: Value,
    pub policy: Value,
    pub auto_approve: bool,
    pub token_state: Option<Value>,
    pub state_revision: u64,
    pub policy_revision: u64,
    /// State key version the token state is sealed under; the package keeps version 1.
    pub state_sealed_version: u32,
    /// The catalog the members see, and its revision.
    pub catalog: Value,
    pub catalog_revision: u64,
    pub proposal: Option<Value>,
    pub rejected_ref: Option<String>,
    pub package_revision: u64,
    pub mcp_revision: u64,
    pub query_limit: Option<u32>,
    pub full: bool,
    /// Applied to the finished access response.
    pub tamper: Option<fn(&mut Value)>,
    /// Answers the next requests to a path ending instead of the normal handler.
    pub overrides: Vec<(&'static str, Reply)>,
    pub requests: Vec<Request>,
    /// Sent as the `Date` header of every response.
    pub date: Option<&'static str>,
    pub refused_events: usize,
    pub connection_state: &'static str,
    pub recheck_seconds: i64,
    pub offline_seconds: i64,
    /// Every request fails as if Palladin had an outage.
    pub down: bool,
    pub grant: Uuid,
    /// Every save is answered with the limiter until this is turned off.
    pub limit_saves: bool,
    pub lease: Option<Lease>,
    /// The `Date` that this server sends from the next lease on.
    pub date_from_lease: Option<&'static str>,
    pub leases_issued: u32,
    pub lease_life: std::time::Duration,
    pub agents_can_reconnect: bool,
    /// An Agent may sign in once an hour.
    pub reconnect_attempted: bool,
    pub client_document: Option<&'static str>,
    /// What the list of usable servers answers, page by page.
    pub access_pages: Vec<Vec<Value>>,
}

pub(super) struct Lease {
    pub token: String,
    pub expires_at: std::time::Instant,
}

pub(super) struct FakePalladin {
    pub host: String,
    pub served: Arc<Mutex<Served>>,
    /// The Agent's local state, shared by its processes.
    pub profile_root: std::path::PathBuf,
    _directory: tempfile::TempDir,
    ids: Ids,
}

#[derive(Clone)]
pub(super) struct Ids {
    pub scope: McpEntryScope,
    pub key_entry: Uuid,
    pub grant: Uuid,
    pub agent: Uuid,
}

pub(super) fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture")
}

fn ids() -> Ids {
    let fixture = fixture();
    let id = |name: &str| Uuid::parse_str(fixture["ids"][name].as_str().expect(name)).expect(name);
    Ids {
        scope: McpEntryScope {
            organization_id: id("organizationId"),
            vault_id: id("vaultId"),
            entry_id: id("entryId"),
        },
        key_entry: id("keyEntryId"),
        grant: id("grantId"),
        agent: id("agentId"),
    }
}

fn hex_field(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex")).expect("hex")
}

fn x_wing(seed: &[u8]) -> EncryptionIdentity {
    let mut stored = b"PLDNEK01".to_vec();
    stored.push(17);
    stored.extend_from_slice(b"palladin-xwing-v1");
    stored.extend_from_slice(seed);
    EncryptionIdentity::from_secure_storage(&stored).expect("X-Wing key")
}

fn agent_key() -> EncryptionIdentity {
    x_wing(&hex_field(
        &fixture()["keys"]["agentEncryption"]["privateKeyHex"],
    ))
}

/// Opens the access reasons the Agent seals to the Vault.
pub(super) fn vault_message_key() -> EncryptionIdentity {
    x_wing(&[44; 32])
}

pub(super) fn agent_signing() -> AgentSigningIdentity {
    AgentSigningIdentity::new(
        Ed25519Identity::from_seed(vec![9; 32]).expect("Ed25519"),
        Some(HybridSigningIdentity::from_secure_storage([7; 64].to_vec()).expect("hybrid")),
    )
}

/// What a Vault member reads in an access request.
pub(super) fn open_access_reason(ids: &Ids, envelope: &Value) -> Value {
    let descriptor = &envelope["descriptor"];
    let request = descriptor["scope"]["grantOrRequestId"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
        .expect("request ID");
    let key = vault_message_key();
    let fingerprint = key.fingerprint(RecipientKeyKind::VaultAgentMessage);
    let scope = envelope_scope(ids, Some(ids.scope.entry_id), Some(request), true);
    let expected = EnvelopeDescriptor {
        protocol_version: 2,
        crypto_suite_id: XCHACHA.to_owned(),
        purpose: EnvelopePurpose::EncryptedReason,
        scope: scope.clone(),
        resource_revision: 1,
        key_version: 1,
        member_key_generation: Some(1),
        binding: EnvelopeBinding::Reason {
            wrapper_suite_id: "palladin-xwing-v1".to_owned(),
            agent_message_key_version: 1,
            recipient_vault_message_key_fingerprint: fingerprint,
            requested_methods: 8,
        },
    };
    let aad = expected.canonical_aad().expect("AAD");
    let decode = |value: &Value| {
        URL_SAFE_NO_PAD
            .decode(value.as_str().expect("text"))
            .expect("base64url")
    };
    let dek = WrapperContext {
        protocol_version: 2,
        wrapper_suite_id: "palladin-xwing-v1".to_owned(),
        purpose: WrapperPurpose::ReasonDek,
        scope,
        resource_revision: 1,
        wrapped_key_version: 1,
        member_key_generation: Some(1),
        recipient_key_kind: RecipientKeyKind::VaultAgentMessage,
        recipient_key_version: 1,
        recipient_fingerprint: fingerprint,
        parent_descriptor_hash: Some(Sha256::digest(&aad).into()),
    }
    .open(
        &decode(&envelope["wrappedReasonDek"]["encodedSealedKeyPackage"]),
        &key,
    )
    .expect("reason key");
    let payload =
        EncodedSuitePayload::from_bytes(decode(&envelope["encodedSuitePayload"])).expect("payload");
    let key = XChaChaVaultSuite::derive_key(dek.expose_secret(), &expected).expect("key");
    let plaintext = XChaChaVaultSuite::open(&key, &payload, &aad).expect("reason");
    serde_json::from_slice(plaintext.expose_secret()).expect("reason JSON")
}

/// What a Vault member reads next to the audit row of `event`, expecting only its values.
pub(super) fn open_call_details(ids: &Ids, event: &Value) -> Result<Value, CryptoError> {
    let private_key = seal_vault_derived_envelope(
        &VAULT_KEY,
        &json!({
            "protocolVersion": 2, "cryptoSuiteId": XCHACHA, "purpose": 3,
            "scope": {
                "organizationId": ids.scope.organization_id.to_string(),
                "vaultId": ids.scope.vault_id.to_string(),
            },
            "resourceRevision": "1", "keyVersion": 1, "memberKeyGeneration": 1,
            "binding": { "wrappingVaultKeyVersion": 1 },
        }),
        &[44; 32],
    )
    .expect("message private key");
    let text = |name: &str| event[name].as_str().expect(name).to_owned();
    let expected = ExpectedMcpCallDetails {
        organization_id: ids.scope.organization_id.to_string(),
        vault_id: ids.scope.vault_id.to_string(),
        entry_id: ids.scope.entry_id.to_string(),
        grant_id: text("grantId"),
        agent_id: ids.agent.to_string(),
        event_id: text("eventId"),
        tool_ref: text("toolRef"),
        vault_agent_message_key_suite_id: "palladin-xwing-v1".to_owned(),
    };
    let publication = agent_signing().hybrid().expect("hybrid").publication();
    open_mcp_call_details(
        &event["encryptedDetails"],
        &[private_key],
        &VAULT_KEY,
        &publication,
        &expected,
    )
    .map(|document| document.as_value().clone())
}

fn vault_signing() -> (SigningKeyPublication, SecretSlice<u8>) {
    let key = &fixture()["keys"]["vaultSigning"]["current"];
    (
        serde_json::from_value(key["publication"].clone()).expect("publication"),
        SecretSlice::from(hex_field(&key["privateKeyHex"])),
    )
}

/// Moves a server to `url`. Like the client of a member, it names the same server as the resource:
/// the core refuses any other.
pub(super) fn serve_at(secret: &mut Value, url: &str) {
    secret["content"]["server"]["url"] = json!(url);
    if secret["content"]["auth"]["kind"] == "oauth" {
        secret["content"]["auth"]["resource"] = json!(url);
    }
}

pub(super) fn member_secret(kind: &str) -> Value {
    fixture()["entry"]["memberSecrets"][kind].clone()
}

pub(super) fn token_state(access_token: &str, refresh_token: &str) -> Value {
    json!({
        "schema": "palladin.mcp-token-state.v1",
        "issuer": "https://auth.example.com",
        "serverOrigin": "https://mcp.example.com",
        "clientId": "https://panel.example.invalid/oauth/mcp/client.json",
        "clientSecret": "synthetic-client-secret",
        "accessToken": access_token,
        "accessTokenExpiresAt": null,
        "refreshToken": refresh_token,
        "refreshTokenExpiresAt": null,
        "obtainedAt": "2026-12-16T11:00:00Z",
        "scopes": ["mcp"],
        "subject": null,
    })
}

pub(super) fn policy(classifications: Value) -> Value {
    json!({
        "schema": "palladin.mcp-tool-policy.v1",
        "autoApproveToolChanges": true,
        "agentsCanReconnect": true,
        "approvedCatalogRef": null,
        "approvedToolsDigest": null,
        "classifications": classifications,
    })
}

impl FakePalladin {
    /// An OAuth server with a grant for every tool.
    pub(super) async fn start() -> Self {
        let mut secret = member_secret("oauth");
        serve_at(&mut secret, palladin_mcp_fake::MCP_URL);
        let ids = ids();
        let served = Arc::new(Mutex::new(Served {
            member_secret: secret,
            key_entry_secret: member_secret("key"),
            key_revision: 5,
            grant_scope: json!({ "kind": "all" }),
            policy: policy(json!([])),
            auto_approve: true,
            token_state: None,
            state_revision: 7,
            policy_revision: 2,
            state_sealed_version: 1,
            catalog: catalog_of(&catalog_key(&member_secret("oauth")), &ids.scope, &[]),
            catalog_revision: 4,
            proposal: None,
            rejected_ref: None,
            package_revision: 1,
            mcp_revision: 3,
            query_limit: None,
            full: false,
            tamper: None,
            overrides: Vec::new(),
            requests: Vec::new(),
            date: None,
            refused_events: 0,
            connection_state: "connected",
            recheck_seconds: 300,
            offline_seconds: 3600,
            down: false,
            grant: ids.grant,
            limit_saves: false,
            lease: None,
            date_from_lease: None,
            leases_issued: 0,
            lease_life: std::time::Duration::from_secs(60),
            agents_can_reconnect: true,
            reconnect_attempted: false,
            client_document: None,
            access_pages: Vec::new(),
        }));
        let (state, route_ids) = (Arc::clone(&served), ids.clone());
        let address = serve_plain(move |request| {
            let mut served = state.lock().expect("served");
            served.requests.push(request.clone());
            let reply = served.answer(&route_ids, &request);
            match served.date {
                Some(date) => reply.with_header("Date", date),
                None => reply,
            }
        })
        .await;
        let directory = tempfile::tempdir().expect("profile parent");
        Self {
            host: format!("http://{address}"),
            served,
            profile_root: directory.path().join("palladin"),
            _directory: directory,
            ids,
        }
    }

    /// Turns the server into one with an API key in the `Authorization` header.
    pub(super) fn use_api_key(&self, key: &str) {
        let mut served = self.served();
        let mut secret = member_secret("header");
        serve_at(&mut secret, palladin_mcp_fake::MCP_URL);
        served.member_secret = secret;
        served.key_entry_secret["content"]["value"] = json!(key);
        served.token_state = None;
    }

    pub(super) fn set_catalog(&self, tools: &[Value]) {
        let mut served = self.served();
        served.catalog = catalog_of(&catalog_key(&served.member_secret), &self.ids.scope, tools);
    }

    pub(super) fn tool_ref(&self, name: &str) -> String {
        let key = catalog_key(&self.served().member_secret);
        let references = mcp_objects::McpReferences::new(&key, &self.ids.scope);
        references
            .expect("references")
            .tool_ref(name)
            .expect("reference")
    }

    /// The access answer of the current state, to serve once before the state changes.
    pub(super) fn access_reply(&self) -> Reply {
        Reply::json(200, &self.served().access(&self.ids))
    }

    pub(super) fn served(&self) -> MutexGuard<'_, Served> {
        self.served.lock().expect("served")
    }

    pub(super) fn ids(&self) -> &Ids {
        &self.ids
    }

    /// Requests whose path ends with `suffix`.
    pub(super) fn received(&self, suffix: &str) -> Vec<Request> {
        self.served()
            .requests
            .iter()
            .filter(|request| request.path.ends_with(suffix))
            .cloned()
            .collect()
    }

    pub(super) fn api(&self) -> palladin_api::ApiClient {
        palladin_api::ApiClient::new(
            ApiHost::parse(&self.host).expect("host"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            &STANDARD.encode(agent_key().public_key()),
            "fixture-host",
            Some(palladin_api::SigningContext {
                agent_id: self.ids.agent.to_string(),
                identity: agent_signing(),
            }),
        )
        .expect("API client")
    }

    pub(super) fn agent_keys() -> AgentEncryptionKeys {
        AgentEncryptionKeys::new(agent_key(), None).expect("Agent keys")
    }
}

impl Served {
    fn answer(&mut self, ids: &Ids, request: &Request) -> Reply {
        let path = request.path.split('?').next().unwrap_or_default();
        if self.down {
            return Reply::json(503, &Value::Null);
        }
        if let Some(index) = self
            .overrides
            .iter()
            .position(|(suffix, _)| path.ends_with(suffix))
        {
            return self.overrides.remove(index).1;
        }
        let server = format!(
            "/api/agent/vaults/{}/mcp-servers/{}/",
            ids.scope.vault_id, ids.scope.entry_id
        );
        match path {
            "/api/agent/mcp-oauth-client" => {
                Reply::json(200, &json!({ "clientMetadataUrl": self.client_document }))
            }
            "/api/agent/mcp-servers" => {
                let items = self.access_pages.first().cloned().unwrap_or_default();
                if !self.access_pages.is_empty() {
                    self.access_pages.remove(0);
                }
                Reply::json(
                    200,
                    &json!({ "items": items, "hasMore": !self.access_pages.is_empty() }),
                )
            }
            "/api/agent/vault-manifests" => Reply::json(200, &manifests(ids)),
            "/api/agent/encryption-key" => Reply::json(
                200,
                &json!({
                    "wrapperSuiteId": "palladin-xwing-v1",
                    "keyVersion": 2,
                    "keyFingerprint": fingerprint(&agent_key()),
                }),
            ),
            _ if path.ends_with("/discovery/sync/snapshot") => synchronized(&json!({
                "snapshotBaseSequence": "1",
                "items": [discovery_head(ids)],
                "nextCursor": null,
            })),
            _ if path.ends_with("/discovery/sync/delta") => synchronized(&json!({
                "deltaUpperBound": "1",
                "appliedThroughSequence": "1",
                "items": [],
                "continuationCursor": null,
            })),
            _ => match path.strip_prefix(&server) {
                Some("access") => Reply::json(200, &self.access(ids)),
                Some("events") => {
                    let events = request.body["events"].as_array().expect("events");
                    if events.iter().any(|event| event["durationMs"] == 666) {
                        return Reply::json(400, &json!({ "statusCode": 400, "errors": {} }));
                    }
                    let refused = events
                        .iter()
                        .take(self.refused_events)
                        .map(|event| event["eventId"].clone())
                        .collect::<Vec<_>>();
                    Reply::json(
                        200,
                        &json!({
                            "accepted": events.len() - refused.len(),
                            "rejectedEventIds": refused,
                        }),
                    )
                }
                Some("request-access") => Reply::json(
                    200,
                    &json!({ "grantId": ids.grant.to_string(), "status": "pending" }),
                ),
                Some("catalog") if request.http_method == "GET" => {
                    let context = McpObjectContext::catalog(ids.scope, self.catalog_revision);
                    let key = catalog_key(&self.member_secret);
                    let catalog = mcp_objects::seal_object(&key, &context, self.catalog.clone());
                    Reply::json(
                        200,
                        &json!({
                            "catalogRevision": self.catalog_revision.to_string(),
                            "catalogRef": self.catalog["catalogRef"],
                            "catalog": catalog.expect("catalog"),
                        }),
                    )
                }
                Some("catalog") => self.publish_catalog(ids, &request.body),
                Some("catalog-proposal") => self.propose_catalog(ids, &request.body),
                Some("refresh-lease") => self.refresh_lease(ids, &request.body),
                Some("token-state") if self.limit_saves => {
                    Reply::empty(429).with_header("Retry-After", "1")
                }
                Some(route @ ("token-state" | "reconnection")) => {
                    self.save_token_state(ids, &request.body, route == "reconnection")
                }
                Some("reconnect-attempts") if !self.agents_can_reconnect => {
                    refused(403, "mcp-agent-reconnect-disabled")
                }
                Some("reconnect-attempts") if self.reconnect_attempted => {
                    refused(429, "mcp-reconnect-limit").with_header("Retry-After", "3600")
                }
                Some("reconnect-attempts") => {
                    self.reconnect_attempted = true;
                    Reply::empty(204)
                }
                Some("reconnect-failed") if self.reconnect_attempted => Reply::empty(204),
                Some("reconnect-required") => self.reconnect_required(&request.body),
                Some("uses") => Reply::json(200, &json!({ "queryCount": 1, "remainingUses": 1 })),
                _ => Reply::json(404, &Value::Null),
            },
        }
    }

    fn access(&self, ids: &Ids) -> Value {
        let seal = |key: &str, context: &McpObjectContext, document: &Value| {
            let key = mcp_objects::decode_key(
                self.member_secret["content"][key]["value"]
                    .as_str()
                    .expect("key"),
            )
            .expect("key");
            mcp_objects::seal_object(&key, context, document.clone()).expect("object")
        };
        let token_state = self.sealed_token_state(ids);
        let policy = seal(
            "policyKey",
            &McpObjectContext::tool_policy(ids.scope, self.policy_revision, 1),
            &self.policy,
        );
        let (package, vault_key, entries) = if self.full {
            let (vault_key, entries) = self.full_material(ids);
            (None, Some(vault_key), Some(entries))
        } else {
            (Some(self.package(ids)), None, None)
        };
        let mut response = json!({
            "status": "granted",
            "authorizationSource": if self.full { "full" } else { "mcpAccess" },
            "grantId": self.grant.to_string(),
            "grantType": if self.full { "full" } else { "mcpAccess" },
            "expiresAt": null,
            "queryLimit": self.query_limit,
            "queryCount": 0,
            "mcpRevision": self.mcp_revision.to_string(),
            "packageRevision": package.as_ref().map(|package| package.package_revision.clone()),
            "recheckAfter": self.time_in(self.recheck_seconds),
            "offlineUntil": self.time_in(self.offline_seconds),
            "connectionState": self.connection_state,
            "stateRevision": token_state.as_ref().map(|_| self.state_revision.to_string()),
            "tokenState": token_state,
            "policyRevision": self.policy_revision.to_string(),
            "policy": policy,
            "autoApproveToolChanges": self.auto_approve,
            "agentsCanReconnect": true,
            "catalogRevision": self.catalog_revision.to_string(),
            "catalogRef": self.catalog["catalogRef"],
            "package": package,
            "agentWrappedVaultKey": vault_key,
            "vaultEntries": entries,
        });
        if let Some(tamper) = self.tamper {
            tamper(&mut response);
        }
        response
    }

    fn publish_catalog(&mut self, ids: &Ids, body: &Value) -> Reply {
        let revision = self.catalog_revision.to_string();
        if body["expectedCatalogRevision"] != revision.as_str() {
            return refused(409, "mcp-catalog-stale");
        }
        if !self.auto_approve {
            return refused(409, "mcp-catalog-approval-required");
        }
        let context = McpObjectContext::catalog(ids.scope, self.catalog_revision + 1);
        self.catalog = self.opened_catalog(&context, &body["catalog"]);
        assert_eq!(self.catalog["catalogRef"], body["catalogRef"]);
        self.catalog_revision += 1;
        Reply::json(
            200,
            &json!({ "catalogRevision": self.catalog_revision.to_string() }),
        )
    }

    fn propose_catalog(&mut self, ids: &Ids, body: &Value) -> Reply {
        let revision = self.catalog_revision.to_string();
        if self.auto_approve {
            return refused(409, "mcp-catalog-auto-approved");
        }
        if body["baseCatalogRevision"] != revision.as_str() {
            return refused(409, "mcp-catalog-stale");
        }
        if body["catalogRef"].as_str() == self.rejected_ref.as_deref() {
            return refused(409, "mcp-catalog-rejected");
        }
        let context = McpObjectContext::catalog_proposal(ids.scope, self.catalog_revision);
        self.proposal = Some(self.opened_catalog(&context.expect("context"), &body["proposal"]));
        Reply::json(200, &json!({ "changeId": ids.key_entry.to_string() }))
    }

    fn opened_catalog(&self, context: &McpObjectContext, envelope: &Value) -> Value {
        let envelope = serde_json::from_value(envelope.clone()).expect("envelope");
        mcp_objects::open_object(&catalog_key(&self.member_secret), context, &envelope)
            .expect("catalog, correctly sealed")
            .as_value()
            .clone()
    }

    /// A member turns automatic approval off with the current catalog on the screen.
    pub(super) fn require_approval(&mut self) {
        let digest = mcp_objects::approved_tools_digest(&self.catalog["tools"]).expect("digest");
        self.auto_approve = false;
        self.policy["autoApproveToolChanges"] = json!(false);
        self.policy["approvedCatalogRef"] = self.catalog["catalogRef"].clone();
        self.policy["approvedToolsDigest"] = json!(digest);
    }

    /// Section 2.6: one holder, extended only with its own token.
    fn refresh_lease(&mut self, ids: &Ids, body: &Value) -> Reply {
        if let Some(date) = self.date_from_lease.take() {
            self.date = Some(date);
        }
        if body["purpose"] == "reconnect" {
            if !self.reconnect_attempted {
                return refused(409, "mcp-reconnect-attempt-required");
            }
        } else if self.connection_state == "reconnectRequired" {
            return refused(409, "mcp-reconnect-required");
        }
        let now = std::time::Instant::now();
        if let Some(lease) = &self.lease {
            let own = body["leaseToken"] == lease.token.as_str();
            if !own && lease.expires_at > now {
                return refused(409, "mcp-lease-held").with_header("Retry-After", "1");
            }
            if !own {
                self.lease = None;
            }
        }
        let lease = self.lease.get_or_insert_with(|| {
            self.leases_issued += 1;
            Lease {
                token: format!("synthetic-lease-{}", self.leases_issued),
                expires_at: now,
            }
        });
        lease.expires_at = now + self.lease_life;
        let token = lease.token.clone();
        let life = i64::try_from(self.lease_life.as_secs()).expect("life");
        Reply::json(
            200,
            &json!({
                "leaseToken": token,
                "expiresAt": self.time_in(life),
                "stateRevision": (self.state_revision > 0).then(|| self.state_revision.to_string()),
                "stateKeyVersion": self.state_sealed_version,
                "tokenState": self.sealed_token_state(ids),
            }),
        )
    }

    /// Accepts an expired lease nobody took over, and opens what it stores, as a reader would.
    fn save_token_state(&mut self, ids: &Ids, body: &Value, reconnection: bool) -> Reply {
        let context = |revision| {
            McpObjectContext::token_state(ids.scope, revision, self.state_sealed_version)
        };
        let envelope: mcp_objects::McpObjectEnvelope =
            serde_json::from_value(body["tokenState"].clone()).expect("envelope");
        let open = |revision| {
            mcp_objects::open_token_state(
                &self.state_key(),
                &context(revision),
                &envelope,
                mcp_objects::ExpectedTokenState {
                    issuer: "https://auth.example.com",
                    server_origin: "https://mcp.example.com",
                },
            )
            .map(|state| state.as_value().clone())
        };
        if open(self.state_revision).ok() == self.token_state && self.token_state.is_some() {
            return Reply::json(
                200,
                &json!({ "stateRevision": self.state_revision.to_string() }),
            );
        }
        if !reconnection && self.connection_state == "reconnectRequired" {
            return refused(409, "mcp-reconnect-required");
        }
        let held = self.lease.as_ref();
        if held.is_none_or(|lease| body["leaseToken"] != lease.token.as_str()) {
            return refused(409, "mcp-lease-lost");
        }
        let revision = (self.state_revision > 0).then(|| self.state_revision.to_string());
        if body["expectedStateRevision"] != json!(revision) {
            return refused(409, "mcp-state-stale");
        }
        let state = open(self.state_revision + 1).expect("the next revision, correctly sealed");
        self.token_state = Some(state);
        if reconnection {
            self.connection_state = "connected";
        }
        self.state_revision += 1;
        self.lease = None;
        Reply::json(
            200,
            &json!({ "stateRevision": self.state_revision.to_string() }),
        )
    }

    fn reconnect_required(&mut self, body: &Value) -> Reply {
        if body["reason"] == "invalidGrant" {
            let held = self.lease.as_ref();
            if held.is_none_or(|lease| body["leaseToken"] != lease.token.as_str()) {
                return refused(409, "mcp-lease-lost");
            }
            let revision = self.state_revision.to_string();
            if body["stateRevision"] != revision.as_str() {
                return refused(409, "mcp-state-stale");
            }
        }
        self.connection_state = "reconnectRequired";
        Reply::empty(204)
    }

    fn state_key(&self) -> Vec<u8> {
        let key = &self.member_secret["content"]["stateKey"]["value"];
        mcp_objects::decode_key(key.as_str().expect("key"))
            .expect("key")
            .to_vec()
    }

    fn sealed_token_state(&self, ids: &Ids) -> Option<mcp_objects::McpObjectEnvelope> {
        let context = McpObjectContext::token_state(
            ids.scope,
            self.state_revision,
            self.state_sealed_version,
        );
        self.token_state.as_ref().map(|state| {
            mcp_objects::seal_object(&self.state_key(), &context, state.clone()).expect("state")
        })
    }

    fn time_in(&self, seconds: i64) -> String {
        let now = self.date.map_or_else(OffsetDateTime::now_utc, |date| {
            OffsetDateTime::parse(date, &Rfc2822).expect("date")
        });
        // Whole seconds: Linux clocks have nanoseconds, more digits than an instant may have.
        let time = now + time::Duration::seconds(seconds);
        time.replace_nanosecond(0)
            .expect("time")
            .format(&Rfc3339)
            .expect("time")
    }

    fn uses_key_entry(&self) -> bool {
        self.member_secret["content"]["auth"]["kind"] == "header"
    }

    fn package(&self, ids: &Ids) -> McpAccessPackage {
        let (publication, private_key) = vault_signing();
        let signer = VaultSigner {
            publication: &publication,
            private_key: private_key.expose_secret(),
        };
        let key_entry = self.uses_key_entry().then(|| McpKeyEntry {
            entry_id: ids.key_entry,
            entry_revision: self.key_revision,
            encoded_member_secret: encode_member_secret(&self.key_entry_secret).expect("key"),
        });
        let encoded = encode_member_secret(&self.member_secret).expect("member secret");
        let grant = McpAccessGrant {
            entry: ids.scope,
            mcp_revision: self.mcp_revision,
            grant_id: self.grant,
            agent_id: ids.agent,
            agent_access_epoch: EPOCH,
            recipient_key_version: 2,
            recipient_public_key: agent_key().recipient_public_key(),
        };
        let decision = SealMcpAccessInput {
            grant: &grant,
            encoded_member_secret: &encoded,
            key_entry: key_entry.as_ref(),
            basis: SealBasis::NewDecision {
                scope: &self.grant_scope,
            },
        };
        let mut package = seal_package(&decision, &signer, 1).expect("package");
        // As a member's client does it: each later revision from the members' copy of the one
        // before, which the Vault key seals.
        let recipient = GrantScopeRecipient {
            agent_id: ids.agent,
            agent_access_epoch: EPOCH,
            key_version: grant.recipient_key_version,
            public_key: &grant.recipient_public_key,
        };
        let state_key_version = self.member_secret["content"]["stateKey"]["version"].as_u64();
        let state_key_version = u32::try_from(state_key_version.expect("version")).expect("u32");
        let first = McpObjectContext::grant_scope(ids.scope, self.grant, 1, 1);
        let scope = &self.grant_scope;
        let mut copy = mcp_objects::seal_grant_scope(
            &VAULT_KEY,
            &first,
            scope,
            &recipient,
            None,
            state_key_version,
        )
        .expect("copy");
        let now = self.time_in(0);
        for revision in 2..=self.package_revision {
            let later = SealMcpAccessInput {
                grant: &grant,
                encoded_member_secret: &encoded,
                key_entry: key_entry.as_ref(),
                basis: SealBasis::OpenedScope {
                    copy: SealedCopy {
                        envelope: &copy,
                        vault_key: &VAULT_KEY,
                        vault_key_version: 1,
                    },
                    now: &now,
                },
            };
            let (next_package, next_copy) =
                reseal_package(&later, &signer, revision).expect("package");
            (package, copy) = (next_package, next_copy);
        }
        package
    }

    fn full_material(&self, ids: &Ids) -> (Value, Value) {
        let mut entries = vec![sealed_entry(
            ids,
            ids.scope.entry_id,
            self.mcp_revision,
            "callOnly",
            &self.member_secret,
        )];
        if self.uses_key_entry() {
            entries.push(sealed_entry(
                ids,
                ids.key_entry,
                self.key_revision,
                "standard",
                &self.key_entry_secret,
            ));
        }
        (wrapped_vault_key(ids), Value::Array(entries))
    }
}

fn catalog_key(member_secret: &Value) -> Vec<u8> {
    let key = &member_secret["content"]["catalogKey"]["value"];
    mcp_objects::decode_key(key.as_str().expect("key"))
        .expect("key")
        .to_vec()
}

/// The catalog a member's client would store for these `tools/list` definitions.
fn catalog_of(key: &[u8], scope: &McpEntryScope, tools: &[Value]) -> Value {
    let page = json!({ "result": { "tools": tools } }).to_string();
    let listed = palladin_crypto::mcp_tool_list::list_tools(&[page]).expect("list");
    let references = mcp_objects::McpReferences::new(key, scope).expect("references");
    let mut tools = mcp_objects::reduce_catalog(&listed, 900_000).expect("catalog");
    for tool in tools.as_array_mut().expect("tools") {
        tool["toolDigest"] = json!(references.tool_digest(tool).expect("digest"));
        tool["change"] = Value::Null;
    }
    json!({
        "schema": "palladin.mcp-catalog.v1",
        "catalogRef": references.catalog_ref(&tools).expect("reference"),
        "protocolVersion": "2026-07-28",
        "tools": tools,
        "skippedToolCount": listed["skippedToolCount"],
        "removedTools": [],
    })
}

fn refused(status: u16, code: &str) -> Reply {
    Reply::json(status, &json!({ "code": code }))
}

fn synchronized(body: &Value) -> Reply {
    Reply::json(200, body)
        .with_header("X-Palladin-Vault-Protocol", "2")
        .with_header("X-Palladin-Sync-Policy", "1")
        .with_header("Content-Encoding", "identity")
}

fn fingerprint(key: &EncryptionIdentity) -> String {
    URL_SAFE_NO_PAD.encode(key.fingerprint(RecipientKeyKind::AgentEncryption))
}

fn envelope_scope(
    ids: &Ids,
    entry: Option<Uuid>,
    grant: Option<Uuid>,
    agent: bool,
) -> EnvelopeScope {
    EnvelopeScope {
        organization_id: ids.scope.organization_id.into_bytes(),
        vault_id: ids.scope.vault_id.into_bytes(),
        entry_id: entry.map(Uuid::into_bytes),
        grant_or_request_id: grant.map(Uuid::into_bytes),
        agent_id: agent.then(|| ids.agent.into_bytes()),
        member_id: None,
    }
}

/// Wraps a key to the Agent; the second value is the HTTP form.
fn wrap_to_agent(
    ids: &Ids,
    purpose: WrapperPurpose,
    name: &str,
    grant: Option<Uuid>,
    revision: u64,
    key: [u8; 32],
) -> (Vec<u8>, Value) {
    let agent = agent_key();
    let context = WrapperContext {
        protocol_version: 2,
        wrapper_suite_id: "palladin-xwing-v1".to_owned(),
        purpose,
        scope: envelope_scope(ids, None, grant, true),
        resource_revision: revision,
        wrapped_key_version: 1,
        member_key_generation: None,
        recipient_key_kind: RecipientKeyKind::AgentEncryption,
        recipient_key_version: 2,
        recipient_fingerprint: agent.fingerprint(RecipientKeyKind::AgentEncryption),
        parent_descriptor_hash: None,
    };
    let sealed = context
        .seal(
            &SecretBox::new(Box::new(key)),
            &agent.recipient_public_key(),
        )
        .expect("wrapper")
        .as_bytes()
        .to_vec();
    let mut scope = json!({
        "organizationId": ids.scope.organization_id.to_string(),
        "vaultId": ids.scope.vault_id.to_string(),
        "agentId": ids.agent.to_string(),
    });
    if let Some(grant) = grant {
        scope["grantOrRequestId"] = json!(grant.to_string());
    }
    let wire = json!({
        "descriptor": {
            "protocolVersion": 2,
            "wrapperSuiteId": "palladin-xwing-v1",
            "purpose": name,
            "scope": scope,
            "resourceRevision": revision.to_string(),
            "wrappedKeyVersion": 1,
            "recipientKeyKind": "agentEncryption",
            "recipientKeyVersion": 2,
            "recipientFingerprint": fingerprint(&agent),
        },
        "encodedSealedKeyPackage": URL_SAFE_NO_PAD.encode(&sealed),
    });
    (sealed, wire)
}

fn manifests(ids: &Ids) -> Value {
    let (sealed, wrapped) = wrap_to_agent(
        ids,
        WrapperPurpose::AgentVdk,
        "agentVaultDiscoveryKey",
        None,
        1,
        DISCOVERY_KEY,
    );
    let digest = Sha256::new()
        .chain_update(b"PLDNV2DG:AGENT-WRAPPED-VDK:")
        .chain_update(2_u16.to_be_bytes())
        .chain_update(&sealed)
        .finalize();
    let (publication, private_key) = vault_signing();
    let signing = agent_signing();
    let agent = signing.hybrid().expect("hybrid").publication();
    let message_key = vault_message_key();
    let mut manifest = VaultManifestV2 {
        protocol_version: 2,
        crypto_suite_id: XCHACHA.to_owned(),
        wrapper_suite_id: "palladin-xwing-v1".to_owned(),
        signature_suite_id: SIGNATURE_SUITE_ED25519_MLDSA65_V1.to_owned(),
        organization_id: ids.scope.organization_id.to_string(),
        vault_id: ids.scope.vault_id.to_string(),
        agent_id: ids.agent.to_string(),
        agent_x25519_fingerprint: fingerprint(&agent_key()),
        agent_ed25519_fingerprint: None,
        agent_signing_key_suite_id: Some(agent.signature_suite_id.clone()),
        agent_signing_key_version: Some(agent.key_version),
        agent_signing_key_fingerprint: Some(pin_signing_key(&agent).expect("pin").fingerprint),
        vault_signing_public_key: publication.public_key.clone(),
        vault_signing_key_fingerprint: pin_signing_key(&publication).expect("pin").fingerprint,
        manifest_signing_key_version: publication.key_version,
        vault_agent_message_public_key: URL_SAFE_NO_PAD.encode(message_key.public_key()),
        vault_agent_message_key_fingerprint: URL_SAFE_NO_PAD
            .encode(message_key.fingerprint(RecipientKeyKind::VaultAgentMessage)),
        vault_agent_message_key_suite_id: Some("palladin-xwing-v1".to_owned()),
        agent_message_key_version: 1,
        vdk_version: 1,
        agent_wrapped_vdk_digest: URL_SAFE_NO_PAD.encode(digest),
        manifest_revision: "1".to_owned(),
        issued_at: "2026-12-16T00:00:00Z".to_owned(),
        minimum_agent_runtime_protocol: 2,
        signature: String::new(),
    };
    manifest.signature = sign_with_suite(
        &publication.signature_suite_id,
        &private_key,
        MANIFEST_DOMAIN,
        &vault_manifest_transcript(&manifest).expect("transcript"),
    )
    .expect("signature");
    json!({
        "agentAccessEpoch": EPOCH,
        "items": [{
            "envelope": {
                "protocolVersion": 2,
                "organizationId": ids.scope.organization_id.to_string(),
                "vaultId": ids.scope.vault_id.to_string(),
                "agentId": ids.agent.to_string(),
                "vdkVersion": 1,
                "wrappedVdk": wrapped,
                "manifestRevision": "1",
                "manifestSignature": manifest.signature,
            },
            "manifest": manifest,
        }],
    })
}

/// Seals `plaintext` and returns the HTTP envelope.
fn seal_envelope(
    ids: &Ids,
    entry: Uuid,
    key: &[u8],
    plaintext: &[u8],
    (purpose, name): (EnvelopePurpose, &str),
    revision: u64,
    (binding, wire_binding): (EnvelopeBinding, Value),
) -> Value {
    let descriptor = EnvelopeDescriptor {
        protocol_version: 2,
        crypto_suite_id: XCHACHA.to_owned(),
        purpose,
        scope: envelope_scope(ids, Some(entry), None, false),
        resource_revision: revision,
        key_version: 1,
        member_key_generation: Some(1),
        binding,
    };
    let key = XChaChaVaultSuite::derive_key(key, &descriptor).expect("key");
    let aad = descriptor.canonical_aad().expect("AAD");
    let payload = XChaChaVaultSuite::seal(&key, plaintext, &aad).expect("seal");
    json!({
        "descriptor": {
            "protocolVersion": 2,
            "cryptoSuiteId": XCHACHA,
            "purpose": name,
            "scope": {
                "organizationId": ids.scope.organization_id.to_string(),
                "vaultId": ids.scope.vault_id.to_string(),
                "entryId": entry.to_string(),
            },
            "resourceRevision": revision.to_string(),
            "keyVersion": 1,
            "memberKeyGeneration": 1,
            "binding": wire_binding,
        },
        "encodedSuitePayload": URL_SAFE_NO_PAD.encode(payload.as_bytes()),
    })
}

fn discovery_head(ids: &Ids) -> Value {
    let mut document = fixture()["entry"]["agentDiscovery"]["oauth"].clone();
    document["agentLabel"] = json!(LABEL);
    json!({
        "kind": "head",
        "entryId": ids.scope.entry_id.to_string(),
        "agentDiscoveryRevision": "3",
        "agentDiscovery": seal_envelope(
            ids,
            ids.scope.entry_id,
            &DISCOVERY_KEY,
            document.to_string().as_bytes(),
            (EnvelopePurpose::AgentDiscovery, "agentDiscovery"),
            3,
            (EnvelopeBinding::None, json!({})),
        ),
    })
}

fn sealed_entry(ids: &Ids, entry: Uuid, revision: u64, policy: &str, secret: &Value) -> Value {
    json!({
        "entryId": entry.to_string(),
        "entryRevision": revision.to_string(),
        "deliveryPolicy": policy,
        "entryKey": seal_envelope(
            ids,
            entry,
            &VAULT_KEY,
            &ENTRY_KEY,
            (EnvelopePurpose::EntryDekByVaultKey, "entryDekByVaultKey"),
            1,
            (
                EnvelopeBinding::VaultKey { wrapping_vault_key_version: 1 },
                json!({ "wrappingVaultKeyVersion": 1 }),
            ),
        ),
        "memberSecret": seal_envelope(
            ids,
            entry,
            &ENTRY_KEY,
            &encode_member_secret(secret).expect("member secret"),
            (EnvelopePurpose::MemberSecret, "memberSecret"),
            revision,
            (EnvelopeBinding::MemberSecret { operation: 2 }, json!({ "operation": "updated" })),
        ),
    })
}

fn wrapped_vault_key(ids: &Ids) -> Value {
    let (publication, private_key) = vault_signing();
    let (_, wrapped) = wrap_to_agent(
        ids,
        WrapperPurpose::AgentVaultKey,
        "agentVaultKey",
        Some(ids.grant),
        u64::from(EPOCH),
        VAULT_KEY,
    );
    let mut value = json!({
        "wrappedVaultKey": wrapped,
        "vaultSigningKeyVersion": publication.key_version,
        "vaultSigningKeyFingerprint": pin_signing_key(&publication).expect("pin").fingerprint,
        "signatureSuiteId": publication.signature_suite_id,
        "producerSignature": "",
    });
    let unsigned: AgentWrappedVaultKey =
        serde_json::from_value(value.clone()).expect("wrapped Vault key");
    let transcript = [
        VAULT_KEY_DOMAIN.as_bytes(),
        &2_u16.to_be_bytes(),
        &unsigned.producer_canonical().expect("canonical"),
    ]
    .concat();
    let signature = sign_with_suite(
        &publication.signature_suite_id,
        &private_key,
        VAULT_KEY_DOMAIN,
        &transcript,
    )
    .expect("signature");
    value["producerSignature"] = json!(signature);
    value
}
