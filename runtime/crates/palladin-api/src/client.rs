use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{Engine, engine::general_purpose::STANDARD};
use palladin_browser_bridge::{FormDiscoveryMap, FormDiscoveryMapDefinition};
use palladin_core::{
    host::ApiHost, public_store::MAX_VAULT_TRUST_ANCHORS, secret::OrganizationApiKey,
};
use palladin_crypto::{
    AgentSigningIdentity, EncryptedReasonContext, EncryptedReasonEnvelope, EncryptionIdentity,
    EncryptionKeyBinding, HybridSigningIdentity, browser_pairing_agent_key_identifier,
    encrypt_reason,
};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::header::{DATE, HeaderValue};
use reqwest::{Method, StatusCode};
use thiserror::Error;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::types::{
    AgentDiscoveryDeltaBody, AgentDiscoverySnapshotBody, AgentEncryptionKeyStatus,
    AgentRegistrationResult, AgentSigningKeyStatus, CredentialAccess, CredentialRequestBody,
    EncryptionKeyRotationBody, GetCredentialOptions, RegistrationBody, ReportCredentialStaleInput,
    SigningKeyPublicationBody, SigningKeyRotationBody, StaleRequestBody, StartBrowserPairingBody,
};
use palladin_crypto::agent_request::{
    REQUEST_SIGNATURE_VERSION, generate_nonce_base64, sign_request, sign_request_v2,
};

mod mcp;
mod submissions;

pub use mcp::{
    McpAccessItem, McpAccessPage, McpAccessResponse, McpAuthorizationSource, McpCatalogChanges,
    McpCatalogResponse, McpConnectionState, McpEntryDeliveryPolicy, McpLeasePurpose,
    McpReconnectReason, McpRefreshLease, McpRejection, McpToolCallEvent, McpToolCallOutcome,
    McpVaultEntry,
};
pub use submissions::{
    AgentSubmissionList, AgentSubmissionSummary, ApproverManifestsResponse, SubmissionAccepted,
    SubmissionDecision, SubmissionRejection, SubmissionTargetResponse,
};

/// Mirrors the backend `AgentPublicKey.Hint` of the Agent key identifier: the agent-pairing v2
/// fingerprint of the complete X-Wing key, so the hint commits to the whole key.
fn pairing_public_key_hint(encryption_identity: &EncryptionIdentity) -> Result<String, ApiError> {
    let identifier = browser_pairing_agent_key_identifier(encryption_identity)
        .map_err(|_| ApiError::InvalidInput)?;
    Ok(palladin_core::terminal::shorten_identifier(
        &STANDARD.encode(identifier),
    ))
}

pub struct BrowserPairingClient<'a> {
    http: reqwest::Client,
    host: ApiHost,
    pairing_id: &'a str,
    encryption_identity: &'a EncryptionIdentity,
    signing_identity: &'a AgentSigningIdentity,
}

impl<'a> BrowserPairingClient<'a> {
    pub fn new(
        host: ApiHost,
        pairing_id: &'a str,
        encryption_identity: &'a EncryptionIdentity,
        signing_identity: &'a AgentSigningIdentity,
    ) -> Result<Self, ApiError> {
        // agent-pairing v2 registers the hybrid request signing key from the start.
        if signing_identity.hybrid().is_none() {
            return Err(ApiError::InvalidInput);
        }
        let http = crate::tls::http_client_builder()
            .map_err(|_| ApiError::Transport)?
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| ApiError::Transport)?;
        Ok(Self {
            http,
            host,
            pairing_id,
            encryption_identity,
            signing_identity,
        })
    }

    /// Non-secret hint the backend shows on the approval page for the `publicKey`
    /// this client sends, so the human can compare both before approving.
    pub fn public_key_hint(&self) -> Result<String, ApiError> {
        pairing_public_key_hint(self.encryption_identity)
    }

    pub async fn start(
        &self,
        display_name: Option<&str>,
        agent_type: Option<&str>,
        hostname: &str,
        key_protection: &str,
    ) -> Result<crate::StartBrowserPairingResponse, ApiError> {
        let encryption_public_key = STANDARD.encode(self.encryption_identity.public_key());
        let signing_public_key = STANDARD.encode(self.signing_identity.public_key());
        let hybrid = self
            .signing_identity
            .hybrid()
            .ok_or(ApiError::InvalidInput)?;
        let pairing_id =
            uuid::Uuid::parse_str(self.pairing_id).map_err(|_| ApiError::InvalidInput)?;
        let continuity = URL_SAFE_NO_PAD.encode(
            self.signing_identity
                .sign_signing_key_continuity(pairing_id.as_bytes(), hybrid)
                .map_err(|_| ApiError::Signing)?,
        );
        let publication = hybrid.publication();
        let body = serde_json::to_vec(&StartBrowserPairingBody {
            pairing_id: self.pairing_id,
            encryption_public_key: &encryption_public_key,
            signing_public_key: &signing_public_key,
            signing_key: SigningKeyPublicationBody {
                signature_suite_id: &publication.signature_suite_id,
                key_version: publication.key_version,
                public_key: &publication.public_key,
                continuity_signature: &continuity,
            },
            display_name,
            r#type: agent_type,
            hostname,
            key_protection,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let response = self
            .signed_send(Method::POST, "/api/agent-pairings", Some(body))
            .await?;
        decode_bounded_success_with_limit(response, MAX_PAIRING_RESPONSE_BYTES).await
    }

    pub async fn poll(&self) -> Result<crate::BrowserPairingStatusResponse, ApiError> {
        let path = format!(
            "/api/agent-pairings/{}/status",
            encode_component(self.pairing_id)
        );
        let response = self.signed_send(Method::GET, &path, None).await?;
        decode_bounded_success_with_limit(response, MAX_PAIRING_RESPONSE_BYTES).await
    }

    async fn signed_send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, ApiError> {
        let url = self
            .host
            .endpoint(path)
            .map_err(|_| ApiError::InvalidInput)?;
        let attempts = if method == Method::GET { 3 } else { 1 };
        for attempt in 0..attempts {
            let mut request = signed_request(
                self.http.request(method.clone(), url.clone()),
                self.pairing_id,
                self.signing_identity,
                &method,
                path,
                body.as_deref().unwrap_or_default(),
            )?;
            if let Some(body) = body.as_ref() {
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.clone());
            }
            match request.send().await {
                Ok(response)
                    if attempt + 1 < attempts
                        && matches!(
                            response.status(),
                            StatusCode::BAD_GATEWAY
                                | StatusCode::SERVICE_UNAVAILABLE
                                | StatusCode::GATEWAY_TIMEOUT
                        ) => {}
                Ok(response) => return Ok(response),
                Err(_) if attempt + 1 < attempts => {}
                Err(_) => return Err(ApiError::Transport),
            }
            tokio::time::sleep(Duration::from_millis(50 * (attempt + 1) as u64)).await;
        }
        Err(ApiError::Transport)
    }
}

const MAX_BOUNDED_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PAIRING_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_FORM_MAP_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_SCRIPT_EXECUTION_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmitFormDiscoveryMapBody<'a> {
    domain: &'a str,
    login_url: &'a str,
    provider: &'a str,
    fingerprint: &'a str,
    map: &'a FormDiscoveryMapDefinition,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SubmitFormDiscoveryMapResponse {
    map_id: String,
    map_version: u32,
    status: String,
    created_at: String,
}

const ENCODE_URI_COMPONENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}')
    .add(0x7f);

pub struct SigningContext {
    pub agent_id: String,
    pub identity: AgentSigningIdentity,
}

/// Adds X-Agent-Signature headers: v2 by the hybrid key when the identity has one (the backend
/// then rejects the unversioned format), otherwise the unversioned Ed25519 format.
fn signed_request(
    request: reqwest::RequestBuilder,
    subject_id: &str,
    identity: &AgentSigningIdentity,
    method: &Method,
    path_with_query: &str,
    body: &[u8],
) -> Result<reqwest::RequestBuilder, ApiError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ApiError::Clock)?
        .as_secs();
    let nonce = generate_nonce_base64().map_err(|_| ApiError::Signing)?;
    let request = request.header("X-Agent-Id", header(subject_id)?);
    let Some(hybrid) = identity.hybrid() else {
        let signed = sign_request(
            subject_id,
            identity,
            method.as_str(),
            path_with_query,
            timestamp,
            &nonce,
            body,
        )
        .map_err(|_| ApiError::Signing)?;
        return Ok(request
            .header("X-Agent-Timestamp", signed.timestamp)
            .header("X-Agent-Nonce", header(&signed.nonce_base64)?)
            .header("X-Agent-Signature", header(&signed.signature_base64)?));
    };
    let subject = uuid::Uuid::parse_str(subject_id).map_err(|_| ApiError::InvalidInput)?;
    let signed = sign_request_v2(
        &subject,
        hybrid,
        method.as_str(),
        path_with_query,
        timestamp,
        &nonce,
        body,
    )
    .map_err(|_| ApiError::Signing)?;
    Ok(request
        .header("X-Agent-Timestamp", signed.timestamp)
        .header("X-Agent-Nonce", header(&signed.nonce_base64)?)
        .header("X-Agent-Signature-Version", REQUEST_SIGNATURE_VERSION)
        .header("X-Agent-Signature-Suite", signed.signature_suite_id)
        .header("X-Agent-Signature", header(&signed.signature_base64url)?))
}

pub struct ApiClient {
    http: reqwest::Client,
    host: ApiHost,
    organization_api_key: OrganizationApiKey,
    agent_key_identifier: String,
    hostname: HeaderValue,
    signing: Option<SigningContext>,
    /// Palladin's clock minus the local one, from the `Date` of the latest response.
    clock_offset_seconds: Mutex<Option<i64>>,
}

impl ApiClient {
    /// Palladin's clock minus the local one in seconds, once a response told it.
    #[must_use]
    pub fn clock_offset(&self) -> Option<i64> {
        *self
            .clock_offset_seconds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Uses what an earlier client of the same server learned, until a response says better.
    pub fn assume_clock_offset(&self, seconds: i64) {
        self.clock_offset_seconds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(seconds);
    }

    /// The current time by Palladin's clock, once a response told it.
    #[must_use]
    pub fn palladin_time(&self) -> Option<OffsetDateTime> {
        let offset = time::Duration::seconds(self.clock_offset()?);
        Some(OffsetDateTime::now_utc().saturating_add(offset))
    }

    pub fn encrypt_access_reason(
        &self,
        reason: &str,
        context: EncryptedReasonContext,
    ) -> Result<EncryptedReasonEnvelope, ApiError> {
        let signer = self.signing.as_ref().ok_or(ApiError::InvalidInput)?;
        encrypt_reason(reason, context, &signer.identity).map_err(|_| ApiError::InvalidInput)
    }

    pub fn new(
        host: ApiHost,
        organization_api_key: OrganizationApiKey,
        agent_key_identifier: &str,
        hostname: &str,
        signing: Option<SigningContext>,
    ) -> Result<Self, ApiError> {
        Self::new_with_timeout(
            host,
            organization_api_key,
            agent_key_identifier,
            hostname,
            signing,
            Duration::from_secs(30),
        )
    }

    fn new_with_timeout(
        host: ApiHost,
        organization_api_key: OrganizationApiKey,
        agent_key_identifier: &str,
        hostname: &str,
        signing: Option<SigningContext>,
        timeout: Duration,
    ) -> Result<Self, ApiError> {
        let hostname = HeaderValue::from_str(hostname).map_err(|_| ApiError::InvalidInput)?;
        let http = crate::tls::http_client_builder()
            .map_err(|_| ApiError::Transport)?
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(timeout)
            .build()
            .map_err(|_| ApiError::Transport)?;
        Ok(Self {
            http,
            host,
            organization_api_key,
            agent_key_identifier: agent_key_identifier.to_owned(),
            hostname,
            signing,
            clock_offset_seconds: Mutex::new(None),
        })
    }

    pub async fn register_agent(
        &self,
        name: Option<&str>,
        agent_type: Option<&str>,
        signing_public_key: Option<&[u8; 32]>,
        encryption_key: Option<&EncryptionIdentity>,
    ) -> Result<AgentRegistrationResult, ApiError> {
        let mut extra = Vec::new();
        if let Some(name) = name {
            extra.push(("X-Agent-Name", header(name)?));
        }
        if let Some(agent_type) = agent_type.map(str::trim).filter(|value| !value.is_empty()) {
            extra.push(("X-Agent-Type", header(agent_type)?));
        }
        if let Some(public_key) = signing_public_key {
            extra.push(("X-Agent-Signing-Key", header(&STANDARD.encode(public_key))?));
        }
        // An unknown Agent is enrolled only with an X-Wing key whose fingerprint is `X-Agent-Key`.
        if let Some(key) = encryption_key.filter(|key| key.is_current_suite()) {
            extra.push(("X-Agent-Encryption-Key-Suite", header(key.suite_id())?));
            extra.push((
                "X-Agent-Encryption-Key",
                header(&STANDARD.encode(key.public_key()))?,
            ));
        }

        let response = match self.send(Method::GET, "/api/agent/me", None, &extra).await {
            Ok(response) => response,
            Err(ApiError::Transport) => {
                return Ok(AgentRegistrationResult::Unreachable {
                    error: "API transport failed".to_owned(),
                });
            }
            Err(error) => return Err(error),
        };
        if response.status() == StatusCode::UNAUTHORIZED {
            return Ok(response
                .headers()
                .get("X-Agent-Id")
                .and_then(|value| value.to_str().ok())
                .map_or(AgentRegistrationResult::InvalidKey, |agent_id| {
                    AgentRegistrationResult::Pending {
                        agent_id: agent_id.to_owned(),
                    }
                }));
        }
        if !response.status().is_success() {
            return Ok(AgentRegistrationResult::Unreachable {
                error: format!("HTTP {}", response.status().as_u16()),
            });
        }
        let body: RegistrationBody = response
            .json()
            .await
            .map_err(|_| ApiError::InvalidResponse)?;
        match body.status.as_str() {
            "active" => Ok(AgentRegistrationResult::Active {
                agent_id: body.agent_id,
                name: body.name,
            }),
            "pending" => Ok(AgentRegistrationResult::Pending {
                agent_id: body.agent_id,
            }),
            "deactivated" => Ok(AgentRegistrationResult::Deactivated {
                agent_id: body.agent_id,
            }),
            _ => Err(ApiError::InvalidResponse),
        }
    }

    pub async fn list_vault_manifests(
        &self,
    ) -> Result<crate::AgentVaultManifestsResponse, ApiError> {
        let response = self
            .send(
                Method::GET,
                "/api/agent/vault-manifests",
                None,
                &[("X-Palladin-Vault-Protocol", HeaderValue::from_static("2"))],
            )
            .await?;
        decode_vault_manifests(response).await
    }

    pub async fn get_agent_discovery_snapshot(
        &self,
        vault_id: &str,
        cursor: Option<&str>,
        page_size: Option<u32>,
    ) -> Result<crate::AgentDiscoverySnapshotResponse, ApiError> {
        let body = serde_json::to_vec(&AgentDiscoverySnapshotBody {
            vault_id,
            cursor,
            page_size,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let path = format!(
            "/api/agent/vaults/{}/discovery/sync/snapshot",
            encode_component(vault_id)
        );
        let response = self.send_discovery_sync(&path, body).await?;
        decode_discovery_sync(response).await
    }

    pub async fn get_agent_discovery_delta(
        &self,
        vault_id: &str,
        after_sequence: Option<&str>,
        continuation_cursor: Option<&str>,
        page_size: Option<u32>,
    ) -> Result<crate::AgentDiscoveryDeltaResponse, ApiError> {
        let body = serde_json::to_vec(&AgentDiscoveryDeltaBody {
            vault_id,
            after_sequence,
            continuation_cursor,
            page_size,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let path = format!(
            "/api/agent/vaults/{}/discovery/sync/delta",
            encode_component(vault_id)
        );
        let response = self.send_discovery_sync(&path, body).await?;
        decode_discovery_sync(response).await
    }

    async fn send_discovery_sync(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, ApiError> {
        let response = self
            .send(
                Method::POST,
                path,
                Some(body),
                &[
                    ("X-Palladin-Vault-Protocol", HeaderValue::from_static("2")),
                    ("X-Palladin-Sync-Policy", HeaderValue::from_static("1")),
                ],
            )
            .await?;
        if response.headers().get("X-Palladin-Vault-Protocol")
            != Some(&HeaderValue::from_static("2"))
            || response.headers().get("X-Palladin-Sync-Policy")
                != Some(&HeaderValue::from_static("1"))
            || response.headers().get(reqwest::header::CONTENT_ENCODING)
                != Some(&HeaderValue::from_static("identity"))
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(response)
    }

    /// Registers a new encryption key for this Agent. The request is signed like every Agent
    /// request; `binding` additionally signs the explicit rotation statement with the Agent's
    /// current structure key so the backend verifies it against the Agent's registered key.
    pub async fn rotate_encryption_key(
        &self,
        next: &EncryptionIdentity,
        binding: &EncryptionKeyBinding,
    ) -> Result<AgentEncryptionKeyStatus, ApiError> {
        if self.signing.is_none() {
            return Err(ApiError::InvalidInput);
        }
        let public_key = URL_SAFE_NO_PAD.encode(next.public_key());
        let signature = URL_SAFE_NO_PAD.encode(&binding.signature);
        let body = serde_json::to_vec(&EncryptionKeyRotationBody {
            wrapper_suite_id: next.suite_id(),
            public_key: &public_key,
            key_binding_signature: &signature,
            signature_suite_id: binding.signature_suite_id,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let response = self
            .send(Method::POST, "/api/agent/encryption-key", Some(body), &[])
            .await?;
        decode_bounded_success_with_limit(response, MAX_PAIRING_RESPONSE_BYTES).await
    }

    /// Registers the hybrid signing key (generation 2). The request is signed with the current
    /// key; `continuity_signature` is the Ed25519 signature over the continuity statement.
    pub async fn rotate_signing_key(
        &self,
        next: &HybridSigningIdentity,
        continuity_signature: &[u8; 64],
    ) -> Result<AgentSigningKeyStatus, ApiError> {
        if self.signing.is_none() {
            return Err(ApiError::InvalidInput);
        }
        let publication = next.publication();
        let continuity = URL_SAFE_NO_PAD.encode(continuity_signature);
        let body = serde_json::to_vec(&SigningKeyRotationBody {
            signing_key: SigningKeyPublicationBody {
                signature_suite_id: &publication.signature_suite_id,
                key_version: publication.key_version,
                public_key: &publication.public_key,
                continuity_signature: &continuity,
            },
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let response = self
            .send(Method::POST, "/api/agent/signing-key", Some(body), &[])
            .await?;
        decode_bounded_success_with_limit(response, MAX_PAIRING_RESPONSE_BYTES).await
    }

    /// Signs every following request with X-Agent-Signature v2 by `hybrid`.
    pub fn use_hybrid_request_signing(
        &mut self,
        hybrid: HybridSigningIdentity,
    ) -> Result<(), ApiError> {
        self.signing
            .as_mut()
            .ok_or(ApiError::InvalidInput)?
            .identity
            .set_hybrid(hybrid);
        Ok(())
    }

    /// Reports the registered key and how many envelopes still address the replaced key.
    pub async fn get_encryption_key_status(&self) -> Result<AgentEncryptionKeyStatus, ApiError> {
        if self.signing.is_none() {
            return Err(ApiError::InvalidInput);
        }
        let response = self
            .send(Method::GET, "/api/agent/encryption-key", None, &[])
            .await?;
        decode_bounded_success_with_limit(response, MAX_PAIRING_RESPONSE_BYTES).await
    }

    pub async fn get_form_discovery_map(
        &self,
        domain: &str,
        provider: &str,
    ) -> Result<Option<FormDiscoveryMap>, ApiError> {
        let path = format!(
            "/api/agent/form-discovery-maps/{}?provider={}",
            encode_component(domain),
            encode_component(provider),
        );
        let response = self.send(Method::GET, &path, None, &[]).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let (status, body) =
            read_bounded_response_with_limit(response, MAX_FORM_MAP_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ApiError::Http(status.as_u16()));
        }
        let map: FormDiscoveryMap =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
        map.validate(domain, provider)
            .map_err(|_| ApiError::InvalidResponse)?;
        Ok(Some(map))
    }

    pub async fn submit_form_discovery_map_candidate(
        &self,
        domain: &str,
        login_url: &str,
        provider: &str,
        fingerprint: &str,
        map: &FormDiscoveryMapDefinition,
    ) -> Result<(), ApiError> {
        let body = serde_json::to_vec(&SubmitFormDiscoveryMapBody {
            domain,
            login_url,
            provider,
            fingerprint,
            map,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let response = self
            .send(
                Method::POST,
                "/api/agent/form-discovery-maps",
                Some(body),
                &[],
            )
            .await?;
        let (status, body) =
            read_bounded_response_with_limit(response, MAX_FORM_MAP_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ApiError::Http(status.as_u16()));
        }
        let submitted: SubmitFormDiscoveryMapResponse =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
        if submitted.map_id.is_empty()
            || submitted.map_version == 0
            || !matches!(
                submitted.status.as_str(),
                "candidate" | "observed" | "verified"
            )
            || submitted.created_at.is_empty()
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(())
    }

    pub async fn get_credential(
        &self,
        vault_id: &str,
        entry_id: &str,
        options: &GetCredentialOptions,
    ) -> Result<CredentialAccess, ApiError> {
        let requested_methods = (!options.requested_methods.is_empty()).then(|| {
            options
                .requested_methods
                .iter()
                .map(|method| method.backend_name())
                .collect::<Vec<_>>()
                .join(", ")
        });
        let body = serde_json::to_vec(&CredentialRequestBody {
            encrypted_reason: options.encrypted_reason.as_ref(),
            method: options.method.map(|method| method.backend_name()),
            requested_methods,
            include_discovery_binding: options
                .method
                .is_some_and(crate::CredentialMethod::is_origin_bound)
                .then_some(true),
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let path = format!(
            "/api/agent/vaults/{}/entries/{}/credential",
            encode_component(vault_id),
            encode_component(entry_id)
        );
        let response = self
            .send(
                Method::POST,
                &path,
                Some(body),
                &[("X-Palladin-Vault-Protocol", HeaderValue::from_static("2"))],
            )
            .await?;
        match response.status() {
            StatusCode::FORBIDDEN => {
                let (_, body) = read_bounded_response(response).await?;
                if is_mcp_call_only(&body) {
                    return Err(ApiError::McpCallOnly);
                }
                serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
            }
            StatusCode::OK | StatusCode::ACCEPTED | StatusCode::TOO_MANY_REQUESTS => {
                response.json().await.map_err(|_| ApiError::InvalidResponse)
            }
            StatusCode::BAD_REQUEST if options.encrypted_reason.is_none() => {
                Err(ApiError::ReasonRequired)
            }
            StatusCode::BAD_REQUEST => Err(ApiError::Http(400)),
            status => Err(ApiError::Http(status.as_u16())),
        }
    }

    pub async fn get_script_execution_package(
        &self,
        vault_id: &str,
        script_entry_id: &str,
        script_revision: &str,
    ) -> Result<crate::ScriptExecutionPackageResponse, ApiError> {
        self.get_script_execution_package_inner(vault_id, script_entry_id, Some(script_revision))
            .await
    }

    pub async fn get_current_script_execution_package(
        &self,
        vault_id: &str,
        script_entry_id: &str,
    ) -> Result<crate::ScriptExecutionPackageResponse, ApiError> {
        self.get_script_execution_package_inner(vault_id, script_entry_id, None)
            .await
    }

    async fn get_script_execution_package_inner(
        &self,
        vault_id: &str,
        script_entry_id: &str,
        script_revision: Option<&str>,
    ) -> Result<crate::ScriptExecutionPackageResponse, ApiError> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RequestBody<'a> {
            vault_id: &'a str,
            script_entry_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            script_revision: Option<&'a str>,
        }

        let body = serde_json::to_vec(&RequestBody {
            vault_id,
            script_entry_id,
            script_revision,
        })
        .map_err(|_| ApiError::InvalidInput)?;
        let path = format!(
            "/api/agent/vaults/{}/scripts/{}/execution-package",
            encode_component(vault_id),
            encode_component(script_entry_id)
        );
        let response = self
            .send(
                Method::POST,
                &path,
                Some(body),
                &[("X-Palladin-Vault-Protocol", HeaderValue::from_static("2"))],
            )
            .await?;
        let (status, body) =
            read_bounded_response_with_limit(response, MAX_SCRIPT_EXECUTION_RESPONSE_BYTES).await?;
        if !status.is_success() {
            if status == StatusCode::FORBIDDEN {
                return match script_execution_denial_reason(&body).as_deref() {
                    Some("method-not-allowed") => Err(ApiError::ScriptMethodNotAllowed),
                    Some("expired") => Err(ApiError::ScriptExpired),
                    _ => Err(ApiError::InvalidResponse),
                };
            }
            if status == StatusCode::CONFLICT {
                return match script_execution_denial_reason(&body).as_deref() {
                    Some("stale-discovery") => Err(ApiError::ScriptStaleDiscovery),
                    Some("invalid-package" | "overlapping-grants") => {
                        Err(ApiError::ScriptInvalidPackage)
                    }
                    _ => Err(ApiError::InvalidResponse),
                };
            }
            return Err(ApiError::Http(status.as_u16()));
        }
        serde_json::from_slice::<crate::ScriptExecutionPackageResponse>(&body)
            .map_err(|_| ApiError::InvalidResponse)?
            .validate()
            .map_err(|_| ApiError::InvalidResponse)
    }

    pub async fn request_script_execution_access(
        &self,
        vault_id: &str,
        script_entry_id: &str,
        encrypted_reason: Option<&EncryptedReasonEnvelope>,
    ) -> Result<crate::GrantStatusResponse, ApiError> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RequestBody<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            encrypted_reason: Option<&'a EncryptedReasonEnvelope>,
        }

        let body = serde_json::to_vec(&RequestBody { encrypted_reason })
            .map_err(|_| ApiError::InvalidInput)?;
        let path = format!(
            "/api/agent/vaults/{}/scripts/{}/request-access",
            encode_component(vault_id),
            encode_component(script_entry_id)
        );
        let response = self
            .send(
                Method::POST,
                &path,
                Some(body),
                &[("X-Palladin-Vault-Protocol", HeaderValue::from_static("2"))],
            )
            .await?;
        if response.status() == StatusCode::BAD_REQUEST && encrypted_reason.is_none() {
            return Err(ApiError::ReasonRequired);
        }
        decode_bounded_success(response).await
    }

    pub async fn get_grant_status(
        &self,
        vault_id: &str,
        grant_id: &str,
    ) -> Result<crate::GrantStatusResponse, ApiError> {
        let path = format!(
            "/api/agent/vaults/{}/grants/{}/status",
            encode_component(vault_id),
            encode_component(grant_id)
        );
        let response = self.send(Method::GET, &path, None, &[]).await?;
        decode_bounded_success(response).await
    }

    pub async fn report_credential_stale(
        &self,
        input: &ReportCredentialStaleInput,
    ) -> Result<(), ApiError> {
        let path = format!(
            "/api/agent/vaults/{}/entries/{}/credential-failure",
            encode_component(&input.vault_id),
            encode_component(&input.entry_id)
        );
        let body = serde_json::to_vec(&StaleRequestBody { code: input.code })
            .map_err(|_| ApiError::InvalidInput)?;
        let response = self.send(Method::POST, &path, Some(body), &[]).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ApiError::Http(response.status().as_u16()))
        }
    }

    pub async fn try_report_credential_stale(&self, input: &ReportCredentialStaleInput) -> bool {
        diagnostics_enabled() && self.report_credential_stale(input).await.is_ok()
    }

    async fn send(
        &self,
        method: Method,
        path_with_query: &str,
        body: Option<Vec<u8>>,
        extra_headers: &[(&'static str, HeaderValue)],
    ) -> Result<reqwest::Response, ApiError> {
        let url = self
            .host
            .endpoint(path_with_query)
            .map_err(|_| ApiError::InvalidInput)?;
        let attempts = if method == Method::GET { 3 } else { 1 };
        for attempt in 0..attempts {
            let mut api_key = header(self.organization_api_key.expose_for_authorized_request())?;
            api_key.set_sensitive(true);
            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .header("X-Api-Key", api_key)
                .header("X-Agent-Key", &self.agent_key_identifier)
                .header("X-Agent-Hostname", self.hostname.clone());
            if let Some(body) = body.as_ref() {
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.clone());
            }
            for (name, value) in extra_headers {
                request = request.header(*name, value.clone());
            }
            if let Some(signing) = &self.signing {
                request = signed_request(
                    request,
                    &signing.agent_id,
                    &signing.identity,
                    &method,
                    path_with_query,
                    body.as_deref().unwrap_or_default(),
                )?;
            }

            match request.send().await {
                Ok(response)
                    if attempt + 1 < attempts
                        && matches!(
                            response.status(),
                            StatusCode::BAD_GATEWAY
                                | StatusCode::SERVICE_UNAVAILABLE
                                | StatusCode::GATEWAY_TIMEOUT
                        ) => {}
                Ok(response) => {
                    if let Some(date) = response.headers().get(DATE).and_then(http_date) {
                        let offset =
                            date.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp();
                        *self
                            .clock_offset_seconds
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(offset);
                    }
                    return Ok(response);
                }
                Err(_) if attempt + 1 < attempts => {}
                Err(_) => return Err(ApiError::Transport),
            }
            tokio::time::sleep(Duration::from_millis(50 * (attempt + 1) as u64)).await;
        }
        Err(ApiError::Transport)
    }
}

/// `Tue, 15 Nov 1994 08:12:31 GMT`, the only form a server may generate (RFC 9110).
fn http_date(value: &HeaderValue) -> Option<OffsetDateTime> {
    const FORMAT: &str =
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT";
    let format = time::format_description::parse_borrowed::<2>(FORMAT).ok()?;
    PrimitiveDateTime::parse(value.to_str().ok()?, &format)
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

async fn decode_bounded_success<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, ApiError> {
    decode_bounded_success_with_limit(response, MAX_BOUNDED_RESPONSE_BYTES).await
}

async fn decode_bounded_success_with_limit<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    maximum_bytes: usize,
) -> Result<T, ApiError> {
    let (status, body) = read_bounded_response_with_limit(response, maximum_bytes).await?;
    if !status.is_success() {
        return Err(ApiError::Http(status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
}

async fn read_bounded_response(
    response: reqwest::Response,
) -> Result<(StatusCode, Vec<u8>), ApiError> {
    read_bounded_response_with_limit(response, MAX_BOUNDED_RESPONSE_BYTES).await
}

async fn read_bounded_response_with_limit(
    mut response: reqwest::Response,
    maximum_bytes: usize,
) -> Result<(StatusCode, Vec<u8>), ApiError> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes as u64)
    {
        return Err(ApiError::SizeLimitExceeded);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Transport)? {
        if body.len().saturating_add(chunk.len()) > maximum_bytes {
            return Err(ApiError::SizeLimitExceeded);
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}

async fn decode_vault_manifests(
    response: reqwest::Response,
) -> Result<crate::AgentVaultManifestsResponse, ApiError> {
    let (status, body) = read_bounded_response(response).await?;
    if !status.is_success() {
        return Err(ApiError::Http(status.as_u16()));
    }
    let manifests: crate::AgentVaultManifestsResponse =
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
    enforce_vault_manifest_item_limit(manifests.items.len())?;
    Ok(manifests)
}

fn enforce_vault_manifest_item_limit(count: usize) -> Result<(), ApiError> {
    (count <= MAX_VAULT_TRUST_ANCHORS)
        .then_some(())
        .ok_or(ApiError::SizeLimitExceeded)
}

async fn decode_discovery_sync<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, ApiError> {
    let (status, body) = read_bounded_response(response).await?;
    match status {
        status if status.is_success() => {
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
        }
        StatusCode::CONFLICT => {
            #[derive(serde::Deserialize)]
            #[serde(tag = "outcome", rename_all_fields = "camelCase", deny_unknown_fields)]
            enum Conflict {
                #[serde(rename = "sync-state-changed")]
                SyncStateChanged,
                #[serde(rename = "resetRequired")]
                ResetRequired {
                    current_sequence: String,
                    min_retained_sequence: String,
                    new_snapshot_required: bool,
                },
            }
            let conflict: Conflict =
                serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
            match conflict {
                Conflict::SyncStateChanged => Err(ApiError::SyncStateChanged),
                Conflict::ResetRequired {
                    current_sequence,
                    min_retained_sequence,
                    new_snapshot_required: true,
                } => Err(ApiError::ResetRequired {
                    current_sequence,
                    min_retained_sequence,
                }),
                Conflict::ResetRequired { .. } => Err(ApiError::InvalidResponse),
            }
        }
        StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Outcome {
                outcome: String,
            }
            let outcome: Outcome =
                serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
            match (status, outcome.outcome.as_str()) {
                (StatusCode::BAD_REQUEST, "invalid-cursor") => Err(ApiError::InvalidCursor),
                (StatusCode::PAYLOAD_TOO_LARGE, "size-limit-exceeded") => {
                    Err(ApiError::SizeLimitExceeded)
                }
                _ => Err(ApiError::InvalidResponse),
            }
        }
        status => Err(ApiError::Http(status.as_u16())),
    }
}

fn header(value: &str) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(value).map_err(|_| ApiError::InvalidInput)
}

fn is_mcp_call_only(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|body| body["code"] == "mcp-call-only")
}

fn script_execution_denial_reason(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let errors = value.pointer("/errors/generalErrors")?.as_array()?;
    if errors.len() != 1 {
        return None;
    }
    errors.first()?.as_str().map(str::to_owned)
}

fn encode_component(value: &str) -> String {
    utf8_percent_encode(value, ENCODE_URI_COMPONENT).to_string()
}

fn diagnostics_enabled() -> bool {
    diagnostics_enabled_for(std::env::var_os("PALLADIN_NO_DIAGNOSTICS").as_deref())
}

fn diagnostics_enabled_for(value: Option<&std::ffi::OsStr>) -> bool {
    value != Some(std::ffi::OsStr::new("1"))
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ApiError {
    #[error("API request input is invalid")]
    InvalidInput,
    #[error("API transport failed")]
    Transport,
    #[error("API returned HTTP {0}")]
    Http(u16),
    #[error("API returned an invalid response")]
    InvalidResponse,
    #[error("a reason is required to request access")]
    ReasonRequired,
    #[error("system clock is invalid")]
    Clock,
    #[error("request signing failed")]
    Signing,
    #[error("vault discovery sync requires a fresh snapshot")]
    ResetRequired {
        current_sequence: String,
        min_retained_sequence: String,
    },
    #[error("vault discovery authorization changed during synchronization")]
    SyncStateChanged,
    #[error("vault discovery sync cursor is invalid")]
    InvalidCursor,
    #[error("API response exceeds the size limit")]
    SizeLimitExceeded,
    #[error("Script Discovery is stale")]
    ScriptStaleDiscovery,
    #[error("Script execution is not permitted by the active grant")]
    ScriptMethodNotAllowed,
    #[error("Script execution grant is expired")]
    ScriptExpired,
    #[error("Script execution package is unavailable or invalid")]
    ScriptInvalidPackage,
    #[error("Agent Submission was rejected")]
    SubmissionRejected(SubmissionRejection),
    #[error("{0}")]
    McpRejected(McpRejection),
    #[error(
        "mcp-call-only: this Entry is an MCP server and its credential is never released; use palladin mcp call"
    )]
    McpCallOnly,
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use palladin_browser_bridge::{
        FormDiscoveryMapDefinition, InjectionControl, InjectionFormDefinition, InjectionFormField,
        InjectionFormStep, InjectionSubmit, InjectionSubmitKind,
    };
    use palladin_core::{host::ApiHost, secret::OrganizationApiKey};
    use palladin_crypto::{
        AgentSigningIdentity, Ed25519Identity, EncryptionIdentity, HybridSigningIdentity,
        PinnedSigningKey, signing_key_continuity_statement, verify_with_suite,
    };

    use palladin_crypto::agent_request::{canonical_request, canonical_request_v2};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        ApiClient, ApiError, BrowserPairingClient, MAX_BOUNDED_RESPONSE_BYTES,
        MAX_PAIRING_RESPONSE_BYTES, SigningContext, diagnostics_enabled, diagnostics_enabled_for,
        encode_component, enforce_vault_manifest_item_limit,
    };
    use crate::{
        AgentRegistrationResult, CredentialMethod, GetCredentialOptions,
        ReportCredentialStaleInput, StaleReasonCode,
    };

    #[test]
    fn pairing_public_key_hint_matches_the_backend_approval_page() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/agent-pairing/v2/fixtures.json"
        ))
        .expect("fixtures");
        let vector = &fixtures["positive"][0];
        let mut stored = b"PLDNEK01".to_vec();
        stored.push(17);
        stored.extend_from_slice(b"palladin-xwing-v1");
        stored.extend_from_slice(
            &STANDARD
                .decode(vector["synthetic"]["recipientSeed"].as_str().expect("seed"))
                .expect("seed"),
        );
        let identity = EncryptionIdentity::from_secure_storage(&stored).expect("X-Wing");
        let identifier = vector["agentKeyIdentifier"].as_str().expect("identifier");
        assert_eq!(
            super::pairing_public_key_hint(&identity).expect("hint"),
            format!(
                "{}\u{2026}{}",
                &identifier[..8],
                &identifier[identifier.len() - 6..]
            )
        );
        let legacy = EncryptionIdentity::from_legacy_storage(vec![7; 32]).expect("X25519");
        assert_eq!(
            super::pairing_public_key_hint(&legacy),
            Err(ApiError::InvalidInput)
        );
    }

    #[test]
    fn only_the_http_date_form_sets_the_clock() {
        let parse =
            |text: &'static str| super::http_date(&reqwest::header::HeaderValue::from_static(text));
        let date = parse("Tue, 15 Nov 1994 08:12:31 GMT").expect("HTTP date");
        assert_eq!(date.unix_timestamp(), 784_887_151);
        for other in [
            "",
            "1994-11-15T08:12:31Z",
            "Tue, 15 Nov 1994 08:12:31 +0200",
        ] {
            assert!(parse(other).is_none(), "{other}");
        }
    }

    #[test]
    fn path_encoding_matches_javascript_encode_uri_component() {
        assert_eq!(encode_component("a/b c!~*'()"), "a%2Fb%20c!~*'()");
    }

    #[test]
    fn diagnostics_opt_out_matches_the_typescript_contract() {
        assert!(!diagnostics_enabled_for(Some(std::ffi::OsStr::new("1"))));
        assert!(diagnostics_enabled_for(Some(std::ffi::OsStr::new("0"))));
        assert!(diagnostics_enabled_for(None));
    }

    #[tokio::test]
    async fn malformed_api_bodies_are_never_embedded_in_errors() {
        const CANARY: &str = "api-secret-canary-must-never-be-diagnosed";
        let (host, _) = response_server(vec![(200, CANARY)]).await;
        let error = client(&host, vec![1; 32], Duration::from_secs(1))
            .list_vault_manifests()
            .await
            .expect_err("malformed response");

        assert!(matches!(error, ApiError::InvalidResponse));
        assert!(!format!("{error:?} {error}").contains(CANARY));
    }

    #[tokio::test]
    async fn script_execution_access_request_is_single_protocol_v2_request() {
        let grant_id = "33333333-3333-4333-8333-333333333333";
        let response = r#"{"grantId":"33333333-3333-4333-8333-333333333333","status":"pending","created":true,"pollIntervalMs":5000,"maxWaitMs":180000,"expiresAt":null,"queryLimit":null}"#;
        let (host, requests) = response_server(vec![(202, response)]).await;
        let api = client(&host, vec![31; 32], Duration::from_secs(1));

        let status = api
            .request_script_execution_access(
                "22222222-2222-4222-8222-222222222222",
                "55555555-5555-4555-8555-555555555555",
                None,
            )
            .await
            .expect("pending Script grant");

        assert_eq!(status.grant_id, grant_id);
        assert_eq!(status.status, crate::GrantStatus::Pending);
        assert_eq!(status.created, Some(true));
        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(
            "POST /api/agent/vaults/22222222-2222-4222-8222-222222222222/scripts/55555555-5555-4555-8555-555555555555/request-access HTTP/1.1"
        ));
        assert!(requests[0].contains("x-palladin-vault-protocol: 2"));
        assert!(requests[0].ends_with("\r\n\r\n{}"));
    }

    #[tokio::test]
    async fn form_map_lookup_is_provider_bound_and_treats_not_found_as_cacheable_absence() {
        const MAP: &str = r#"{
          "mapId":"11111111-1111-4111-8111-111111111111","mapVersion":1,
          "domain":"accounts.google.com","loginUrl":"https://accounts.google.com/","provider":"playwright",
          "fingerprint":"f6f9b42f136c52f404542e6596a7aae9af598d05d49004a29615a83e3479aa35",
          "map":{"version":1,"form":{"version":1,"steps":[
            {"fields":[{"entryFieldId":"credential.username","selector":"input[autocomplete=\"username\"]","control":"username"}],"submit":{"action":"click","selector":"button[type=\"submit\"],input[type=\"submit\"]"},"waitFor":{"selector":"input[type=\"password\"]"}},
            {"fields":[{"entryFieldId":"credential.password","selector":"input[type=\"password\"]","control":"password"}],"submit":{"action":"click","selector":"button[type=\"submit\"],input[type=\"submit\"]"}}
          ]}},"updatedAt":"2026-08-15T12:00:00Z"
        }"#;
        let (host, requests) = response_server(vec![(200, MAP), (404, "")]).await;
        let api = client(&host, vec![21; 32], Duration::from_secs(1));

        let map = api
            .get_form_discovery_map("accounts.google.com", "playwright")
            .await
            .expect("lookup")
            .expect("map");
        assert_eq!(map.provider, "playwright");
        assert!(
            api.get_form_discovery_map("missing.example", "playwright")
                .await
                .expect("missing lookup")
                .is_none()
        );

        let requests = requests.lock().expect("requests");
        assert!(requests[0].starts_with(
            "GET /api/agent/form-discovery-maps/accounts.google.com?provider=playwright HTTP/1.1"
        ));
    }

    #[tokio::test]
    async fn form_map_candidate_submission_is_value_free_signed_and_not_retried() {
        let response = r#"{
          "mapId":"11111111-1111-4111-8111-111111111111",
          "mapVersion":7,
          "status":"candidate",
          "createdAt":"2026-08-15T12:00:00Z"
        }"#;
        let (host, requests) = response_server(vec![(200, response)]).await;
        let api = signed_client(&host, vec![22; 32], Duration::from_secs(1));
        let map = FormDiscoveryMapDefinition {
            version: 1,
            form: InjectionFormDefinition {
                version: 1,
                steps: vec![InjectionFormStep {
                    fields: vec![InjectionFormField {
                        entry_field_id: "credential.password".to_owned(),
                        selector: "input[type=password]".to_owned(),
                        control: InjectionControl::Password,
                    }],
                    submit: InjectionSubmit {
                        action: InjectionSubmitKind::Click,
                        selector: "button[type=submit]".to_owned(),
                    },
                    wait_for: None,
                }],
            },
            cookie_overlays: Vec::new(),
        };

        api.submit_form_discovery_map_candidate(
            "example.org",
            "https://example.org/pl/zaloguj",
            "future-browser",
            &"a".repeat(64),
            &map,
        )
        .await
        .expect("candidate submission");

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST /api/agent/form-discovery-maps HTTP/1.1"));
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("x-agent-signature:")
        );
        assert!(requests[0].contains("\"provider\":\"future-browser\""));
        let (_, body) = requests[0]
            .split_once("\r\n\r\n")
            .expect("candidate request body");
        let payload: serde_json::Value =
            serde_json::from_str(body).expect("candidate request JSON");
        let field = payload
            .pointer("/map/form/steps/0/fields/0")
            .and_then(serde_json::Value::as_object)
            .expect("candidate field");
        assert_eq!(field.len(), 3);
        assert!(field.contains_key("entryFieldId"));
        assert!(field.contains_key("selector"));
        assert!(field.contains_key("control"));
    }

    #[tokio::test]
    async fn shared_organization_key_can_authenticate_distinct_agents() {
        let (host, requests) = response_server(vec![
            (200, r#"{"agentAccessEpoch":1,"items":[]}"#),
            (200, r#"{"agentAccessEpoch":1,"items":[]}"#),
        ])
        .await;
        let first = client(&host, vec![1; 32], Duration::from_secs(1));
        let second = client(&host, vec![2; 32], Duration::from_secs(1));

        first.list_vault_manifests().await.expect("first");
        second.list_vault_manifests().await.expect("second");

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 2);
        let all_requests_contain_key = requests.iter().all(|request| {
            request
                .to_ascii_lowercase()
                .contains("x-api-key: pl_shared_organization_fixture")
        });
        assert!(
            all_requests_contain_key,
            "one or more requests omitted the organization credential"
        );
        let first_agent_key = header_value(&requests[0], "x-agent-key");
        let second_agent_key = header_value(&requests[1], "x-agent-key");
        assert_ne!(first_agent_key, second_agent_key);
    }

    #[tokio::test]
    async fn retries_safe_get_but_never_duplicates_mutating_post() {
        let (get_host, get_requests) = response_server(vec![
            (503, ""),
            (200, r#"{"agentAccessEpoch":1,"items":[]}"#),
        ])
        .await;
        signed_client(&get_host, vec![3; 32], Duration::from_secs(1))
            .list_vault_manifests()
            .await
            .expect("GET retry");
        {
            let get_requests = get_requests.lock().expect("requests");
            assert_eq!(get_requests.len(), 2);
            assert_ne!(
                header_value(&get_requests[0], "x-agent-nonce"),
                header_value(&get_requests[1], "x-agent-nonce")
            );
        }

        let (post_host, post_requests) = response_server(vec![(503, "")]).await;
        let error = client(&post_host, vec![4; 32], Duration::from_secs(1))
            .get_credential("vault", "entry", &GetCredentialOptions::default())
            .await
            .expect_err("POST must fail without retry");
        assert_eq!(error, ApiError::Http(503));
        assert_eq!(post_requests.lock().expect("requests").len(), 1);
    }

    #[tokio::test]
    async fn an_mcp_entry_never_releases_a_credential_and_names_the_right_command() {
        let (host, _) = response_server(vec![
            (403, r#"{"code":"mcp-call-only"}"#),
            (403, r#"{"access":"denied"}"#),
        ])
        .await;
        let api = client(&host, vec![8; 32], Duration::from_secs(1));
        let options = GetCredentialOptions::default();
        let error = api
            .get_credential("vault", "entry", &options)
            .await
            .expect_err("call only");
        assert_eq!(error, ApiError::McpCallOnly);
        assert!(error.to_string().contains("palladin mcp call"));
        let denied = api.get_credential("vault", "entry", &options).await;
        assert_eq!(denied, Ok(crate::CredentialAccess::Denied));
    }

    #[tokio::test]
    async fn timeouts_are_bounded_and_post_is_not_retried() {
        let (get_host, get_count) = hanging_server().await;
        let get_error = client(&get_host, vec![5; 32], Duration::from_millis(20))
            .list_vault_manifests()
            .await
            .expect_err("GET timeout");
        assert_eq!(get_error, ApiError::Transport);
        assert_eq!(get_count.load(Ordering::SeqCst), 3);

        let (post_host, post_count) = hanging_server().await;
        let post_error = client(&post_host, vec![6; 32], Duration::from_millis(20))
            .get_credential("vault", "entry", &GetCredentialOptions::default())
            .await
            .expect_err("POST timeout");
        assert_eq!(post_error, ApiError::Transport);
        assert_eq!(post_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn signature_covers_the_exact_json_bytes_sent_on_the_wire() {
        let response = r#"{"access":"pending","grantId":"grant-1"}"#;
        let (host, requests) = response_server(vec![(202, response)]).await;
        let encryption = EncryptionIdentity::generate().expect("encryption key");
        let signing_identity = Ed25519Identity::from_seed(vec![9; 32]).expect("Ed25519");
        let public_key = *signing_identity.public_key();
        let api = ApiClient::new_with_timeout(
            ApiHost::parse(&host).expect("host"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            &STANDARD.encode(encryption.public_key()),
            "fixture-host",
            Some(SigningContext {
                agent_id: "agent-123".to_owned(),
                identity: AgentSigningIdentity::new(signing_identity, None),
            }),
            Duration::from_secs(1),
        )
        .expect("client");
        api.get_credential(
            "vault/one",
            "entry two",
            &GetCredentialOptions {
                encrypted_reason: None,
                method: Some(CredentialMethod::Exec),
                requested_methods: vec![CredentialMethod::Get, CredentialMethod::Inject],
            },
        )
        .await
        .expect("credential request");

        let requests = requests.lock().expect("requests");
        let request = &requests[0];
        let (headers, body) = request.split_once("\r\n\r\n").expect("HTTP request");
        assert_eq!(
            body,
            r#"{"method":"Exec","requestedMethods":"Get, Inject"}"#
        );
        assert!(!body.contains("reason"));
        assert!(headers.starts_with(
            "POST /api/agent/vaults/vault%2Fone/entries/entry%20two/credential HTTP/1.1"
        ));
        assert_eq!(header_value(headers, "x-agent-id"), "agent-123");
        assert_eq!(header_value(headers, "x-palladin-vault-protocol"), "2");

        let timestamp = header_value(headers, "x-agent-timestamp")
            .parse::<u64>()
            .expect("timestamp");
        let nonce = header_value(headers, "x-agent-nonce");
        let canonical = canonical_request(
            "POST",
            "/api/agent/vaults/vault%2Fone/entries/entry%20two/credential",
            timestamp,
            nonce,
            body.as_bytes(),
        )
        .expect("canonical");
        let signature_bytes = STANDARD
            .decode(header_value(headers, "x-agent-signature"))
            .expect("signature base64");
        let signature = Signature::from_slice(&signature_bytes).expect("signature");
        VerifyingKey::from_bytes(&public_key)
            .expect("public key")
            .verify(canonical.as_bytes(), &signature)
            .expect("valid signature");
    }

    #[tokio::test]
    async fn browser_pairing_is_signed_value_free_and_retries_only_status_gets() {
        let pairing_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let start = r#"{"pairingId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","approvalUrl":"https://palladin.io/agent-pairing/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","expiresAt":"2026-09-05T12:00:00Z","pollIntervalMilliseconds":500}"#;
        let pending = r#"{"status":"pending","organizationId":null,"agentId":null,"apiKeyId":null,"credential":null,"displayName":null,"type":null}"#;
        let (host, requests) = response_server(vec![(200, start), (503, ""), (200, pending)]).await;
        let encryption = EncryptionIdentity::generate().expect("X-Wing");
        let signing = AgentSigningIdentity::new(
            Ed25519Identity::from_seed(vec![24; 32]).expect("Ed25519"),
            Some(HybridSigningIdentity::generate().expect("hybrid")),
        );
        let signing_public_key = *signing.public_key();
        let publication = signing.hybrid().expect("hybrid").publication();
        let client = BrowserPairingClient::new(
            ApiHost::parse(&host).expect("host"),
            pairing_id,
            &encryption,
            &signing,
        )
        .expect("pairing client");

        client
            .start(
                None,
                Some("custom/runtime"),
                "pairing-workstation",
                "convenience",
            )
            .await
            .expect("start");
        let status = client.poll().await.expect("retried pending status");
        assert_eq!(status.status, "pending");

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 3);
        let (headers, body) = requests[0].split_once("\r\n\r\n").expect("pairing request");
        assert!(headers.starts_with("POST /api/agent-pairings HTTP/1.1"));
        assert!(
            headers
                .lines()
                .all(|line| !line.to_ascii_lowercase().starts_with("x-api-key:"))
        );
        let payload: serde_json::Value = serde_json::from_str(body).expect("pairing JSON");
        assert_eq!(payload["pairingId"], pairing_id);
        assert_eq!(payload["type"], "custom/runtime");
        assert_eq!(payload["hostname"], "pairing-workstation");
        assert_eq!(payload["keyProtection"], "convenience");
        assert_eq!(
            payload["encryptionPublicKey"],
            STANDARD.encode(encryption.public_key())
        );
        assert!(payload.get("publicKey").is_none());
        assert!(payload.get("displayName").is_none());
        assert_eq!(
            payload["signingPublicKey"],
            STANDARD.encode(signing_public_key)
        );
        assert_eq!(
            payload["signingKey"]["signatureSuiteId"],
            "palladin-ed25519-mldsa65-v1"
        );
        assert_eq!(payload["signingKey"]["keyVersion"], 2);
        assert_eq!(payload["signingKey"]["publicKey"], publication.public_key);
        let mut successor_fields = payload["signingKey"]
            .as_object()
            .expect("successor")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        successor_fields.sort_unstable();
        assert_eq!(
            successor_fields,
            [
                "continuitySignature",
                "keyVersion",
                "publicKey",
                "signatureSuiteId"
            ]
        );
        let pairing_uuid = uuid::Uuid::parse_str(pairing_id).expect("pairing id");
        let continuity = URL_SAFE_NO_PAD
            .decode(
                payload["signingKey"]["continuitySignature"]
                    .as_str()
                    .expect("continuity"),
            )
            .expect("continuity base64url");
        VerifyingKey::from_bytes(&signing_public_key)
            .expect("public key")
            .verify(
                &signing_key_continuity_statement(
                    pairing_uuid.as_bytes(),
                    &signing_public_key,
                    &publication,
                )
                .expect("statement"),
                &Signature::from_slice(&continuity).expect("signature"),
            )
            .expect("valid continuity");

        let timestamp = header_value(headers, "x-agent-timestamp")
            .parse::<u64>()
            .expect("timestamp");
        let nonce = header_value(headers, "x-agent-nonce");
        // agent-request-signature v2 step 0: plain decimal seconds and canonical padded base64
        // of exactly 16 bytes, or the backend rejects the header before any signature check.
        assert_eq!(
            header_value(headers, "x-agent-timestamp"),
            timestamp.to_string()
        );
        let nonce_bytes = STANDARD.decode(nonce).expect("nonce");
        assert_eq!(nonce_bytes.len(), 16);
        assert_eq!(STANDARD.encode(&nonce_bytes), nonce);
        assert_eq!(header_value(headers, "x-agent-signature-version"), "2");
        assert_eq!(
            header_value(headers, "x-agent-signature-suite"),
            "palladin-ed25519-mldsa65-v1"
        );
        let transcript = canonical_request_v2(
            "palladin-ed25519-mldsa65-v1",
            &pairing_uuid,
            "POST",
            "/api/agent-pairings",
            timestamp,
            nonce,
            body.as_bytes(),
        )
        .expect("transcript");
        let pinned = PinnedSigningKey {
            signature_suite_id: publication.signature_suite_id.clone(),
            key_kind: publication.key_kind,
            key_version: publication.key_version,
            fingerprint: URL_SAFE_NO_PAD.encode(publication.fingerprint().expect("fingerprint")),
        };
        verify_with_suite(
            &pinned,
            &publication,
            "palladin-ed25519-mldsa65-v1",
            header_value(headers, "x-agent-signature"),
            "PLDNV2SIG:AGENT-REQUEST:",
            transcript.as_bytes(),
        )
        .expect("valid hybrid signature");
        assert_ne!(
            header_value(&requests[1], "x-agent-nonce"),
            header_value(&requests[2], "x-agent-nonce")
        );
    }

    #[tokio::test]
    async fn browser_pairing_responses_have_a_tight_byte_budget() {
        let oversized = Box::leak("x".repeat(MAX_PAIRING_RESPONSE_BYTES + 1).into_boxed_str());
        let (host, _) = response_server(vec![(200, oversized)]).await;
        let encryption = EncryptionIdentity::generate().expect("X-Wing");
        let ed25519 = || Ed25519Identity::from_seed(vec![26; 32]).expect("Ed25519");
        assert_eq!(
            BrowserPairingClient::new(
                ApiHost::parse(&host).expect("host"),
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                &encryption,
                &AgentSigningIdentity::new(ed25519(), None),
            )
            .err(),
            Some(ApiError::InvalidInput)
        );
        let signing = AgentSigningIdentity::new(
            ed25519(),
            Some(HybridSigningIdentity::generate().expect("hybrid")),
        );
        let client = BrowserPairingClient::new(
            ApiHost::parse(&host).expect("host"),
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            &encryption,
            &signing,
        )
        .expect("pairing client");

        assert_eq!(
            client
                .start(None, None, "pairing-workstation", "hardened")
                .await
                .expect_err("oversized response"),
            ApiError::SizeLimitExceeded
        );
    }

    #[tokio::test]
    async fn discovery_sync_sends_frozen_headers_and_decodes_exact_pages() {
        let snapshot = r#"{"snapshotBaseSequence":"12","items":[{"entryId":"33333333-3333-4333-8333-333333333333","kind":"head","agentDiscoveryRevision":"7","agentDiscovery":{"descriptor":{"protocolVersion":2,"cryptoSuiteId":"palladin-vault-xchacha-v1","purpose":"agentDiscovery","scope":{"organizationId":"11111111-1111-4111-8111-111111111111","vaultId":"22222222-2222-4222-8222-222222222222","entryId":"33333333-3333-4333-8333-333333333333","grantOrRequestId":null,"agentId":null,"memberId":null},"resourceRevision":"7","keyVersion":3,"memberKeyGeneration":5,"binding":{}},"encodedSuitePayload":"ciphertext"}}],"nextCursor":"next"}"#;
        let delta = r#"{"deltaUpperBound":"14","appliedThroughSequence":"14","items":[{"entryId":"33333333-3333-4333-8333-333333333333","kind":"tombstone","agentDiscoveryRevision":null,"agentDiscovery":null}],"continuationCursor":null}"#;
        let (host, requests) = response_server(vec![(200, snapshot), (200, delta)]).await;
        let api = client(&host, vec![13; 32], Duration::from_secs(1));

        let snapshot_page = api
            .get_agent_discovery_snapshot("vault/id", Some("cursor"), Some(50))
            .await
            .expect("snapshot");
        assert_eq!(snapshot_page.snapshot_base_sequence, "12");
        assert_eq!(snapshot_page.items.len(), 1);
        let delta_page = api
            .get_agent_discovery_delta("vault/id", Some("12"), None, Some(25))
            .await
            .expect("delta");
        assert_eq!(delta_page.applied_through_sequence, "14");

        let requests = requests.lock().expect("requests");
        assert!(requests.iter().all(|request| {
            request.contains("x-palladin-vault-protocol: 2")
                && request.contains("x-palladin-sync-policy: 1")
        }));
        assert!(
            requests[0]
                .starts_with("POST /api/agent/vaults/vault%2Fid/discovery/sync/snapshot HTTP/1.1")
        );
        assert!(requests[0].ends_with(r#"{"vaultId":"vault/id","cursor":"cursor","pageSize":50}"#));
        assert!(
            requests[1].ends_with(r#"{"vaultId":"vault/id","afterSequence":"12","pageSize":25}"#)
        );
    }

    #[tokio::test]
    async fn script_execution_uses_one_value_free_current_package_request() {
        const VAULT_ID: &str = "11111111-1111-4111-8111-111111111111";
        const SCRIPT_ID: &str = "22222222-2222-4222-8222-222222222222";
        let response = r#"{
          "status":"granted","authorizationSource":"scriptExecution",
          "organizationId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          "vaultId":"11111111-1111-4111-8111-111111111111",
          "agentId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","agentAccessEpoch":3,
          "scriptEntryId":"22222222-2222-4222-8222-222222222222","scriptRevision":"7",
          "grantId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","queryCount":1,"queryLimit":10,
          "expiresAt":null,
          "scriptPackage":{
            "contractVersion":1,"organizationId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "vaultId":"11111111-1111-4111-8111-111111111111",
            "grantId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "agentId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","agentAccessEpoch":3,
            "scriptEntryId":"22222222-2222-4222-8222-222222222222","scriptRevision":"7",
            "packageRevision":"4","recipientAgentKeyVersion":2,
            "recipientAgentKeyFingerprint":"fingerprint","vaultSigningKeyVersion":5,
            "vaultSigningKeyFingerprint":"signer-fingerprint","manifestDigest":"digest",
            "scopes":[{"entryId":"22222222-2222-4222-8222-222222222222","entryRevision":"7","isScript":true}],
            "encodedPackageCiphertext":"ciphertext","producerSignature":"signature"
          },
          "agentWrappedVaultKey":null,"vaultEntries":null
        }"#;
        let (host, requests) = response_server(vec![(200, response)]).await;
        let api = client(&host, vec![23; 32], Duration::from_secs(1));

        let package = api
            .get_current_script_execution_package(VAULT_ID, SCRIPT_ID)
            .await
            .expect("package");
        assert_eq!(package.authorization_source, "scriptExecution");
        assert!(package.script_package.is_some());

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(&format!(
            "POST /api/agent/vaults/{VAULT_ID}/scripts/{SCRIPT_ID}/execution-package HTTP/1.1"
        )));
        let (_, body) = requests[0].split_once("\r\n\r\n").expect("body");
        assert_eq!(
            body,
            format!(r#"{{"vaultId":"{VAULT_ID}","scriptEntryId":"{SCRIPT_ID}"}}"#)
        );
        for forbidden in [
            "parameters",
            "description",
            "scriptSource",
            "result",
            "stdout",
            "stderr",
        ] {
            assert!(!body.contains(forbidden), "request contains {forbidden}");
        }
    }

    #[tokio::test]
    async fn script_execution_maps_only_exact_conflict_reasons() {
        let stale = r#"{"statusCode":409,"errors":{"generalErrors":["stale-discovery"]}}"#;
        let invalid = r#"{"statusCode":409,"errors":{"generalErrors":["invalid-package"]}}"#;
        let unknown = r#"{"statusCode":409,"errors":{"generalErrors":["future-reason"]}}"#;
        let (host, _) = response_server(vec![(409, stale), (409, invalid), (409, unknown)]).await;
        let api = client(&host, vec![24; 32], Duration::from_secs(1));

        assert_eq!(
            api.get_script_execution_package("vault", "script", "7")
                .await
                .expect_err("stale"),
            ApiError::ScriptStaleDiscovery
        );
        assert_eq!(
            api.get_script_execution_package("vault", "script", "7")
                .await
                .expect_err("invalid"),
            ApiError::ScriptInvalidPackage
        );
        assert_eq!(
            api.get_script_execution_package("vault", "script", "7")
                .await
                .expect_err("unknown"),
            ApiError::InvalidResponse
        );
    }

    #[tokio::test]
    async fn script_execution_maps_only_exact_forbidden_reasons() {
        let method_not_allowed =
            r#"{"statusCode":403,"errors":{"generalErrors":["method-not-allowed"]}}"#;
        let expired = r#"{"statusCode":403,"errors":{"generalErrors":["expired"]}}"#;
        let unknown = r#"{"statusCode":403,"errors":{"generalErrors":["future-reason"]}}"#;
        let ambiguous =
            r#"{"statusCode":403,"errors":{"generalErrors":["method-not-allowed","expired"]}}"#;
        let (host, _) = response_server(vec![
            (403, method_not_allowed),
            (403, expired),
            (403, unknown),
            (403, ambiguous),
        ])
        .await;
        let api = client(&host, vec![25; 32], Duration::from_secs(1));

        assert_eq!(
            api.get_script_execution_package("vault", "script", "7")
                .await
                .expect_err("method not allowed"),
            ApiError::ScriptMethodNotAllowed
        );
        assert_eq!(
            api.get_script_execution_package("vault", "script", "7")
                .await
                .expect_err("expired"),
            ApiError::ScriptExpired
        );
        for label in ["unknown", "ambiguous"] {
            assert_eq!(
                api.get_script_execution_package("vault", "script", "7")
                    .await
                    .expect_err(label),
                ApiError::InvalidResponse
            );
        }
    }

    #[tokio::test]
    async fn discovery_sync_maps_only_exact_structured_errors() {
        let (host, _) = response_server(vec![
            (409, r#"{"outcome":"sync-state-changed"}"#),
            (409, r#"{"outcome":"resetRequired","currentSequence":"20","minRetainedSequence":"10","newSnapshotRequired":true}"#),
            (409, r#"{"outcome":"state-changed"}"#),
            (400, r#"{"outcome":"invalid-cursor"}"#),
            (413, r#"{"outcome":"size-limit-exceeded"}"#),
            (404, r#"{"outcome":"invalid-cursor"}"#),
        ])
        .await;
        let api = client(&host, vec![14; 32], Duration::from_secs(1));

        assert_eq!(
            api.get_agent_discovery_snapshot("vault", None, None)
                .await
                .expect_err("concurrent authorization change"),
            ApiError::SyncStateChanged
        );

        assert_eq!(
            api.get_agent_discovery_delta("vault", Some("1"), None, None)
                .await
                .expect_err("reset"),
            ApiError::ResetRequired {
                current_sequence: "20".to_owned(),
                min_retained_sequence: "10".to_owned(),
            }
        );
        assert_eq!(
            api.get_agent_discovery_snapshot("vault", None, None)
                .await
                .expect_err("other conflicts remain fail-closed"),
            ApiError::InvalidResponse
        );
        assert_eq!(
            api.get_agent_discovery_snapshot("vault", Some("bad"), None)
                .await
                .expect_err("invalid cursor"),
            ApiError::InvalidCursor
        );
        assert_eq!(
            api.get_agent_discovery_delta("vault", Some("1"), None, None)
                .await
                .expect_err("size limit"),
            ApiError::SizeLimitExceeded
        );
        assert_eq!(
            api.get_agent_discovery_snapshot("vault", None, None)
                .await
                .expect_err("404 remains generic"),
            ApiError::Http(404)
        );
    }

    #[tokio::test]
    async fn discovery_sync_streaming_decoder_enforces_the_response_byte_budget() {
        let oversized = Box::leak("x".repeat(MAX_BOUNDED_RESPONSE_BYTES + 1).into_boxed_str());
        let (host, _) = response_server(vec![(200, oversized)]).await;
        let api = client(&host, vec![15; 32], Duration::from_secs(2));

        assert_eq!(
            api.get_agent_discovery_snapshot("vault", None, Some(200))
                .await
                .expect_err("oversized response"),
            ApiError::SizeLimitExceeded
        );

        let oversized_error =
            Box::leak("x".repeat(MAX_BOUNDED_RESPONSE_BYTES + 1).into_boxed_str());
        let (host, _) = response_server(vec![(409, oversized_error)]).await;
        let api = client(&host, vec![16; 32], Duration::from_secs(2));
        assert_eq!(
            api.get_agent_discovery_delta("vault", Some("1"), None, None)
                .await
                .expect_err("oversized error response"),
            ApiError::SizeLimitExceeded
        );
    }

    #[tokio::test]
    async fn vault_manifest_decoder_enforces_the_response_byte_budget() {
        let oversized = Box::leak("x".repeat(MAX_BOUNDED_RESPONSE_BYTES + 1).into_boxed_str());
        let (host, _) = response_server(vec![(200, oversized)]).await;
        let api = client(&host, vec![17; 32], Duration::from_secs(2));

        assert_eq!(
            api.list_vault_manifests()
                .await
                .expect_err("oversized manifest response"),
            ApiError::SizeLimitExceeded
        );
    }

    #[tokio::test]
    async fn protocol_control_responses_enforce_the_response_byte_budget() {
        let oversized = Box::leak("x".repeat(MAX_BOUNDED_RESPONSE_BYTES + 1).into_boxed_str());
        let (host, _) = response_server(vec![(200, oversized)]).await;
        let api = client(&host, vec![20; 32], Duration::from_secs(2));
        assert_eq!(
            api.get_grant_status("vault", "grant")
                .await
                .expect_err("oversized grant status"),
            ApiError::SizeLimitExceeded
        );
    }

    #[test]
    fn vault_manifest_decoder_enforces_the_profile_anchor_item_budget() {
        assert_eq!(
            enforce_vault_manifest_item_limit(
                palladin_core::public_store::MAX_VAULT_TRUST_ANCHORS + 1
            ),
            Err(ApiError::SizeLimitExceeded)
        );
    }

    #[tokio::test]
    async fn registration_failures_are_clean_unreachable_results() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        drop(listener);
        let transport_result = client(
            &format!("http://{address}"),
            vec![10; 32],
            Duration::from_millis(20),
        )
        .register_agent(None, None, None, None)
        .await
        .expect("clean transport result");
        assert_eq!(
            transport_result,
            AgentRegistrationResult::Unreachable {
                error: "API transport failed".to_owned()
            }
        );

        let (host, _) = response_server(vec![(503, ""), (503, ""), (503, "")]).await;
        let http_result = client(&host, vec![11; 32], Duration::from_secs(1))
            .register_agent(None, None, None, None)
            .await
            .expect("clean HTTP result");
        assert_eq!(
            http_result,
            AgentRegistrationResult::Unreachable {
                error: "HTTP 503".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn best_effort_stale_report_never_propagates_transport_failure() {
        let (host, count) = hanging_server().await;
        let reported = client(&host, vec![12; 32], Duration::from_millis(100))
            .try_report_credential_stale(&ReportCredentialStaleInput {
                vault_id: "vault".to_owned(),
                entry_id: "entry".to_owned(),
                code: StaleReasonCode::Manual,
            })
            .await;
        assert!(!reported);
        assert_eq!(
            count.load(Ordering::SeqCst),
            usize::from(diagnostics_enabled())
        );
    }

    fn client(host: &str, private_key: Vec<u8>, timeout: Duration) -> ApiClient {
        let identity = EncryptionIdentity::from_legacy_storage(private_key).expect("identity");
        ApiClient::new_with_timeout(
            ApiHost::parse(host).expect("host"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            &STANDARD.encode(identity.public_key()),
            "fixture-host",
            None,
            timeout,
        )
        .expect("client")
    }

    fn signed_client(host: &str, private_key: Vec<u8>, timeout: Duration) -> ApiClient {
        let identity = EncryptionIdentity::from_legacy_storage(private_key).expect("identity");
        ApiClient::new_with_timeout(
            ApiHost::parse(host).expect("host"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            &STANDARD.encode(identity.public_key()),
            "fixture-host",
            Some(SigningContext {
                agent_id: "agent-retry".to_owned(),
                identity: AgentSigningIdentity::new(
                    Ed25519Identity::from_seed(vec![8; 32]).expect("signing identity"),
                    None,
                ),
            }),
            timeout,
        )
        .expect("client")
    }

    async fn response_server(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        tokio::spawn(async move {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let request = read_request(&mut stream).await;
                captured.lock().expect("requests").push(request);
                let reason = if status == 200 {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                let headers = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nX-Palladin-Vault-Protocol: 2\r\nX-Palladin-Sync-Policy: 1\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(headers.as_bytes())
                    .await
                    .expect("write headers");
                match stream.write_all(body.as_bytes()).await {
                    Ok(()) => {}
                    Err(error)
                        if body.len() > MAX_BOUNDED_RESPONSE_BYTES
                            && matches!(
                                error.kind(),
                                std::io::ErrorKind::BrokenPipe
                                    | std::io::ErrorKind::ConnectionReset
                            ) => {}
                    Err(error) => panic!("write body: {error}"),
                }
            }
        });
        (format!("http://{address}"), requests)
    }

    async fn hanging_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&count);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _stream = stream;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                });
            }
        });
        (format!("http://{address}"), count)
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let read = stream.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..read]);
            if let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&bytes[..header_end + 4]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if bytes.len() >= header_end + 4 + content_length {
                    break;
                }
            }
        }
        String::from_utf8(bytes).expect("UTF-8 request")
    }

    fn header_value<'a>(request: &'a str, name: &str) -> &'a str {
        request
            .lines()
            .find_map(|line| {
                let (header_name, value) = line.split_once(':')?;
                header_name.eq_ignore_ascii_case(name).then(|| value.trim())
            })
            .expect("header")
    }
}
