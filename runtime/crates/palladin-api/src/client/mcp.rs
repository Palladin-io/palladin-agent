//! Agent endpoints of one MCP server Entry (`mcp-access/v1`, contract section 2.5).

use palladin_crypto::mcp_access::McpAccessPackage;
use palladin_crypto::mcp_call_details::McpCallDetailsEnvelope;
use palladin_crypto::mcp_objects::McpObjectEnvelope;
use palladin_crypto::{
    AgentWrappedVaultKey, EncryptedReasonEnvelope, MemberSecretEnvelope, VaultEntryKeyEnvelope,
};
use reqwest::header::RETRY_AFTER;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{ApiClient, ApiError, encode_component, read_bounded_response_with_limit};

const MAX_MCP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// The longest wait Palladin asks for is the hour between two sign-ins of an Agent.
const MAX_RETRY_AFTER_SECONDS: u64 = 3600;

/// Why Palladin refused an MCP request.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum McpRejection {
    #[error("the MCP server Entry does not exist or is not available to this Agent")]
    NotFound,
    #[error("this Agent has no active access to the MCP server")]
    NotGranted,
    #[error("the active grant does not allow calling MCP tools")]
    MethodNotAllowed,
    #[error("the grant for this MCP server has expired")]
    Expired,
    #[error("the grant for this MCP server has no remaining uses")]
    GrantExhausted,
    #[error("more than one active grant covers this MCP server; ask a member to keep one")]
    OverlappingGrants,
    #[error("the access package is out of date; a member must refresh it in Palladin")]
    InvalidPackage,
    #[error("the tool catalog of this MCP server changed in the meantime")]
    CatalogStale,
    #[error("tool changes of this MCP server need a member's approval")]
    CatalogApprovalRequired,
    #[error("a member refused these tool changes")]
    CatalogRejected,
    #[error("tool changes of this MCP server need no approval any more")]
    CatalogAutoApproved,
    #[error("Palladin takes other tool changes of this MCP server in {retry_after_seconds} s")]
    ProposalLimit { retry_after_seconds: u64 },
    #[error("another process renews the sign-in of this MCP server")]
    LeaseHeld { retry_after_seconds: u64 },
    #[error("another process took over the sign-in of this MCP server")]
    LeaseLost,
    #[error("the sign-in of this MCP server changed in the meantime")]
    StateStale,
    #[error("a member must reconnect this MCP server")]
    ReconnectRequired,
    #[error("the members do not let Agents reconnect this MCP server")]
    AgentReconnectDisabled,
    #[error("this Agent tried to reconnect a short time ago; try again in {retry_after_seconds} s")]
    ReconnectLimit { retry_after_seconds: u64 },
    #[error("the time for this sign-in is over")]
    ReconnectAttemptRequired,
    #[error("Palladin limits how often this Agent may ask; try again in {retry_after_seconds} s")]
    RateLimited { retry_after_seconds: u64 },
}

impl McpRejection {
    /// Only a decision of the endpoint has a code. A 429 without one is the request limiter.
    fn parse(status: StatusCode, code: Option<&str>, retry_after_seconds: u64) -> Option<Self> {
        Some(match (status, code) {
            (StatusCode::NOT_FOUND, None) => Self::NotFound,
            (StatusCode::TOO_MANY_REQUESTS, None) => Self::RateLimited {
                retry_after_seconds,
            },
            (_, Some("mcp-lease-held")) => Self::LeaseHeld {
                retry_after_seconds,
            },
            (_, Some("mcp-catalog-stale")) => Self::CatalogStale,
            (_, Some("mcp-catalog-approval-required")) => Self::CatalogApprovalRequired,
            (_, Some("mcp-catalog-rejected")) => Self::CatalogRejected,
            (_, Some("mcp-catalog-auto-approved")) => Self::CatalogAutoApproved,
            (_, Some("mcp-proposal-limit")) => Self::ProposalLimit {
                retry_after_seconds,
            },
            (_, Some("mcp-lease-lost")) => Self::LeaseLost,
            (_, Some("mcp-state-stale")) => Self::StateStale,
            (_, Some("mcp-reconnect-required")) => Self::ReconnectRequired,
            (_, Some("mcp-agent-reconnect-disabled")) => Self::AgentReconnectDisabled,
            (_, Some("mcp-reconnect-limit")) => Self::ReconnectLimit {
                retry_after_seconds,
            },
            (_, Some("mcp-reconnect-attempt-required")) => Self::ReconnectAttemptRequired,
            (_, Some("not-granted")) => Self::NotGranted,
            (_, Some("method-not-allowed")) => Self::MethodNotAllowed,
            (_, Some("expired")) => Self::Expired,
            (_, Some("grant-exhausted")) => Self::GrantExhausted,
            (_, Some("overlapping-grants")) => Self::OverlappingGrants,
            (_, Some("invalid-package")) => Self::InvalidPackage,
            _ => return None,
        })
    }
}

/// Which material an access response carries.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum McpAuthorizationSource {
    McpAccess,
    Full,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum McpConnectionState {
    Connected,
    ReconnectRecommended,
    ReconnectRequired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum McpEntryDeliveryPolicy {
    Standard,
    CallOnly,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpVaultEntry {
    pub entry_id: String,
    pub entry_revision: String,
    pub delivery_policy: McpEntryDeliveryPolicy,
    pub entry_key: VaultEntryKeyEnvelope,
    pub member_secret: MemberSecretEnvelope,
}

/// Encrypted material and current state of one MCP server. Revisions are the fields next to the
/// envelopes; whoever opens an envelope compares it with them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAccessResponse {
    pub authorization_source: McpAuthorizationSource,
    pub grant_id: String,
    pub expires_at: Option<String>,
    pub query_limit: Option<u32>,
    pub mcp_revision: String,
    pub package_revision: Option<String>,
    pub recheck_after: String,
    /// Until then the material may be used while Palladin cannot be reached.
    pub offline_until: String,
    /// Information only: a stored token may still work in every state.
    pub connection_state: McpConnectionState,
    pub state_revision: Option<String>,
    pub token_state: Option<McpObjectEnvelope>,
    pub policy_revision: String,
    pub policy: McpObjectEnvelope,
    pub auto_approve_tool_changes: bool,
    pub catalog_revision: String,
    pub package: Option<McpAccessPackage>,
    pub agent_wrapped_vault_key: Option<AgentWrappedVaultKey>,
    pub vault_entries: Option<Vec<McpVaultEntry>>,
}

/// One server this Agent can use now. It carries no material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpAccessItem {
    pub vault_id: String,
    pub entry_id: String,
    pub scope_kind: String,
    pub expires_at: Option<String>,
    pub connection_state: McpConnectionState,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAccessPage {
    pub items: Vec<McpAccessItem>,
    pub has_more: bool,
}

/// The tools of one server as the members see them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCatalogResponse {
    pub catalog_revision: String,
    pub catalog: McpObjectEnvelope,
}

/// Keyed references of the tools that differ from the stored catalog.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct McpCatalogChanges {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

/// The right to renew the tokens of one server, with their newest state.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpRefreshLease {
    pub lease_token: String,
    pub expires_at: String,
    /// The last revision, also when its state was removed.
    pub state_revision: Option<String>,
    pub state_key_version: u32,
    pub token_state: Option<McpObjectEnvelope>,
}

/// What a lease is for. Palladin gives one to reconnect only after this Agent registered a
/// sign-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpLeasePurpose {
    Refresh,
    Reconnect,
}

/// Why a server needs a new sign-in or key.
#[derive(Serialize)]
#[serde(
    tag = "reason",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum McpReconnectReason<'a> {
    InvalidGrant {
        state_revision: &'a str,
        lease_token: &'a str,
    },
    CredentialRejected {
        key_revision: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum McpToolCallOutcome {
    Called,
    Failed,
    Denied,
}

/// One audited tool call. It names the tool only by its keyed reference; the tool name and
/// arguments travel only sealed to the Vault members, and results or error texts not at all.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpToolCallEvent {
    pub event_id: String,
    pub grant_id: String,
    pub outcome: McpToolCallOutcome,
    pub tool_ref: String,
    pub occurred_at: String,
    pub duration_ms: Option<u32>,
    pub code: Option<String>,
    pub runtime: String,
    /// The call ran while Palladin could not be asked.
    pub offline: bool,
    /// `mcp-call-details/v1`; absent when the runtime could not seal it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_details: Option<McpCallDetailsEnvelope>,
}

impl ApiClient {
    /// Reports 1 to 200 calls of one server. Returns the event IDs Palladin will never accept.
    pub async fn report_mcp_tool_calls(
        &self,
        vault_id: &str,
        entry_id: &str,
        events: &[McpToolCallEvent],
    ) -> Result<Vec<String>, ApiError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Reported {
            rejected_event_ids: Vec<String>,
        }
        let body = serde_json::json!({ "events": events });
        self.mcp_post::<Reported>(vault_id, entry_id, "events", &body)
            .await
            .map(|reported| reported.rejected_event_ids)
    }

    /// The servers after `(vault_id, entry_id)`, ordered by both. Asking releases and records
    /// nothing.
    pub async fn list_mcp_access(
        &self,
        after: Option<(&str, &str)>,
    ) -> Result<McpAccessPage, ApiError> {
        let mut path = "/api/agent/mcp-servers".to_owned();
        if let Some((vault_id, entry_id)) = after {
            path.push_str(&format!(
                "?afterVaultId={}&afterEntryId={}",
                encode_component(vault_id),
                encode_component(entry_id)
            ));
        }
        let body = self.mcp_request(Method::GET, &path, None::<&()>).await?;
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
    }

    pub async fn get_mcp_access(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<McpAccessResponse, ApiError> {
        self.mcp_post(vault_id, entry_id, "access", &serde_json::json!({}))
            .await
    }

    /// Asks for access. The wanted tools are part of the encrypted reason. An active or pending
    /// grant, or a member's refusal, is answered instead of a new request. `upgrades_grant_id`
    /// names the current active McpAccess grant that the request asks to widen.
    pub async fn request_mcp_access(
        &self,
        vault_id: &str,
        entry_id: &str,
        encrypted_reason: &EncryptedReasonEnvelope,
        upgrades_grant_id: Option<&str>,
    ) -> Result<crate::GrantStatusResponse, ApiError> {
        let mut body = serde_json::json!({ "encryptedReason": encrypted_reason });
        if let Some(grant_id) = upgrades_grant_id {
            body["upgradesGrantId"] = serde_json::json!(grant_id);
        }
        self.mcp_post(vault_id, entry_id, "request-access", &body)
            .await
    }

    /// Counts one call against a use-limited grant. Repeating `call_id` counts nothing more.
    pub async fn count_mcp_use(
        &self,
        vault_id: &str,
        entry_id: &str,
        grant_id: &str,
        call_id: &str,
    ) -> Result<(), ApiError> {
        #[derive(Deserialize)]
        struct Counted {}
        let body = serde_json::json!({ "grantId": grant_id, "callId": call_id });
        self.mcp_post::<Counted>(vault_id, entry_id, "uses", &body)
            .await
            .map(|_| ())
    }

    pub async fn get_mcp_catalog(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<McpCatalogResponse, ApiError> {
        let body = self
            .mcp_send(Method::GET, vault_id, entry_id, "catalog", None::<&()>)
            .await?;
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
    }

    /// Replaces the catalog of a server whose tool changes need no approval.
    pub async fn publish_mcp_catalog(
        &self,
        vault_id: &str,
        entry_id: &str,
        expected_catalog_revision: &str,
        catalog_ref: &str,
        catalog: &McpObjectEnvelope,
        changes: &McpCatalogChanges,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "expectedCatalogRevision": expected_catalog_revision,
            "catalogRef": catalog_ref,
            "catalog": catalog,
            "changes": changes,
        });
        self.mcp_send(Method::PUT, vault_id, entry_id, "catalog", Some(&body))
            .await
            .map(|_| ())
    }

    /// Shows tool changes to the members, who decide about them.
    pub async fn propose_mcp_catalog(
        &self,
        vault_id: &str,
        entry_id: &str,
        base_catalog_revision: &str,
        catalog_ref: &str,
        proposal: &McpObjectEnvelope,
        changes: &McpCatalogChanges,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "baseCatalogRevision": base_catalog_revision,
            "catalogRef": catalog_ref,
            "proposal": proposal,
            "changes": changes,
        });
        self.mcp_send(
            Method::PUT,
            vault_id,
            entry_id,
            "catalog-proposal",
            Some(&body),
        )
        .await
        .map(|_| ())
    }

    /// Takes the lease, or extends the one of `lease_token`.
    pub async fn lease_mcp_refresh(
        &self,
        vault_id: &str,
        entry_id: &str,
        purpose: McpLeasePurpose,
        lease_token: Option<&str>,
    ) -> Result<McpRefreshLease, ApiError> {
        let mut body = match lease_token {
            Some(token) => serde_json::json!({ "leaseToken": token }),
            None => serde_json::json!({}),
        };
        if purpose == McpLeasePurpose::Reconnect {
            body["purpose"] = "reconnect".into();
        }
        self.mcp_post(vault_id, entry_id, "refresh-lease", &body)
            .await
    }

    /// Saves renewed tokens, or those of a new sign-in. Repeating the same bytes is safe.
    pub async fn save_mcp_token_state(
        &self,
        vault_id: &str,
        entry_id: &str,
        purpose: McpLeasePurpose,
        lease_token: &str,
        expected_state_revision: Option<&str>,
        token_state: &McpObjectEnvelope,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "leaseToken": lease_token,
            "expectedStateRevision": expected_state_revision,
            "tokenState": token_state,
        });
        let action = match purpose {
            McpLeasePurpose::Refresh => "token-state",
            McpLeasePurpose::Reconnect => "reconnection",
        };
        self.mcp_send(Method::PUT, vault_id, entry_id, action, Some(&body))
            .await
            .map(|_| ())
    }

    /// Registers that this Agent signs in now. Palladin allows it once an hour.
    pub async fn start_mcp_reconnect(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({});
        let action = "reconnect-attempts";
        self.mcp_send(Method::POST, vault_id, entry_id, action, Some(&body))
            .await
            .map(|_| ())
    }

    /// Tells the members why a registered sign-in failed. `code` is from the closed list of the
    /// contract.
    pub async fn report_mcp_reconnect_failed(
        &self,
        vault_id: &str,
        entry_id: &str,
        code: &str,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({ "code": code });
        let action = "reconnect-failed";
        self.mcp_send(Method::POST, vault_id, entry_id, action, Some(&body))
            .await
            .map(|_| ())
    }

    /// The address of Palladin's public OAuth client document, where the deployment has one.
    pub async fn get_mcp_client_document(&self) -> Result<Option<String>, ApiError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Configured {
            client_metadata_url: Option<String>,
        }
        let path = "/api/agent/mcp-oauth-client";
        let response = self.send(Method::GET, path, None, &[]).await?;
        let (status, body) =
            read_bounded_response_with_limit(response, MAX_MCP_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ApiError::Http(status.as_u16()));
        }
        serde_json::from_slice::<Configured>(&body)
            .map(|configured| configured.client_metadata_url)
            .map_err(|_| ApiError::InvalidResponse)
    }

    pub async fn report_mcp_reconnect_required(
        &self,
        vault_id: &str,
        entry_id: &str,
        reason: &McpReconnectReason<'_>,
    ) -> Result<(), ApiError> {
        self.mcp_send(
            Method::POST,
            vault_id,
            entry_id,
            "reconnect-required",
            Some(reason),
        )
        .await
        .map(|_| ())
    }

    async fn mcp_post<T: serde::de::DeserializeOwned>(
        &self,
        vault_id: &str,
        entry_id: &str,
        action: &str,
        body: &impl Serialize,
    ) -> Result<T, ApiError> {
        let body = self
            .mcp_send(Method::POST, vault_id, entry_id, action, Some(body))
            .await?;
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)
    }

    async fn mcp_send(
        &self,
        method: Method,
        vault_id: &str,
        entry_id: &str,
        action: &str,
        body: Option<&impl Serialize>,
    ) -> Result<Vec<u8>, ApiError> {
        let path = format!(
            "/api/agent/vaults/{}/mcp-servers/{}/{action}",
            encode_component(vault_id),
            encode_component(entry_id)
        );
        self.mcp_request(method, &path, body).await
    }

    async fn mcp_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<Vec<u8>, ApiError> {
        let body = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| ApiError::InvalidInput)?;
        let response = self.send(method, path, body, &[]).await?;
        let retry_after_seconds = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.parse().ok())
            .unwrap_or(1)
            .clamp(1, MAX_RETRY_AFTER_SECONDS);
        let (status, body) =
            read_bounded_response_with_limit(response, MAX_MCP_RESPONSE_BYTES).await?;
        if status.is_success() {
            return Ok(body);
        }
        #[derive(Deserialize)]
        struct Rejection {
            code: String,
        }
        let code = serde_json::from_slice::<Rejection>(&body).ok();
        let code = code.as_ref().map(|rejection| rejection.code.as_str());
        Err(McpRejection::parse(status, code, retry_after_seconds)
            .map_or(ApiError::Http(status.as_u16()), ApiError::McpRejected))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// One route of the shared HTTP contract.
    fn route(id: &str) -> Value {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../contracts/mcp-access/client/http-fixture.json"
        ))
        .expect("HTTP fixture");
        let routes = fixture["routes"].as_array().expect("routes");
        let route = routes.iter().find(|route| route["id"] == id);
        route.expect(id).clone()
    }

    #[test]
    fn every_access_response_of_the_contract_decodes() {
        for case in route("agent-access")["cases"].as_array().expect("cases") {
            let body = case["response"]["body"].clone();
            let response: McpAccessResponse = serde_json::from_value(body.clone())
                .unwrap_or_else(|error| panic!("{}: {error}", case["name"]));
            assert_eq!(
                response.token_state.is_some(),
                !body["tokenState"].is_null(),
                "{}",
                case["name"]
            );
            let full = response.authorization_source == McpAuthorizationSource::Full;
            assert_eq!(response.vault_entries.is_some(), full);
            assert_eq!(response.package.is_some(), !full);
        }
    }

    #[test]
    fn the_access_request_answer_of_the_contract_decodes() {
        let route = route("agent-request-access");
        for case in route["cases"].as_array().expect("cases") {
            let body = case["response"]["body"].clone();
            let response: crate::GrantStatusResponse =
                serde_json::from_value(body).expect("grant status");
            assert_eq!(response.status, crate::GrantStatus::Pending);
        }
    }

    #[test]
    fn a_lease_decodes_and_reconnect_reasons_have_exactly_the_contracts_fields() {
        for case in route("agent-refresh-lease")["cases"]
            .as_array()
            .expect("cases")
        {
            let lease: McpRefreshLease =
                serde_json::from_value(case["response"]["body"].clone()).expect("lease");
            assert_eq!(lease.state_revision.as_deref(), Some("7"));
        }
        let cases = route("agent-reconnect-required")["cases"].clone();
        let invalid_grant = McpReconnectReason::InvalidGrant {
            state_revision: "7",
            lease_token: cases[0]["request"]["leaseToken"].as_str().expect("token"),
        };
        let rejected = McpReconnectReason::CredentialRejected { key_revision: "5" };
        for (case, reason) in [(&cases[0], invalid_grant), (&cases[1], rejected)] {
            assert_eq!(serde_json::to_value(reason).expect("JSON"), case["request"]);
        }
    }

    #[test]
    fn events_have_exactly_the_fields_of_the_contract() {
        let route = route("agent-events");
        let events = &route["cases"][0]["request"]["events"];
        let decoded: Vec<McpToolCallEvent> =
            serde_json::from_value(events.clone()).expect("events");
        assert_eq!(serde_json::to_value(decoded).expect("JSON"), *events);
    }

    #[test]
    fn every_refusal_of_the_contract_is_known_and_a_bare_429_is_the_limiter() {
        for id in [
            "agent-access",
            "agent-uses",
            "agent-events",
            "agent-refresh-lease",
            "agent-token-state",
            "agent-publish-catalog",
            "agent-propose-catalog",
            "agent-reconnect-attempt",
            "agent-reconnection",
            "agent-reconnect-failed",
        ] {
            let errors = route(id)["errors"].clone();
            for error in errors.as_array().expect("errors") {
                let status = error["status"].as_u64().expect("status");
                let status = StatusCode::from_u16(status as u16).expect("status");
                let code = error["code"].as_str();
                assert!(McpRejection::parse(status, code, 1).is_some(), "{error}");
            }
        }
        let bare = McpRejection::parse(StatusCode::TOO_MANY_REQUESTS, None, 7);
        let expected = McpRejection::RateLimited {
            retry_after_seconds: 7,
        };
        assert_eq!(bare, Some(expected));
        let unknown = McpRejection::parse(StatusCode::CONFLICT, Some("future"), 1);
        assert_eq!(unknown, None);
    }
}
