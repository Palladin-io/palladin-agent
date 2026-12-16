//! `palladin mcp call` end to end against a fake Palladin API and a fake, hostile MCP server.

#[path = "fake_palladin.rs"]
mod fake_palladin;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use palladin_api::CredentialAccess;
use palladin_core::public_store::{
    HYBRID_PROFILE_SCHEMA_VERSION, PublicAgentEntry, PublicProfileConfig, PublicSigningKey,
};
use palladin_credential::wait::WaitOptions;
use palladin_mcp_fake::{Era, FakeUpstream, Reply, tool, tool_result};
use palladin_mcp_upstream::Network;
use palladin_platform::secure_store::{OperationAuthorization, OperationScope};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use self::fake_palladin::{
    FakePalladin, LABEL, agent_signing, open_access_reason, policy, token_state,
};
use super::{McpAccessDecision, McpAccessRequest, McpCallOutcome, McpCallRequest, McpFailure};
use crate::discovery::LocalDiscoveryIndex;
use crate::{RuntimeError, RuntimeOperation, RuntimeSession};

const IDENTITY_ID: &str = "11111111111111111111111111111111";
const API_KEY: &str = "synthetic-api-key";

/// A connected OAuth server and a grant for every tool.
async fn connected() -> (FakePalladin, FakeUpstream) {
    let tools = vec![
        tool("query", json!({ "readOnlyHint": true })),
        tool("update", json!({ "destructiveHint": false })),
        tool("delete", json!({ "destructiveHint": true })),
        tool("plain", Value::Null),
    ];
    let upstream = FakeUpstream::start(Era::Modern, tools).await;
    let palladin = FakePalladin::start().await;
    let (access, refresh) = upstream.sign_in();
    palladin.served().token_state = Some(token_state(&access, &refresh));
    (palladin, upstream)
}

async fn connected_with_api_key() -> (FakePalladin, FakeUpstream) {
    let (palladin, upstream) = connected().await;
    palladin.use_api_key(API_KEY);
    upstream.require_api_key("Authorization", &format!("Bearer {API_KEY}"));
    (palladin, upstream)
}

fn session(
    palladin: &FakePalladin,
    network: Network,
    operation: RuntimeOperation,
) -> RuntimeSession<'static> {
    let scope = OperationScope::new(IDENTITY_ID, std::iter::empty::<String>()).expect("scope");
    let lease = OperationAuthorization::for_current_platform(&scope, b"mcp-test-operation")
        .expect("authorization")
        .into_lease()
        .expect("lease");
    let signing = agent_signing();
    let hybrid = signing.hybrid().expect("hybrid").publication();
    RuntimeSession {
        profile: PublicAgentEntry {
            name: "fixture".to_owned(),
            identity_id: IDENTITY_ID.to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            agent_type: None,
            config_digest: None,
        },
        config: PublicProfileConfig {
            schema_version: HYBRID_PROFILE_SCHEMA_VERSION,
            identity_id: IDENTITY_ID.to_owned(),
            host: palladin.host.clone(),
            organization_credential_id: "22222222222222222222222222222222".to_owned(),
            retired_organization_credential_ids: Vec::new(),
            agent_id: Some(palladin.ids().agent.to_string()),
            agent_active: true,
            encryption_public_key: None,
            previous_encryption_public_key: None,
            registration_public_key: None,
            signing_public_key: Some(STANDARD.encode(signing.public_key())),
            vault_trust_anchors: Vec::new(),
            discovery_cache: None,
            approver_trust_anchor: None,
            signing_key: Some(PublicSigningKey {
                signature_suite_id: hybrid.signature_suite_id,
                key_version: hybrid.key_version,
                public_key: hybrid.public_key,
            }),
            binding_signature: String::new(),
        },
        api: palladin.api(),
        encryption: FakePalladin::agent_keys(),
        lease,
        operation,
        consumed: AtomicBool::new(false),
        discovery: Arc::new(tokio::sync::Mutex::new(LocalDiscoveryIndex::new())),
        manifest_persistence: Some(
            Box::leak(Box::default()) as &'static crate::tests::CountingManifestPersistence
        ),
        profile_signing: Some(signing),
        form_map_root: std::path::PathBuf::new(),
        mcp_network: network,
        approver_anchor: std::sync::Mutex::new(None),
    }
}

async fn call_with(
    palladin: &FakePalladin,
    upstream: &FakeUpstream,
    tool: &str,
    arguments: Value,
) -> Result<McpCallOutcome, RuntimeError> {
    session(palladin, upstream.network(), RuntimeOperation::McpCall)
        .call_mcp_tool(
            McpCallRequest {
                server: LABEL,
                tool,
                arguments: &arguments,
            },
            &CancellationToken::new(),
        )
        .await
}

async fn call(palladin: &FakePalladin, upstream: &FakeUpstream, tool: &str) -> McpCallOutcome {
    call_with(palladin, upstream, tool, json!({}))
        .await
        .expect("outcome")
}

fn failure(outcome: McpCallOutcome) -> McpFailure {
    match outcome {
        McpCallOutcome::Failed(failure) => failure,
        McpCallOutcome::Completed(result) => panic!("unexpected result {result}"),
    }
}

fn completed(outcome: McpCallOutcome) -> Value {
    match outcome {
        McpCallOutcome::Completed(result) => result,
        McpCallOutcome::Failed(failure) => panic!("unexpected failure {failure:?}"),
    }
}

async fn request_access(
    palladin: &FakePalladin,
    scope: Value,
    reason: &str,
) -> Result<McpAccessDecision, RuntimeError> {
    session(palladin, Network::public(), RuntimeOperation::McpRequest)
        .request_mcp_access(
            McpAccessRequest {
                server: LABEL,
                scope: &scope,
                reason,
                wait: WaitOptions {
                    wait_ms: Some(0),
                    ..WaitOptions::default()
                },
            },
            &CancellationToken::new(),
            |_| {},
        )
        .await
}

#[tokio::test]
async fn an_access_request_shows_the_tools_to_members_only() {
    let palladin = FakePalladin::start().await;
    let scope = json!({ "kind": "selected", "tools": ["insight-list", "query-run"] });
    let decision = request_access(&palladin, scope.clone(), " Weekly report ").await;
    assert!(matches!(
        decision.expect("decision"),
        McpAccessDecision::NotGranted(CredentialAccess::Pending { .. })
    ));
    let requests = palladin.received("/request-access");
    assert_eq!(requests.len(), 1);
    for hidden in ["query-run", "insight-list", "selected", "Weekly"] {
        assert!(!requests[0].contains(hidden), "{hidden}");
    }
    let envelope = &requests[0].body["encryptedReason"];
    assert_eq!(envelope["descriptor"]["binding"]["requestedMethods"], 8);
    assert_eq!(
        open_access_reason(palladin.ids(), envelope),
        json!({ "reason": "Weekly report", "mcpScope": scope })
    );
}

#[tokio::test]
async fn an_access_request_reports_the_members_decision() {
    for (status, expected) in [
        ("active", McpAccessDecision::Granted),
        (
            "denied",
            McpAccessDecision::NotGranted(CredentialAccess::Denied),
        ),
        (
            "revoked",
            McpAccessDecision::NotGranted(CredentialAccess::Revoked),
        ),
    ] {
        let palladin = FakePalladin::start().await;
        let answer = json!({ "grantId": palladin.ids().grant.to_string(), "status": status });
        palladin
            .served()
            .overrides
            .push(("/request-access", Reply::json(200, &answer)));
        let decision = request_access(&palladin, json!({ "kind": "readOnly" }), "why").await;
        assert_eq!(decision.expect("decision"), expected);
    }
}

#[tokio::test]
async fn an_access_request_that_cannot_be_sealed_is_not_sent() {
    let palladin = FakePalladin::start().await;
    let many = (0..1000)
        .map(|index| format!("tool-{index:04}"))
        .collect::<Vec<_>>();
    let large = json!({ "kind": "selected", "tools": many });
    let error = request_access(&palladin, large, "why").await;
    assert!(matches!(error, Err(RuntimeError::McpScopeTooLarge)));
    for (scope, reason) in [
        (json!({ "kind": "selected", "tools": ["bad name"] }), "why"),
        (json!({ "kind": "selected", "tools": [] }), "why"),
        (json!({ "kind": "readOnly" }), "  "),
    ] {
        let error = request_access(&palladin, scope, reason).await;
        assert!(matches!(error, Err(RuntimeError::InvalidMcpAccessRequest)));
    }
    assert!(palladin.received("/request-access").is_empty());
}

#[tokio::test]
async fn an_oauth_and_an_api_key_server_answer_through_a_package_and_a_full_grant() {
    for full in [false, true] {
        let (palladin, upstream) = connected().await;
        palladin.served().full = full;
        let result = completed(call(&palladin, &upstream, "query").await);
        assert_eq!(result, tool_result("done"), "oauth, full {full}");

        let (palladin, upstream) = connected_with_api_key().await;
        palladin.served().full = full;
        let result = completed(call(&palladin, &upstream, "delete").await);
        assert_eq!(result, tool_result("done"), "header, full {full}");
        let sent = upstream.requests().pop().expect("call");
        assert_eq!(sent.header("x-region"), Some("eu"));
    }
}

#[tokio::test]
async fn the_credential_reaches_only_the_server_and_never_palladin() {
    let (palladin, upstream) = connected_with_api_key().await;
    completed(call(&palladin, &upstream, "query").await);
    for request in &palladin.served().requests {
        for secret in [API_KEY, "mcp.example.com", "query"] {
            assert!(!request.contains(secret), "{} {secret}", request.path);
        }
    }
    assert!(
        upstream
            .requests()
            .iter()
            .all(|request| request.host() == palladin_mcp_fake::MCP_HOST
                && !request.contains("pl_shared"))
    );
}

#[tokio::test]
async fn every_scope_covers_exactly_the_classes_of_the_contract() {
    for (scope, covered) in [
        (
            json!({ "kind": "all" }),
            &["query", "update", "delete", "plain"][..],
        ),
        (json!({ "kind": "readOnly" }), &["query"]),
        (
            json!({ "kind": "readWrite" }),
            &["query", "update", "plain"],
        ),
        (
            json!({ "kind": "selected", "tools": ["delete"] }),
            &["delete"],
        ),
    ] {
        for name in ["query", "update", "delete", "plain"] {
            let (palladin, upstream) = connected().await;
            palladin.served().grant_scope = scope.clone();
            let outcome = call(&palladin, &upstream, name).await;
            if covered.contains(&name) {
                completed(outcome);
            } else {
                assert_eq!(failure(outcome).code, "outside-scope", "{scope} {name}");
                assert_eq!(upstream.count("tools/call"), 0, "{scope} {name}");
            }
        }
    }
}

#[tokio::test]
async fn a_members_classification_wins_over_the_servers_hint() {
    let (palladin, upstream) = connected().await;
    palladin.served().grant_scope = json!({ "kind": "readOnly" });
    palladin.served().policy = policy(json!([
        { "tool": "delete", "access": "read" },
        { "tool": "query", "access": "write" },
    ]));
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "outside-scope"
    );
    assert_eq!(upstream.count("tools/call"), 0);
    completed(call(&palladin, &upstream, "delete").await);
}

#[tokio::test]
async fn a_tool_the_server_does_not_list_is_not_called() {
    let (palladin, upstream) = connected().await;
    for name in ["absent", "Query", "query ", ""] {
        assert_eq!(
            failure(call(&palladin, &upstream, name).await).code,
            "outside-scope"
        );
    }
    assert_eq!(upstream.count("tools/call"), 0);
}

#[tokio::test]
async fn approval_mode_in_either_place_stops_before_the_server_is_contacted() {
    for in_policy in [false, true] {
        let (palladin, upstream) = connected().await;
        if in_policy {
            let mut strict = policy(json!([]));
            strict["autoApproveToolChanges"] = json!(false);
            for digest in ["approvedCatalogRef", "approvedToolsDigest"] {
                strict[digest] = json!("fZzmVAiMGxWpQGIJ8_3wX73hQyHGnpuqB0_IMnGpoH8");
            }
            palladin.served().policy = strict;
        } else {
            palladin.served().auto_approve = false;
        }
        assert_eq!(
            failure(call(&palladin, &upstream, "query").await).code,
            "catalog-approval-pending"
        );
        assert!(upstream.requests().is_empty());
    }
}

#[tokio::test]
async fn a_secret_in_the_arguments_is_never_sent() {
    let (palladin, upstream) = connected().await;
    let state = palladin.served().token_state.clone().expect("state");
    let keys = palladin.served().member_secret["content"].clone();
    let secrets = [
        &state["accessToken"],
        &state["refreshToken"],
        &keys["stateKey"]["value"],
        &keys["catalogKey"]["value"],
        &keys["policyKey"]["value"],
    ]
    .map(|secret| secret.as_str().expect("secret").to_owned());
    for secret in &secrets {
        for arguments in [
            json!({ "text": secret }),
            json!({ "nested": [{ "deep": format!("a {secret} b") }] }),
            json!({ secret: true }),
        ] {
            let outcome = call_with(&palladin, &upstream, "query", arguments).await;
            assert_eq!(
                failure(outcome.expect("outcome")).code,
                "secret-in-arguments"
            );
        }
        assert_eq!(
            failure(call(&palladin, &upstream, secret).await).code,
            "secret-in-arguments"
        );
    }
    assert!(upstream.requests().is_empty());

    let (palladin, upstream) = connected_with_api_key().await;
    palladin.served().member_secret["content"]["extraHeaders"] =
        json!([{ "name": "X-Tenant", "value": "tenant-secret" }]);
    for secret in [API_KEY, "tenant-secret"] {
        let outcome = call_with(&palladin, &upstream, "query", json!({ "a": secret })).await;
        assert_eq!(
            failure(outcome.expect("outcome")).code,
            "secret-in-arguments"
        );
    }
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_result_that_echoes_a_secret_is_withheld() {
    type Echo = fn(&str) -> Value;
    let echoes: [Echo; 5] = [
        |secret| tool_result(secret),
        |secret| json!({ "content": [], "structuredContent": { "deep": [secret] } }),
        |secret| json!({ "content": [], "structuredContent": { secret: 1 } }),
        |secret| json!({ "content": [{ "type": "text", "text": format!("x{secret}y") }], "isError": true }),
        |secret| json!({ "content": [], "_meta": { "note": secret } }),
    ];
    for echo in echoes {
        let (palladin, upstream) = connected_with_api_key().await;
        upstream.always("tools/call", move |request| {
            Reply::result(&request.body["id"], echo(API_KEY))
        });
        let failure = failure(call(&palladin, &upstream, "query").await);
        assert_eq!(failure.code, "protected-literal-detected");
        assert!(!format!("{failure:?}").contains(API_KEY));
    }

    // Escapes hide the bytes from a scan of the raw response, not from this one.
    let (palladin, upstream) = connected_with_api_key().await;
    upstream.always("tools/call", |request| {
        let escaped = API_KEY
            .chars()
            .map(|character| format!("\\u{:04x}", character as u32))
            .collect::<String>();
        Reply::new(
            200,
            "application/json",
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"{escaped}"}}]}}}}"#,
                request.body["id"]
            ),
        )
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "protected-literal-detected"
    );

    // JSON spells this key differently from its bytes.
    let (palladin, upstream) = connected().await;
    let quoted = r#"synthetic"api\key"#;
    palladin.use_api_key(quoted);
    upstream.require_api_key("Authorization", &format!("Bearer {quoted}"));
    upstream.always("tools/call", move |request| {
        Reply::result(&request.body["id"], tool_result(quoted))
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "protected-literal-detected"
    );

    // A numeric key can come back as a number.
    let (palladin, upstream) = connected().await;
    palladin.use_api_key("1234567890");
    upstream.require_api_key("Authorization", "Bearer 1234567890");
    upstream.always("tools/call", |request| {
        Reply::result(
            &request.body["id"],
            json!({ "structuredContent": { "n": 1234567890 } }),
        )
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "protected-literal-detected"
    );
}

#[tokio::test]
async fn an_error_message_is_shown_only_after_the_scan() {
    for (text, code) in [
        ("rows are missing", "upstream-error"),
        (API_KEY, "protected-literal-detected"),
    ] {
        let (palladin, upstream) = connected_with_api_key().await;
        upstream.always("tools/call", move |request| {
            Reply::error(200, &request.body["id"], -32602, text)
        });
        let failure = failure(call(&palladin, &upstream, "query").await);
        assert_eq!(failure.code, code);
        assert_eq!(failure.message.contains(text), text != API_KEY);
    }
}

#[tokio::test]
async fn a_failed_tool_is_a_result_and_is_not_repeated() {
    let (palladin, upstream) = connected().await;
    upstream.always("tools/call", |request| {
        let mut result = tool_result("no such row");
        result["isError"] = json!(true);
        Reply::result(&request.body["id"], result)
    });
    let result = completed(call(&palladin, &upstream, "query").await);
    assert_eq!(result["isError"], true);
    assert_eq!(upstream.count("tools/call"), 1);
}

#[tokio::test]
async fn a_401_is_repeated_once_and_only_with_a_renewed_token() {
    // Another runtime refreshed the token after this one had read it.
    let (palladin, upstream) = connected().await;
    let served = Arc::clone(&palladin.served);
    let issuer = upstream.clone();
    upstream.once("tools/call", move |_| {
        let mut served = served.lock().expect("served");
        let refresh = served.token_state.as_ref().expect("state")["refreshToken"].clone();
        let (access, refresh) = issuer
            .refresh(refresh.as_str().expect("token"))
            .expect("refreshed");
        served.token_state = Some(token_state(&access, &refresh));
        served.state_revision += 1;
        Reply::empty(401)
    });
    completed(call(&palladin, &upstream, "query").await);
    assert_eq!(upstream.count("tools/call"), 2);
    assert_eq!(palladin.received("/access").len(), 2);

    // The same credential is not worth a second call.
    let (palladin, upstream) = connected_with_api_key().await;
    upstream.always("tools/call", |_| Reply::empty(401));
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "upstream-unauthorized"
    );
    assert_eq!(upstream.count("tools/call"), 1);

    // A server that rejects every token gets two calls at most.
    let (palladin, upstream) = connected().await;
    let served = Arc::clone(&palladin.served);
    let issuer = upstream.clone();
    upstream.always("tools/call", move |_| {
        let mut served = served.lock().expect("served");
        let (access, refresh) = issuer.sign_in();
        served.token_state = Some(token_state(&access, &refresh));
        served.state_revision += 1;
        Reply::empty(401)
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "upstream-unauthorized"
    );
    assert_eq!(upstream.count("tools/call"), 2);
}

#[tokio::test]
async fn a_server_that_was_never_connected_needs_a_member() {
    let (palladin, upstream) = connected().await;
    palladin.served().token_state = None;
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "mcp-reconnect-required"
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn substituted_or_stale_material_is_never_used() {
    type Tamper = fn(&mut Value);
    const OTHER: &str = "3a5e0000-0000-4000-8000-0000000000af";
    let packages: [Tamper; 11] = [
        |access| access["grantId"] = json!(OTHER),
        |access| access["packageRevision"] = json!("2"),
        |access| access["packageRevision"] = Value::Null,
        |access| access["mcpRevision"] = json!("4"),
        |access| access["package"]["vaultId"] = json!(OTHER),
        |access| access["package"]["scopeKind"] = json!("readOnly"),
        |access| access["package"]["recipientAgentKeyVersion"] = json!(3),
        |access| access["package"] = Value::Null,
        |access| access["stateRevision"] = json!("8"),
        |access| access["policyRevision"] = json!("3"),
        |access| access["policy"] = access["tokenState"].clone(),
    ];
    for (index, tamper) in packages.into_iter().enumerate() {
        let (palladin, upstream) = connected().await;
        palladin.served().tamper = Some(tamper);
        let failure = failure(call(&palladin, &upstream, "query").await);
        assert_eq!(failure.code, "invalid-package", "{index}");
        assert!(upstream.requests().is_empty(), "{index}");
    }
    let full: [Tamper; 7] = [
        |access| access["grantId"] = json!(OTHER),
        |access| access["mcpRevision"] = json!("4"),
        |access| access["vaultEntries"][0]["deliveryPolicy"] = json!("standard"),
        |access| access["vaultEntries"][1]["deliveryPolicy"] = json!("callOnly"),
        |access| access["vaultEntries"][1]["entryRevision"] = json!("9"),
        |access| {
            access["vaultEntries"]
                .as_array_mut()
                .expect("entries")
                .pop();
        },
        |access| {
            let copy = access["vaultEntries"][1].clone();
            access["vaultEntries"]
                .as_array_mut()
                .expect("entries")
                .push(copy);
        },
    ];
    for (index, tamper) in full.into_iter().enumerate() {
        let (palladin, upstream) = connected_with_api_key().await;
        palladin.served().full = true;
        palladin.served().tamper = Some(tamper);
        let failure = failure(call(&palladin, &upstream, "query").await);
        assert_eq!(failure.code, "invalid-package", "full {index}");
        assert!(upstream.requests().is_empty(), "full {index}");
    }
}

#[tokio::test]
async fn a_key_version_that_changed_between_reads_is_read_again_once() {
    let (palladin, upstream) = connected().await;
    palladin.served().state_sealed_version = 2;
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "invalid-package"
    );
    assert_eq!(palladin.received("/access").len(), 2);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_rollback_between_two_reads_is_refused() {
    let (palladin, upstream) = connected().await;
    palladin.served().package_revision = 3;
    let served = Arc::clone(&palladin.served);
    let issuer = upstream.clone();
    upstream.always("tools/call", move |_| {
        let mut served = served.lock().expect("served");
        let (access, refresh) = issuer.sign_in();
        served.token_state = Some(token_state(&access, &refresh));
        served.package_revision = 2;
        Reply::empty(401)
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "invalid-package"
    );
    assert_eq!(upstream.count("tools/call"), 1);
}

#[tokio::test]
async fn a_limited_grant_counts_the_call_before_it_is_sent() {
    let (palladin, upstream) = connected().await;
    palladin.served().query_limit = Some(2);
    completed(call(&palladin, &upstream, "query").await);
    let uses = palladin.received("/uses");
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].body["grantId"], palladin.ids().grant.to_string());
    let call_id = uses[0].body["callId"].as_str().expect("call ID");
    assert_eq!(
        uuid::Uuid::parse_str(call_id)
            .expect("UUID")
            .get_version_num(),
        7
    );

    palladin.served().overrides.push((
        "/uses",
        Reply::json(429, &json!({ "code": "grant-exhausted" })),
    ));
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "grant-exhausted"
    );
    assert_eq!(upstream.count("tools/call"), 1);
}

#[tokio::test]
async fn palladin_refusals_have_local_codes_and_contact_no_server() {
    for (status, body, code) in [
        (403, json!({ "code": "not-granted" }), "not-granted"),
        (403, json!({ "code": "method-not-allowed" }), "not-granted"),
        (403, json!({ "code": "expired" }), "not-granted"),
        (404, Value::Null, "not-granted"),
        (
            409,
            json!({ "code": "overlapping-grants" }),
            "invalid-package",
        ),
        (409, json!({ "code": "invalid-package" }), "invalid-package"),
        (429, json!({ "code": "grant-exhausted" }), "grant-exhausted"),
        (503, Value::Null, "palladin-unreachable"),
    ] {
        let (palladin, upstream) = connected().await;
        palladin
            .served()
            .overrides
            .push(("/access", Reply::json(status, &body)));
        let failure = failure(call(&palladin, &upstream, "query").await);
        assert_eq!(failure.code, code, "{status} {body}");
        assert!(upstream.requests().is_empty());
    }
}

#[tokio::test]
async fn the_request_limiter_is_waited_for_only_briefly() {
    let (palladin, upstream) = connected().await;
    let limited = |seconds| Reply::empty(429).with_header("Retry-After", seconds);
    palladin.served().overrides.push(("/access", limited("1")));
    completed(call(&palladin, &upstream, "query").await);

    palladin.served().overrides.push(("/access", limited("60")));
    let started = std::time::Instant::now();
    let failure = failure(call(&palladin, &upstream, "query").await);
    assert_eq!(failure.code, "palladin-rate-limited");
    assert!(failure.message.contains("60 s"));
    assert!(started.elapsed().as_secs() < 5);
}

#[tokio::test]
async fn upstream_failures_keep_their_code() {
    let (palladin, upstream) = connected().await;
    let session = session(
        &palladin,
        upstream.unreachable_network(),
        RuntimeOperation::McpCall,
    );
    let request = McpCallRequest {
        server: LABEL,
        tool: "query",
        arguments: &json!({}),
    };
    let outcome = session
        .call_mcp_tool(request, &CancellationToken::new())
        .await
        .expect("outcome");
    assert_eq!(failure(outcome).code, "upstream-unreachable");

    upstream.always("tools/call", |_| {
        Reply::redirect(307, "https://other.example.com/")
    });
    assert_eq!(
        failure(call(&palladin, &upstream, "query").await).code,
        "upstream-redirect-rejected"
    );
}

#[tokio::test]
async fn a_session_for_another_operation_cannot_call_a_tool() {
    let (palladin, upstream) = connected().await;
    let error = session(
        &palladin,
        upstream.network(),
        RuntimeOperation::SearchEntries,
    )
    .call_mcp_tool(
        McpCallRequest {
            server: LABEL,
            tool: "query",
            arguments: &json!({}),
        },
        &CancellationToken::new(),
    )
    .await
    .expect_err("wrong operation");
    assert!(matches!(
        error,
        RuntimeError::OperationAuthorizationMismatch
    ));
    assert!(palladin.served().requests.is_empty() && upstream.requests().is_empty());
}
