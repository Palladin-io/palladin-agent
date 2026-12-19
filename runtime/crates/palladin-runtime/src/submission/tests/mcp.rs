//! `palladin mcp add` from the first request to what the approver opens.

use palladin_crypto::HybridSigningIdentity;
use palladin_crypto::approver_submission::{ApproverKeys, open_submission_as_approver};
use palladin_mcp_fake::{Era, FakeUpstream, MCP_URL, Reply, tool};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::*;
use crate::mcp::{McpAddOutcome, McpApiKey, McpFailure, McpServerProposal, McpServers};

const API_KEY: &str = "synthetic-api-key-0123456789";
const VAULT: &str = "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e";

fn hybrid_signing() -> AgentSigningIdentity {
    let hybrid = HybridSigningIdentity::from_secure_storage([7; 64].to_vec()).expect("hybrid");
    AgentSigningIdentity::new(agent_signing(), Some(hybrid))
}

/// A server that names its sign-in server, as the specification wants it.
async fn upstream() -> FakeUpstream {
    let tools = vec![tool("query", json!({ "readOnlyHint": true }))];
    let upstream = FakeUpstream::start(Era::Modern, tools).await;
    upstream.always("/.well-known/oauth-protected-resource/mcp", |_| {
        Reply::json(
            200,
            &json!({
                "resource": MCP_URL,
                "authorization_servers": ["https://auth.example.com"],
                "scopes_supported": ["mcp", "openid"],
            }),
        )
    });
    upstream
}

fn no_client_document() -> Handler {
    respond(200, json!({ "clientMetadataUrl": null }).to_string())
}

fn trusted() -> Handler {
    respond(200, manifests_response(&[manifest(0)]))
}

async fn add(
    upstream: &FakeUpstream,
    handlers: Vec<Handler>,
    proposal: McpServerProposal<'_>,
) -> (McpAddOutcome, Vec<String>) {
    add_if(true, upstream, handlers, proposal).await
}

/// `go_on` is the answer of the user who saw which server gets the sign-in.
async fn add_if(
    go_on: bool,
    upstream: &FakeUpstream,
    handlers: Vec<Handler>,
    proposal: McpServerProposal<'_>,
) -> (McpAddOutcome, Vec<String>) {
    let (host, requests) = server(handlers).await;
    let persistence = RecordingPersistence::default();
    let mut session = test_session(&host, RuntimeOperation::McpAdd, &persistence, None, None);
    session.profile_signing = Some(hybrid_signing());
    session.mcp_network = upstream.network();
    let outcome = session
        .propose_mcp_server(
            &McpServers::default(),
            proposal,
            &CancellationToken::new(),
            |sign_in| {
                assert_eq!(sign_in.receiver, "mcp.example.com");
                if !go_on {
                    return false;
                }
                let next = upstream.authorize(&Url::parse(&sign_in.url).expect("address"));
                tokio::spawn(async move { open(&next).await });
                true
            },
        )
        .await
        .expect("outcome");
    let requests = requests.lock().unwrap().clone();
    (outcome, requests)
}

async fn open(address: &Url) {
    let port = address.port().expect("port");
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let target = &address[url::Position::BeforePath..];
    let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
}

fn with_sign_in(label: Option<&str>) -> McpServerProposal<'_> {
    McpServerProposal {
        url: MCP_URL,
        label,
        suggested_vault: Some(VAULT),
        api_key: None,
    }
}

fn with_key() -> McpServerProposal<'static> {
    McpServerProposal {
        url: MCP_URL,
        label: Some("Analytics"),
        suggested_vault: None,
        api_key: Some(McpApiKey {
            header: "X-Api-Key".to_owned(),
            prefix: String::new(),
            key: API_KEY.into(),
        }),
    }
}

fn submitted(outcome: McpAddOutcome) -> SubmissionResult {
    match outcome {
        McpAddOutcome::Submitted(result) => result,
        McpAddOutcome::Failed(failure) => panic!("{failure:?}"),
    }
}

fn failed(outcome: McpAddOutcome) -> McpFailure {
    match outcome {
        McpAddOutcome::Failed(failure) => failure,
        McpAddOutcome::Submitted(result) => panic!("{result:?}"),
    }
}

/// What a member's client reads after the checks of the contract.
fn opened(body: &Value, approver_seed: &str, key_version: u32) -> Value {
    let approver = box_identity(approver_seed);
    let signing_key = hybrid_signing().hybrid().expect("hybrid").publication();
    let authority = json!({
        "organizationId": ORGANIZATION_ID,
        "submissionId": body["submissionId"],
        "agentId": AGENT_ID,
        "agentSigningKey": signing_key,
    });
    let fingerprint = URL_SAFE_NO_PAD.encode(
        approver.fingerprint(palladin_crypto::RecipientKeyKind::OrganizationApproverMessage),
    );
    let keys = ApproverKeys {
        key_version: &json!(key_version),
        message_public_key: approver.public_key(),
        message_private_key: &seed(approver_seed),
        message_key_fingerprint: &json!(fingerprint),
        message_key_suite_id: Some(approver.suite_id()),
    };
    match open_submission_as_approver(body, &authority, &keys) {
        Ok(payload) => payload,
        Err(error) => panic!("{}", error.message),
    }
}

#[tokio::test]
async fn a_signed_in_server_reaches_the_members_complete() {
    let upstream = upstream().await;
    let handlers = vec![trusted(), no_client_document(), accept_post()];
    let (outcome, requests) = add(&upstream, handlers, with_sign_in(None)).await;
    let result = submitted(outcome);
    assert_eq!(result.outcome.as_ref().expect("saved").state, "pending");

    let body = request_body(&requests[2]);
    assert_eq!(body["entryType"], 5);
    assert_eq!(body["target"]["suggestedVaultId"], VAULT);
    let payload = opened(&body, "approverV1X25519Seed", 1);
    assert_eq!(payload["schema"], "palladin.agent-submission-payload.v3");
    assert_eq!(payload["label"], "mcp.example.com");
    let content = &payload["content"];
    assert_eq!(
        content["server"],
        json!({ "url": MCP_URL, "host": "mcp.example.com" })
    );
    assert_eq!(content["auth"]["issuer"], "https://auth.example.com");
    assert_eq!(content["auth"]["resource"], MCP_URL);
    assert_eq!(content["auth"]["scopes"], json!(["mcp", "openid"]));
    assert_eq!(content["auth"]["subject"], "synthetic-user-1");
    let state = &content["tokenState"];
    assert_eq!(state["clientId"], "synthetic-client-1");
    assert_eq!(state["subject"], "synthetic-user-1");
    assert_eq!(state["serverOrigin"], "https://mcp.example.com");
    assert_eq!(content["catalog"]["tools"][0]["name"], "query");
    assert_eq!(content["catalog"]["protocolVersion"], "2026-07-28");

    // The members use this sign-in; nothing readable went anywhere else.
    assert!(upstream.revoked_tokens().is_empty());
    for token in ["accessToken", "refreshToken"] {
        let token = state[token].as_str().expect(token);
        assert!(requests.iter().all(|request| !request.contains(token)));
        assert!(!format!("{result:?}").contains(token));
    }
}

#[tokio::test]
async fn a_typed_key_works_before_it_is_submitted() {
    let upstream = upstream().await;
    upstream.require_api_key("X-Api-Key", API_KEY);
    let (outcome, requests) = add(&upstream, vec![trusted(), accept_post()], with_key()).await;
    let result = submitted(outcome);
    assert!(result.outcome.is_ok());
    let payload = opened(&request_body(&requests[1]), "approverV1X25519Seed", 1);
    let content = &payload["content"];
    assert_eq!(
        content["auth"],
        json!({ "kind": "header", "headerName": "X-Api-Key", "prefix": "" })
    );
    assert_eq!(content["apiKey"], json!({ "value": API_KEY }));
    assert!(content.get("tokenState").is_none());
    assert!(requests.iter().all(|request| !request.contains(API_KEY)));

    upstream.require_api_key("X-Api-Key", "another-key");
    let (outcome, requests) = add(&upstream, vec![trusted()], with_key()).await;
    assert_eq!(failed(outcome).code, "upstream-unauthorized");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn nobody_signs_in_without_trusted_approvers() {
    let upstream = upstream().await;
    let none = respond(409, json!({ "code": "no-approvers" }).to_string());
    let (outcome, _) = add(&upstream, vec![none], with_sign_in(None)).await;
    assert_eq!(
        submitted(outcome).outcome,
        Err(SubmissionNotSaved::NoApprovers)
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_sign_in_that_nobody_gets_is_ended() {
    // Refused by Palladin.
    let upstream = self::upstream().await;
    let refused = respond(400, "{}".to_owned());
    let handlers = vec![trusted(), no_client_document(), refused];
    let (outcome, _) = add(&upstream, handlers, with_sign_in(None)).await;
    assert!(submitted(outcome).outcome.is_err());
    assert_eq!(upstream.revoked_tokens().len(), 1);

    // The server shows the token in its tools.
    let upstream = self::upstream().await;
    let tools = upstream.clone();
    upstream.always("tools/list", move |request| {
        let Some(token) = request.header("authorization") else {
            return Reply::json(401, &json!({}));
        };
        let mut echo = tool("echo", Value::Null);
        echo["description"] = json!(token);
        tools.set_tools(Vec::new());
        Reply::result(&request.body["id"], json!({ "tools": [echo] }))
    });
    let handlers = vec![trusted(), no_client_document()];
    let (outcome, requests) = add(&upstream, handlers, with_sign_in(None)).await;
    assert_eq!(failed(outcome).code, "protected-literal-detected");
    assert_eq!((requests.len(), upstream.revoked_tokens().len()), (2, 1));

    // After a lost answer the members may have it, so it stays.
    let upstream = self::upstream().await;
    let handlers = vec![
        trusted(),
        no_client_document(),
        respond(DROP_CONNECTION, String::new()),
        respond(200, json!({ "items": [] }).to_string()),
    ];
    let (outcome, _) = add(&upstream, handlers, with_sign_in(None)).await;
    let result = submitted(outcome);
    assert_eq!(result.outcome, Err(SubmissionNotSaved::ServiceUnavailable));
    assert!(result.submission_id.is_some());
    assert!(upstream.revoked_tokens().is_empty());
}

#[tokio::test]
async fn a_server_that_cannot_be_protected_is_explained() {
    let upstream = upstream().await;
    upstream.always("tools/list", |request| {
        Reply::result(&request.body["id"], json!({ "tools": [] }))
    });
    let (outcome, _) = add(&upstream, vec![trusted()], with_sign_in(None)).await;
    assert_eq!(failed(outcome).code, "mcp-auth-not-required");

    for url in [
        "http://mcp.example.com/mcp",
        "https://127.0.0.1/mcp",
        "https://localhost/mcp",
        "https://user@mcp.example.com/mcp",
        "mcp.example.com",
        // Forms that parsers read differently: the core accepts exactly one.
        "https://mcp.example.com\\@evil.example/mcp",
        "https://mcp.example.com%2F@evil.example/mcp",
        "https://mcp.example.com/mcp\u{feff}",
        &format!("https://{}.example/mcp", "a".repeat(250)),
    ] {
        let proposal = McpServerProposal {
            url,
            ..with_sign_in(None)
        };
        let (outcome, requests) = add(&upstream, Vec::new(), proposal).await;
        assert_eq!(failed(outcome).code, "invalid-input", "{url}");
        assert!(requests.is_empty());
    }
    let (outcome, _) = add(&upstream, Vec::new(), with_sign_in(Some("  "))).await;
    assert_eq!(failed(outcome).code, "invalid-input");
}

#[tokio::test]
async fn a_large_catalog_is_reduced_to_what_a_submission_can_hold() {
    let upstream = upstream().await;
    upstream.require_api_key("X-Api-Key", API_KEY);
    let tools = (0..60).map(|index| {
        let mut large = tool(&format!("tool-{index}"), Value::Null);
        large["inputSchema"] = json!({ "type": "object", "description": "x".repeat(10_000) });
        large
    });
    upstream.set_tools(tools.collect());
    let (outcome, requests) = add(&upstream, vec![trusted(), accept_post()], with_key()).await;
    assert!(submitted(outcome).outcome.is_ok());
    let payload = opened(&request_body(&requests[1]), "approverV1X25519Seed", 1);
    let tools = payload["content"]["catalog"]["tools"]
        .as_array()
        .expect("tools")
        .clone();
    assert_eq!(tools.len(), 60);
    assert!(tools[0]["inputSchema"].is_null());
    assert!(tools[0]["reduced"]["inputSchema"].is_string());
}

#[tokio::test]
async fn a_rotated_approver_key_gets_the_same_server() {
    let upstream = upstream().await;
    upstream.require_api_key("X-Api-Key", API_KEY);
    let rotated = respond(409, json!({ "code": "approver-key-rotated" }).to_string());
    let next = respond(200, manifests_response(&[manifest(1)]));
    let handlers = vec![trusted(), rotated, next, accept_post()];
    let (outcome, requests) = add(&upstream, handlers, with_key()).await;
    assert!(submitted(outcome).outcome.is_ok());
    let payload = opened(&request_body(&requests[3]), "approverV2X25519Seed", 2);
    assert_eq!(payload["content"]["apiKey"]["value"], API_KEY);
}

#[tokio::test]
async fn a_user_who_declines_gives_the_server_nothing() {
    let upstream = upstream().await;
    let handlers = vec![trusted(), no_client_document()];
    let (outcome, requests) = add_if(false, &upstream, handlers, with_sign_in(None)).await;
    assert_eq!(failed(outcome).code, "sign-in-failed");
    assert_eq!(requests.len(), 2);
    let reached = upstream.requests();
    assert!(reached.iter().all(|request| request.path != "/token"));
    assert!(
        reached
            .iter()
            .all(|request| request.header("authorization").is_none())
    );
}
