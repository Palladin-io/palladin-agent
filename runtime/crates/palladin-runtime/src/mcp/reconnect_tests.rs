//! An Agent signs in again. The browser of the fake user calls the real loopback address.

use std::time::Duration;

use palladin_mcp_fake::{AUTH_HOST, FakeUpstream, MCP_HOST, OTHER_HOST, Reply, id_token};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::fake_palladin::{FakePalladin, Lease, token_state};
use super::{LABEL, call, completed, connected, connected_with_api_key, session};
use crate::RuntimeOperation;
use crate::mcp::servers::Timing;
use crate::mcp::{McpFailure, McpReconnectOutcome, McpServers};

const METADATA: &str = "/.well-known/oauth-authorization-server";
const DOCUMENT: &str = "https://panel.example.invalid/oauth/mcp/client.json";

/// The provider ended the sign-in. The members configured `openid`, as a client does where the
/// provider offers it.
async fn signed_out() -> (FakePalladin, FakeUpstream) {
    let (palladin, upstream) = connected().await;
    {
        let mut served = palladin.served();
        served.connection_state = "reconnectRequired";
        served.member_secret["content"]["auth"]["scopes"] = json!(["events", "mcp", "openid"]);
    }
    (palladin, upstream)
}

fn servers() -> McpServers {
    McpServers::with_timing(Timing {
        first_backoff: Duration::from_millis(20),
        code_limit: Duration::from_millis(1500),
        ..Timing::default()
    })
}

async fn open(address: &Url) {
    let port = address.port().expect("port");
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let target = &address[url::Position::BeforePath..];
    let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut page = String::new();
    stream.read_to_string(&mut page).await.expect("page");
}

/// `browse` gets the sign-in address and returns where the browser goes next.
async fn reconnect_with(
    palladin: &FakePalladin,
    upstream: &FakeUpstream,
    servers: &McpServers,
    browse: impl FnOnce(Url) -> Option<Url>,
    cancellation: &CancellationToken,
) -> McpReconnectOutcome {
    session(palladin, upstream.network(), RuntimeOperation::McpReconnect)
        .reconnect_mcp_server(servers, LABEL, None, cancellation, |sign_in| {
            assert_eq!(sign_in.host, AUTH_HOST);
            assert_eq!(sign_in.receiver, MCP_HOST);
            let next = browse(Url::parse(&sign_in.url).expect("address"));
            if let Some(next) = next {
                tokio::spawn(async move { open(&next).await });
            }
            true
        })
        .await
        .expect("outcome")
}

async fn reconnect(palladin: &FakePalladin, upstream: &FakeUpstream) -> McpReconnectOutcome {
    let browse = |address| Some(upstream.authorize(&address));
    reconnect_with(
        palladin,
        upstream,
        &servers(),
        browse,
        &CancellationToken::new(),
    )
    .await
}

fn failed(outcome: McpReconnectOutcome) -> McpFailure {
    match outcome {
        McpReconnectOutcome::Failed(failure) => failure,
        other => panic!("unexpected {other:?}"),
    }
}

/// `true` when the user is warned about the earlier sign-in.
fn connected_again(outcome: McpReconnectOutcome) -> bool {
    match outcome {
        McpReconnectOutcome::Connected {
            previous_session_may_be_active,
        } => previous_session_may_be_active,
        McpReconnectOutcome::Failed(failure) => panic!("{failure:?}"),
    }
}

fn state(palladin: &FakePalladin) -> Value {
    palladin.served().token_state.clone().expect("state")
}

fn reported(palladin: &FakePalladin) -> Vec<Value> {
    let reports = palladin.received("/reconnect-failed");
    reports
        .into_iter()
        .map(|report| report.body["code"].clone())
        .collect()
}

fn asked(upstream: &FakeUpstream, path: &str) -> usize {
    let requests = upstream.requests();
    requests
        .iter()
        .filter(|request| request.path == path)
        .count()
}

#[tokio::test]
async fn an_agent_signs_in_again_and_ends_the_old_session_first() {
    let (palladin, upstream) = signed_out().await;
    let old = state(&palladin);
    let refresh_token = old["refreshToken"].as_str().expect("token");
    assert!(!connected_again(reconnect(&palladin, &upstream).await));

    let new = state(&palladin);
    assert_ne!(new["accessToken"], old["accessToken"]);
    assert_eq!(new["clientId"], "synthetic-client-1");
    assert_eq!(new["clientSecret"], Value::Null);
    assert_eq!(new["scopes"], json!(["events", "mcp", "openid"]));
    assert_eq!(new["subject"], "synthetic-user-1");
    assert_eq!(new["issuer"], old["issuer"]);
    assert_eq!(new["serverOrigin"], old["serverOrigin"]);
    assert_eq!(palladin.served().state_revision, 8);

    assert_eq!(upstream.revoked_tokens(), [refresh_token]);
    let paths = upstream.requests().into_iter().map(|request| request.path);
    let paths = paths.filter(|path| path != METADATA).collect::<Vec<_>>();
    assert_eq!(paths, ["/register", "/revoke", "/token"]);
    let lease = palladin.received("/refresh-lease");
    assert_eq!(lease[0].body, json!({ "purpose": "reconnect" }));
    assert!(palladin.received("/token-state").is_empty());
    assert!(reported(&palladin).is_empty());
    // Nothing that asks the MCP server which sign-in server to use.
    assert!(
        upstream
            .requests()
            .iter()
            .all(|request| request.host() != MCP_HOST)
    );
    completed(call(&palladin, &upstream, "query").await);
}

#[tokio::test]
async fn the_client_document_is_used_where_the_provider_names_itself() {
    let (palladin, upstream) = signed_out().await;
    palladin.served().client_document = Some(DOCUMENT);
    let metadata = |iss: bool| {
        json!({
            "issuer": format!("https://{AUTH_HOST}"),
            "authorization_endpoint": format!("https://{AUTH_HOST}/authorize"),
            "token_endpoint": format!("https://{AUTH_HOST}/token"),
            // Another server must not get the old token, so this one counts as none.
            "revocation_endpoint": format!("https://{OTHER_HOST}/revoke"),
            "registration_endpoint": format!("https://{AUTH_HOST}/register"),
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": iss,
        })
    };
    let named = metadata(true);
    upstream.always(METADATA, move |_| Reply::json(200, &named));
    let browse = |address: Url| {
        let mut next = upstream.authorize(&address);
        next.query_pairs_mut()
            .append_pair("iss", &format!("https://{AUTH_HOST}"));
        Some(next)
    };
    let servers = servers();
    let outcome = reconnect_with(
        &palladin,
        &upstream,
        &servers,
        browse,
        &CancellationToken::new(),
    )
    .await;
    assert!(connected_again(outcome), "the old session was not ended");
    assert_eq!(state(&palladin)["clientId"], DOCUMENT);
    assert_eq!(asked(&upstream, "/register"), 0);
    assert!(upstream.revoked_tokens().is_empty());
}

#[tokio::test]
async fn another_account_or_more_rights_are_dropped() {
    let other = json!(id_token("synthetic-user-2"));
    for (code, field, value) in [
        ("mcp-account-mismatch", "id_token", other),
        ("mcp-account-mismatch", "id_token", Value::Null),
        // Without `openid` the ID token says nothing.
        ("mcp-account-mismatch", "scope", json!("events mcp")),
        (
            "mcp-scope-exceeded",
            "scope",
            json!("admin events mcp openid"),
        ),
    ] {
        let (palladin, upstream) = signed_out().await;
        let old = state(&palladin);
        let provider = upstream.clone();
        upstream.always("/token", move |request| {
            let mut answer = provider.token_answer(request).json_body();
            answer[field] = value.clone();
            Reply::json(200, &answer)
        });
        assert_eq!(failed(reconnect(&palladin, &upstream).await).code, code);
        assert_eq!(state(&palladin), old);
        assert!(palladin.received("/reconnection").is_empty());
        assert_eq!(reported(&palladin), [code]);
        let revoked = upstream.revoked_tokens();
        assert_eq!(
            revoked.len(),
            2,
            "the old session, and the one nobody keeps"
        );
        assert_eq!(old["refreshToken"], revoked[0].as_str());
    }
}

#[tokio::test]
async fn an_unknown_account_is_left_to_a_member_before_anybody_signs_in() {
    let (palladin, upstream) = signed_out().await;
    palladin.served().member_secret["content"]["auth"]["subject"] = Value::Null;
    let failure = failed(reconnect(&palladin, &upstream).await);
    assert_eq!(failure.code, "mcp-account-unverifiable");
    assert_eq!(reported(&palladin), ["mcp-account-unverifiable"]);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn only_a_lost_sign_in_is_replaced() {
    for state in ["connected", "reconnectRecommended"] {
        let (palladin, upstream) = signed_out().await;
        palladin.served().connection_state = state;
        failed(reconnect(&palladin, &upstream).await);
        assert!(palladin.received("/reconnect-attempts").is_empty());
        assert!(upstream.requests().is_empty());
    }
    let (palladin, upstream) = connected_with_api_key().await;
    palladin.served().connection_state = "reconnectRequired";
    failed(reconnect(&palladin, &upstream).await);
    assert!(palladin.received("/reconnect-attempts").is_empty());

    let (palladin, upstream) = signed_out().await;
    palladin.served().agents_can_reconnect = false;
    let failure = failed(reconnect(&palladin, &upstream).await);
    assert!(failure.message.contains("do not let Agents"), "{failure:?}");
    palladin.served().agents_can_reconnect = true;
    palladin.served().reconnect_attempted = true;
    let failure = failed(reconnect(&palladin, &upstream).await);
    assert!(failure.message.contains("3600 s"), "{failure:?}");
    assert!(upstream.requests().is_empty() && reported(&palladin).is_empty());
}

#[tokio::test]
async fn an_unfinished_sign_in_changes_nothing() {
    let refuse = |address: Url| {
        let pairs = address
            .query_pairs()
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>();
        let mut next = Url::parse(&pairs["redirect_uri"]).expect("address");
        next.query_pairs_mut()
            .append_pair("error", "access_denied")
            .append_pair("state", &pairs["state"]);
        Some(next)
    };
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let impatient = || {
        McpServers::with_timing(Timing {
            sign_in_limit: Duration::from_millis(100),
            agent_sign_in_limit: Duration::from_millis(100),
            ..Timing::default()
        })
    };
    let (palladin, upstream) = signed_out().await;
    let old = state(&palladin);
    let network = || upstream.network();
    let again = || palladin.served().reconnect_attempted = false;
    let token = CancellationToken::new();

    let outcome = reconnect_with(&palladin, &upstream, &servers(), refuse, &token).await;
    assert_eq!(failed(outcome).code, "sign-in-failed");
    again();
    let outcome = reconnect_with(&palladin, &upstream, &impatient(), |_| None, &token).await;
    assert_eq!(failed(outcome).code, "sign-in-timeout");
    again();
    let outcome = reconnect_with(&palladin, &upstream, &servers(), |_| None, &cancelled).await;
    assert_eq!(failed(outcome).code, "sign-in-failed");
    again();
    // Nothing the provider says about itself is taken from elsewhere.
    upstream.once(METADATA, |_| {
        Reply::json(
            200,
            &json!({ "issuer": "https://other.example.com", "token_endpoint": "https://other.example.com/token" }),
        )
    });
    let outcome = session(&palladin, network(), RuntimeOperation::McpReconnect)
        .reconnect_mcp_server(&servers(), LABEL, None, &token, |_| -> bool {
            panic!("no sign-in")
        })
        .await;
    assert_eq!(
        failed(outcome.expect("outcome")).code,
        "mcp-issuer-mismatch"
    );

    assert_eq!(
        reported(&palladin),
        [
            "sign-in-failed",
            "sign-in-timeout",
            "sign-in-failed",
            "mcp-issuer-mismatch"
        ]
    );
    assert_eq!(state(&palladin), old);
    assert!(palladin.received("/refresh-lease").is_empty());
    assert_eq!(asked(&upstream, "/revoke") + asked(&upstream, "/token"), 0);
}

#[tokio::test]
async fn without_the_lease_the_old_session_stays() {
    let (palladin, upstream) = signed_out().await;
    palladin.served().lease = Some(Lease {
        token: "of-another-process".to_owned(),
        expires_at: std::time::Instant::now() + Duration::from_secs(60),
    });
    let failure = failed(reconnect(&palladin, &upstream).await);
    assert_eq!(failure.code, "sign-in-failed");
    assert_eq!(asked(&upstream, "/revoke") + asked(&upstream, "/token"), 0);

    // A member saved another configuration while the Agent signed in.
    let (palladin, upstream) = signed_out().await;
    let browse = |address: Url| {
        palladin.served().mcp_revision += 1;
        Some(upstream.authorize(&address))
    };
    let outcome = reconnect_with(
        &palladin,
        &upstream,
        &servers(),
        browse,
        &CancellationToken::new(),
    )
    .await;
    assert!(failed(outcome).message.contains("a member changed"));
    assert_eq!(asked(&upstream, "/revoke") + asked(&upstream, "/token"), 0);
}

#[tokio::test]
async fn a_failed_revocation_is_a_warning_and_a_failed_exchange_an_error() {
    let (palladin, upstream) = signed_out().await;
    upstream.always("/revoke", |_| Reply::json(503, &json!({})));
    assert!(connected_again(reconnect(&palladin, &upstream).await));

    let (palladin, upstream) = signed_out().await;
    let old = state(&palladin);
    upstream.always("/token", |_| {
        Reply::json(400, &json!({ "error": "invalid_grant" }))
    });
    assert_eq!(
        failed(reconnect(&palladin, &upstream).await).code,
        "provider-error"
    );
    assert_eq!(asked(&upstream, "/token"), 1);
    assert_eq!(reported(&palladin), ["provider-error"]);
    assert_eq!(state(&palladin), old);
}

#[tokio::test]
async fn a_server_without_a_stored_sign_in_gets_its_next_revision() {
    for revision in [0, 7] {
        let (palladin, upstream) = signed_out().await;
        {
            let mut served = palladin.served();
            served.token_state = None;
            served.state_revision = revision;
        }
        assert!(!connected_again(reconnect(&palladin, &upstream).await));
        assert!(upstream.revoked_tokens().is_empty());
        assert_eq!(palladin.served().state_revision, revision + 1);
        let saved = palladin.received("/reconnection")[0].body.clone();
        let expected = (revision > 0).then(|| revision.to_string());
        assert_eq!(saved["expectedStateRevision"], json!(expected));
    }
}

#[tokio::test]
async fn the_new_sign_in_is_saved_after_an_outage_or_ended() {
    let (palladin, upstream) = signed_out().await;
    for _ in 0..2 {
        let outage = Reply::json(503, &Value::Null);
        palladin.served().overrides.push(("/reconnection", outage));
    }
    connected_again(reconnect(&palladin, &upstream).await);
    assert_eq!(palladin.received("/reconnection").len(), 3);

    let (palladin, upstream) = signed_out().await;
    let lost = Reply::json(409, &json!({ "code": "mcp-lease-lost" }));
    palladin.served().overrides.push(("/reconnection", lost));
    assert_eq!(
        failed(reconnect(&palladin, &upstream).await).code,
        "sign-in-failed"
    );
    assert_eq!(upstream.revoked_tokens().len(), 2);
}

#[tokio::test]
async fn nothing_shown_or_reported_contains_a_secret() {
    let (palladin, upstream) = signed_out().await;
    palladin.served().token_state = Some(token_state("old-access-canary", "old-refresh-canary"));
    let mut shown = String::new();
    let browse = |address: Url| {
        shown = address.to_string();
        Some(upstream.authorize(&address))
    };
    let outcome = reconnect_with(
        &palladin,
        &upstream,
        &servers(),
        browse,
        &CancellationToken::new(),
    )
    .await;
    shown.push_str(&format!("{outcome:?}"));
    let form = upstream.requests();
    let form = form
        .iter()
        .find(|request| request.path == "/token")
        .expect("exchange");
    let verifier = url::form_urlencoded::parse(&form.raw_body)
        .find(|(name, _)| name == "code_verifier")
        .expect("verifier")
        .1
        .into_owned();
    for secret in ["canary", "synthetic-code", "synthetic-access", &verifier] {
        assert!(!shown.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn only_the_configured_scopes_are_asked_for() {
    let (palladin, upstream) = signed_out().await;
    // The provider offers more than when the members configured the server.
    let metadata = json!({
        "issuer": format!("https://{AUTH_HOST}"),
        "authorization_endpoint": format!("https://{AUTH_HOST}/authorize"),
        "token_endpoint": format!("https://{AUTH_HOST}/token"),
        "registration_endpoint": format!("https://{AUTH_HOST}/register"),
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["events", "mcp", "offline_access", "openid"],
    });
    upstream.always(METADATA, move |_| Reply::json(200, &metadata));
    connected_again(reconnect(&palladin, &upstream).await);
    assert_eq!(
        state(&palladin)["scopes"],
        json!(["events", "mcp", "openid"])
    );
}
