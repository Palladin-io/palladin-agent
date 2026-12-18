//! The client against the shared fake: what a server may never obtain or cause.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use palladin_mcp_fake::{
    Chunk, Era, FakeUpstream, MCP_HOST, MCP_URL, OTHER_HOST, Reply, SESSION_ID, tool, tool_result,
};
use palladin_mcp_upstream::{
    OAuthClient, RefreshFailure, TokenGrant, UpstreamClient, UpstreamError,
    discover_token_endpoint, has_valid_param_headers, refresh, revoke,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};

const API_KEY: &str = "Bearer synthetic-api-key";

async fn fake(era: Era) -> FakeUpstream {
    let tools = ["alpha", "beta", "gamma"].map(|name| tool(name, json!({ "readOnlyHint": true })));
    let fake = FakeUpstream::start(era, tools.to_vec()).await;
    fake.require_api_key("Authorization", API_KEY);
    fake
}

fn client(fake: &FakeUpstream) -> UpstreamClient {
    client_for(fake, MCP_URL)
}

fn client_for(fake: &FakeUpstream, url: &str) -> UpstreamClient {
    let headers = [("Authorization", API_KEY), ("X-Region", "eu")];
    UpstreamClient::new(&fake.network(), url, &headers).expect("client")
}

async fn listed(client: &mut UpstreamClient) -> Vec<Value> {
    let pages = client.list_tools().await.expect("pages");
    pages
        .iter()
        .flat_map(|page| {
            let page: Value = serde_json::from_str(page).expect("response");
            page["result"]["tools"].as_array().expect("tools").clone()
        })
        .collect()
}

async fn call_listed(
    client: &mut UpstreamClient,
    tool: &Value,
    arguments: &Value,
) -> Result<Value, UpstreamError> {
    let name = tool["name"].as_str().expect("name");
    client
        .call_tool(name, &tool["inputSchema"], arguments)
        .await
}

async fn call(fake: &FakeUpstream) -> Result<Value, UpstreamError> {
    let mut client = client(fake);
    let tools = listed(&mut client).await;
    call_listed(&mut client, &tools[0], &json!({})).await
}

fn code<T>(result: Result<T, UpstreamError>) -> &'static str {
    result.err().map_or("success", |error| error.code())
}

#[tokio::test]
async fn both_protocol_eras_list_every_page_and_call_a_tool() {
    for era in [Era::Modern, Era::Legacy] {
        let fake = fake(era).await;
        let mut client = client(&fake);
        let tools = listed(&mut client).await;
        let names = tools.iter().map(|tool| &tool["name"]).collect::<Vec<_>>();
        assert_eq!(names, ["alpha", "beta", "gamma"]);
        let result = call_listed(&mut client, &tools[1], &json!({ "limit": 1 }))
            .await
            .expect("result");
        assert_eq!(result, tool_result("done"));

        let sent = fake.requests().pop().expect("call");
        assert_eq!(sent.body["params"]["name"], "beta");
        assert_eq!(sent.body["params"]["arguments"], json!({ "limit": 1 }));
        assert_eq!(sent.header("x-region"), Some("eu"));
        match era {
            Era::Modern => {
                assert_eq!(sent.header("mcp-protocol-version"), Some("2026-07-28"));
                assert_eq!(sent.header("mcp-method"), Some("tools/call"));
                assert_eq!(sent.header("mcp-name"), Some("beta"));
                let meta = &sent.body["params"]["_meta"];
                assert_eq!(
                    meta["io.modelcontextprotocol/protocolVersion"],
                    "2026-07-28"
                );
                assert_eq!(
                    meta["io.modelcontextprotocol/clientCapabilities"],
                    json!({})
                );
                assert_eq!(fake.count("initialize"), 0);
            }
            Era::Legacy => {
                assert_eq!(sent.header("mcp-protocol-version"), Some("2025-06-18"));
                assert_eq!(sent.header("mcp-session-id"), Some(SESSION_ID));
                assert!(sent.body["params"].get("_meta").is_none());
                assert_eq!(fake.count("initialize"), 1);
                assert_eq!(fake.count("notifications/initialized"), 1);
            }
        }
    }
}

#[tokio::test]
async fn a_modern_error_never_falls_back_to_initialize() {
    for code in [-32020, -32021, -32022] {
        let fake = fake(Era::Modern).await;
        fake.once("tools/list", move |request| {
            Reply::error(400, &request.body["id"], code, "modern")
        });
        let error = client(&fake).list_tools().await.expect_err("modern error");
        assert!(matches!(error, UpstreamError::Rpc { code: actual, .. } if actual == code));
        assert_eq!(fake.count("initialize"), 0);
    }
}

#[tokio::test]
async fn a_credential_never_follows_a_redirect_to_another_origin() {
    for location in [
        format!("https://{OTHER_HOST}/mcp"),
        format!("https://{MCP_HOST}:8443/mcp"),
        format!("http://{MCP_HOST}/mcp"),
        format!("//{OTHER_HOST}/mcp"),
        format!("https://{MCP_HOST}@{OTHER_HOST}/mcp"),
        "https://127.0.0.1/mcp".to_owned(),
    ] {
        for method in ["tools/list", "tools/call"] {
            let fake = fake(Era::Modern).await;
            let target = location.clone();
            fake.always(method, move |_| Reply::redirect(307, &target));
            let mut client = client(&fake);
            let result = match client.list_tools().await {
                Ok(_) => client
                    .call_tool("alpha", &Value::Null, &json!({}))
                    .await
                    .map(|_| ()),
                Err(error) => Err(error),
            };
            assert_eq!(code(result), "upstream-redirect-rejected", "{location}");
            assert_eq!(fake.count(method), 1, "{location}");
            assert!(
                fake.requests()
                    .iter()
                    .all(|request| request.host() == MCP_HOST)
            );
        }
    }
}

#[tokio::test]
async fn only_one_307_or_308_inside_the_origin_is_followed() {
    for status in [307, 308] {
        let fake = fake(Era::Modern).await;
        fake.once("tools/call", move |_| Reply::redirect(status, "/moved"));
        fake.once("tools/call", |request| {
            Reply::result(&request.body["id"], tool_result("moved"))
        });
        assert_eq!(
            call(&fake).await.expect("followed once"),
            tool_result("moved")
        );
        let moved = fake.requests().pop().expect("second request");
        assert_eq!(moved.path, "/moved");
        assert_eq!(moved.header("authorization"), Some(API_KEY));
    }
    for status in [300, 301, 302, 303, 304, 305] {
        let fake = fake(Era::Modern).await;
        fake.always("tools/call", move |_| Reply::redirect(status, "/moved"));
        assert_eq!(code(call(&fake).await), "upstream-redirect-rejected");
        assert_eq!(fake.count("tools/call"), 1);
    }
    let fake = fake(Era::Modern).await;
    fake.always("tools/call", |_| Reply::redirect(307, "/mcp"));
    assert_eq!(code(call(&fake).await), "upstream-redirect-rejected");
    assert_eq!(fake.count("tools/call"), 2);
}

#[tokio::test]
async fn a_host_with_any_private_address_is_never_contacted() {
    for answers in [
        &["127.0.0.1"][..],
        &["169.254.169.254"],
        &["8.8.8.8", "10.0.0.1"],
        &["::1"],
        &["::ffff:8.8.8.8"],
        &[],
    ] {
        let fake = fake(Era::Modern).await;
        let addresses = answers
            .iter()
            .map(|address| address.parse().expect("address"))
            .collect::<Vec<IpAddr>>();
        let network = fake.network_resolving(move |_| addresses.clone());
        let mut client = UpstreamClient::new(&network, MCP_URL, &[]).expect("client");
        assert_eq!(code(client.list_tools().await), "upstream-unreachable");
        assert!(fake.requests().is_empty(), "{answers:?}");
    }
}

#[tokio::test]
async fn a_name_that_turns_private_later_is_refused_on_the_new_connection() {
    let fake = fake(Era::Modern).await;
    fake.once("tools/list", |request| {
        let page = json!({ "jsonrpc": "2.0", "id": request.body["id"],
            "result": { "tools": [tool("alpha", json!({}))] } });
        // Two chunks make the fake close the connection, so the call needs a new one.
        Reply::stream(vec![
            Chunk::Bytes(format!("data: {page}\n\n").into_bytes()),
            Chunk::Bytes(Vec::new()),
        ])
    });
    let lookups = AtomicUsize::new(0);
    let network = fake.network_resolving(move |_| {
        let address = match lookups.fetch_add(1, Ordering::SeqCst) {
            0 => "8.8.8.8",
            _ => "192.168.1.1",
        };
        vec![address.parse().expect("address")]
    });
    let headers = [("Authorization", API_KEY)];
    let mut client = UpstreamClient::new(&network, MCP_URL, &headers).expect("client");
    let tool = listed(&mut client).await.remove(0);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let result = call_listed(&mut client, &tool, &json!({})).await;
    assert_eq!(code(result), "upstream-unreachable");
    assert_eq!(fake.count("tools/call"), 0);
}

#[tokio::test]
async fn a_certificate_outside_the_trusted_roots_gets_no_request() {
    let fake = fake(Era::Modern).await;
    let other = self::fake(Era::Modern).await;
    // Trusts the other fake's certificate but reaches this one.
    let network = other.network_dialling(&fake);
    let mut client =
        UpstreamClient::new(&network, MCP_URL, &[("Authorization", API_KEY)]).expect("client");
    assert_eq!(code(client.list_tools().await), "upstream-unreachable");
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_tool_call_is_sent_once_whatever_happens_to_the_answer() {
    type Handler = fn(&palladin_mcp_fake::Request) -> Reply;
    let cases: [(Handler, &str); 10] = [
        (|_| Reply::hang_up(), "upstream-error"),
        (|_| Reply::empty(500), "upstream-error"),
        (|_| Reply::empty(503), "upstream-error"),
        (|_| Reply::empty(429), "upstream-error"),
        (|_| Reply::empty(404), "upstream-error"),
        (|_| Reply::empty(401), "upstream-unauthorized"),
        (|_| Reply::empty(403), "upstream-unauthorized"),
        (|_| Reply::new(200, "text/html", "<html>"), "upstream-error"),
        (
            |request| Reply::error(400, &request.body["id"], -32020, "header mismatch"),
            "upstream-error",
        ),
        (
            |_| Reply::stream(vec![Chunk::Bytes(b"id: 1\nretry: 1\n\n".to_vec())]),
            "upstream-error",
        ),
    ];
    for era in [Era::Modern, Era::Legacy] {
        for (index, (handler, expected)) in cases.into_iter().enumerate() {
            let fake = fake(era).await;
            fake.always("tools/call", handler);
            assert_eq!(code(call(&fake).await), expected, "{era:?} {index}");
            assert_eq!(fake.count("tools/call"), 1, "{era:?} {index}");
        }
    }
}

#[tokio::test]
async fn oversized_and_endless_answers_stop_at_the_limit() {
    let large_result = |request: &palladin_mcp_fake::Request| {
        Reply::result(
            &request.body["id"],
            tool_result(&"x".repeat(4 * 1024 * 1024)),
        )
    };
    let fake = self::fake(Era::Modern).await;
    fake.always("tools/call", large_result);
    assert_eq!(code(call(&fake).await), "upstream-response-too-large");

    // Notifications before the answer count as well.
    let fake = self::fake(Era::Modern).await;
    fake.always("tools/call", |_| {
        let notification = format!(
            "data: {}\n\n",
            json!({ "jsonrpc": "2.0", "method": "n", "params": "y".repeat(1024 * 1024) })
        );
        Reply::stream(vec![Chunk::Bytes(notification.into_bytes()); 5])
    });
    assert_eq!(code(call(&fake).await), "upstream-response-too-large");

    let fake = self::fake(Era::Modern).await;
    fake.always("tools/list", |request| {
        Reply::result(
            &request.body["id"],
            json!({ "tools": [], "nextCursor": "again" }),
        )
    });
    let result = client(&fake).list_tools().await;
    assert_eq!(code(result), "upstream-response-too-large");
    assert_eq!(fake.count("tools/list"), 100);

    let fake = self::fake(Era::Modern).await;
    fake.always("tools/list", |request| {
        let padding = "z".repeat(3 * 1024 * 1024);
        Reply::result(
            &request.body["id"],
            json!({ "tools": [], "padding": padding, "nextCursor": "more" }),
        )
    });
    let result = client(&fake).list_tools().await;
    assert_eq!(code(result), "upstream-response-too-large");
    assert_eq!(fake.count("tools/list"), 3);
}

#[tokio::test]
async fn a_compressed_answer_is_refused_before_it_is_read() {
    let fake = fake(Era::Modern).await;
    fake.always("tools/call", |request| {
        Reply::result(&request.body["id"], tool_result("x")).with_header("Content-Encoding", "gzip")
    });
    assert_eq!(code(call(&fake).await), "upstream-error");
    assert!(
        fake.requests()
            .iter()
            .all(|request| request.header("accept-encoding").is_none())
    );
}

#[tokio::test]
async fn the_answer_is_found_behind_notifications_and_foreign_messages() {
    let fake = fake(Era::Modern).await;
    fake.always("tools/call", |request| {
        let id = request.body["id"].as_u64().expect("id");
        let event = |message: Value| format!("event: message\r\ndata: {message}\r\n\r\n");
        let stream = [
            ": keep-alive\r\n\r\n".to_owned(),
            event(json!({ "jsonrpc": "2.0", "method": "notifications/progress" })),
            event(json!({ "jsonrpc": "2.0", "id": 1, "method": "sampling/createMessage" })),
            event(json!({ "jsonrpc": "2.0", "id": id + 1, "result": tool_result("foreign") })),
            event(json!({ "jsonrpc": "2.0", "id": id, "result": tool_result("mine") })),
        ]
        .concat();
        Reply::stream(vec![Chunk::Bytes(stream.into_bytes())])
    });
    assert_eq!(call(&fake).await.expect("answer"), tool_result("mine"));
}

#[tokio::test]
async fn a_request_for_input_or_an_unknown_result_is_an_error() {
    for (kind, expected) in [
        ("input_required", "upstream-input-required"),
        ("task", "upstream-error"),
    ] {
        let fake = fake(Era::Modern).await;
        fake.always("tools/call", move |request| {
            Reply::result(&request.body["id"], json!({ "resultType": kind }))
        });
        assert_eq!(code(call(&fake).await), expected);
    }
}

#[tokio::test]
async fn every_cursor_is_followed_also_an_empty_one_and_a_broken_one_fails_the_list() {
    let page = |request: &palladin_mcp_fake::Request, cursor: Value| {
        Reply::result(
            &request.body["id"],
            json!({ "tools": [], "nextCursor": cursor }),
        )
    };
    let fake = fake(Era::Modern).await;
    fake.once("tools/list", move |request| page(request, json!("")));
    fake.once("tools/list", move |request| page(request, Value::Null));
    assert_eq!(client(&fake).list_tools().await.expect("pages").len(), 2);
    let cursors = fake
        .requests()
        .iter()
        .map(|request| request.body["params"].get("cursor").cloned())
        .collect::<Vec<_>>();
    assert_eq!(cursors, [None, Some(json!(""))]);

    fake.once("tools/list", move |request| page(request, json!("next")));
    fake.once("tools/list", move |request| page(request, json!(7)));
    assert_eq!(code(client(&fake).list_tools().await), "upstream-error");
}

#[tokio::test]
async fn a_page_is_returned_exactly_as_the_server_wrote_it() {
    let fake = fake(Era::Modern).await;
    let text = |id: &Value| {
        format!(
            r#"{{"jsonrpc":"2.0", "id":{id},"result":{{"tools":[{{"name":"a","name":"b","n":1e999}}]}}}}"#
        )
    };
    fake.always("tools/list", move |request| {
        Reply::new(200, "application/json", text(&request.body["id"]))
    });
    let pages = client(&fake).list_tools().await.expect("pages");
    assert_eq!(pages, [text(&json!(1))]);
}

#[test]
fn a_tool_with_invalid_header_annotations_is_recognized() {
    let schema =
        |name: &str| json!({ "properties": { "a": { "type": "string", "x-mcp-header": name } } });
    assert!(has_valid_param_headers(&schema("Region")));
    assert!(has_valid_param_headers(&Value::Null));
    assert!(!has_valid_param_headers(&schema("bad\r\nname")));
}

#[tokio::test]
async fn an_argument_cannot_add_a_header() {
    let fake = fake(Era::Modern).await;
    let mut annotated = tool("alpha", json!({}));
    annotated["inputSchema"] = json!({ "properties": {
        "region": { "type": "string", "x-mcp-header": "Region" } } });
    fake.set_tools(vec![annotated]);
    let mut client = client(&fake);
    let tool = listed(&mut client).await.remove(0);
    let arguments = json!({ "region": "eu\r\nX-Injected: 1" });
    call_listed(&mut client, &tool, &arguments)
        .await
        .expect("result");
    let sent = fake.requests().pop().expect("call");
    assert_eq!(sent.header("x-injected"), None);
    assert_eq!(
        sent.header("mcp-param-region"),
        Some("=?base64?ZXUNClgtSW5qZWN0ZWQ6IDE=?=")
    );
}

#[tokio::test]
async fn errors_and_debug_output_hold_no_credential_url_or_server_text() {
    const SERVER_TEXT: &str = "server-text-canary";
    let secret_url = format!("{MCP_URL}?key=url-secret-canary");
    let fake = fake(Era::Modern).await;
    fake.always("tools/call", |request| {
        let echo = format!(
            "{SERVER_TEXT} {}",
            request.header("authorization").unwrap_or_default()
        );
        Reply::error(200, &request.body["id"], -32603, &echo)
    });
    let mut client = client_for(&fake, &secret_url);
    let tool = listed(&mut client).await.remove(0);
    let rpc = call_listed(&mut client, &tool, &json!({}))
        .await
        .expect_err("rpc");
    fake.always("tools/list", |_| Reply::hang_up());
    let broken = client.list_tools().await.expect_err("hang up");
    let down = UpstreamClient::new(&fake.unreachable_network(), &secret_url, &[])
        .expect("client")
        .list_tools()
        .await
        .expect_err("down");
    let shown = format!("{client:?} {rpc} {rpc:?} {broken} {broken:?} {down} {down:?}");
    for secret in ["synthetic-api-key", "url-secret-canary", SERVER_TEXT] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

#[test]
fn a_header_value_that_breaks_the_request_is_refused() {
    let network = palladin_mcp_upstream::Network::public();
    for headers in [
        &[("Authorization", "Bearer a\r\nX-Injected: 1")][..],
        &[("bad name", "value")],
        &[("X-Region", "eu"), ("x-region", "us")],
    ] {
        assert!(UpstreamClient::new(&network, MCP_URL, headers).is_err());
    }
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let long = Duration::from_secs(60);
    let short = Duration::from_millis(300);
    let silent: fn(&palladin_mcp_fake::Request) -> Reply = |_| Reply::silence();
    let stalled: fn(&palladin_mcp_fake::Request) -> Reply = |_| {
        Reply::stream(vec![
            Chunk::Bytes(b": open\n\n".to_vec()),
            Chunk::Pause(Duration::from_secs(3600)),
        ])
    };
    for (handler, operation, silence) in [(silent, short, long), (stalled, long, short)] {
        let fake = fake(Era::Modern).await;
        fake.always("tools/call", handler);
        let network = fake.network().with_timeouts(operation, silence);
        let headers = [("Authorization", API_KEY)];
        let mut client = UpstreamClient::new(&network, MCP_URL, &headers).expect("client");
        let tool = listed(&mut client).await.remove(0);
        let result = call_listed(&mut client, &tool, &json!({})).await;
        assert_eq!(code(result), "upstream-timeout");
        assert_eq!(fake.count("tools/call"), 1);
    }
}

const ISSUER: &str = "https://auth.example.com";
const METADATA: &str = "/.well-known/oauth-authorization-server";

async fn renew(
    fake: &FakeUpstream,
    refresh_token: &str,
    client_secret: Option<&str>,
) -> Result<TokenGrant, RefreshFailure> {
    renew_as(fake, refresh_token, client_secret, None).await
}

async fn renew_as(
    fake: &FakeUpstream,
    refresh_token: &str,
    client_secret: Option<&str>,
    auth_method: Option<&str>,
) -> Result<TokenGrant, RefreshFailure> {
    let network = fake
        .network()
        .with_token_timeout(Duration::from_millis(500));
    let endpoint = discover_token_endpoint(&network, ISSUER)
        .await
        .map_err(RefreshFailure::NotSent)?;
    let client = OAuthClient {
        id: "https://panel.example.invalid/client.json",
        secret: client_secret,
        auth_method,
    };
    refresh(&network, &endpoint, client, refresh_token, MCP_URL).await
}

#[tokio::test]
async fn a_refresh_sends_the_token_once_and_only_to_the_issuer() {
    let fake = fake(Era::Modern).await;
    let (_, old) = fake.sign_in();
    let grant = renew(&fake, &old, None).await.expect("grant");
    assert!(!grant.access_token.expose_secret().is_empty());
    assert!(grant.refresh_token.is_some());
    assert_eq!(grant.expires_in, Some(3600));
    let requests = fake.requests();
    assert_eq!(requests.len(), 2);
    assert!(!requests[0].contains(&old));
    let sent = &requests[1];
    assert_eq!(
        (sent.host(), sent.path.as_str()),
        ("auth.example.com", "/token")
    );
    assert!(sent.contains("resource=https%3A%2F%2Fmcp.example.com%2Fmcp"));
    assert!(sent.contains("client_id=https%3A%2F%2Fpanel.example.invalid%2Fclient.json"));

    // A confidential client authenticates with HTTP Basic unless the metadata rules it out.
    let refresh = grant.refresh_token.expect("token");
    renew(&fake, refresh.expose_secret(), Some("s:cret"))
        .await
        .expect("grant");
    let sent = fake.requests().pop().expect("request");
    let basic =
        "Basic aHR0cHMlM0ElMkYlMkZwYW5lbC5leGFtcGxlLmludmFsaWQlMkZjbGllbnQuanNvbjpzJTNBY3JldA==";
    assert_eq!(sent.header("authorization"), Some(basic));
    let has_secret_in_body = sent.contains("client_secret");
    assert!(!has_secret_in_body);

    // A registered client authenticates as it was registered.
    for (method, in_body) in [("client_secret_post", true), ("none", false)] {
        let (_, token) = fake.sign_in();
        renew_as(&fake, &token, Some("s:cret"), Some(method))
            .await
            .expect("grant");
        let sent = fake.requests().pop().expect("request");
        assert_eq!(sent.header("authorization"), None);
        assert!(sent.contains("client_id="));
        assert_eq!(sent.contains("client_secret=s%3Acret"), in_body);
    }
}

#[tokio::test]
async fn a_lost_answer_is_unknown_and_a_redirect_is_not_followed() {
    for (reply, unknown) in [
        (Reply::hang_up(), true),
        (
            Reply::stream(vec![Chunk::Pause(Duration::from_secs(5))]),
            true,
        ),
        (
            Reply::new(200, "application/json", "x".repeat(65 * 1024)),
            true,
        ),
        (
            Reply::redirect(307, "https://auth.example.com/other"),
            false,
        ),
    ] {
        let fake = fake(Era::Modern).await;
        let (_, token) = fake.sign_in();
        fake.once("/token", move |_| reply.clone());
        let failure = renew(&fake, &token, None).await.err().expect("failure");
        assert_eq!(matches!(failure, RefreshFailure::Unknown), unknown);
        assert_eq!(fake.spent_refresh_tokens(), [token]);
    }
    let fake = fake(Era::Modern).await;
    let endpoint = discover_token_endpoint(&fake.network(), ISSUER)
        .await
        .expect("endpoint");
    let client = OAuthClient {
        id: "c",
        secret: None,
        auth_method: None,
    };
    let nowhere = fake.unreachable_network();
    let failure = refresh(&nowhere, &endpoint, client, "r", MCP_URL).await;
    assert!(matches!(failure, Err(RefreshFailure::NotSent(_))));
}

#[tokio::test]
async fn metadata_of_another_issuer_or_with_an_unsafe_endpoint_is_refused() {
    let metadata = |issuer: &str, endpoint: &str| {
        Reply::json(
            200,
            &json!({ "issuer": issuer, "token_endpoint": endpoint }),
        )
    };
    for reply in [
        metadata(
            "https://other.example.com",
            "https://auth.example.com/token",
        ),
        metadata(
            "https://auth.example.com/",
            "https://auth.example.com/token",
        ),
        metadata(ISSUER, "http://auth.example.com/token"),
        metadata(ISSUER, "https://127.0.0.1/token"),
        Reply::redirect(302, "http://auth.example.com/metadata"),
        Reply::new(200, "application/json", "x".repeat(257 * 1024)),
    ] {
        let fake = fake(Era::Modern).await;
        fake.once(METADATA, move |_| reply.clone());
        let (_, token) = fake.sign_in();
        assert!(matches!(
            renew(&fake, &token, None).await,
            Err(RefreshFailure::NotSent(_))
        ));
        assert!(fake.spent_refresh_tokens().is_empty());
    }

    // The next well-known address is tried, and three redirects are followed.
    let fake = fake(Era::Modern).await;
    fake.once(METADATA, |_| Reply::empty(404));
    fake.once("/.well-known/openid-configuration", |_| {
        Reply::redirect(302, "/1")
    });
    fake.once("/1", |_| Reply::redirect(302, "/2"));
    fake.once("/2", |_| Reply::redirect(302, "/3"));
    fake.once("/3", move |_| {
        metadata(ISSUER, "https://auth.example.com/token")
    });
    let (_, token) = fake.sign_in();
    assert!(renew(&fake, &token, None).await.is_ok());
}

#[tokio::test]
async fn a_token_is_revoked_only_at_the_origin_of_the_issuer() {
    let client = OAuthClient {
        id: "c",
        secret: None,
        auth_method: None,
    };
    for (revocation, expected) in [
        ("https://auth.example.com/revoke", true),
        ("https://other.example.com/revoke", false),
        ("https://auth.example.com:8443/revoke", false),
        ("http://auth.example.com/revoke", false),
    ] {
        let fake = fake(Era::Modern).await;
        fake.once(METADATA, move |_| {
            Reply::json(
                200,
                &json!({
                    "issuer": ISSUER,
                    "token_endpoint": "https://auth.example.com/token",
                    "revocation_endpoint": revocation,
                }),
            )
        });
        let network = fake.network();
        let endpoint = discover_token_endpoint(&network, ISSUER)
            .await
            .expect("endpoint");
        let revoked = revoke(&network, &endpoint, client, "synthetic", "refresh_token").await;
        assert_eq!(revoked.is_ok(), expected, "{revocation}");
        assert_eq!(fake.revoked_tokens().len(), usize::from(expected));
    }
    // A redirect would carry the token on, so it only means failure.
    let fake = fake(Era::Modern).await;
    fake.once("/revoke", |_| {
        Reply::redirect(307, "https://auth.example.com/other")
    });
    let endpoint = discover_token_endpoint(&fake.network(), ISSUER)
        .await
        .expect("endpoint");
    let revoked = revoke(&fake.network(), &endpoint, client, "t", "refresh_token").await;
    assert!(revoked.is_err());
    assert_eq!(fake.requests().len(), 2);
}
