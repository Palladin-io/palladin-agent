//! The complete sign-in against a fake provider and a real loopback connection.

use std::sync::Arc;
use std::time::Duration;

use palladin_mcp_fake::{Era, FakeUpstream, Reply};
use palladin_mcp_upstream::{
    Authorization, AuthorizationServer, ClientKind, Loopback, ProtectedResource, SignInError,
    SignInRequest, UpstreamClient, UpstreamError, account_of,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ISSUER: &str = "https://auth.example.com";

fn authorization(server: AuthorizationServer, redirect_uri: &str) -> Authorization {
    let request = SignInRequest {
        client_id: "synthetic-client",
        redirect_uri,
        resource: "https://mcp.example.com/mcp",
        scopes: &["mcp".to_owned(), "openid".to_owned()],
    };
    Authorization::new(server, &request).expect("authorization")
}

#[tokio::test]
async fn metadata_follows_the_shared_cases() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../contracts/mcp-access/client/oauth-cases.json"
    ))
    .expect("cases");
    for case in cases["authorizationServerMetadata"]
        .as_array()
        .expect("cases")
    {
        let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
        let mut metadata = json!({
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
        });
        for (name, value) in case["metadata"].as_object().expect("metadata") {
            metadata[name] = value.clone();
        }
        upstream.always("/.well-known/oauth-authorization-server", move |_| {
            Reply::json(200, &metadata)
        });
        let issuer = case["expectedIssuer"].as_str().expect("issuer");
        let found = AuthorizationServer::discover(&upstream.network(), issuer).await;
        assert_eq!(found.is_ok(), case["accepted"] == true, "{}", case["name"]);
        if let Err(error) = found {
            assert_eq!(error.code(), case["code"], "{}", case["name"]);
        }
    }
}

async fn get(port: u16, host: &str, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("read");
    answer
}

#[tokio::test]
async fn a_sign_in_through_the_browser_gives_tokens_once() {
    let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
    let network = upstream.network();
    let server = AuthorizationServer::discover(&network, ISSUER)
        .await
        .expect("server");
    let loopback = Loopback::open().await.expect("loopback");
    let redirect_uri = loopback.redirect_uri();
    let client_id = server
        .register(&network, &redirect_uri)
        .await
        .expect("client");
    let registration = upstream.requests().pop().expect("registration").body;
    assert_eq!(registration["redirect_uris"], json!([redirect_uri]));
    assert_eq!(registration["token_endpoint_auth_method"], "none");
    assert_eq!(registration["application_type"], "native");

    let request = SignInRequest {
        client_id: &client_id,
        redirect_uri: &redirect_uri,
        resource: "https://mcp.example.com/mcp",
        scopes: &["mcp".to_owned(), "openid".to_owned()],
    };
    let authorization = Arc::new(Authorization::new(server, &request).expect("authorization"));
    let callback = upstream.authorize(&authorization.url());
    let port = callback.port().expect("port");
    let target = format!("{}?{}", callback.path(), callback.query().expect("query"));
    let waiting = tokio::spawn(loopback.code(Arc::clone(&authorization)));

    // None of these ends the wait: an open connection, foreign pages, another name for this host.
    let _idle = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let own = format!("127.0.0.1:{port}");
    for (host, target) in [
        (own.as_str(), "/"),
        (own.as_str(), "/callback?code=a&state=b"),
        (own.as_str(), &target.replace("/callback", "/other")),
        (&format!("localhost:{port}"), target.as_str()),
        ("attacker.example.com", target.as_str()),
    ] {
        assert!(
            get(port, host, target).await.starts_with("HTTP/1.1 404"),
            "{host}{target}"
        );
    }
    let page = get(port, &own, &target).await;
    assert!(page.starts_with("HTTP/1.1 200") && !page.contains("synthetic-code"));
    let code = tokio::time::timeout(Duration::from_secs(10), waiting);
    let code = code.await.expect("in time").expect("task").expect("code");
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "nobody listens any more"
    );

    let grant = authorization
        .exchange(&network, &code)
        .await
        .expect("tokens");
    let scopes = authorization.granted_scopes(&grant);
    assert_eq!(scopes, ["mcp", "openid"]);
    assert_eq!(
        account_of(&grant, &scopes).as_deref(),
        Some("synthetic-user-1")
    );
    let again = authorization.exchange(&network, &code).await;
    assert!(matches!(again, Err(SignInError::ProviderRefused)));
}

#[tokio::test]
async fn two_sign_ins_use_two_ports_of_this_machine_only() {
    let first = Loopback::open().await.expect("loopback");
    let second = Loopback::open().await.expect("loopback");
    assert_ne!(first.redirect_uri(), second.redirect_uri());
    assert!(second.redirect_uri().starts_with("http://127.0.0.1:"));
}

#[tokio::test]
async fn a_code_goes_only_where_the_sign_in_started() {
    let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
    let network = upstream.network();
    let server = AuthorizationServer::discover(&network, ISSUER)
        .await
        .expect("server");
    let authorization = authorization(server, "http://127.0.0.1:1/callback");
    // Neither later metadata nor a redirect moves it.
    upstream.always("/.well-known/oauth-authorization-server", |_| {
        Reply::json(
            200,
            &json!({ "issuer": ISSUER, "token_endpoint": "https://other.example.com/token" }),
        )
    });
    upstream.always("/token", |_| {
        Reply::redirect(307, "https://other.example.com/token")
    });
    let exchanged = authorization
        .exchange(&network, &"synthetic-code".into())
        .await;
    assert!(matches!(exchanged, Err(SignInError::ProviderRefused)));
    let hosts = upstream
        .requests()
        .into_iter()
        .filter(|request| request.path == "/token");
    let hosts = hosts
        .map(|request| request.host().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(hosts, ["auth.example.com"]);
}

/// What a client learns about a server before it opens the sign-in.
async fn discover(
    upstream: &FakeUpstream,
    url: &str,
) -> Result<(ProtectedResource, AuthorizationServer), SignInError> {
    let network = upstream.network();
    let challenge = UpstreamClient::new(&network, url, &[])?.challenge().await?;
    let challenge = challenge.expect("the server wants a credential");
    let resource = ProtectedResource::discover(&network, url, &challenge).await?;
    let server = resource.authorization_server(&network).await?;
    Ok((resource, server))
}

#[tokio::test]
async fn discovery_follows_the_shared_flows() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../contracts/mcp-access/client/oauth-cases.json"
    ))
    .expect("cases");
    for case in cases["discoveryFlows"].as_array().expect("flows") {
        let name = &case["name"];
        let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
        let header = case["wwwAuthenticate"].as_str().expect("header").to_owned();
        upstream.always("tools/list", move |_| {
            Reply::json(401, &json!({})).with_header("WWW-Authenticate", &header)
        });
        let documents = case["documents"].as_object().expect("documents").clone();
        let paths = documents.keys().map(|url| {
            let url = url.trim_start_matches("https://");
            url[url.find('/').expect("path")..].to_owned()
        });
        let default = "/.well-known/oauth-authorization-server".to_owned();
        for path in paths
            .chain([default])
            .collect::<std::collections::BTreeSet<_>>()
        {
            let documents = documents.clone();
            upstream.always(&path, move |request| {
                let url = format!("https://{}{}", request.host(), request.path);
                let document = documents
                    .get(&url)
                    .cloned()
                    .unwrap_or(json!({ "status": 404 }));
                let status = document["status"].as_u64().expect("status");
                Reply::json(u16::try_from(status).expect("status"), &document["body"])
            });
        }
        match discover(&upstream, case["serverUrl"].as_str().expect("URL")).await {
            Ok((resource, server)) => {
                assert_eq!(case["accepted"], true, "{name}");
                assert_eq!(resource.issuer, case["issuer"], "{name}");
                assert_eq!(resource.resource, case["resource"], "{name}");
                assert_eq!(
                    json!(resource.requested_scopes(&server)),
                    case["scopes"],
                    "{name}"
                );
                let kind = server.client_kind(case["clientMetadataUrl"].as_str());
                let kind = kind.map(|kind| match kind {
                    ClientKind::MetadataDocument(_) => "clientMetadataDocument",
                    ClientKind::Registration => "dynamicRegistration",
                });
                assert_eq!(json!(kind), case["registration"], "{name}");
            }
            Err(error) => {
                assert_eq!(case["accepted"], false, "{name}: {error}");
                if let Some(code) = case["code"].as_str() {
                    assert_eq!(error.code(), code, "{name}");
                }
            }
        }
        // Nothing that could hold a credential was sent.
        assert!(
            upstream
                .requests()
                .iter()
                .all(|request| request.header("authorization").is_none())
        );
    }
}

#[tokio::test]
async fn scopes_follow_the_shared_cases() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../contracts/mcp-access/client/oauth-cases.json"
    ))
    .expect("cases");
    for case in cases["requestedScopes"].as_array().expect("cases") {
        let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
        let mut header = "Bearer realm=\"x\"".to_owned();
        if let Some(scope) = case["challengeScope"].as_str() {
            header.push_str(&format!(", scope=\"{scope}\""));
        }
        upstream.always("tools/list", move |_| {
            Reply::json(401, &json!({})).with_header("WWW-Authenticate", &header)
        });
        let document = json!({
            "resource": "https://mcp.example.com/mcp",
            "authorization_servers": [ISSUER],
            "scopes_supported": case["resourceScopes"],
        });
        upstream.always("/.well-known/oauth-protected-resource/mcp", move |_| {
            Reply::json(200, &document)
        });
        let metadata = json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": case["authorizationServerScopes"],
        });
        upstream.always("/.well-known/oauth-authorization-server", move |_| {
            Reply::json(200, &metadata)
        });
        let (resource, server) = discover(&upstream, "https://mcp.example.com/mcp")
            .await
            .expect("discovery");
        assert_eq!(
            json!(resource.requested_scopes(&server)),
            case["expected"],
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn only_an_exact_404_stands_for_a_server_without_a_document() {
    let path = "/.well-known/oauth-protected-resource";
    for (reply, code) in [
        (Reply::json(404, &json!({})), None),
        (Reply::json(410, &json!({})), Some("provider-error")),
        (
            Reply::json(200, &json!("no document")),
            Some("provider-error"),
        ),
        (
            Reply::redirect(302, "https://other.example.com/missing"),
            Some("provider-error"),
        ),
        (Reply::hang_up(), Some("provider-error")),
    ] {
        let upstream = FakeUpstream::start(Era::Modern, Vec::new()).await;
        upstream.always(path, move |_| reply.clone());
        upstream.always("/.well-known/oauth-authorization-server", |request| {
            let issuer = format!("https://{}", request.host());
            Reply::json(
                200,
                &json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "code_challenge_methods_supported": ["S256"],
                }),
            )
        });
        let found = discover(&upstream, "https://mcp.example.com/mcp").await;
        assert_eq!(found.err().map(|error| error.code()), code);
    }
}

#[tokio::test]
async fn an_open_server_is_recognised_in_both_eras() {
    for era in [Era::Modern, Era::Legacy] {
        let upstream = FakeUpstream::start(era, Vec::new()).await;
        let ask = || async {
            let network = upstream.network();
            let client = UpstreamClient::new(&network, "https://mcp.example.com/mcp", &[]);
            client.expect("client").challenge().await
        };
        assert!(matches!(ask().await, Ok(Some(_))));
        upstream.always("/mcp", |request| {
            Reply::result(&request.body["id"], json!({ "tools": [] }))
        });
        assert!(matches!(ask().await, Ok(None)));
        upstream.once("tools/list", |_| Reply::json(403, &json!({})));
        assert!(matches!(ask().await, Err(UpstreamError::Forbidden)));
    }
}
