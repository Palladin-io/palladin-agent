//! The shared fake upstream of the MCP contract (section 9): one TLS listener on loopback that
//! plays an MCP server in both protocol eras and its authorization server. Tests script hostile
//! answers with [`FakeUpstream::once`] and [`FakeUpstream::always`]. Every value is synthetic.
#![forbid(unsafe_code)]

mod http;
mod oauth;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use palladin_mcp_upstream::Network;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;

pub use http::{Chunk, Reply, Request, serve_plain};
use oauth::TokenIssuer;
pub use oauth::id_token;

pub const MCP_HOST: &str = "mcp.example.com";
pub const MCP_URL: &str = "https://mcp.example.com/mcp";
pub const AUTH_HOST: &str = "auth.example.com";
/// A host the credential must never reach.
pub const OTHER_HOST: &str = "other.example.com";
/// The host of a server in the shared sign-in cases.
const LEGACY_HOST: &str = "legacy.example.com";
pub const SESSION_ID: &str = "synthetic-session";
/// Public by address, but only ever dialled through [`Network::for_tests`].
const PUBLIC_ADDRESS: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Era {
    Modern,
    Legacy,
}

type Handler = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

enum Script {
    Once(Handler),
    Always(Handler),
}

struct State {
    era: Era,
    tools: Vec<Value>,
    page_size: usize,
    /// Header the MCP server demands; without one it accepts the issuer's access tokens.
    api_key: Option<(String, String)>,
    issuer: TokenIssuer,
    scripts: BTreeMap<String, Vec<Script>>,
    requests: Vec<Request>,
}

#[derive(Clone)]
pub struct FakeUpstream {
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    state: Arc<Mutex<State>>,
}

impl FakeUpstream {
    pub async fn start(era: Era, tools: Vec<Value>) -> Self {
        let names = [MCP_HOST, AUTH_HOST, OTHER_HOST, LEGACY_HOST]
            .map(str::to_owned)
            .to_vec();
        let certified = rcgen::generate_simple_self_signed(names).expect("certificate");
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .expect("TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let fake = Self {
            address: listener.local_addr().expect("address"),
            certificate,
            state: Arc::new(Mutex::new(State {
                era,
                tools,
                page_size: 2,
                api_key: None,
                issuer: TokenIssuer::default(),
                scripts: BTreeMap::new(),
                requests: Vec::new(),
            })),
        };
        let server = fake.clone();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (server, acceptor) = (server.clone(), acceptor.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        http::serve(stream, |request| server.answer(request)).await;
                    }
                });
            }
        });
        fake
    }

    /// A network where every host resolves to a public address that leads to this fake.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network_resolving(|_| vec![PUBLIC_ADDRESS])
    }

    /// The same with a chosen DNS answer.
    #[must_use]
    pub fn network_resolving(
        &self,
        lookup: impl Fn(&str) -> Vec<IpAddr> + Send + Sync + 'static,
    ) -> Network {
        Network::for_tests(self.certificate.clone(), lookup, self.address)
    }

    /// Trusts this fake's certificate but reaches `other`.
    #[must_use]
    pub fn network_dialling(&self, other: &Self) -> Network {
        Network::for_tests(
            self.certificate.clone(),
            |_| vec![PUBLIC_ADDRESS],
            other.address,
        )
    }

    /// A network that reaches nothing, as when the server is down.
    #[must_use]
    pub fn unreachable_network(&self) -> Network {
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("closed port");
        Network::for_tests(self.certificate.clone(), |_| vec![PUBLIC_ADDRESS], closed)
    }

    pub fn require_api_key(&self, header: &str, value: &str) {
        self.state().api_key = Some((header.to_ascii_lowercase(), value.to_owned()));
    }

    pub fn set_tools(&self, tools: Vec<Value>) {
        self.state().tools = tools;
    }

    /// A signed-in session: `(access token, refresh token)`.
    #[must_use]
    pub fn sign_in(&self) -> (String, String) {
        self.state().issuer.sign_in()
    }

    /// The user signs in at the address the runtime shows. Returns where the browser goes next.
    #[must_use]
    pub fn authorize(&self, url: &Url) -> Url {
        let asked = |name: &str| {
            let mut pairs = url.query_pairs();
            let found = pairs.find(|(found, _)| found == name).expect(name);
            found.1.into_owned()
        };
        let mut callback = Url::parse(&asked("redirect_uri")).expect("redirect URI");
        callback
            .query_pairs_mut()
            .append_pair("code", &self.state().issuer.authorize(url))
            .append_pair("state", &asked("state"));
        callback
    }

    /// What the token endpoint answers to a refresh: the new pair or the OAuth error.
    pub fn refresh(&self, refresh_token: &str) -> Result<(String, String), &'static str> {
        self.state().issuer.refresh(refresh_token)
    }

    /// Every refresh token that reached the token endpoint, in order.
    #[must_use]
    pub fn spent_refresh_tokens(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter(|request| request.path == "/token")
            .filter_map(|request| oauth::form(request).remove("refresh_token"))
            .collect()
    }

    /// Every token that reached the revocation endpoint, in order.
    #[must_use]
    pub fn revoked_tokens(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter(|request| request.path == "/revoke")
            .filter_map(|request| oauth::form(request).remove("token"))
            .collect()
    }

    /// Whether a used refresh token came back, which made the provider end the session.
    #[must_use]
    pub fn saw_reuse(&self) -> bool {
        self.state().issuer.saw_reuse()
    }

    /// Answers like the token endpoint, so that a script can lose or delay the answer.
    #[must_use]
    pub fn token_answer(&self, request: &Request) -> Reply {
        self.state().issuer.token_endpoint(request)
    }

    /// Answers the next request of this JSON-RPC method (or any HTTP path) with `handler`.
    pub fn once(&self, method: &str, handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) {
        self.script(method, Script::Once(Arc::new(handler)));
    }

    pub fn always(
        &self,
        method: &str,
        handler: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) {
        self.script(method, Script::Always(Arc::new(handler)));
    }

    /// Every request received so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.state().requests.clone()
    }

    /// How often a JSON-RPC method arrived.
    #[must_use]
    pub fn count(&self, method: &str) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.method() == Some(method))
            .count()
    }

    fn script(&self, method: &str, script: Script) {
        self.state()
            .scripts
            .entry(method.to_owned())
            .or_default()
            .push(script);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("fake state")
    }

    fn answer(&self, request: Request) -> Reply {
        let handler = {
            let mut state = self.state();
            state.requests.push(request.clone());
            state.take_script(&request)
        };
        match handler {
            Some(handler) => handler(&request),
            None => self.state().answer(&request),
        }
    }
}

impl State {
    fn take_script(&mut self, request: &Request) -> Option<Handler> {
        let key = [request.method(), Some(request.path.as_str())]
            .into_iter()
            .flatten()
            .find(|key| {
                self.scripts
                    .get(*key)
                    .is_some_and(|scripts| !scripts.is_empty())
            })?
            .to_owned();
        let scripts = self.scripts.get_mut(&key)?;
        match scripts.first()? {
            Script::Always(handler) => Some(Arc::clone(handler)),
            Script::Once(_) => match scripts.remove(0) {
                Script::Once(handler) | Script::Always(handler) => Some(handler),
            },
        }
    }

    fn answer(&mut self, request: &Request) -> Reply {
        let path = request.path.split('?').next().unwrap_or_default();
        match (request.host(), path) {
            (AUTH_HOST, "/.well-known/oauth-authorization-server") => Reply::json(
                200,
                &json!({
                    "issuer": format!("https://{AUTH_HOST}"),
                    "authorization_endpoint": format!("https://{AUTH_HOST}/authorize"),
                    "token_endpoint": format!("https://{AUTH_HOST}/token"),
                    "revocation_endpoint": format!("https://{AUTH_HOST}/revoke"),
                    "registration_endpoint": format!("https://{AUTH_HOST}/register"),
                    "code_challenge_methods_supported": ["S256"],
                }),
            ),
            (AUTH_HOST, "/revoke") => self.issuer.revoke(request),
            (AUTH_HOST, "/register") => self.issuer.register(request),
            (AUTH_HOST, "/token") => self.issuer.token_endpoint(request),
            (MCP_HOST, "/mcp") if self.authorized(request) => self.mcp(request),
            (MCP_HOST, "/mcp") => Reply::json(401, &json!({ "error": "invalid_token" })),
            _ => Reply::json(404, &json!({})),
        }
    }

    fn authorized(&self, request: &Request) -> bool {
        match &self.api_key {
            Some((name, value)) => request.header(name) == Some(value),
            None => request
                .header("authorization")
                .and_then(|value| value.strip_prefix("Bearer "))
                .is_some_and(|token| self.issuer.accepts(token)),
        }
    }

    fn mcp(&self, request: &Request) -> Reply {
        let id = &request.body["id"];
        let modern = request.header("mcp-protocol-version") == Some("2026-07-28");
        match (self.era, request.method()) {
            (Era::Modern, _) if !modern => Reply::error(400, id, -32022, "Unsupported version"),
            (Era::Legacy, _) if modern => {
                Reply::error(400, &json!("server-error"), -32600, "Missing session ID")
            }
            (Era::Legacy, Some("initialize")) => Reply::result(
                id,
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "fake", "version": "1" },
                }),
            )
            .with_header("Mcp-Session-Id", SESSION_ID),
            (Era::Legacy, _) if request.header("mcp-session-id") != Some(SESSION_ID) => {
                Reply::error(400, id, -32600, "Missing session ID")
            }
            (Era::Legacy, Some("notifications/initialized")) => Reply::empty(202),
            (_, Some("tools/list")) => self.tool_page(request),
            (_, Some("tools/call")) => Reply::result(id, tool_result("done")),
            _ => Reply::error(404, id, -32601, "Method not found"),
        }
    }

    fn tool_page(&self, request: &Request) -> Reply {
        let start = request.body["params"]["cursor"]
            .as_str()
            .and_then(|cursor| cursor.parse().ok())
            .unwrap_or(0);
        let end = self.tools.len().min(start + self.page_size);
        let mut page = json!({ "tools": self.tools[start.min(end)..end] });
        if end < self.tools.len() {
            page["nextCursor"] = json!(end.to_string());
        }
        Reply::result(&request.body["id"], page)
    }
}

/// A successful tool result with one text block.
#[must_use]
pub fn tool_result(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

/// A tool definition with the given annotations.
#[must_use]
pub fn tool(name: &str, annotations: Value) -> Value {
    json!({
        "name": name,
        "description": format!("Synthetic {name}"),
        "inputSchema": { "type": "object" },
        "annotations": annotations,
    })
}
