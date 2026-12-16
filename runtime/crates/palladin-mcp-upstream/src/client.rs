use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Response, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use url::Url;

use crate::param_headers::{self, ParamHeader};
use crate::transport::{self, Answer};
use crate::{Network, UpstreamError};

const MODERN_VERSION: &str = "2026-07-28";
/// What `initialize` offers, and the versions an older server may answer with.
const LEGACY_VERSION: &str = "2025-11-25";
const LEGACY_VERSIONS: [&str; 4] = [LEGACY_VERSION, "2025-06-18", "2025-03-26", "2024-11-05"];
const HEADER_MISMATCH: i64 = -32020;
const MISSING_CLIENT_CAPABILITY: i64 = -32021;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;
const MAX_CATALOG_PAGES: usize = 100;
const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;
const MAX_SESSION_ID_BYTES: usize = 1024;
const MAX_ANNOTATION_BYTES: usize = 4096;
const MAX_ANNOTATION_DEPTH: usize = 64;
const HINTS: [&str; 4] = [
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
];

const PROTOCOL_VERSION: HeaderName = HeaderName::from_static("mcp-protocol-version");
const SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
const METHOD: HeaderName = HeaderName::from_static("mcp-method");
const NAME: HeaderName = HeaderName::from_static("mcp-name");

/// A tool from the server's current list. Only such a tool can be called.
#[derive(Clone, Debug)]
pub struct ListedTool {
    name: String,
    annotations: Value,
    param_headers: Vec<ParamHeader>,
}

impl ListedTool {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The server's own, untrusted hints.
    #[must_use]
    pub fn annotations(&self) -> &Value {
        &self.annotations
    }
}

/// One page of `tools/list`. Each tool is parsed on its own.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolPage {
    tools: Vec<Box<RawValue>>,
    next_cursor: Option<Value>,
}

enum Era {
    /// Stateless requests of protocol 2026-07-28.
    Modern,
    /// `initialize` and an optional session.
    Legacy {
        version: HeaderValue,
        session: Option<HeaderValue>,
    },
}

/// A connection to one MCP server with one credential. The credential goes only to the origin
/// of the configured URL.
pub struct UpstreamClient {
    http: reqwest::Client,
    endpoint: Url,
    credential: HeaderMap,
    era: Era,
    last_id: u64,
    operation_timeout: Duration,
    stream_silence: Duration,
}

impl std::fmt::Debug for UpstreamClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UpstreamClient([REDACTED])")
    }
}

impl UpstreamClient {
    /// `headers` are the credential header and the member's extra headers. No request is sent.
    pub fn new(
        network: &Network,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Self, UpstreamError> {
        let mut credential = HeaderMap::new();
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| UpstreamError::InvalidConfiguration)?;
            let mut value =
                HeaderValue::from_str(value).map_err(|_| UpstreamError::InvalidConfiguration)?;
            value.set_sensitive(true);
            if credential.insert(name, value).is_some() {
                return Err(UpstreamError::InvalidConfiguration);
            }
        }
        Ok(Self {
            http: network.http_client()?,
            endpoint: transport::endpoint(url)?,
            credential,
            era: Era::Modern,
            last_id: 0,
            operation_timeout: network.operation_timeout,
            stream_silence: network.stream_silence,
        })
    }

    /// The complete current tool list. The first request also finds out which protocol the
    /// server speaks. Tools that cannot be named in a Palladin catalog are left out.
    pub async fn list_tools(&mut self) -> Result<Vec<ListedTool>, UpstreamError> {
        within(self.operation_timeout, self.list_pages()).await
    }

    async fn list_pages(&mut self) -> Result<Vec<ListedTool>, UpstreamError> {
        let mut budget = MAX_CATALOG_BYTES;
        let mut tools = Vec::new();
        let mut names = BTreeSet::new();
        let mut page = self.first_page(&mut budget).await?;
        for _ in 0..MAX_CATALOG_PAGES {
            for tool in page.tools.iter().filter_map(|tool| listed_tool(tool)) {
                // Two definitions of one name: a member's classification would fit either.
                if !names.insert(tool.name().to_owned()) {
                    return Err(UpstreamError::InvalidResponse);
                }
                tools.push(tool);
            }
            let Some(cursor) = page.next_cursor else {
                return Ok(tools);
            };
            let params = Map::from_iter([("cursor".to_owned(), cursor)]);
            page = self
                .request("tools/list", params, Vec::new(), &mut budget)
                .await?;
        }
        Err(UpstreamError::ResponseTooLarge)
    }

    /// Tries the stateless protocol and falls back to `initialize` when the server does not know
    /// it. Listing has no side effect, so asking twice is safe.
    async fn first_page(&mut self, budget: &mut usize) -> Result<ToolPage, UpstreamError> {
        self.era = Era::Modern;
        let (id, response) = self.send("tools/list", Map::new(), Vec::new()).await?;
        if !matches!(
            response.status(),
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return completed(
                transport::read_answer(response, id, budget, self.stream_silence).await?,
            );
        }
        match transport::read_rejection(response).await {
            Some(Answer::Error { code, message, .. })
                if matches!(code, HEADER_MISMATCH | MISSING_CLIENT_CAPABILITY) =>
            {
                return Err(UpstreamError::Rpc { code, message });
            }
            Some(Answer::Error {
                code: code @ UNSUPPORTED_PROTOCOL_VERSION,
                message,
                data,
            }) if !offers_legacy_version(&data) => {
                return Err(UpstreamError::Rpc { code, message });
            }
            _ => {}
        }
        self.initialize(budget).await?;
        self.request("tools/list", Map::new(), Vec::new(), budget)
            .await
    }

    async fn initialize(&mut self, budget: &mut usize) -> Result<(), UpstreamError> {
        self.era = Era::Legacy {
            version: HeaderValue::from_static(LEGACY_VERSION),
            session: None,
        };
        let params = Map::from_iter([
            ("protocolVersion".to_owned(), json!(LEGACY_VERSION)),
            ("capabilities".to_owned(), json!({})),
            ("clientInfo".to_owned(), client_info()),
        ]);
        let (id, response) = self.send("initialize", params, Vec::new()).await?;
        let session = response.headers().get(&SESSION_ID).cloned();
        let result: Value =
            completed(transport::read_answer(response, id, budget, self.stream_silence).await?)?;
        let version = LEGACY_VERSIONS
            .into_iter()
            .find(|version| result["protocolVersion"] == *version)
            .ok_or(UpstreamError::InvalidResponse)?;
        self.era = Era::Legacy {
            version: HeaderValue::from_static(version),
            session: session.map(session_id).transpose()?,
        };
        let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let status = self
            .post("notifications/initialized", &initialized, Vec::new())
            .await?
            .status();
        match status {
            status if status.is_success() => Ok(()),
            StatusCode::UNAUTHORIZED => Err(UpstreamError::Unauthorized),
            StatusCode::FORBIDDEN => Err(UpstreamError::Forbidden),
            _ => Err(UpstreamError::InvalidResponse),
        }
    }

    /// Calls a tool once. It is never sent again, whatever the server or the network does: only
    /// the caller may repeat it, and only after [`UpstreamError::Unauthorized`].
    pub async fn call_tool(
        &mut self,
        tool: &ListedTool,
        arguments: &Value,
    ) -> Result<Value, UpstreamError> {
        let mut headers = Vec::new();
        if matches!(self.era, Era::Modern) {
            headers.push((NAME, header_value(tool.name())?));
            let params = param_headers::values(&tool.param_headers, arguments)
                .ok_or(UpstreamError::InvalidConfiguration)?;
            for (name, value) in params {
                let name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| UpstreamError::InvalidConfiguration)?;
                headers.push((name, header_value(&value)?));
            }
        }
        let params = Map::from_iter([
            ("name".to_owned(), json!(tool.name())),
            ("arguments".to_owned(), arguments.clone()),
        ]);
        let mut budget = MAX_RESULT_BYTES;
        within(
            self.operation_timeout,
            self.request("tools/call", params, headers, &mut budget),
        )
        .await
    }

    async fn request<T: DeserializeOwned>(
        &mut self,
        method: &'static str,
        params: Map<String, Value>,
        headers: Vec<(HeaderName, HeaderValue)>,
        budget: &mut usize,
    ) -> Result<T, UpstreamError> {
        let (id, response) = self.send(method, params, headers).await?;
        completed(transport::read_answer(response, id, budget, self.stream_silence).await?)
    }

    async fn send(
        &mut self,
        method: &'static str,
        mut params: Map<String, Value>,
        headers: Vec<(HeaderName, HeaderValue)>,
    ) -> Result<(u64, Response), UpstreamError> {
        self.last_id += 1;
        let id = self.last_id;
        if matches!(self.era, Era::Modern) {
            params.insert(
                "_meta".to_owned(),
                json!({
                    "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
                    "io.modelcontextprotocol/clientInfo": client_info(),
                    "io.modelcontextprotocol/clientCapabilities": {},
                }),
            );
        }
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        Ok((id, self.post(method, &message, headers).await?))
    }

    async fn post(
        &self,
        method: &'static str,
        message: &Value,
        request_headers: Vec<(HeaderName, HeaderValue)>,
    ) -> Result<Response, UpstreamError> {
        let mut headers = self.credential.clone();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        match &self.era {
            Era::Modern => {
                headers.insert(PROTOCOL_VERSION, HeaderValue::from_static(MODERN_VERSION));
                headers.insert(METHOD, HeaderValue::from_static(method));
            }
            Era::Legacy { version, session } => {
                headers.insert(PROTOCOL_VERSION, version.clone());
                if let Some(session) = session {
                    headers.insert(SESSION_ID, session.clone());
                }
            }
        }
        headers.extend(request_headers);
        let body = serde_json::to_vec(message).map_err(|_| UpstreamError::InvalidConfiguration)?;
        transport::post(&self.http, &self.endpoint, &headers, &body).await
    }
}

async fn within<T>(
    limit: Duration,
    operation: impl Future<Output = Result<T, UpstreamError>>,
) -> Result<T, UpstreamError> {
    tokio::time::timeout(limit, operation)
        .await
        .map_err(|_| UpstreamError::Timeout)?
}

fn completed<T: DeserializeOwned>(answer: Answer) -> Result<T, UpstreamError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Kind {
        result_type: Option<String>,
    }
    let result = match answer {
        Answer::Result(result) => result,
        Answer::Error { code, message, .. } => return Err(UpstreamError::Rpc { code, message }),
    };
    // Also makes sure that the result is an object.
    let kind = result
        .get()
        .starts_with('{')
        .then(|| serde_json::from_str::<Kind>(result.get()).ok())
        .flatten()
        .ok_or(UpstreamError::InvalidResponse)?;
    match kind.result_type.as_deref() {
        None | Some("complete") => {
            serde_json::from_str(result.get()).map_err(|_| UpstreamError::InvalidResponse)
        }
        Some("input_required") => Err(UpstreamError::InputRequired),
        Some(_) => Err(UpstreamError::InvalidResponse),
    }
}

fn listed_tool(tool: &RawValue) -> Option<ListedTool> {
    let tool = serde_json::from_str::<Value>(tool.get()).ok()?;
    let name = tool.get("name")?.as_str()?;
    let nameable = (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
    let annotations = tool.get("annotations").unwrap_or(&Value::Null);
    if !nameable || !readable_annotations(annotations) {
        return None;
    }
    Some(ListedTool {
        name: name.to_owned(),
        annotations: annotations.clone(),
        param_headers: param_headers::parse(tool.get("inputSchema").unwrap_or(&Value::Null))?,
    })
}

/// Hints decide which grants cover a tool, so hints that cannot be read hide it instead of
/// counting as absent.
fn readable_annotations(annotations: &Value) -> bool {
    match annotations {
        Value::Null => true,
        Value::Object(members) => {
            HINTS
                .iter()
                .all(|hint| members.get(*hint).is_none_or(Value::is_boolean))
                && annotations.to_string().len() <= MAX_ANNOTATION_BYTES
                && depth(annotations) <= MAX_ANNOTATION_DEPTH
        }
        _ => false,
    }
}

/// Nesting levels; an object or array is one.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn offers_legacy_version(data: &Value) -> bool {
    data["supported"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|version| LEGACY_VERSIONS.iter().any(|legacy| version == legacy))
}

fn session_id(mut value: HeaderValue) -> Result<HeaderValue, UpstreamError> {
    let valid = (1..=MAX_SESSION_ID_BYTES).contains(&value.len())
        && value.as_bytes().iter().all(u8::is_ascii_graphic);
    value.set_sensitive(true);
    valid.then_some(value).ok_or(UpstreamError::InvalidResponse)
}

fn header_value(text: &str) -> Result<HeaderValue, UpstreamError> {
    HeaderValue::from_str(&param_headers::encode(text))
        .map_err(|_| UpstreamError::InvalidConfiguration)
}

fn client_info() -> Value {
    json!({ "name": "palladin", "version": env!("CARGO_PKG_VERSION") })
}
