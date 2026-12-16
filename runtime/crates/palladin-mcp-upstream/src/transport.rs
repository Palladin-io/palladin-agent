//! One JSON-RPC POST: the same-origin redirect rule, size limits and the JSON or SSE answer.

use std::time::Duration;

use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, LOCATION};
use reqwest::{Response, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;
use url::{Host, Url};

use crate::UpstreamError;

const MAX_URL_BYTES: usize = 2048;
const MAX_REJECTION_BYTES: usize = 64 * 1024;

/// A server URL that may receive the credential. An IP literal would skip the resolver and its
/// address check, so only names are accepted.
pub(crate) fn endpoint(text: &str) -> Result<Url, UpstreamError> {
    let url = Url::parse(text).map_err(|_| UpstreamError::InvalidConfiguration)?;
    let named = matches!(url.host(), Some(Host::Domain(host)) if !is_local_name(host));
    let valid = text.len() <= MAX_URL_BYTES
        && url.scheme() == "https"
        && named
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    valid
        .then_some(url)
        .ok_or(UpstreamError::InvalidConfiguration)
}

fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    ["localhost", "local", "internal"]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// Sends the body once. A 307 or 308 inside the same scheme, host and port is followed once;
/// any other redirect could carry the credential elsewhere and fails.
pub(crate) async fn post(
    http: &reqwest::Client,
    endpoint: &Url,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, UpstreamError> {
    let first = send(http, endpoint, headers, body).await?;
    if !first.status().is_redirection() {
        return Ok(first);
    }
    let target = same_origin_target(endpoint, &first)?;
    drop(first);
    let second = send(http, &target, headers, body).await?;
    if second.status().is_redirection() {
        return Err(UpstreamError::RedirectRejected);
    }
    Ok(second)
}

async fn send(
    http: &reqwest::Client,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, UpstreamError> {
    http.post(url.clone())
        .headers(headers.clone())
        .body(body.to_vec())
        .send()
        .await
        .map_err(|error| classify(&error))
}

/// The error itself is dropped: its text contains the URL, which may hold a secret.
pub(crate) fn classify(error: &reqwest::Error) -> UpstreamError {
    if error.is_connect() {
        UpstreamError::Unreachable
    } else if error.is_timeout() {
        UpstreamError::Timeout
    } else {
        UpstreamError::InvalidResponse
    }
}

fn same_origin_target(endpoint: &Url, response: &Response) -> Result<Url, UpstreamError> {
    let target = matches!(
        response.status(),
        StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
    )
    .then(|| response.headers().get(LOCATION))
    .flatten()
    .and_then(|location| location.to_str().ok())
    .and_then(|location| endpoint.join(location).ok())
    .and_then(|target| self::endpoint(target.as_str()).ok())
    .filter(|target| target.origin() == endpoint.origin());
    target.ok_or(UpstreamError::RedirectRejected)
}

/// What a 2xx or a 4xx with a JSON-RPC body said about the request. The result is not parsed
/// yet: parsing has a depth limit, and one hostile tool must not hide the others.
pub(crate) enum Answer {
    Result {
        /// The whole response as the server wrote it.
        message: String,
        result: Box<RawValue>,
    },
    Error {
        code: i64,
        message: String,
        data: Value,
    },
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    id: Value,
    result: Option<Box<RawValue>>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: Value,
}

/// The answer to request `id`. `budget` is what this and later responses of the same operation
/// may still use, `silence` how long an event stream may send nothing; no decoder is configured, so it counts exactly the bytes that get parsed.
pub(crate) async fn read_answer(
    response: Response,
    id: u64,
    budget: &mut usize,
    silence: Duration,
) -> Result<Answer, UpstreamError> {
    match response.status() {
        status if status.is_success() => {}
        StatusCode::UNAUTHORIZED => return Err(UpstreamError::Unauthorized),
        StatusCode::FORBIDDEN => return Err(UpstreamError::Forbidden),
        _ => return Err(UpstreamError::InvalidResponse),
    }
    reject_encoded(&response)?;
    match media_type(&response).as_deref() {
        Some("application/json") => {
            let body = read_body(response, budget).await?;
            answer_to(&body, id).ok_or(UpstreamError::InvalidResponse)
        }
        Some("text/event-stream") => read_stream(response, id, budget, silence).await,
        _ => Err(UpstreamError::InvalidResponse),
    }
}

/// The JSON-RPC error of a rejected request, which tells a modern server from an older one.
pub(crate) async fn read_rejection(response: Response) -> Option<Answer> {
    reject_encoded(&response).ok()?;
    let mut budget = MAX_REJECTION_BYTES;
    let body = read_body(response, &mut budget).await.ok()?;
    let message = serde_json::from_slice::<Message>(&body).ok()?;
    message.error.map(Answer::from)
}

/// Nothing asked for a compressed body, so one is an attempt to get past the limits.
pub(crate) fn reject_encoded(response: &Response) -> Result<(), UpstreamError> {
    match response.headers().get(CONTENT_ENCODING) {
        Some(encoding) if encoding != "identity" => Err(UpstreamError::InvalidResponse),
        _ => Ok(()),
    }
}

fn media_type(response: &Response) -> Option<String> {
    let value = response.headers().get(CONTENT_TYPE)?.to_str().ok()?;
    Some(value.split(';').next()?.trim().to_ascii_lowercase())
}

pub(crate) async fn read_body(
    mut response: Response,
    budget: &mut usize,
) -> Result<Vec<u8>, UpstreamError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| classify(&error))? {
        spend(budget, chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn spend(budget: &mut usize, bytes: usize) -> Result<(), UpstreamError> {
    *budget = budget
        .checked_sub(bytes)
        .ok_or(UpstreamError::ResponseTooLarge)?;
    Ok(())
}

/// Reads events until the answer. Notifications and server requests before it are ignored: this
/// client declares no capability a server could use.
async fn read_stream(
    mut response: Response,
    id: u64,
    budget: &mut usize,
    silence: Duration,
) -> Result<Answer, UpstreamError> {
    let mut events = EventParser::default();
    loop {
        let chunk = tokio::time::timeout(silence, response.chunk())
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(|error| classify(&error))?
            .ok_or(UpstreamError::InvalidResponse)?;
        spend(budget, chunk.len())?;
        for event in events.push(&chunk) {
            if let Some(answer) = answer_to(&event, id) {
                return Ok(answer);
            }
        }
    }
}

fn answer_to(message: &[u8], id: u64) -> Option<Answer> {
    let text = std::str::from_utf8(message).ok()?;
    let message = serde_json::from_str::<Message>(text).ok()?;
    if message.id.as_u64() != Some(id) {
        return None;
    }
    match message.error {
        Some(error) => Some(error.into()),
        None => message.result.map(|result| Answer::Result {
            message: text.to_owned(),
            result,
        }),
    }
}

impl From<RpcError> for Answer {
    fn from(error: RpcError) -> Self {
        Self::Error {
            code: error.code,
            message: error.message,
            data: error.data,
        }
    }
}

/// The `data` of Server-Sent Events, whatever way the stream is cut into chunks.
#[derive(Default)]
struct EventParser {
    line: Vec<u8>,
    data: Vec<u8>,
    after_carriage_return: bool,
}

impl EventParser {
    fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut events = Vec::new();
        for &byte in chunk {
            let continues_line_end = byte == b'\n' && self.after_carriage_return;
            self.after_carriage_return = byte == b'\r';
            if continues_line_end {
                continue;
            }
            if !matches!(byte, b'\r' | b'\n') {
                self.line.push(byte);
                continue;
            }
            let line = std::mem::take(&mut self.line);
            if line.is_empty() {
                if !self.data.is_empty() {
                    events.push(std::mem::take(&mut self.data));
                }
            } else if let Some(data) = line.strip_prefix(b"data:") {
                if !self.data.is_empty() {
                    self.data.push(b'\n');
                }
                self.data
                    .extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::{EventParser, endpoint};

    #[test]
    fn events_are_the_same_for_every_chunking() {
        let stream = b": comment\r\nevent: message\r\ndata: {\"a\":\r\ndata: 1}\r\n\r\n\
            data:second\n\nid: 7\nretry: 1\n\rdata: third\r\r";
        let expected: [&[u8]; 3] = [b"{\"a\":\n1}", b"second", b"third"];
        for size in 1..=stream.len() {
            let mut parser = EventParser::default();
            let events = stream
                .chunks(size)
                .flat_map(|chunk| parser.push(chunk))
                .collect::<Vec<_>>();
            assert_eq!(events, expected, "chunks of {size}");
        }
    }

    #[test]
    fn only_named_public_https_endpoints_are_accepted() {
        assert!(endpoint("https://mcp.example.com/mcp?tenant=1").is_ok());
        assert!(endpoint("https://mcp.example.com:8443/mcp").is_ok());
        for url in [
            "http://mcp.example.com/mcp",
            "https://user@mcp.example.com/mcp",
            "https://user:pass@mcp.example.com/mcp",
            "https://mcp.example.com/mcp#fragment",
            "https://93.184.215.14/mcp",
            "https://2130706433/mcp",
            "https://0x7f.1/mcp",
            "https://[::1]/mcp",
            "https://localhost/mcp",
            "https://LOCALHOST./mcp",
            "https://api.localhost/mcp",
            "https://printer.local/mcp",
            "https://metadata.google.internal/mcp",
            "file:///etc/passwd",
            "mcp",
        ] {
            assert!(endpoint(url).is_err(), "{url}");
        }
    }
}
