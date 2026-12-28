//! Just enough HTTP/1.1 to misbehave on purpose.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Clone, Debug)]
pub struct Request {
    pub http_method: String,
    pub path: String,
    /// Lowercase names.
    pub headers: BTreeMap<String, String>,
    pub raw_body: Vec<u8>,
    /// The JSON body, or null.
    pub body: Value,
}

impl Request {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    #[must_use]
    pub fn host(&self) -> &str {
        self.header("host").unwrap_or_default()
    }

    /// The JSON-RPC method.
    #[must_use]
    pub fn method(&self) -> Option<&str> {
        self.body["method"].as_str()
    }

    /// Whether `text` was sent in any header or in the body.
    #[must_use]
    pub fn contains(&self, text: &str) -> bool {
        self.path.contains(text)
            || self.headers.values().any(|value| value.contains(text))
            || String::from_utf8_lossy(&self.raw_body).contains(text)
    }
}

#[derive(Clone, Debug)]
pub enum Chunk {
    Bytes(Vec<u8>),
    Pause(Duration),
}

/// A scripted answer. Without a status the connection closes instead of answering.
#[derive(Clone, Debug)]
pub struct Reply {
    status: Option<u16>,
    headers: Vec<(String, String)>,
    chunks: Vec<Chunk>,
}

impl Reply {
    #[must_use]
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: Some(status),
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            chunks: vec![Chunk::Bytes(body.into())],
        }
    }

    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self {
            status: Some(status),
            headers: Vec::new(),
            chunks: Vec::new(),
        }
    }

    /// The JSON body, so that a script can change one field of an answer.
    #[must_use]
    pub fn json_body(&self) -> Value {
        match self.chunks.first() {
            Some(Chunk::Bytes(body)) => serde_json::from_slice(body).unwrap_or_default(),
            _ => Value::Null,
        }
    }

    #[must_use]
    pub fn json(status: u16, body: &Value) -> Self {
        Self::new(status, "application/json", body.to_string())
    }

    #[must_use]
    pub fn result(id: &Value, result: Value) -> Self {
        Self::json(
            200,
            &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        )
    }

    #[must_use]
    pub fn error(status: u16, id: &Value, code: i64, message: &str) -> Self {
        Self::json(
            status,
            &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
        )
    }

    #[must_use]
    pub fn redirect(status: u16, location: &str) -> Self {
        Self::empty(status).with_header("Location", location)
    }

    /// Sends the headers at once and the body after a pause.
    #[must_use]
    pub fn after(mut self, pause: Duration) -> Self {
        self.chunks.insert(0, Chunk::Pause(pause));
        self
    }

    /// An event stream that sends each chunk as it is.
    #[must_use]
    pub fn stream(chunks: Vec<Chunk>) -> Self {
        Self {
            status: Some(200),
            headers: vec![("Content-Type".to_owned(), "text/event-stream".to_owned())],
            chunks,
        }
    }

    /// Reads the request, then closes the connection without a byte.
    #[must_use]
    pub fn hang_up() -> Self {
        Self {
            status: None,
            headers: Vec::new(),
            chunks: Vec::new(),
        }
    }

    /// Reads the request and stays silent.
    #[must_use]
    pub fn silence() -> Self {
        Self {
            chunks: vec![Chunk::Pause(Duration::from_secs(3600))],
            ..Self::hang_up()
        }
    }

    #[must_use]
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// A plain HTTP server on loopback, for a scripted Palladin API.
pub async fn serve_plain(
    answer: impl Fn(Request) -> Reply + Send + Sync + 'static,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let answer = std::sync::Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = std::sync::Arc::clone(&answer);
            tokio::spawn(async move { serve(stream, |request| answer(request)).await });
        }
    });
    address
}

pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    answer: impl Fn(Request) -> Reply,
) {
    while let Some(request) = read_request(&mut stream).await {
        let reply = answer(request);
        match write_reply(&mut stream, reply).await {
            Ok(true) => {}
            _ => break,
        }
    }
    let _ = stream.shutdown().await;
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Request> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head.lines();
    let mut start = lines.next()?.split(' ');
    let (http_method, path) = (start.next()?.to_owned(), start.next()?.to_owned());
    let headers = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
        .collect::<BTreeMap<_, _>>();
    let length = headers
        .get("content-length")
        .and_then(|length| length.parse().ok())
        .unwrap_or(0);
    let mut raw_body = vec![0; length];
    stream.read_exact(&mut raw_body).await.ok()?;
    Some(Request {
        http_method,
        path,
        headers,
        body: serde_json::from_slice(&raw_body).unwrap_or_default(),
        raw_body,
    })
}

/// Whether the connection can serve another request.
async fn write_reply<S: AsyncWrite + Unpin>(stream: &mut S, reply: Reply) -> std::io::Result<bool> {
    let sized = match reply.chunks.as_slice() {
        [] => Some(0),
        [Chunk::Bytes(body)] => Some(body.len()),
        _ => None,
    };
    if let Some(status) = reply.status {
        let mut head = format!("HTTP/1.1 {status} Synthetic\r\n");
        for (name, value) in &reply.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        match sized {
            Some(length) => head.push_str(&format!("Content-Length: {length}\r\n\r\n")),
            None => head.push_str("Connection: close\r\n\r\n"),
        }
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
    }
    for chunk in reply.chunks {
        match chunk {
            Chunk::Bytes(bytes) => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
            }
            Chunk::Pause(duration) => tokio::time::sleep(duration).await,
        }
    }
    Ok(reply.status.is_some() && sized.is_some())
}
