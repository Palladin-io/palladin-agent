//! Receives the one answer of a sign-in from the browser on this machine (RFC 8252).

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::{Authorization, SignInError, UpstreamError};

/// The port in the client document; some providers accept only an address that is written there.
const KNOWN_PORT: u16 = 47632;
const PATH: &str = "/callback";
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 32;

pub struct Loopback {
    listener: TcpListener,
    port: u16,
}

type Answer = Result<SecretString, SignInError>;

impl Loopback {
    pub async fn open() -> Result<Self, SignInError> {
        let failed = |_| SignInError::Failed(UpstreamError::InvalidConfiguration);
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, KNOWN_PORT)).await {
            Ok(listener) => listener,
            Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(failed)?,
        };
        let port = listener.local_addr().map_err(failed)?.port();
        Ok(Self { listener, port })
    }

    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{PATH}", self.port)
    }

    /// Waits for the code of `authorization`. Requests that are not about it change nothing: any
    /// page and any program on this machine can send some.
    pub async fn code(self, authorization: Arc<Authorization>) -> Answer {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    if let Ok((stream, _)) = accepted {
                        let authorization = Arc::clone(&authorization);
                        connections.spawn(async move {
                            tokio::time::timeout(
                                REQUEST_TIMEOUT,
                                serve(stream, self.port, &authorization),
                            )
                            .await
                            .ok()
                            .flatten()
                        });
                    }
                }
                Some(served) = connections.join_next() => {
                    if let Ok(Some(answer)) = served {
                        return answer;
                    }
                }
            }
        }
    }
}

async fn serve(mut stream: TcpStream, port: u16, authorization: &Authorization) -> Option<Answer> {
    let mut request = Zeroizing::new(Vec::with_capacity(MAX_REQUEST_BYTES));
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        if request.len() >= MAX_REQUEST_BYTES || stream.read_buf(&mut *request).await.ok()? == 0 {
            return None;
        }
    }
    let answer = query(&request, port).and_then(|query| authorization.code_of(query));
    let (status, text) = match &answer {
        Some(Ok(_)) => (
            "200 OK",
            "Palladin received the sign-in. You can close this window.",
        ),
        Some(Err(_)) => (
            "200 OK",
            "The sign-in did not succeed. You can close this window.",
        ),
        None => ("404 Not Found", "Nothing is here."),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    // The browser may be gone already; the code counts anyway.
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
    answer
}

/// The query of a `GET` of the callback at exactly this address.
fn query(request: &[u8], port: u16) -> Option<&str> {
    let mut lines = std::str::from_utf8(request).ok()?.split("\r\n");
    let target = lines.next()?.strip_prefix("GET ")?;
    let target = target.strip_suffix(" HTTP/1.1")?;
    let mut hosts = lines.filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    });
    let host = hosts.next()?;
    // Another name for this address would mean that a web page reaches it with its own origin.
    if host != format!("127.0.0.1:{port}") || hosts.next().is_some() {
        return None;
    }
    target.strip_prefix(PATH)?.strip_prefix('?')
}
