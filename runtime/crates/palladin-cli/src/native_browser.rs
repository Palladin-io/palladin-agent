use futures_util::stream::{FuturesUnordered, StreamExt};
use palladin_browser_bridge::target_probe::{
    TargetProbeOutcome, TargetProbeRequest, TargetProbeResult,
};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use palladin_browser_bridge::discovery::{
    BrowserSessionInfo, BrowserStatusRequest, BrowserStatusResult,
};
use palladin_browser_bridge::framing::{read_message, write_message};
use palladin_browser_bridge::local_transport::{
    LOCAL_TRANSPORT_PROTOCOL, LocalClientHandshake, LocalSecureFrame, LocalSessionError,
    accept_local_client,
};
use palladin_browser_bridge::secure_transport::{
    BrowserHostIdentity, HostSessionReady, INJECT_PROVIDER_PROTOCOL, SecureFrame,
    SecureTransportError,
};
use palladin_browser_bridge::{InjectionFormDefinition, validate_https_page_url};
use palladin_credential::wait::MAX_WAIT_MS;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroize;

use crate::browser::ChromeExtensionOrigin;
#[cfg(test)]
use crate::browser::local_socket_path;
use palladin_browser_bridge::routing::{session_socket_path, single_browser_socket};

mod capture;
mod deferred;
mod exchange;
#[cfg(test)]
mod lifecycle_tests;
mod live_flow;
mod multiplex;
mod negotiation;
mod passkey;
#[cfg(test)]
mod test_peer;
#[cfg(test)]
#[path = "../../palladin-inject/src/transport/test_socket_root.rs"]
mod test_socket_root;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const APPROVAL_TIMEOUT_MARGIN_MS: u64 = 30_000;
const GRANT_APPROVAL_TIMEOUT: Duration =
    Duration::from_millis(MAX_WAIT_MS + APPROVAL_TIMEOUT_MARGIN_MS);
const MAX_LOCAL_INJECT_VALIDITY: Duration = Duration::from_millis(MAX_WAIT_MS);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareRequest<'a> {
    pub protocol: &'static str,
    #[serde(rename = "type")]
    pub message_type: &'static str,
    pub nonce: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_tab_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<&'a str>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_form: Option<InjectionFormDefinition>,
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub nonce: Option<String>,
    pub current_url: Option<String>,
    pub outcome: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InjectFieldValue<'a> {
    pub entry_field_id: &'a str,
    pub value: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InjectRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continue_live: Option<bool>,
    pub protocol: &'static str,
    #[serde(rename = "type")]
    pub message_type: &'static str,
    pub transaction_id: &'a str,
    pub grant_id: &'a str,
    pub entry_id: &'a str,
    pub expected_domain: &'a str,
    pub form: &'a InjectionFormDefinition,
    pub values: Vec<InjectFieldValue<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalInjectCommand<'a> {
    protocol: &'static str,
    #[serde(rename = "type")]
    message_type: &'static str,
    not_after_monotonic_ns: String,
    request: &'a InjectRequest<'a>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InjectResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_ready: Option<palladin_browser_bridge::live_login::SubmitReady>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<palladin_browser_bridge::live_login::LiveContinuation>,
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub transaction_id: Option<String>,
    pub outcome: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnedPrepareRequest {
    #[serde(default, skip_serializing)]
    capture_mode: bool,
    /// Local-only, like `captureMode`: this operation arms one passkey sign-in.
    #[serde(default, skip_serializing)]
    passkey_mode: bool,
    protocol: String,
    #[serde(rename = "type")]
    message_type: String,
    nonce: String,
    #[serde(default)]
    target_tab_id: Option<u64>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live_detection: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnedInjectFieldValue {
    entry_field_id: String,
    value: String,
}

impl Drop for OwnedInjectFieldValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for OwnedInjectFieldValue {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnedInjectRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    continue_live: Option<bool>,
    protocol: String,
    #[serde(rename = "type")]
    message_type: String,
    transaction_id: String,
    grant_id: String,
    entry_id: String,
    expected_domain: String,
    form: InjectionFormDefinition,
    values: Vec<OwnedInjectFieldValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnedLocalInjectCommand {
    protocol: String,
    #[serde(rename = "type")]
    message_type: String,
    not_after_monotonic_ns: String,
    request: OwnedInjectRequest,
}

impl Drop for OwnedLocalInjectCommand {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for OwnedLocalInjectCommand {
    fn zeroize(&mut self) {
        self.request.zeroize();
    }
}

impl Drop for OwnedInjectRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for OwnedInjectRequest {
    fn zeroize(&mut self) {
        for value in &mut self.values {
            value.zeroize();
        }
    }
}

impl Serialize for OwnedInjectFieldValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("InjectFieldValue", 2)?;
        state.serialize_field("entryFieldId", &self.entry_field_id)?;
        state.serialize_field("value", &self.value)?;
        state.end()
    }
}

pub struct ExtensionClient {
    stream: UnixStream,
    session: palladin_browser_bridge::local_transport::LocalSecureSession,
}

pub struct SealedInject {
    frame: LocalSecureFrame,
    transaction_id: String,
}

impl ExtensionClient {
    pub async fn connect(
        root: &Path,
        identity: &BrowserHostIdentity,
    ) -> Result<Self, NativeBrowserError> {
        let path = single_browser_socket(root).map_err(|_| NativeBrowserError::Unavailable)?;
        validate_socket_path(&path)?;
        let mut stream = timeout(HANDSHAKE_TIMEOUT, UnixStream::connect(&path))
            .await
            .map_err(|_| NativeBrowserError::Unavailable)?
            .map_err(|_| NativeBrowserError::Unavailable)?;
        validate_peer(&stream)?;
        let (open, pending) = LocalClientHandshake::start(identity)?;
        timeout(HANDSHAKE_TIMEOUT, write_message(&mut stream, &open))
            .await
            .map_err(|_| NativeBrowserError::Unavailable)??;
        let ready: serde_json::Value = timeout(HANDSHAKE_TIMEOUT, read_message(&mut stream))
            .await
            .map_err(|_| NativeBrowserError::Unavailable)??;
        let session = pending.finish(&serde_json::to_value(&ready).unwrap())?;
        Ok(Self { stream, session })
    }

    pub async fn prepare(
        &mut self,
        nonce: &str,
        target_tab_id: Option<u64>,
        target_url: Option<&str>,
    ) -> Result<PrepareResult, NativeBrowserError> {
        let request = PrepareRequest {
            protocol: INJECT_PROVIDER_PROTOCOL,
            message_type: "prepare",
            nonce,
            target_tab_id,
            target_url,
        };
        let frame = self.session.seal(&request)?;
        timeout(OPERATION_TIMEOUT, write_message(&mut self.stream, &frame))
            .await
            .map_err(|_| NativeBrowserError::Unavailable)??;
        let response: LocalSecureFrame = timeout(OPERATION_TIMEOUT, read_message(&mut self.stream))
            .await
            .map_err(|_| NativeBrowserError::Unavailable)??;
        let result: PrepareResult = self.session.open(&response)?;
        validate_prepare_result(&result, nonce)?;
        Ok(result)
    }

    /// Seal the only plaintext-bearing request synchronously. Callers can then destroy every
    /// owned credential buffer before any socket write or response wait begins.
    pub fn seal_inject(
        &mut self,
        request: &InjectRequest<'_>,
        not_after_monotonic_ns: u64,
    ) -> Result<SealedInject, NativeBrowserError> {
        let command = LocalInjectCommand {
            protocol: LOCAL_TRANSPORT_PROTOCOL,
            message_type: "inject.forward",
            not_after_monotonic_ns: not_after_monotonic_ns.to_string(),
            request,
        };
        let frame = self.session.seal(&command)?;
        Ok(SealedInject {
            frame,
            transaction_id: request.transaction_id.to_owned(),
        })
    }

    pub async fn send_inject(
        &mut self,
        sealed: SealedInject,
        authorization_remaining: Duration,
    ) -> Result<InjectResult, NativeBrowserError> {
        let operation_timeout = OPERATION_TIMEOUT.min(authorization_remaining);
        if operation_timeout.is_zero() {
            return Err(NativeBrowserError::AuthorizationExpired);
        }
        let deadline = Instant::now() + operation_timeout;
        timeout_at(deadline, write_message(&mut self.stream, &sealed.frame))
            .await
            .map_err(|_| NativeBrowserError::AuthorizationExpired)??;
        let response: LocalSecureFrame = timeout_at(deadline, read_message(&mut self.stream))
            .await
            .map_err(|_| NativeBrowserError::AuthorizationExpired)??;
        let result: InjectResult = self.session.open(&response)?;
        validate_inject_result(&result, &sealed.transaction_id)?;
        Ok(result)
    }
}

pub async fn serve_native_host<R, W, F, G>(
    root: &Path,
    identity: &BrowserHostIdentity,
    extension_origin: ChromeExtensionOrigin,
    (mut native_input, mut native_output): (R, W),
    lifecycle_guard: F,
) -> Result<(), NativeBrowserError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    let offer = identity.offer();
    let _lifecycle = lifecycle_guard(HANDSHAKE_TIMEOUT)?;
    timeout(HANDSHAKE_TIMEOUT, write_message(&mut native_output, &offer))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    drop(_lifecycle);
    let open: serde_json::Value = timeout(HANDSHAKE_TIMEOUT, read_message(&mut native_input))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    let (ready, mut extension_session) = identity.accept(extension_origin.as_str(), &open)?;
    let _lifecycle = lifecycle_guard(HANDSHAKE_TIMEOUT)?;
    timeout(
        HANDSHAKE_TIMEOUT,
        write_message::<HostSessionReady>(&mut native_output, &ready),
    )
    .await
    .map_err(|_| NativeBrowserError::Unavailable)??;
    drop(_lifecycle);

    let lifecycle = lifecycle_guard(HANDSHAKE_TIMEOUT)?;
    let mode = negotiation::negotiate(
        &mut extension_session,
        &mut native_input,
        &mut native_output,
    )
    .await?;
    drop(lifecycle);
    let path = session_socket_path(root, &ready.session_id);
    let session_info = BrowserSessionInfo {
        browser_session: palladin_browser_bridge::routing::session_locator(&ready.session_id),
        concurrent: mode == negotiation::Mode::Multiplex,
    };
    let (listener, _guard) = bind_listener_at(&path)?;
    if mode == negotiation::Mode::Legacy {
        return serve_legacy_clients(
            &listener,
            identity,
            &mut extension_session,
            (&mut native_input, &mut native_output),
            &session_info,
            &lifecycle_guard,
        )
        .await;
    }
    let (connection, broker) = multiplex::BrowserConnection::new(extension_session);
    let broker = broker.run(&mut native_input, &mut native_output);
    tokio::pin!(broker);
    let mut clients = FuturesUnordered::new();
    loop {
        tokio::select! {
            result = &mut broker => return result,
            accepted = listener.accept(), if clients.len() < 32 => {
                let (local, _) = accepted.map_err(|_| NativeBrowserError::Unavailable)?;
                clients.push(serve_multiplex_client(local, identity, &connection, &session_info, &lifecycle_guard));
            }
            result = clients.next(), if !clients.is_empty() => {
                if matches!(result, Some(Err(NativeBrowserError::Revoked))) {
                    return Err(NativeBrowserError::Revoked);
                }
                // Correlated replies permit one failed/cancelled client to close
                // its own operation without invalidating another client's lease.
            }
        }
    }
}

/// Ends the host process without waiting for Tokio's blocking stdin read. The browser closes
/// stdin only after the process exits, so waiting would leave a dead host holding the port.
/// Drop secret owners before calling: destructors do not run.
pub fn exit_native_host(result: Result<(), NativeBrowserError>) -> ! {
    std::process::exit(i32::from(result.is_err()))
}

async fn serve_legacy_clients<R, W, F, G>(
    listener: &UnixListener,
    identity: &BrowserHostIdentity,
    session: &mut palladin_browser_bridge::secure_transport::HostSecureSession,
    (input, output): (&mut R, &mut W),
    session_info: &BrowserSessionInfo,
    lifecycle_guard: &F,
) -> Result<(), NativeBrowserError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    loop {
        let mut idle_byte = [0_u8; 1];
        let (mut local, _) = tokio::select! {
            accepted = listener.accept() => accepted.map_err(|_| NativeBrowserError::Unavailable)?,
            incoming = tokio::io::AsyncReadExt::read(input, &mut idle_byte) => {
                return match incoming { Ok(0) => Ok(()), _ => Err(NativeBrowserError::InvalidMessage) };
            }
        };
        let (mut local_session, prepare) =
            match prepare_local_client(&mut local, identity, session_info, lifecycle_guard).await {
                Ok(Some(prepared)) => prepared,
                Ok(None) => continue,
                Err(NativeBrowserError::Revoked) => return Err(NativeBrowserError::Revoked),
                Err(_) => continue,
            };
        let prepare = match prepare {
            LocalRequest::Prepare(prepare) => prepare,
            LocalRequest::Probe(probe) => {
                let response = local_session.seal(&TargetProbeResult {
                    protocol: INJECT_PROVIDER_PROTOCOL.into(),
                    message_type: "target.probe.result".into(),
                    nonce: probe.nonce,
                    outcome: TargetProbeOutcome::Unavailable,
                })?;
                timeout(HANDSHAKE_TIMEOUT, write_message(&mut local, &response))
                    .await
                    .map_err(|_| NativeBrowserError::Unavailable)??;
                continue;
            }
        };
        let mut exchange = exchange::BrowserExchange::Direct {
            session,
            input,
            output,
        };
        // Legacy replies have no operation correlation. An uncertain response
        // terminates this channel; it cannot be reused for the next client.
        serve_prepared_client(
            &mut local,
            &mut local_session,
            &mut exchange,
            &prepare,
            lifecycle_guard,
        )
        .await?;
    }
}

async fn serve_multiplex_client<F, G>(
    mut local: UnixStream,
    identity: &BrowserHostIdentity,
    connection: &multiplex::BrowserConnection,
    session_info: &BrowserSessionInfo,
    lifecycle_guard: &F,
) -> Result<(), NativeBrowserError>
where
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    let Some((mut session, prepare)) =
        prepare_local_client(&mut local, identity, session_info, lifecycle_guard).await?
    else {
        return Ok(());
    };
    let mut exchange: exchange::BrowserExchange<'_, tokio::io::Empty, tokio::io::Sink> =
        exchange::BrowserExchange::Multiplex(connection.operation()?);
    let prepare = match prepare {
        LocalRequest::Prepare(prepare) => prepare,
        LocalRequest::Probe(probe) => {
            let _lifecycle = lifecycle_guard(OPERATION_TIMEOUT)?;
            let queued = exchange.enqueue(&probe, None)?;
            let response: TargetProbeResult = exchange.receive(queued, &local).await?;
            if response.protocol != INJECT_PROVIDER_PROTOCOL
                || response.message_type != "target.probe.result"
                || response.nonce != probe.nonce
            {
                return Err(NativeBrowserError::InvalidMessage);
            }
            let frame = session.seal(&response)?;
            timeout(OPERATION_TIMEOUT, write_message(&mut local, &frame))
                .await
                .map_err(|_| NativeBrowserError::Unavailable)??;
            return Ok(());
        }
    };
    serve_prepared_client(
        &mut local,
        &mut session,
        &mut exchange,
        &prepare,
        lifecycle_guard,
    )
    .await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LocalRequest {
    Probe(TargetProbeRequest),
    Prepare(OwnedPrepareRequest),
}

async fn prepare_local_client<F, G>(
    local: &mut UnixStream,
    identity: &BrowserHostIdentity,
    session_info: &BrowserSessionInfo,
    lifecycle_guard: &F,
) -> Result<
    Option<(
        palladin_browser_bridge::local_transport::LocalSecureSession,
        LocalRequest,
    )>,
    NativeBrowserError,
>
where
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    validate_peer(local)?;
    let local_open: serde_json::Value = timeout(HANDSHAKE_TIMEOUT, read_message(local))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    let (local_ready, mut local_session) = match accept_local_client(identity, &local_open) {
        Ok(accepted) => accepted,
        Err(error) => {
            if error == SecureTransportError::UnsupportedProtocol {
                let _ = timeout(
                    HANDSHAKE_TIMEOUT,
                    write_message(local, &LocalSessionError::unsupported_protocol()),
                )
                .await;
            }
            // A reset replaces the identity, so current clients can no longer authenticate here.
            // Surface the revocation; a wrong client alone must not end a valid host.
            drop(lifecycle_guard(HANDSHAKE_TIMEOUT)?);
            return Err(error.into());
        }
    };
    let _lifecycle = lifecycle_guard(HANDSHAKE_TIMEOUT)?;
    timeout(HANDSHAKE_TIMEOUT, write_message(local, &local_ready))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    drop(_lifecycle);

    let local_frame: LocalSecureFrame = timeout(OPERATION_TIMEOUT, read_message(local))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum InitialRequest {
        Status(BrowserStatusRequest),
        Operation(LocalRequest),
    }
    let request: InitialRequest = local_session.open(&local_frame)?;
    let prepare = match request {
        InitialRequest::Operation(request) => request,
        InitialRequest::Status(status) => {
            if status.protocol != LOCAL_TRANSPORT_PROTOCOL || !valid_nonce(&status.nonce) {
                return Err(NativeBrowserError::InvalidMessage);
            }
            let lifecycle = lifecycle_guard(HANDSHAKE_TIMEOUT)?;
            let frame = local_session.seal(&BrowserStatusResult {
                protocol: LOCAL_TRANSPORT_PROTOCOL.into(),
                message_type: "browser.status.result".into(),
                nonce: status.nonce,
                session: session_info.clone(),
            })?;
            timeout(HANDSHAKE_TIMEOUT, write_message(local, &frame))
                .await
                .map_err(|_| NativeBrowserError::Unavailable)??;
            drop(lifecycle);
            return Ok(None);
        }
    };
    match &prepare {
        LocalRequest::Prepare(request) => validate_prepare(request)?,
        LocalRequest::Probe(request) => {
            if request.protocol != INJECT_PROVIDER_PROTOCOL
                || !valid_nonce(&request.nonce)
                || !(1..=9_007_199_254_740_991).contains(&request.target_tab_id)
                || validate_https_page_url(&request.target_url).is_err()
            {
                return Err(NativeBrowserError::InvalidMessage);
            }
        }
    }
    Ok(Some((local_session, prepare)))
}

async fn serve_prepared_client<R, W, F, G>(
    local: &mut UnixStream,
    local_session: &mut palladin_browser_bridge::local_transport::LocalSecureSession,
    exchange: &mut exchange::BrowserExchange<'_, R, W>,
    prepare: &OwnedPrepareRequest,
    lifecycle_guard: &F,
) -> Result<(), NativeBrowserError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    let lifecycle = lifecycle_guard(OPERATION_TIMEOUT)?;
    let queued = exchange.enqueue(prepare, None)?;
    let response: PrepareResponse = exchange.receive(queued, local).await?;
    let prepared = decode_prepare_response(response, prepare)?;
    validate_prepare_result(&prepared, &prepare.nonce)?;
    let local_response = local_session.seal(&prepared)?;
    timeout(OPERATION_TIMEOUT, write_message(local, &local_response))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    drop(lifecycle);
    if prepared.outcome != "ready" {
        return Ok(());
    }
    if prepare.capture_mode {
        return capture::serve_capture(local, local_session, exchange, prepare, lifecycle_guard)
            .await;
    }
    if prepare.passkey_mode {
        return passkey::serve_passkey(local, local_session, exchange, lifecycle_guard).await;
    }
    live_flow::serve_inject_flow_with(
        local,
        local_session,
        exchange,
        (prepare, &prepared),
        lifecycle_guard,
    )
    .await
}

fn validate_prepare(request: &OwnedPrepareRequest) -> Result<(), NativeBrowserError> {
    let valid_target = match (request.target_tab_id, request.target_url.as_deref()) {
        (None, None) => true,
        (Some(tab_id), Some(url)) => {
            (1..=9_007_199_254_740_991).contains(&tab_id) && validate_https_page_url(url).is_ok()
        }
        _ => false,
    };
    if request.protocol != INJECT_PROVIDER_PROTOCOL
        || request.message_type != "prepare"
        || !valid_nonce(&request.nonce)
        || !valid_target
        || (request.capture_mode
            && (request.target_tab_id.is_none() || request.live_detection != Some(false)))
        || (request.passkey_mode && (request.capture_mode || request.live_detection == Some(true)))
        || (request.live_detection == Some(true) && request.target_tab_id.is_none())
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    Ok(())
}

fn validate_prepare_result(result: &PrepareResult, nonce: &str) -> Result<(), NativeBrowserError> {
    let valid_outcome = matches!(
        result.outcome.as_str(),
        "ready"
            | "provider-unavailable"
            | "target-tab-unavailable"
            | "target-tab-busy"
            | "target-url-mismatch"
            | "invalid-request"
            | "unsupported-live-detection"
    );
    if result.protocol != INJECT_PROVIDER_PROTOCOL
        || result.message_type != "prepare.result"
        || !valid_outcome
        || result.nonce.as_deref() != Some(nonce)
        || (result.outcome == "ready" && result.current_url.is_none())
        || (result.outcome != "ready" && result.current_url.is_some())
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    Ok(())
}

fn validate_inject_request(request: &OwnedInjectRequest) -> Result<(), NativeBrowserError> {
    if request.protocol != INJECT_PROVIDER_PROTOCOL
        || request.message_type != "inject"
        || !valid_identifier(&request.transaction_id)
        || !valid_identifier(&request.grant_id)
        || !valid_identifier(&request.entry_id)
        || request.expected_domain.is_empty()
        || request.expected_domain.len() > 253
        || (if request.continue_live == Some(true) {
            palladin_browser_bridge::live_login::validate_live_form(&request.form)
        } else {
            request.form.validate()
        })
        .is_err()
        || palladin_browser_bridge::live_login::is_deferred(&request.form)
            != request.expires_at.is_some()
        || request
            .expires_at
            .is_some_and(|expiry| deferred::epoch_ms().map_or(true, |now| expiry <= now))
        || request.values.is_empty()
        || request.values.len() > 16
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    let form_ids: BTreeSet<&str> = request.form.field_ids().collect();
    let mut value_ids = BTreeSet::new();
    if request.values.iter().any(|value| {
        value.value.is_empty()
            || value.value.len() > 64 * 1024
            || !form_ids.contains(value.entry_field_id.as_str())
            || !value_ids.insert(value.entry_field_id.as_str())
    }) || value_ids != form_ids
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    Ok(())
}

fn validate_local_inject_command(
    command: &OwnedLocalInjectCommand,
) -> Result<Duration, NativeBrowserError> {
    if command.protocol != LOCAL_TRANSPORT_PROTOCOL || command.message_type != "inject.forward" {
        return Err(NativeBrowserError::InvalidMessage);
    }
    validate_inject_request(&command.request)?;
    let remaining = authorization_remaining_until(&command.not_after_monotonic_ns)?;
    if remaining > MAX_LOCAL_INJECT_VALIDITY {
        return Err(NativeBrowserError::InvalidMessage);
    }
    Ok(remaining)
}

fn authorization_remaining_until(value: &str) -> Result<Duration, NativeBrowserError> {
    authorization_remaining_from(parse_not_after_monotonic_ns(value)?)
}

fn parse_not_after_monotonic_ns(value: &str) -> Result<u64, NativeBrowserError> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    value
        .parse::<u64>()
        .map_err(|_| NativeBrowserError::InvalidMessage)
}

fn authorization_remaining_from(not_after: u64) -> Result<Duration, NativeBrowserError> {
    let now = monotonic_now_ns()?;
    let remaining = not_after
        .checked_sub(now)
        .filter(|remaining| *remaining != 0)
        .ok_or(NativeBrowserError::AuthorizationExpired)?;
    Ok(Duration::from_nanos(remaining))
}

type MonotonicNow = fn() -> Result<u64, NativeBrowserError>;

struct MonotonicDeadlineWriter<W, N = MonotonicNow> {
    inner: W,
    not_after_monotonic_ns: u64,
    monotonic_now: N,
}

impl<W> MonotonicDeadlineWriter<W, MonotonicNow> {
    fn new(inner: W, not_after_monotonic_ns: u64) -> Self {
        Self {
            inner,
            not_after_monotonic_ns,
            monotonic_now: monotonic_now_ns,
        }
    }
}

impl<W, N> MonotonicDeadlineWriter<W, N>
where
    N: Fn() -> Result<u64, NativeBrowserError>,
{
    fn ensure_authorized(&self) -> io::Result<()> {
        match (self.monotonic_now)() {
            Ok(now) if now < self.not_after_monotonic_ns => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "browser authorization expired",
            )),
        }
    }

    #[cfg(test)]
    fn with_clock(inner: W, not_after_monotonic_ns: u64, monotonic_now: N) -> Self {
        Self {
            inner,
            not_after_monotonic_ns,
            monotonic_now,
        }
    }
}

impl<W, N> tokio::io::AsyncWrite for MonotonicDeadlineWriter<W, N>
where
    W: tokio::io::AsyncWrite + Unpin,
    N: Fn() -> Result<u64, NativeBrowserError> + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.ensure_authorized() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut this.inner).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.ensure_authorized() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut this.inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(context)
    }
}

/// This is the final secret-forwarding gate. The caller holds the shared lifecycle lock, and the
/// clock check occurs inside this helper immediately before the first extension write is polled.
async fn write_authorized_extension_frame<W>(
    writer: &mut W,
    frame: &SecureFrame,
    not_after_monotonic_ns: &str,
) -> Result<Instant, NativeBrowserError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let timer_sample = Instant::now();
    let not_after_monotonic_ns = parse_not_after_monotonic_ns(not_after_monotonic_ns)?;
    let authorization_remaining = authorization_remaining_from(not_after_monotonic_ns)?;
    let deadline = timer_sample + OPERATION_TIMEOUT.min(authorization_remaining);
    let mut guarded_writer = MonotonicDeadlineWriter::new(writer, not_after_monotonic_ns);
    let write = write_message(&mut guarded_writer, frame);
    tokio::pin!(write);
    let timer = tokio::time::sleep_until(deadline);
    tokio::pin!(timer);
    tokio::select! {
        biased;
        _ = &mut timer => return Err(NativeBrowserError::AuthorizationExpired),
        result = &mut write => result?,
    }
    Ok(deadline)
}

/// Read the system-wide Unix monotonic clock shared by the CLI and Native Messaging host.
pub fn monotonic_now_ns() -> Result<u64, NativeBrowserError> {
    let now = nix::time::ClockId::CLOCK_MONOTONIC
        .now()
        .map_err(|_| NativeBrowserError::AuthorizationClockUnavailable)?;
    let seconds = u64::try_from(now.tv_sec())
        .map_err(|_| NativeBrowserError::AuthorizationClockUnavailable)?;
    let nanoseconds = u64::try_from(now.tv_nsec())
        .map_err(|_| NativeBrowserError::AuthorizationClockUnavailable)?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(nanoseconds))
        .ok_or(NativeBrowserError::AuthorizationClockUnavailable)
}

/// Convert an already sampled monotonic time and remaining authorization into a not-after. The
/// caller samples before reading the remaining lease so this conversion can only narrow it.
pub fn monotonic_not_after_ns(
    sampled_now_ns: u64,
    authorization_remaining: Duration,
) -> Result<u64, NativeBrowserError> {
    let remaining_ns = u64::try_from(authorization_remaining.as_nanos())
        .map_err(|_| NativeBrowserError::AuthorizationExpired)?;
    if remaining_ns == 0 || authorization_remaining > MAX_LOCAL_INJECT_VALIDITY {
        return Err(NativeBrowserError::AuthorizationExpired);
    }
    sampled_now_ns
        .checked_add(remaining_ns)
        .ok_or(NativeBrowserError::AuthorizationExpired)
}

fn validate_inject_result(
    result: &InjectResult,
    transaction_id: &str,
) -> Result<(), NativeBrowserError> {
    let valid_outcome = matches!(
        result.outcome.as_str(),
        "injected"
            | "submit-ready"
            | "rejected"
            | "no-password-field"
            | "no-submit-control"
            | "origin-mismatch"
            | "insecure-origin"
            | "ambiguous-form"
            | "provider-unavailable"
            | "stale-form-map"
    );
    if result.protocol != INJECT_PROVIDER_PROTOCOL
        || result.message_type != "inject.result"
        || result.transaction_id.as_deref() != Some(transaction_id)
        || !valid_outcome
        || (result.outcome != "injected" && result.continuation.is_some())
        || (result.outcome == "submit-ready") != result.submit_ready.is_some()
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    Ok(())
}

fn valid_nonce(value: &str) -> bool {
    (32..=128).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

#[cfg(test)]
async fn bind_local_listener(
    root: &Path,
) -> Result<(UnixListener, SocketGuard), NativeBrowserError> {
    bind_listener_at(&local_socket_path(root))
}

fn bind_listener_at(path: &Path) -> Result<(UnixListener, SocketGuard), NativeBrowserError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let listener = UnixListener::bind(path).map_err(|_| NativeBrowserError::Unavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| NativeBrowserError::UnsafeSocket)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| NativeBrowserError::UnsafeSocket)?;
    if !metadata.file_type().is_socket()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(NativeBrowserError::UnsafeSocket);
    }
    let guard = SocketGuard {
        path: path.to_owned(),
        inode: metadata.ino(),
    };
    Ok((listener, guard))
}

fn validate_socket_path(path: &Path) -> Result<(), NativeBrowserError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let metadata = std::fs::symlink_metadata(path).map_err(|_| NativeBrowserError::Unavailable)?;
    if !metadata.file_type().is_socket()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(NativeBrowserError::UnsafeSocket);
    }
    Ok(())
}

fn validate_peer(stream: &UnixStream) -> Result<(), NativeBrowserError> {
    let credentials = stream
        .peer_cred()
        .map_err(|_| NativeBrowserError::UnsafeSocket)?;
    if credentials.uid() != nix::unistd::geteuid().as_raw() {
        return Err(NativeBrowserError::UnsafeSocket);
    }
    Ok(())
}

struct SocketGuard {
    path: PathBuf,
    inode: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;

        if std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| metadata.ino() == self.inode)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Error)]
pub enum NativeBrowserError {
    #[error("the authenticated Palladin Chrome extension is unavailable")]
    Unavailable,
    #[error("the authenticated browser message is invalid")]
    InvalidMessage,
    #[error("the local browser host socket is unsafe")]
    UnsafeSocket,
    #[error("the authenticated browser host authorization was revoked")]
    Revoked,
    #[error("the authenticated browser authorization expired")]
    AuthorizationExpired,
    #[error("the authenticated browser authorization clock is unavailable")]
    AuthorizationClockUnavailable,
    #[error(transparent)]
    Framing(#[from] palladin_browser_bridge::framing::FramingError),
    #[error(transparent)]
    Secure(#[from] palladin_browser_bridge::secure_transport::SecureTransportError),
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    use super::test_socket_root::socket_root;
    use super::*;

    fn host_identity() -> BrowserHostIdentity {
        BrowserHostIdentity::from_secret_slice(&[41_u8; 64]).expect("host identity")
    }

    #[test]
    fn session_offer_is_exact_and_value_free() {
        let identity = host_identity();
        let json = serde_json::to_value(identity.offer()).expect("offer json");
        assert_eq!(json.as_object().expect("object").len(), 4);
        assert_eq!(json["protocol"], "palladin.inject-provider.v2");
        assert_eq!(json["type"], "session.offer");
        assert_eq!(json["signatureSuiteId"], "palladin-ed25519-mldsa65-v1");
        assert_eq!(json["hostSigningPublicKey"], identity.public_key());
    }

    #[tokio::test]
    async fn native_handshake_is_bound_to_the_selected_browser_argument() {
        use palladin_browser_bridge::secure_transport::{ExtensionSessionOpen, verify_host_ready};

        let extension_kem = palladin_crypto::XWingKeyPair::generate().expect("extension key");
        let open = ExtensionSessionOpen {
            protocol: "palladin.inject-provider.v2".to_owned(),
            message_type: "session.open".to_owned(),
            extension_nonce: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [24_u8; 32],
            ),
            extension_kem_public_key: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                extension_kem.public_key(),
            ),
        };
        for selected in crate::browser::CHROME_EXTENSION_ORIGINS {
            let root = tempfile::tempdir().expect("temporary root");
            let identity = host_identity();
            let origin = ChromeExtensionOrigin::from_native_arguments(
                [std::ffi::OsString::from(selected)].into_iter(),
            )
            .expect("allowlisted Chrome argument");
            let (host_io, mut extension_io) = tokio::io::duplex(16 * 1024);
            let host = serve_native_host(
                root.path(),
                &identity,
                origin,
                tokio::io::split(host_io),
                |_| Ok(()),
            );
            let extension = async {
                let offer: serde_json::Value =
                    read_message(&mut extension_io).await.expect("offer");
                assert_eq!(offer["hostSigningPublicKey"], identity.public_key());
                write_message(&mut extension_io, &open).await.expect("open");
                let ready: serde_json::Value =
                    read_message(&mut extension_io).await.expect("ready");
                verify_host_ready(selected, &offer, &open, &extension_kem, &ready)
                    .expect("signature for invoking extension");
                for other in [
                    "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/",
                    "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/",
                    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
                ] {
                    if other != *selected {
                        assert!(
                            verify_host_ready(other, &offer, &open, &extension_kem, &ready)
                                .is_err()
                        );
                    }
                }
            };
            timeout(Duration::from_secs(2), async {
                tokio::select! {
                    result = host => panic!("host ended before handshake verification: {result:?}"),
                    () = extension => {},
                }
            })
            .await
            .expect("bounded handshake");
        }
    }

    #[tokio::test]
    async fn native_host_closes_a_v1_extension_session_without_fallback() {
        let root = tempfile::tempdir().expect("temporary root");
        let identity = host_identity();
        let origin = ChromeExtensionOrigin::from_native_arguments(
            [std::ffi::OsString::from(
                crate::browser::CHROME_EXTENSION_ORIGINS[0],
            )]
            .into_iter(),
        )
        .expect("allowlisted Chrome argument");
        let (host_io, mut extension_io) = tokio::io::duplex(16 * 1024);
        let host = serve_native_host(
            root.path(),
            &identity,
            origin,
            tokio::io::split(host_io),
            |_| Ok(()),
        );
        let extension = async {
            let _: serde_json::Value = read_message(&mut extension_io).await.expect("offer");
            write_message(
                &mut extension_io,
                &serde_json::json!({"protocol":"palladin.inject-provider.v1","type":"session.open",
                    "extensionNonce":"ISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhISE",
                    "extensionEphemeralPublicKey":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"}),
            )
            .await
            .expect("v1 open");
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(host, extension)
        })
        .await
        .expect("bounded handshake");
        assert!(matches!(
            result,
            Err(NativeBrowserError::Secure(
                SecureTransportError::UnsupportedProtocol
            ))
        ));
    }

    #[derive(Default)]
    struct CountingWriter {
        bytes_written: usize,
    }

    impl tokio::io::AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.bytes_written += buffer.len();
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PendingThenReadyWriter {
        ready: Arc<AtomicBool>,
        polls: Arc<AtomicUsize>,
        bytes_written: Arc<AtomicUsize>,
        first_poll: Arc<tokio::sync::Notify>,
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl tokio::io::AsyncWrite for PendingThenReadyWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if !self.ready.load(Ordering::SeqCst) {
                *self.waker.lock().expect("waker lock") = Some(context.waker().clone());
                self.first_poll.notify_one();
                return Poll::Pending;
            }
            self.bytes_written.fetch_add(buffer.len(), Ordering::SeqCst);
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn valid_form() -> InjectionFormDefinition {
        InjectionFormDefinition {
            version: 1,
            steps: vec![palladin_browser_bridge::InjectionFormStep {
                fields: vec![palladin_browser_bridge::InjectionFormField {
                    entry_field_id: "credential.password".to_owned(),
                    selector: "#password".to_owned(),
                    control: palladin_browser_bridge::InjectionControl::Password,
                }],
                submit: palladin_browser_bridge::InjectionSubmit {
                    action: palladin_browser_bridge::InjectionSubmitKind::Click,
                    selector: "#submit".to_owned(),
                },
                wait_for: None,
            }],
        }
    }

    fn owned_inject_request() -> OwnedInjectRequest {
        OwnedInjectRequest {
            expires_at: None,
            continue_live: None,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "inject".to_owned(),
            transaction_id: "transaction-1".to_owned(),
            grant_id: "grant-1".to_owned(),
            entry_id: "entry-1".to_owned(),
            expected_domain: "example.test".to_owned(),
            form: valid_form(),
            values: vec![OwnedInjectFieldValue {
                entry_field_id: "credential.password".to_owned(),
                value: "fixture-sensitive-value".to_owned(),
            }],
        }
    }

    #[test]
    fn host_operation_window_covers_maximum_grant_approval_wait_with_margin() {
        assert!(GRANT_APPROVAL_TIMEOUT > Duration::from_millis(MAX_WAIT_MS));
        assert_eq!(
            GRANT_APPROVAL_TIMEOUT,
            Duration::from_millis(MAX_WAIT_MS + APPROVAL_TIMEOUT_MARGIN_MS)
        );
        assert!(OPERATION_TIMEOUT < GRANT_APPROVAL_TIMEOUT);
    }

    #[test]
    fn old_extension_prepare_rejection_reports_incompatibility_instead_of_closing_transport() {
        let request = OwnedPrepareRequest {
            capture_mode: false,
            passkey_mode: false,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "prepare".to_owned(),
            nonce: "a".repeat(64),
            target_tab_id: Some(7),
            target_url: Some("https://example.test/login".to_owned()),
            live_detection: Some(true),
        };
        let response = serde_json::json!({"protocol": INJECT_PROVIDER_PROTOCOL,
            "type":"inject.result", "transactionId":null, "outcome":"rejected"});
        let result = decode_prepare_response(
            serde_json::from_value(response).expect("response shape"),
            &request,
        )
        .expect("bounded compatibility result");
        assert_eq!(result.outcome, "unsupported-live-detection");
        assert_eq!(result.nonce.as_deref(), Some(request.nonce.as_str()));
        assert!(result.current_url.is_none());
        for response in [
            serde_json::json!({"protocol": "wrong", "type":"inject.result", "transactionId":null, "outcome":"rejected"}),
            serde_json::json!({"protocol": INJECT_PROVIDER_PROTOCOL, "type":"inject.result", "transactionId":"another-operation", "outcome":"rejected"}),
            serde_json::json!({"protocol": INJECT_PROVIDER_PROTOCOL, "type":"inject.result", "transactionId":null, "outcome":"injected"}),
        ] {
            assert!(
                decode_prepare_response(
                    serde_json::from_value(response).expect("response shape"),
                    &request
                )
                .is_err()
            );
        }
    }

    #[test]
    fn invalid_prepare_and_inject_results_fail_closed() {
        let bad_prepare = PrepareResult {
            live_form: None,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "prepare.result".to_owned(),
            nonce: Some("A".repeat(32)),
            current_url: Some("https://example.test".to_owned()),
            outcome: "unexpected".to_owned(),
        };
        assert!(validate_prepare_result(&bad_prepare, &"A".repeat(32)).is_err());

        let missing_transaction = InjectResult {
            submit_ready: None,
            continuation: None,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "inject.result".to_owned(),
            transaction_id: None,
            outcome: "injected".to_owned(),
        };
        assert!(validate_inject_result(&missing_transaction, "tx").is_err());

        let stale_map = InjectResult {
            submit_ready: None,
            continuation: None,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "inject.result".to_owned(),
            transaction_id: Some("tx".to_owned()),
            outcome: "stale-form-map".to_owned(),
        };
        assert!(validate_inject_result(&stale_map, "tx").is_ok());

        let mut identifiers = owned_inject_request();
        identifiers.transaction_id = "transaction.v1".to_owned();
        identifiers.grant_id = "grant:1".to_owned();
        identifiers.entry_id = "entry_1".to_owned();
        assert!(validate_inject_request(&identifiers).is_ok());
    }

    #[test]
    fn decrypted_owned_field_value_has_explicit_zeroization() {
        let mut request = OwnedInjectRequest {
            expires_at: None,
            continue_live: None,
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "inject".to_owned(),
            transaction_id: "transaction-1".to_owned(),
            grant_id: "grant-1".to_owned(),
            entry_id: "entry-1".to_owned(),
            expected_domain: "example.test".to_owned(),
            form: InjectionFormDefinition {
                version: 1,
                steps: Vec::new(),
            },
            values: vec![OwnedInjectFieldValue {
                entry_field_id: "credential.password".to_owned(),
                value: "fixture-sensitive-value".to_owned(),
            }],
        };
        request.zeroize();
        assert!(request.values[0].value.is_empty());
        assert_eq!(request.values[0].entry_field_id, "credential.password");
    }

    #[tokio::test]
    async fn sealed_inject_has_no_plaintext_owner_lifetime() {
        let identity = BrowserHostIdentity::from_secret_slice(&[31_u8; 64]).unwrap();
        let (open, pending) = LocalClientHandshake::start(&identity).expect("client open");
        let (ready, _host_session) =
            accept_local_client(&identity, &serde_json::to_value(&open).unwrap())
                .expect("host accept");
        let session = pending
            .finish(&serde_json::to_value(&ready).unwrap())
            .expect("client session");
        let (stream, _peer) = UnixStream::pair().expect("socket pair");
        let mut client = ExtensionClient { stream, session };
        let sealed = {
            let sensitive = "fixture-sensitive-value".to_owned();
            let form = InjectionFormDefinition {
                version: 1,
                steps: vec![palladin_browser_bridge::InjectionFormStep {
                    fields: vec![palladin_browser_bridge::InjectionFormField {
                        entry_field_id: "credential.password".to_owned(),
                        selector: "#password".to_owned(),
                        control: palladin_browser_bridge::InjectionControl::Password,
                    }],
                    submit: palladin_browser_bridge::InjectionSubmit {
                        action: palladin_browser_bridge::InjectionSubmitKind::Click,
                        selector: "#submit".to_owned(),
                    },
                    wait_for: None,
                }],
            };
            let request = InjectRequest {
                expires_at: None,
                continue_live: None,
                protocol: INJECT_PROVIDER_PROTOCOL,
                message_type: "inject",
                transaction_id: "transaction-1",
                grant_id: "grant-1",
                entry_id: "entry-1",
                expected_domain: "example.test",
                form: &form,
                values: vec![InjectFieldValue {
                    entry_field_id: "credential.password",
                    value: &sensitive,
                }],
            };
            let not_after = monotonic_now_ns()
                .and_then(|now| monotonic_not_after_ns(now, Duration::from_secs(1)))
                .expect("deadline");
            client
                .seal_inject(&request, not_after)
                .expect("seal inject")
        };
        let encoded = serde_json::to_string(&sealed.frame).expect("sealed frame");
        assert!(!encoded.contains("fixture-sensitive-value"));
        assert_eq!(sealed.transaction_id, "transaction-1");
    }

    #[tokio::test]
    async fn fully_queued_local_inject_expires_before_host_forward_and_wipes() {
        let identity = BrowserHostIdentity::from_secret_slice(&[37_u8; 64]).unwrap();
        let (open, pending) = LocalClientHandshake::start(&identity).expect("client open");
        let (ready, mut host_session) =
            accept_local_client(&identity, &serde_json::to_value(&open).unwrap())
                .expect("host accept");
        let mut client_session = pending
            .finish(&serde_json::to_value(&ready).unwrap())
            .expect("client session");
        let (mut sender, mut receiver) = UnixStream::pair().expect("socket pair");
        let form = valid_form();
        let request = InjectRequest {
            expires_at: None,
            continue_live: None,
            protocol: INJECT_PROVIDER_PROTOCOL,
            message_type: "inject",
            transaction_id: "transaction-queued",
            grant_id: "grant-queued",
            entry_id: "entry-queued",
            expected_domain: "example.test",
            form: &form,
            values: vec![InjectFieldValue {
                entry_field_id: "credential.password",
                value: "fixture-sensitive-queued-value",
            }],
        };
        let deadline = monotonic_now_ns()
            .and_then(|now| monotonic_not_after_ns(now, Duration::from_millis(20)))
            .expect("deadline");
        let command = LocalInjectCommand {
            protocol: LOCAL_TRANSPORT_PROTOCOL,
            message_type: "inject.forward",
            not_after_monotonic_ns: deadline.to_string(),
            request: &request,
        };
        let frame = client_session.seal(&command).expect("seal command");

        write_message(&mut sender, &frame)
            .await
            .expect("fully queue frame");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let frame: LocalSecureFrame = read_message(&mut receiver).await.expect("queued frame");
        let mut command: OwnedLocalInjectCommand =
            host_session.open(&frame).expect("decrypt queued command");
        let authorization = validate_local_inject_command(&command);
        assert!(matches!(
            authorization,
            Err(NativeBrowserError::AuthorizationExpired)
        ));
        let extension_frame = SecureFrame {
            protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
            message_type: "secure".to_owned(),
            session_id: "test-session".to_owned(),
            sequence: "0".to_owned(),
            ciphertext: "AA".to_owned(),
        };
        let mut extension_output = CountingWriter::default();
        assert!(matches!(
            write_authorized_extension_frame(
                &mut extension_output,
                &extension_frame,
                &command.not_after_monotonic_ns,
            )
            .await,
            Err(NativeBrowserError::AuthorizationExpired)
        ));
        command.zeroize();
        assert_eq!(extension_output.bytes_written, 0);
        assert!(command.request.values[0].value.is_empty());
    }

    #[tokio::test]
    async fn deadline_writer_refuses_ready_second_poll_after_expiry() {
        use tokio::io::AsyncWriteExt;

        let ready = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        let bytes_written = Arc::new(AtomicUsize::new(0));
        let first_poll = Arc::new(tokio::sync::Notify::new());
        let waker = Arc::new(Mutex::new(None));
        let clock = Arc::new(AtomicU64::new(100));
        let deadline = 200;
        let writer = PendingThenReadyWriter {
            ready: ready.clone(),
            polls: polls.clone(),
            bytes_written: bytes_written.clone(),
            first_poll: first_poll.clone(),
            waker: waker.clone(),
        };
        let writer_clock = clock.clone();
        let write = tokio::spawn(async move {
            let mut guarded = MonotonicDeadlineWriter::with_clock(writer, deadline, move || {
                Ok(writer_clock.load(Ordering::SeqCst))
            });
            guarded.write_all(b"fixture-frame").await
        });

        tokio::time::timeout(Duration::from_secs(1), first_poll.notified())
            .await
            .expect("first pending poll");
        clock.store(deadline, Ordering::SeqCst);
        ready.store(true, Ordering::SeqCst);
        waker
            .lock()
            .expect("waker lock")
            .take()
            .expect("pending waker")
            .wake();

        let error = write
            .await
            .expect("writer task")
            .expect_err("expired write must fail");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert_eq!(bytes_written.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn local_inject_deadline_is_canonical_and_bounded() {
        let now = monotonic_now_ns().expect("clock");
        let mut command = OwnedLocalInjectCommand {
            protocol: LOCAL_TRANSPORT_PROTOCOL.to_owned(),
            message_type: "inject.forward".to_owned(),
            not_after_monotonic_ns: format!("0{}", now + 1_000_000_000),
            request: owned_inject_request(),
        };
        assert!(matches!(
            validate_local_inject_command(&command),
            Err(NativeBrowserError::InvalidMessage)
        ));
        command.not_after_monotonic_ns = (monotonic_now_ns().expect("clock")
            + u64::try_from((MAX_LOCAL_INJECT_VALIDITY + Duration::from_secs(1)).as_nanos())
                .expect("bounded duration"))
        .to_string();
        assert!(matches!(
            validate_local_inject_command(&command),
            Err(NativeBrowserError::InvalidMessage)
        ));
        assert!(matches!(
            monotonic_not_after_ns(now, MAX_LOCAL_INJECT_VALIDITY + Duration::from_nanos(1)),
            Err(NativeBrowserError::AuthorizationExpired)
        ));
    }

    #[tokio::test]
    async fn cli_and_host_complete_mutually_authenticated_prepare_over_socket() {
        let root = socket_root();
        let identity = BrowserHostIdentity::from_secret_slice(&[41_u8; 64]).unwrap();
        let (listener, _guard) = bind_local_listener(root.path()).await.expect("listener");
        let host_identity = BrowserHostIdentity::from_secret_slice(&[41_u8; 64]).unwrap();
        let host = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let open: serde_json::Value = read_message(&mut socket).await.expect("open");
            let (ready, mut session) =
                accept_local_client(&host_identity, &open).expect("authenticate client");
            write_message(&mut socket, &ready).await.expect("ready");
            let frame: LocalSecureFrame = read_message(&mut socket).await.expect("frame");
            let prepare: OwnedPrepareRequest = session.open(&frame).expect("prepare");
            validate_prepare(&prepare).expect("valid prepare");
            assert_eq!(prepare.target_tab_id, Some(7));
            assert_eq!(
                prepare.target_url.as_deref(),
                Some("https://example.test/login")
            );
            let result = PrepareResult {
                live_form: None,
                protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
                message_type: "prepare.result".to_owned(),
                nonce: Some(prepare.nonce),
                current_url: Some("https://example.test/login".to_owned()),
                outcome: "ready".to_owned(),
            };
            let frame = session.seal(&result).expect("seal result");
            write_message(&mut socket, &frame).await.expect("result");
        });
        let mut client = ExtensionClient::connect(root.path(), &identity)
            .await
            .expect("client");
        let nonce = "A".repeat(32);
        let result = client
            .prepare(&nonce, Some(7), Some("https://example.test/login"))
            .await
            .expect("prepare result");
        assert_eq!(result.outcome, "ready");
        assert_eq!(
            result.current_url.as_deref(),
            Some("https://example.test/login")
        );
        host.await.expect("host task");
    }

    #[tokio::test]
    async fn host_answers_a_v1_cli_with_session_error_and_the_cli_asks_for_an_update() {
        let identity = BrowserHostIdentity::from_secret_slice(&[41_u8; 64]).unwrap();
        let session_info = BrowserSessionInfo {
            browser_session: "a".repeat(32),
            concurrent: true,
        };
        let (mut host_side, mut cli_side) = UnixStream::pair().expect("socket pair");
        let host = prepare_local_client(&mut host_side, &identity, &session_info, &|_| Ok(()));
        let v1_cli = async {
            write_message(
                &mut cli_side,
                &serde_json::json!({"protocol":"palladin.browser-host-ipc.v1","type":"session.open",
                    "clientNonce":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE",
                    "clientEphemeralPublicKey":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
                    "clientSignature":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQ"}),
            )
            .await
            .expect("v1 open");
            let answer: serde_json::Value = read_message(&mut cli_side).await.expect("answer");
            answer
        };
        let (result, answer) = tokio::join!(host, v1_cli);
        assert!(matches!(
            result,
            Err(NativeBrowserError::Secure(
                SecureTransportError::UnsupportedProtocol
            ))
        ));
        assert_eq!(
            answer,
            serde_json::to_value(LocalSessionError::unsupported_protocol()).unwrap()
        );

        let (_, pending) = LocalClientHandshake::start(&identity).expect("client open");
        let error = NativeBrowserError::from(pending.finish(&answer).unwrap_err());
        assert!(
            error
                .to_string()
                .contains("update Palladin and reload the Palladin browser extension")
        );
    }

    #[tokio::test]
    async fn fake_socket_with_wrong_host_identity_is_rejected() {
        let root = socket_root();
        let identity = BrowserHostIdentity::from_secret_slice(&[43_u8; 64]).unwrap();
        let attacker = BrowserHostIdentity::from_secret_slice(&[47_u8; 64]).unwrap();
        let (listener, _guard) = bind_local_listener(root.path()).await.expect("listener");
        let fake_host = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let open: serde_json::Value = read_message(&mut socket).await.expect("open");
            assert!(accept_local_client(&attacker, &open).is_err());
        });
        assert!(
            ExtensionClient::connect(root.path(), &identity)
                .await
                .is_err()
        );
        fake_host.await.expect("fake host task");
    }
}

// Older extensions reject unknown prepare fields using their generic Inject
// rejection shape. Report that exact known shape without disguising it as EOF.
#[derive(Deserialize)]
#[serde(untagged)]
enum PrepareResponse {
    Prepared(PrepareResult),
    Rejected(InjectResult),
}

fn decode_prepare_response(
    response: PrepareResponse,
    request: &OwnedPrepareRequest,
) -> Result<PrepareResult, NativeBrowserError> {
    match response {
        PrepareResponse::Prepared(prepared) => Ok(prepared),
        PrepareResponse::Rejected(rejected)
            if request.live_detection == Some(true)
                && rejected.protocol == INJECT_PROVIDER_PROTOCOL
                && rejected.message_type == "inject.result"
                && rejected.transaction_id.is_none()
                && rejected.outcome == "rejected" =>
        {
            Ok(PrepareResult {
                protocol: INJECT_PROVIDER_PROTOCOL.to_owned(),
                message_type: "prepare.result".to_owned(),
                nonce: Some(request.nonce.clone()),
                current_url: None,
                live_form: None,
                outcome: "unsupported-live-detection".to_owned(),
            })
        }
        _ => Err(NativeBrowserError::InvalidMessage),
    }
}
