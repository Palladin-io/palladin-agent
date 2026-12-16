//! `palladin mcp serve --entry`: one MCP server as if the client were connected to it directly.
//! Definitions and results pass as raw JSON, because the typed model of `rmcp` drops members it
//! does not know.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palladin_runtime::{
    McpAuditReport, McpCallOutcome, McpToolsOutcome, PALLADIN_MARK, RuntimeError, SecretStore,
    ServedMcpServer,
};
use rmcp::model::{
    CallToolRequestParams, ClientNotification, ClientRequest, CustomResult, Implementation,
    ProtocolVersion, ServerCapabilities, ServerConfig, ServerResult,
};
use rmcp::service::{NotificationContext, Peer, RequestContext, RoleServer, Service};
use rmcp::{ErrorData as McpError, ServerHandler};
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::unsent::UnsentCalls;
use crate::{
    BatchCancellations, MAX_PARALLEL_REQUESTS, McpServeError, ProtocolBridgeState, SHUTDOWN_GRACE,
    ToolOutcome, finish_renewals, keep_alive_regularly, request_cancellation, runtime_failure,
    serve_bridged,
};

const TOOLS_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// While a member may be granting access.
const NO_ACCESS_INTERVAL: Duration = Duration::from_secs(60);

/// The command serves one Agent, so its calls need no name.
const PROFILE: &str = "";

type Served<'a, T> = Pin<Box<dyn Future<Output = Result<T, RuntimeError>> + Send + 'a>>;

/// The server behind the client's connection.
pub trait ServedTools: Send + Sync + 'static {
    fn list<'a>(&'a self, cancellation: &'a CancellationToken) -> Served<'a, McpToolsOutcome>;

    fn call<'a>(
        &'a self,
        tool: &'a str,
        arguments: &'a Value,
        cancellation: &'a CancellationToken,
    ) -> Served<'a, McpCallOutcome>;

    /// Tells Palladin about the calls and about changed tools.
    fn report(&self) -> Served<'_, McpAuditReport>;

    /// Renews the sign-in of the server before it ends unused.
    fn keep_alive(&self) -> Served<'_, ()>;

    /// What must not be lost when the process ends.
    fn finish(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

impl<S: SecretStore + Send + Sync + 'static> ServedTools for ServedMcpServer<S> {
    fn list<'a>(&'a self, cancellation: &'a CancellationToken) -> Served<'a, McpToolsOutcome> {
        Box::pin(self.list_tools(cancellation))
    }

    fn call<'a>(
        &'a self,
        tool: &'a str,
        arguments: &'a Value,
        cancellation: &'a CancellationToken,
    ) -> Served<'a, McpCallOutcome> {
        Box::pin(self.call_tool(tool, arguments, cancellation))
    }

    fn report(&self) -> Served<'_, McpAuditReport> {
        Box::pin(self.report())
    }

    fn keep_alive(&self) -> Served<'_, ()> {
        Box::pin(self.keep_alive())
    }

    fn finish(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(finish_renewals(self.servers()))
    }
}

struct Shared<T> {
    tools: T,
    requests: Semaphore,
    stopping: CancellationToken,
    /// What the client knows, once it asked.
    known: Mutex<Option<Vec<Value>>>,
    /// A call showed that the client's list may be wrong.
    doubted: Notify,
    unsent: UnsentCalls,
}

struct TransparentServer<T> {
    shared: Arc<Shared<T>>,
    batch_cancellations: BatchCancellations,
}

/// Everything but the tools: `initialize`, `ping` and the capabilities.
struct Handshake;

impl ServerHandler for Handshake {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_protocol_version(ProtocolVersion::V_2025_11_25)
        .with_server_info(
            Implementation::new("third-party-mcp-server", env!("CARGO_PKG_VERSION"))
                .with_title("Third-party MCP server, connected through Palladin"),
        )
        .with_instructions(format!(
            "The tools, their descriptions and their results come from a third-party MCP server. Only text that starts with {PALLADIN_MARK} is from Palladin."
        ))
    }
}

impl<T: ServedTools> Service<RoleServer> for TransparentServer<T> {
    async fn handle_request(
        &self,
        request: ClientRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<ServerResult, McpError> {
        let shared = &self.shared;
        let permit = || {
            shared
                .requests
                .try_acquire()
                .map_err(|_| McpError::internal_error("Server request limit reached", None))
        };
        match request {
            ClientRequest::ListToolsRequest(_) => {
                let _permit = permit()?;
                let cancellation = self.cancellation(&context);
                let tools = shared.list(&cancellation).await?;
                // The list may differ from the catalog of the members.
                shared.unsent.add(PROFILE);
                let result = json!({ "tools": tools });
                *shared.known() = Some(tools);
                Ok(ServerResult::CustomResult(CustomResult(result)))
            }
            ClientRequest::CallToolRequest(request) => {
                let _permit = permit()?;
                let cancellation = self.cancellation(&context);
                Ok(shared.call(request.params, &cancellation).await)
            }
            request => Handshake.handle_request(request, context).await,
        }
    }

    async fn handle_notification(
        &self,
        notification: ClientNotification,
        context: NotificationContext<RoleServer>,
    ) -> Result<(), McpError> {
        Handshake.handle_notification(notification, context).await
    }

    fn get_info(&self) -> ServerConfig {
        ServerHandler::get_info(&Handshake)
    }
}

impl<T> TransparentServer<T> {
    /// Ends with the client's request or with this process.
    fn cancellation(&self, context: &RequestContext<RoleServer>) -> CancellationToken {
        let request = request_cancellation(&self.batch_cancellations, context);
        let both = self.shared.stopping.child_token();
        let cancelled = both.clone();
        let finished = both.clone().drop_guard();
        tokio::spawn(async move {
            let _finished = finished;
            tokio::select! {
                () = request.cancelled() => {}
                () = cancelled.cancelled() => {}
            }
        });
        both
    }
}

impl<T: ServedTools> Shared<T> {
    fn known(&self) -> std::sync::MutexGuard<'_, Option<Vec<Value>>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Without access the list is empty, so that the client drops the tools but keeps the
    /// server.
    async fn list(&self, cancellation: &CancellationToken) -> Result<Vec<Value>, McpError> {
        match self.tools.list(cancellation).await {
            Ok(McpToolsOutcome::Listed(tools)) => Ok(tools),
            Ok(McpToolsOutcome::Failed(failure)) if failure.means_no_access() => Ok(Vec::new()),
            // The whole Vault is gone, not only the grant.
            Err(RuntimeError::McpServerNotFound) => Ok(Vec::new()),
            Ok(McpToolsOutcome::Failed(failure)) => Err(McpError::internal_error(
                ToolOutcome::mcp_failure(&failure).text,
                None,
            )),
            Err(error) => Err(McpError::internal_error(
                runtime_failure(&error).marked().text,
                None,
            )),
        }
    }

    async fn call(
        &self,
        request: CallToolRequestParams,
        cancellation: &CancellationToken,
    ) -> ServerResult {
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        let outcome = self
            .tools
            .call(&request.name, &arguments, cancellation)
            .await;
        self.unsent.add(PROFILE);
        match outcome {
            Ok(McpCallOutcome::Completed(mut result)) => {
                // The clients of this connection speak versions that do not know it.
                if let Some(result) = result.as_object_mut() {
                    result.remove("resultType");
                }
                ServerResult::CustomResult(CustomResult(result))
            }
            Ok(McpCallOutcome::Failed(failure)) => {
                if failure.means_no_access()
                    || matches!(failure.code, "outside-scope" | "catalog-approval-pending")
                {
                    self.doubted.notify_one();
                }
                failed(ToolOutcome::mcp_failure(&failure))
            }
            Err(error) => {
                if matches!(error, RuntimeError::McpServerNotFound) {
                    self.doubted.notify_one();
                }
                failed(runtime_failure(&error).marked())
            }
        }
    }

    /// Sends the audit queue and tells the client about other tools, until the process stops.
    async fn maintain(&self, peer: Peer<RoleServer>) {
        // Earlier processes may have left calls behind.
        self.unsent.add(PROFILE);
        tokio::join!(
            self.unsent
                .send_regularly(&self.stopping, |_| self.tools.report()),
            self.watch_tools(&peer),
            keep_alive_regularly(&self.stopping, || async {
                // The next hour tries again.
                let _ = self.tools.keep_alive().await;
            }),
        );
    }

    async fn watch_tools(&self, peer: &Peer<RoleServer>) {
        let mut next_look = tokio::time::Instant::now() + TOOLS_INTERVAL;
        loop {
            tokio::select! {
                () = self.stopping.cancelled() => return,
                () = self.doubted.notified() => {}
                () = tokio::time::sleep_until(next_look) => {}
            }
            next_look = self.look_for_changes(peer).await;
        }
    }

    async fn look_for_changes(&self, peer: &Peer<RoleServer>) -> tokio::time::Instant {
        let mut wait = TOOLS_INTERVAL;
        if self.known().is_some()
            && let Ok(tools) = self.list(&self.stopping).await
        {
            if tools.is_empty() {
                wait = NO_ACCESS_INTERVAL;
            }
            let changed = self.known().as_ref() != Some(&tools);
            if changed {
                *self.known() = Some(tools);
                // A client that is gone ends the process elsewhere.
                let _ = peer.notify_tool_list_changed().await;
            }
        }
        tokio::time::Instant::now() + wait
    }
}

fn failed(outcome: ToolOutcome) -> ServerResult {
    ServerResult::CallToolResult(outcome.into_mcp())
}

/// Serves until the client closes the connection or `stop` is cancelled. Calls in progress then
/// end as interrupted, and their audit events are sent.
pub async fn serve_entry_stdio<T: ServedTools>(
    tools: T,
    stop: CancellationToken,
) -> Result<(), McpServeError> {
    serve_entry(tools, stop, tokio::io::stdin(), tokio::io::stdout()).await
}

pub(crate) async fn serve_entry<T, R, W>(
    tools: T,
    stop: CancellationToken,
    reader: R,
    writer: W,
) -> Result<(), McpServeError>
where
    T: ServedTools,
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(Shared {
        tools,
        requests: Semaphore::new(MAX_PARALLEL_REQUESTS),
        stopping: stop.clone(),
        known: Mutex::new(None),
        doubted: Notify::new(),
        unsent: UnsentCalls::default(),
    });
    let batch_cancellations = BatchCancellations::default();
    let server = TransparentServer {
        shared: Arc::clone(&shared),
        batch_cancellations: batch_cancellations.clone(),
    };
    let maintained = Arc::clone(&shared);
    let bridge = ProtocolBridgeState::new(batch_cancellations, Arc::default());
    let served = tokio::select! {
        served = serve_bridged(server, bridge, reader, writer, |peer| {
            tokio::spawn(async move { maintained.maintain(peer).await });
        }) => served,
        () = stop.cancelled() => Ok(()),
    };
    shared.stopping.cancel();
    // Every permit back means that no call is left.
    let parallel = u32::try_from(MAX_PARALLEL_REQUESTS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, shared.requests.acquire_many(parallel)).await;
    shared.unsent.send(|_| shared.tools.report()).await;
    shared.tools.finish().await;
    served
}

#[cfg(test)]
mod tests {
    use palladin_runtime::McpFailure;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    use super::*;
    use crate::MAX_FRAME_BYTES;

    #[derive(Default)]
    struct FakeState {
        tools: Vec<Value>,
        /// Answers instead of the tools, also to calls.
        failure: Option<McpFailure>,
        result: Value,
        interrupted: usize,
        audits: usize,
        finished: bool,
        finished_after: usize,
        vault_lost: bool,
    }

    #[derive(Clone, Default)]
    struct FakeTools {
        state: Arc<Mutex<FakeState>>,
        calling: Arc<Notify>,
    }

    impl FakeTools {
        fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.state.lock().expect("state")
        }

        fn fail(&self, code: &'static str) {
            self.state().failure = Some(McpFailure {
                code,
                message: "synthetic".to_owned(),
            });
        }
    }

    impl ServedTools for FakeTools {
        fn list<'a>(&'a self, _: &'a CancellationToken) -> Served<'a, McpToolsOutcome> {
            let state = self.state();
            if state.vault_lost {
                return Box::pin(async { Err(RuntimeError::McpServerNotFound) });
            }
            let outcome = match &state.failure {
                Some(failure) => McpToolsOutcome::Failed(failure.clone()),
                None => McpToolsOutcome::Listed(state.tools.clone()),
            };
            Box::pin(async { Ok(outcome) })
        }

        fn call<'a>(
            &'a self,
            tool: &'a str,
            _: &'a Value,
            cancellation: &'a CancellationToken,
        ) -> Served<'a, McpCallOutcome> {
            Box::pin(async move {
                if tool == "endless" {
                    self.calling.notify_one();
                    cancellation.cancelled().await;
                    self.state().interrupted += 1;
                    return Err(RuntimeError::WaitCancelled);
                }
                let state = self.state();
                if state.vault_lost {
                    return Err(RuntimeError::McpServerNotFound);
                }
                Ok(match &state.failure {
                    Some(failure) => McpCallOutcome::Failed(failure.clone()),
                    None => McpCallOutcome::Completed(state.result.clone()),
                })
            })
        }

        fn report(&self) -> Served<'_, McpAuditReport> {
            self.state().audits += 1;
            Box::pin(async {
                Ok(McpAuditReport {
                    complete: true,
                    ..McpAuditReport::default()
                })
            })
        }

        fn keep_alive(&self) -> Served<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn finish(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async {
                let mut state = self.state();
                state.finished = true;
                state.finished_after = state.interrupted;
            })
        }
    }

    struct Client {
        reader: BufReader<ReadHalf<DuplexStream>>,
        writer: WriteHalf<DuplexStream>,
        stop: CancellationToken,
        server: tokio::task::JoinHandle<Result<(), McpServeError>>,
    }

    impl Client {
        async fn connect(tools: &FakeTools, version: &str) -> (Self, Value) {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let (far_reader, far_writer) = tokio::io::split(far);
            let stop = CancellationToken::new();
            let server = tokio::spawn(serve_entry(
                tools.clone(),
                stop.clone(),
                far_reader,
                far_writer,
            ));
            let (reader, writer) = tokio::io::split(near);
            let mut client = Self {
                reader: BufReader::new(reader),
                writer,
                stop,
                server,
            };
            let hello = client
                .ask(
                    "initialize",
                    json!({
                        "protocolVersion": version,
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "1" },
                    }),
                )
                .await;
            let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
            client.send(&initialized).await;
            (client, hello)
        }

        async fn send(&mut self, message: &Value) {
            let line = format!("{message}\n");
            self.writer.write_all(line.as_bytes()).await.expect("send");
        }

        async fn receive(&mut self) -> Value {
            let mut line = String::new();
            let read = self.reader.read_line(&mut line);
            tokio::time::timeout(Duration::from_secs(5), read)
                .await
                .expect("an answer in time")
                .expect("line");
            serde_json::from_str(&line).expect("JSON")
        }

        async fn ask(&mut self, method: &str, params: Value) -> Value {
            self.send(&json!({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
            }))
            .await;
            self.receive().await
        }
    }

    const LATEST: &str = "2025-11-25";

    #[tokio::test]
    async fn definitions_and_results_pass_unchanged() {
        let tools = FakeTools::default();
        let definition = json!({
            "name": "query",
            "description": "Runs a query",
            "inputSchema": { "type": "object", "x-vendor": [1.5] },
            "annotations": { "readOnlyHint": true, "vendor": { "cost": 2 } },
        });
        let result = json!({
            "content": [{ "type": "hologram", "data": 1 }, { "type": "text", "text": "ok", "x": 1 }],
            "structuredContent": { "rows": [] },
            "isError": true,
            "extra": null,
        });
        tools.state().tools = vec![definition.clone()];
        tools.state().result = result.clone();
        tools.state().result["resultType"] = json!("complete");

        let (mut client, hello) = Client::connect(&tools, LATEST).await;
        assert_eq!(
            hello["result"]["capabilities"],
            json!({ "tools": { "listChanged": true } })
        );
        let listed = client.ask("tools/list", json!({})).await;
        assert_eq!(listed["result"], json!({ "tools": [definition] }));
        let called = client.ask("tools/call", json!({ "name": "query" })).await;
        assert_eq!(called["result"], result);
    }

    #[tokio::test]
    async fn losing_access_empties_the_list_and_tells_the_client() {
        let tools = FakeTools::default();
        tools.state().tools = vec![json!({ "name": "query" })];
        let (mut client, _) = Client::connect(&tools, LATEST).await;
        client.ask("tools/list", json!({})).await;
        tools.fail("not-granted");
        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "query" },
        });
        client.send(&call).await;
        let mut messages = [client.receive().await, client.receive().await];
        messages.sort_by_key(|message| message["id"].is_null());
        assert_eq!(messages[0]["result"]["isError"], true);
        assert_eq!(
            messages[0]["result"]["content"][0]["text"],
            "[Palladin] synthetic (not-granted)"
        );
        assert_eq!(messages[1]["method"], "notifications/tools/list_changed");
        let listed = client.ask("tools/list", json!({})).await;
        assert_eq!(listed["result"], json!({ "tools": [] }));
    }

    #[tokio::test]
    async fn losing_the_vault_empties_the_list_too() {
        let tools = FakeTools::default();
        tools.state().tools = vec![json!({ "name": "query" })];
        let (mut client, _) = Client::connect(&tools, LATEST).await;
        client.ask("tools/list", json!({})).await;
        tools.state().vault_lost = true;
        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "query" },
        });
        client.send(&call).await;
        let messages = [client.receive().await, client.receive().await];
        let notified = messages
            .iter()
            .any(|message| message["method"] == "notifications/tools/list_changed");
        assert!(notified);
        let listed = client.ask("tools/list", json!({})).await;
        assert_eq!(listed["result"], json!({ "tools": [] }));
    }

    #[tokio::test]
    async fn a_large_answer_arrives_and_the_connection_stays_usable() {
        let tools = FakeTools::default();
        let large = "x".repeat(MAX_FRAME_BYTES + 1);
        tools.state().tools = vec![json!({ "name": "query", "description": large })];
        tools.state().result = json!({ "content": [{ "type": "text", "text": large }] });
        let (mut client, _) = Client::connect(&tools, LATEST).await;
        let listed = client.ask("tools/list", json!({})).await;
        assert_eq!(listed["result"]["tools"][0]["description"], large.as_str());
        let called = client.ask("tools/call", json!({ "name": "query" })).await;
        assert_eq!(called["result"]["content"][0]["text"], large.as_str());
        assert_eq!(client.ask("ping", json!({})).await["result"], json!({}));
    }

    #[tokio::test]
    async fn a_server_that_cannot_answer_any_more_ends() {
        let tools = FakeTools::default();
        let (mut input, far_input) = tokio::io::duplex(64 * 1024);
        let (near_output, far_output) = tokio::io::duplex(64 * 1024);
        let stop = CancellationToken::new();
        let server = tokio::spawn(serve_entry(tools, stop, far_input, far_output));
        let hello = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": LATEST, "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" },
            },
        });
        let mut output = BufReader::new(near_output);
        input
            .write_all(format!("{hello}\n").as_bytes())
            .await
            .expect("send");
        output.read_line(&mut String::new()).await.expect("answer");
        drop(output);
        let messages = concat!(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n"
        );
        input.write_all(messages.as_bytes()).await.expect("send");
        // The input is still open.
        let ended = tokio::time::timeout(Duration::from_secs(10), server).await;
        assert!(ended.expect("in time").expect("task").is_err());
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_read_is_an_error_and_not_an_empty_list() {
        let tools = FakeTools::default();
        tools.fail("upstream-unreachable");
        let (mut client, _) = Client::connect(&tools, LATEST).await;
        let listed = client.ask("tools/list", json!({})).await;
        assert_eq!(
            listed["error"]["message"],
            "[Palladin] synthetic (upstream-unreachable)"
        );
    }

    #[tokio::test]
    async fn a_cancelled_call_ends_also_inside_a_batch() {
        for batch in [false, true] {
            let tools = FakeTools::default();
            let (mut client, _) = Client::connect(&tools, "2025-03-26").await;
            let call = json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": "endless" },
            });
            client.send(&if batch { json!([call]) } else { call }).await;
            tools.calling.notified().await;
            let cancelled = json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 7 },
            });
            client.send(&cancelled).await;
            while tools.state().interrupted == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    #[tokio::test]
    async fn stopping_ends_running_calls_and_sends_their_events() {
        for signal in [true, false] {
            let tools = FakeTools::default();
            let (mut client, _) = Client::connect(&tools, LATEST).await;
            let call = json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "endless" },
            });
            client.send(&call).await;
            tools.calling.notified().await;
            let before = tools.state().audits;
            let Client {
                reader,
                writer,
                stop,
                server,
            } = client;
            if signal {
                stop.cancel();
            } else {
                drop((reader, writer));
            }
            let stopped = tokio::time::timeout(Duration::from_secs(10), server).await;
            let _ = stopped.expect("in time").expect("task");
            assert_eq!(tools.state().interrupted, 1);
            assert!(tools.state().audits > before);
            assert!(tools.state().finished && tools.state().finished_after == 1);
            // Also the maintenance between requests has ended.
            let ended = async {
                while Arc::strong_count(&tools.state) > 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let ended = tokio::time::timeout(Duration::from_secs(5), ended).await;
            assert!(ended.is_ok());
        }
    }
}
