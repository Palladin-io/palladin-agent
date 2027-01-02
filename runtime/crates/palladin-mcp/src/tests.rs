use crate::{BrowserSessionsInput, validate_profile};
use std::sync::Arc;
use std::time::Duration;

use rmcp::ServiceExt;
use serde_json::Value;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

use palladin_api::{CredentialAccess, CredentialMethod};
use palladin_credential::access::access_message;

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn ambiguous_browser_connection_is_not_reported_as_an_unavailable_extension() {
    let outcome = super::inject_failure(&palladin_inject::InjectServiceError::Transport(
        palladin_inject::NativeBrowserError::AmbiguousBrowser,
    ));
    assert!(outcome.is_error);
    assert!(
        outcome.text.contains("multiple browser connections"),
        "preserve the actual routing failure"
    );
    assert!(
        outcome.text.contains("select"),
        "tell the caller how to resolve ambiguity"
    );
}

#[test]
fn protected_totp_source_never_enters_mcp_get_result_or_inject_errors() {
    use palladin_credential::{
        fields::{FieldSelector, ResolvedField, redact_totp_secrets, resolve_field_at},
        secret::parse_secret,
    };
    use secrecy::ExposeSecret;
    const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let bytes = serde_json::to_vec(&json!({"fields":[{"id":"credential.totp","label":"totp","type":"totp","value":{"source":"totp","secret":SEED,"algorithm":"SHA1","digits":8,"period":30}}]})).unwrap();
    let parsed = parse_secret(&bytes).unwrap();
    let ResolvedField::Totp {
        label,
        code,
        expires_in,
    } = resolve_field_at(
        &parsed,
        &FieldSelector {
            field: None,
            field_id: Some("credential.totp".into()),
        },
        59,
    )
    .unwrap()
    else {
        panic!("protected source must derive")
    };
    let selected = pretty_result(&super::TotpResult {
        access: "granted",
        entry_id: "fixture",
        label: "fixture",
        field: &label,
        code: code.expose_secret(),
        expires_in,
    });
    let redacted = redact_totp_secrets(&bytes, 59).unwrap();
    let full = pretty_result(&super::FullCredentialResult {
        access: "granted",
        entry_id: "fixture",
        label: "fixture",
        secret: redacted.expose_secret(),
        warning: super::GET_EXPOSURE_WARNING,
    });
    for output in [selected, full] {
        assert!(!output.text.contains(SEED));
        assert!(!output.text.contains("source"));
        assert!(output.text.contains("94287082"));
    }
    for error in [
        palladin_inject::InjectServiceError::TotpNotDelivered,
        palladin_inject::InjectServiceError::AmbiguousTotp,
        palladin_inject::InjectServiceError::TotpRefreshRequired,
    ] {
        let outcome = super::inject_failure(&error);
        assert!(outcome.is_error);
        assert!(!outcome.text.contains(SEED));
        assert!(!outcome.text.contains("94287082"));
    }
}

use super::{
    AccessResult, ApplicationFuture, BoundedLineReader, ExecInput, ExecToolResult, GetInput,
    InjectInput, InjectToolResult, MAX_BATCH_ITEMS, MAX_FRAME_BYTES, McpApplication, McpCallInput,
    McpServersInput, McpToolsInput, PairAgentInput, PalladinMcpServer, ProtocolBridgeState,
    ReportStaleInput, ScriptExecToolResult, SearchInput, ToolOutcome, access_name,
    collect_batch_response, load_tools, parse_input, prepare_incoming_message, pretty_result,
    serve_until, validate_exec, validate_get, validate_inject, validate_pair_agent,
    validate_search, wait_options,
};

/// Serves until the client leaves.
async fn serve_io<A, R, W>(
    server: PalladinMcpServer<A>,
    reader: R,
    writer: W,
) -> Result<(), super::McpServeError>
where
    A: McpApplication,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_until(server, CancellationToken::new(), reader, writer).await
}

#[derive(Clone, Default)]
struct FakeApplication {
    calls: Arc<Mutex<Vec<String>>>,
    profiles: Arc<Mutex<Vec<String>>>,
}

impl McpApplication for FakeApplication {
    fn mcp_servers<'a>(
        &'a self,
        input: McpServersInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile);
            ToolOutcome::success("synthetic-servers")
        })
    }

    fn mcp_tools<'a>(
        &'a self,
        input: McpToolsInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile);
            ToolOutcome::success("synthetic-tools")
        })
    }

    fn mcp_call<'a>(
        &'a self,
        input: McpCallInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile);
            assert!(input.arguments.is_empty());
            if input.tool == "large" {
                // Unknown content becomes text, whose quotes are escaped once more.
                let content = json!([{ "type": "hologram", "data": "\"".repeat(1024 * 1024) }]);
                return ToolOutcome::foreign(json!({ "content": content }));
            }
            ToolOutcome::success("synthetic-call")
        })
    }

    fn list_browser_sessions<'a>(
        &'a self,
        input: BrowserSessionsInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile);
            self.calls.lock().await.push("browser-sessions".to_owned());
            pretty_result(
                &json!({"sessions": [], "unavailableConnections": 0, "legacySocketPresent": false}),
            )
        })
    }

    fn pair_agent<'a>(
        &'a self,
        input: PairAgentInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            self.calls.lock().await.push(format!(
                "pair:{}:{}",
                input.display_name.as_deref().unwrap_or("absent"),
                input.r#type.as_deref().unwrap_or("absent")
            ));
            ToolOutcome::success("synthetic-pair")
        })
    }

    fn search<'a>(
        &'a self,
        input: SearchInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            self.calls.lock().await.push("search".to_owned());
            ToolOutcome::success(
                serde_json::to_string_pretty(
                    &json!({"items": [], "nextCursor": null, "query": input.query}),
                )
                .expect("json"),
            )
        })
    }

    fn get<'a>(
        &'a self,
        input: GetInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            self.calls.lock().await.push("get".to_owned());
            ToolOutcome::success("synthetic-get")
        })
    }

    fn exec<'a>(
        &'a self,
        input: ExecInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            ToolOutcome::success("synthetic-exec")
        })
    }

    fn inject<'a>(
        &'a self,
        input: InjectInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            self.calls.lock().await.push("inject".to_owned());
            ToolOutcome::success("synthetic-inject")
        })
    }

    fn report_stale<'a>(
        &'a self,
        input: ReportStaleInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.profiles.lock().await.push(input.profile.clone());
            ToolOutcome::success("synthetic-report")
        })
    }
}

#[test]
fn the_contract_exposes_the_mcp_server_tools_and_the_existing_ones() {
    let tools = load_tools().expect("contract");
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_ref())
            .collect::<Vec<_>>(),
        vec![
            "pair_agent",
            "search_entries",
            "get_credential",
            "exec_with_credential",
            "inject_credential",
            "report_credential_stale",
            "list_browser_sessions",
            "mcp_servers",
            "mcp_tools",
            "mcp_call",
        ]
    );
    for tool in &tools {
        assert!(tool.description.is_some());
        assert_eq!(tool.input_schema.get("type"), Some(&json!("object")));
        assert!(
            tool.input_schema["required"]
                .as_array()
                .expect("required")
                .contains(&json!("profile"))
        );
        assert_eq!(tool.input_schema["properties"]["profile"]["type"], "string");
    }
    let exec = tools
        .iter()
        .find(|tool| tool.name.as_ref() == "exec_with_credential")
        .expect("exec tool");
    assert_eq!(
        exec.input_schema["properties"]["parameters"]["type"],
        "object"
    );
    assert_eq!(
        exec.input_schema["properties"]["parameters"]["maxProperties"],
        32
    );
}

#[test]
fn search_contract_documents_the_sign_in_provider_reference_without_new_arguments() {
    let tools = load_tools().expect("contract");
    let search = tools
        .iter()
        .find(|tool| tool.name.as_ref() == "search_entries")
        .expect("search tool");
    let description = search.description.as_deref().expect("description");

    for guidance in [
        "signInMethod {provider, providerEntry: {vaultId, entryId} | null}",
        "call inject_credential with providerEntry.vaultId and providerEntry.entryId",
        "If providerEntry is null, ask the user which account to use.",
        "Never guess or pick another provider account",
    ] {
        assert!(description.contains(guidance), "{guidance}");
    }
    assert_eq!(
        search.input_schema.get("required"),
        Some(&json!(["profile", "query"]))
    );
    assert!(search.output_schema.is_none());
}

#[test]
fn frozen_inject_contract_requires_the_trusted_inject_method() {
    let tools = load_tools().expect("contract");
    let inject = tools
        .iter()
        .find(|tool| tool.name.as_ref() == "inject_credential")
        .expect("inject compatibility tool");
    let description = inject.description.as_deref().expect("description");

    assert!(description.starts_with(
        "Inject an approved credential through a trusted Palladin browser provider without returning the secret to the model. The provider re-checks HTTPS and the encrypted entry domain immediately before fill and submit."
    ));
    assert!(description.contains("close cookie or consent dialogs"));
    assert!(description.contains("the key never reaches you or the page"));
    assert_eq!(
        inject.input_schema.get("required"),
        Some(&json!(["profile", "vaultId", "entryId"]))
    );
    assert!(inject.input_schema["properties"].get("form").is_none());
    assert_eq!(
        inject.input_schema["properties"]["browserSession"]["type"],
        "string"
    );
    assert_eq!(
        inject.input_schema["properties"]["targetTabId"]["type"],
        "integer"
    );
    assert_eq!(
        inject.input_schema["properties"]["targetUrl"]["type"],
        "string"
    );
}

#[test]
fn pair_agent_contract_is_free_form_bounded_and_rejects_unknown_arguments() {
    let tools = load_tools().expect("contract");
    let pair = tools
        .iter()
        .find(|tool| tool.name.as_ref() == "pair_agent")
        .expect("pair tool");
    assert_eq!(pair.input_schema["additionalProperties"], false);
    assert_eq!(
        pair.input_schema["properties"]["displayName"]["maxLength"],
        64
    );
    assert_eq!(pair.input_schema["properties"]["type"]["maxLength"], 100);
    assert!(
        pair.input_schema["properties"]["type"]
            .get("enum")
            .is_none()
    );

    let boundary = parse_input::<PairAgentInput>(json!({
        "profile": "fixture", "displayName": "n".repeat(64),
        "type": "t".repeat(100)
    }))
    .expect("boundary shape");
    validate_pair_agent(&boundary).expect("boundary metadata");

    let overlong =
        parse_input::<PairAgentInput>(json!({"profile": "fixture", "type": "t".repeat(101)}))
            .expect("overlong shape");
    assert!(validate_pair_agent(&overlong).is_err());
    assert!(
        parse_input::<PairAgentInput>(
            json!({"profile": "fixture", "apiKey": "must-not-be-accepted"})
        )
        .is_err()
    );
}

#[test]
fn inject_browser_target_requires_a_tab_id_and_url_pair() {
    let targeted = parse_input::<InjectInput>(json!({
        "profile": "fixture", "vaultId": "vault-1",
        "entryId": "entry-1",
        "targetTabId": 1_240_594_015_u64,
        "targetUrl": "https://login.example.com/start"
    }))
    .expect("targeted inject input");
    validate_inject(&targeted).expect("paired browser target");

    for invalid in [
        json!({"profile": "fixture", "vaultId":"vault-1","entryId":"entry-1","targetTabId":7}),
        json!({"profile": "fixture", "vaultId":"vault-1","entryId":"entry-1","targetUrl":"https://example.com"}),
        json!({"profile": "fixture", "vaultId":"vault-1","entryId":"entry-1","targetTabId":0,"targetUrl":"https://example.com"}),
    ] {
        let input = parse_input::<InjectInput>(invalid).expect("structurally valid fixture");
        assert!(validate_inject(&input).is_err());
    }
}

#[test]
fn inject_accepts_an_explicit_browser_session_only_with_an_exact_tab_target() {
    let mut request = json!({
        "profile": "fixture", "vaultId": "vault-1", "entryId": "entry-1",
        "browserSession": "a".repeat(32), "targetTabId": 7,
        "targetUrl": "https://login.example.com/start"
    });
    let input = parse_input::<InjectInput>(request.clone()).expect("explicit browser session");
    validate_inject(&input).expect("valid exact browser target");
    for invalid in ["../other", "", "ABCDEF", "a"] {
        request["browserSession"] = json!(invalid);
        let input = parse_input::<InjectInput>(request.clone()).unwrap();
        assert!(validate_inject(&input).is_err());
    }
    request["browserSession"] = json!("a".repeat(32));
    request.as_object_mut().unwrap().remove("targetTabId");
    request.as_object_mut().unwrap().remove("targetUrl");
    assert!(validate_inject(&parse_input::<InjectInput>(request).unwrap()).is_err());
}

#[test]
fn dependency_tracing_is_compiled_out_for_secret_bearing_protocol_messages() {
    assert_eq!(
        tracing::level_filters::STATIC_MAX_LEVEL,
        tracing::level_filters::LevelFilter::OFF
    );
}

#[test]
fn mcp_wait_is_one_shot_unless_explicitly_requested() {
    let default = wait_options(None, None, None, None).expect("default");
    assert_eq!(default.wait_ms, Some(0));
    let explicit = wait_options(Some("30s"), None, Some("10s"), None).expect("explicit");
    assert_eq!(explicit.wait_ms, Some(30_000));
    assert_eq!(explicit.poll_ms, Some(10_000));
    let no_wait = wait_options(Some("30s"), Some(true), None, None).expect("no wait");
    assert_eq!(no_wait.wait_ms, Some(0));
    assert_eq!(
        wait_options(Some("300000ms"), None, None, None)
            .expect("five-minute boundary")
            .wait_ms,
        Some(300_000)
    );
    assert!(wait_options(Some("300001ms"), None, None, None).is_err());
    assert!(wait_options(Some(&"1".repeat(33)), None, None, None).is_err());
}

#[test]
fn tool_arguments_fail_closed_on_unknown_fields_and_invalid_wait_options() {
    assert!(
        parse_input::<GetInput>(json!({
            "profile": "fixture", "vaultId": "vault-fixture",
            "entryId": "entry-fixture",
            "unexpected": "ignored-by-default-serde"
        }))
        .is_err()
    );
    let invalid_wait = parse_input::<GetInput>(json!({
        "profile": "fixture", "vaultId": "vault-fixture",
        "entryId": "entry-fixture",
        "wait": "forever"
    }))
    .expect("shape is valid");
    assert!(validate_get(&invalid_wait).is_err());

    let script = parse_input::<ExecInput>(json!({
        "profile": "fixture", "vaultId": "vault-fixture",
        "entryId": "script-fixture",
        "parameters": {"activeOnly": true, "limit": 25}
    }))
    .expect("Script exec input");
    validate_exec(&script).expect("typed parameter object");
    assert!(
        parse_input::<ExecInput>(json!({
            "profile": "fixture", "vaultId": "vault-fixture",
            "entryId": "script-fixture",
            "parameters": "must-not-be-accepted"
        }))
        .is_err()
    );

    let unicode_query = SearchInput {
        profile: "fixture".into(),
        query: "ż".repeat(512),
        cursor: None,
        page_size: None,
    };
    assert!(validate_search(&unicode_query).is_ok());

    assert!(
        parse_input::<InjectInput>(json!({
            "profile": "fixture", "vaultId": "vault-fixture",
            "entryId": "entry-fixture",
            "form": {
                "version": 1,
                "steps": [{
                    "fields": [{
                        "entryFieldId": "credential.password",
                        "selector": "#password",
                        "control": "password"
                    }],
                    "submit": {"action": "press-enter", "selector": "#password"}
                }]
            }
        }))
        .is_err()
    );
}

#[tokio::test]
async fn bounded_reader_rejects_oversized_frames_and_nul() {
    let (mut writer, reader) = tokio::io::duplex(MAX_FRAME_BYTES + 32);
    let task = tokio::spawn(async move {
        writer
            .write_all(&vec![b'x'; MAX_FRAME_BYTES + 1])
            .await
            .expect("write");
    });
    let mut reader = BoundedLineReader::new(reader, MAX_FRAME_BYTES);
    let mut bytes = Vec::new();
    assert!(reader.read_to_end(&mut bytes).await.is_err());
    task.await.expect("task");

    let (mut writer, reader) = tokio::io::duplex(16);
    writer.write_all(b"{}\0\n").await.expect("write");
    drop(writer);
    let mut reader = BoundedLineReader::new(reader, MAX_FRAME_BYTES);
    let mut bytes = Vec::new();
    assert!(reader.read_to_end(&mut bytes).await.is_err());
}

#[test]
fn server_constructs_from_frozen_contract() {
    PalladinMcpServer::new(FakeApplication::default()).expect("server");
}

#[test]
fn legacy_tool_result_shape_omits_false_and_marks_errors_true() {
    let success = serde_json::to_value(ToolOutcome::success("ok").into_mcp()).expect("success");
    assert_eq!(success["content"][0], json!({"type":"text","text":"ok"}));
    assert!(success.get("isError").is_none());

    let error = serde_json::to_value(ToolOutcome::error("failed").into_mcp()).expect("error");
    assert_eq!(error["content"][0], json!({"type":"text","text":"failed"}));
    assert_eq!(error["isError"], true);
}

#[test]
fn exec_result_contains_only_status_and_a_fixed_withheld_marker() {
    let outcome = pretty_result(&ExecToolResult {
        exit_code: 23,
        output: "withheld",
        note: "synthetic safe note",
    });
    assert!(!outcome.is_error);
    let result: Value = serde_json::from_str(&outcome.text).expect("exec result JSON");
    assert_eq!(
        result,
        json!({
            "exitCode": 23,
            "output": "withheld",
            "note": "synthetic safe note"
        })
    );
    assert!(result.get("stdout").is_none());
    assert!(result.get("stderr").is_none());
}

#[test]
fn script_exec_result_returns_safe_stdout_or_one_explicit_withheld_code() {
    let safe = pretty_result(&ScriptExecToolResult {
        exit_code: 0,
        result: Some("42 users"),
        result_withheld: None,
    });
    assert_eq!(
        serde_json::from_str::<Value>(&safe.text).expect("safe Script result"),
        json!({"exitCode": 0, "result": "42 users"})
    );

    let withheld = pretty_result(&ScriptExecToolResult {
        exit_code: 0,
        result: None,
        result_withheld: Some("protected-literal-detected"),
    });
    let withheld: Value = serde_json::from_str(&withheld.text).expect("withheld Script result");
    assert_eq!(withheld["resultWithheld"], "protected-literal-detected");
    assert!(withheld.get("result").is_none());
    assert!(withheld.get("stderr").is_none());
}

#[test]
fn script_method_not_allowed_mcp_denial_contains_no_execution_output() {
    let access = CredentialAccess::MethodNotAllowed {
        grant_id: None,
        approved_methods: None,
    };
    let message = access_message(&access, CredentialMethod::Exec).expect("denial message");
    let outcome = pretty_result(&AccessResult {
        access: access_name(&access),
        message: &message,
    });
    let result: Value = serde_json::from_str(&outcome.text).expect("access result JSON");

    assert_eq!(result["access"], "method-not-allowed");
    assert_eq!(result["message"], message);
    for forbidden in ["result", "resultWithheld", "stdout", "stderr", "exitCode"] {
        assert!(result.get(forbidden).is_none());
    }
}

#[test]
fn inject_result_is_value_free_and_marks_the_credential_withheld() {
    const CANARY: &str = "fixture-password-must-never-enter-mcp-result";
    let outcome = pretty_result(&InjectToolResult {
        outcome: "injected",
        provider: "extension",
        credential: "withheld",
        note: "Credential injection completed. No credential value was returned to the MCP client.",
    });
    assert!(!outcome.is_error);
    assert!(!outcome.text.contains(CANARY));
    let result: Value = serde_json::from_str(&outcome.text).expect("inject result JSON");
    assert_eq!(result["outcome"], "injected");
    assert_eq!(result["provider"], "extension");
    assert_eq!(result["credential"], "withheld");
    assert!(result.get("secret").is_none());
    assert!(result.get("fields").is_none());
}

#[tokio::test]
async fn declared_protocol_versions_complete_the_raw_stdio_lifecycle() {
    for (client, protocol) in [
        ("Claude Code", "2024-11-05"),
        ("Codex", "2025-03-26"),
        ("MCP stable", "2025-06-18"),
        ("Cursor", "2025-11-25"),
    ] {
        let application = FakeApplication::default();
        let calls = application.calls.clone();
        let server = PalladinMcpServer::new(application).expect("server");
        let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let server_task = tokio::spawn(serve_io(server, server_read, server_write));

        let (client_read, mut client_write) = tokio::io::split(client_stream);
        let mut client_read = BufReader::new(client_read);
        send(
            &mut client_write,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol,
                    "capabilities": {},
                    "clientInfo": {"name": client, "version": "synthetic"}
                }
            }),
        )
        .await;
        let initialized = receive(&mut client_read).await;
        assert_eq!(initialized["id"], 1);
        assert_eq!(initialized["result"]["protocolVersion"], protocol);
        assert_eq!(
            initialized["result"]["serverInfo"]["name"],
            "Palladin Agents"
        );

        send(
            &mut client_write,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )
        .await;
        send(
            &mut client_write,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        )
        .await;
        let listed = receive(&mut client_read).await;
        assert_eq!(listed["id"], 2);
        assert_eq!(
            listed["result"]["tools"].as_array().expect("tools").len(),
            10
        );

        send(
            &mut client_write,
            &json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params":{"name":"pair_agent","arguments":{"profile":"fixture","displayName":"Runtime Helper","type":"custom/runtime"}}
            }),
        )
        .await;
        let paired = receive(&mut client_read).await;
        assert_eq!(paired["id"], 3);
        assert_eq!(paired["result"]["content"][0]["text"], "synthetic-pair");
        assert_eq!(
            calls.lock().await.as_slice(),
            ["pair:Runtime Helper:custom/runtime"]
        );

        send(
            &mut client_write,
            &json!({
                "jsonrpc":"2.0",
                "id":4,
                "method":"tools/call",
                "params":{"name":"search_entries","arguments":{"profile":"fixture","query":"fixture"}}
            }),
        )
        .await;
        let called = receive(&mut client_read).await;
        assert_eq!(called["id"], 4);
        assert!(
            called["result"]["content"][0]["text"]
                .as_str()
                .expect("text")
                .contains("fixture")
        );
        assert_eq!(
            calls.lock().await.as_slice(),
            ["pair:Runtime Helper:custom/runtime", "search"]
        );

        send(
            &mut client_write,
            &json!({
                "jsonrpc":"2.0",
                "id":5,
                "method":"tools/call",
                "params":{
                    "name":"inject_credential",
                    "arguments":{
                        "profile":"fixture","vaultId":"vault-fixture",
                        "entryId":"entry-fixture",
                        "provider":"playwright"
                    }
                }
            }),
        )
        .await;
        let rejected = receive(&mut client_read).await;
        assert_eq!(rejected["id"], 5);
        assert!(rejected["result"]["isError"].is_null());
        assert_eq!(rejected["result"]["content"][0]["text"], "synthetic-inject");
        assert_eq!(
            calls.lock().await.as_slice(),
            ["pair:Runtime Helper:custom/runtime", "search", "inject"]
        );

        client_write
            .shutdown()
            .await
            .expect("shutdown client input");
        drop(client_write);
        server_task
            .await
            .expect("server task")
            .expect("serve protocol");
    }
}

#[tokio::test]
async fn raw_stdio_validation_errors_never_echo_secret_bearing_arguments() {
    const CANARY: &str = "mcp-secret-canary-must-never-be-returned";
    let server = PalladinMcpServer::new(FakeApplication::default()).expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);

    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{
                "protocolVersion":"2025-03-26","capabilities":{},
                "clientInfo":{"name":"privacy-fixture","version":"synthetic"}
            }
        }),
    )
    .await;
    let _ = receive(&mut client_read).await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{
                "name":"get_credential",
                "arguments":{"profile":"fixture","vaultId":"vault","entryId":"entry","secret":CANARY}
            }
        }),
    )
    .await;
    let response = receive(&mut client_read).await;
    assert!(!response.to_string().contains(CANARY));

    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task
        .await
        .expect("server task")
        .expect("serve privacy fixture");
}

#[tokio::test]
async fn protocol_2025_03_accepts_json_rpc_request_batches() {
    let server = PalladinMcpServer::new(FakeApplication::default()).expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);

    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{
                "protocolVersion":"2025-03-26",
                "capabilities":{},
                "clientInfo":{"name":"batch-fixture","version":"synthetic"}
            }
        }),
    )
    .await;
    assert_eq!(
        receive(&mut client_read).await["result"]["protocolVersion"],
        "2025-03-26"
    );
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut client_write,
        &json!([
            {"jsonrpc":"2.0","id":2,"method":"ping","params":{}},
            {"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}
        ]),
    )
    .await;
    let response_batch = receive(&mut client_read).await;
    let responses = response_batch
        .as_array()
        .expect("one JSON-RPC response batch");
    assert_eq!(responses.len(), 2);
    let mut ids = [
        responses[0]["id"].as_i64().expect("first id"),
        responses[1]["id"].as_i64().expect("second id"),
    ];
    ids.sort_unstable();
    assert_eq!(ids, [2, 3]);

    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task
        .await
        .expect("server task")
        .expect("serve batch");
}

#[tokio::test]
async fn protocol_negotiation_falls_back_for_versions_outside_the_frozen_contract() {
    let server = PalladinMcpServer::new(FakeApplication::default()).expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);

    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{
                "protocolVersion":"2026-07-28",
                "capabilities":{},
                "clientInfo":{"name":"future-draft","version":"synthetic"}
            }
        }),
    )
    .await;
    let initialized = receive(&mut client_read).await;
    assert_eq!(initialized["id"], 1);
    assert_eq!(initialized["result"]["protocolVersion"], "2025-11-25");
    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task
        .await
        .expect("server task")
        .expect("serve fallback protocol");
}

#[test]
fn batch_bridge_is_version_aware_and_bounds_fan_out() {
    let uninitialized = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    assert!(
        prepare_incoming_message(
            json!([{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}]),
            &uninitialized,
        )
        .is_err()
    );

    let modern = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-11-25"}
        }),
        &modern,
    )
    .expect("modern initialize");
    assert!(
        prepare_incoming_message(json!([{"jsonrpc":"2.0","id":2,"method":"ping"}]), &modern,)
            .is_err()
    );

    let legacy_batch = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-03-26"}
        }),
        &legacy_batch,
    )
    .expect("batch initialize");
    let oversized = Value::Array(
        (0..=MAX_BATCH_ITEMS)
            .map(|id| json!({"jsonrpc":"2.0","id":id,"method":"ping"}))
            .collect(),
    );
    assert!(prepare_incoming_message(oversized, &legacy_batch).is_err());

    let malformed = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-03-26"}
        }),
        &malformed,
    )
    .expect("batch initialize");
    assert!(
        prepare_incoming_message(json!([{"jsonrpc":"2.0","id":2,"method":42}]), &malformed,)
            .is_err()
    );
    let malformed_state = malformed.lock().expect("state");
    assert!(malformed_state.request_batches.is_empty());
    assert!(malformed_state.pending_batches.is_empty());
}

#[test]
fn batch_cancellation_releases_sibling_responses_and_state() {
    let state = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-03-26"}
        }),
        &state,
    )
    .expect("batch initialize");
    let prepared = prepare_incoming_message(
        json!([
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}},
            {"jsonrpc":"2.0","id":3,"method":"ping","params":{}}
        ]),
        &state,
    )
    .expect("request batch");
    let get_internal_id = prepared.messages[0]["id"].clone();
    let ping_internal_id = prepared.messages[1]["id"].clone();
    assert_ne!(get_internal_id, 2);
    assert_ne!(ping_internal_id, 3);
    assert!(
        collect_batch_response(
            json!({"jsonrpc":"2.0","id":ping_internal_id,"result":{}}),
            &state
        )
        .is_none()
    );
    let cancellation = prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "method":"notifications/cancelled",
            "params":{"requestId":2}
        }),
        &state,
    )
    .expect("batch cancellation");
    assert!(cancellation.messages.is_empty());
    assert!(cancellation.ready_batches.is_empty());
    let response = collect_batch_response(
        json!({"jsonrpc":"2.0","id":get_internal_id,"result":{}}),
        &state,
    )
    .expect("remaining response batch");
    assert_eq!(response.as_array().expect("response batch").len(), 1);
    assert_eq!(response[0]["id"], 3);
    let state = state.lock().expect("state");
    assert!(state.request_batches.is_empty());
    assert!(state.external_batch_requests.is_empty());
    assert!(state.pending_batches.is_empty());
    assert!(
        state
            .batch_cancellations
            .lock()
            .expect("cancellations")
            .is_empty()
    );
}

#[test]
fn repeated_batch_cancellation_cleans_state_and_allows_external_id_reuse() {
    let state = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-03-26"}
        }),
        &state,
    )
    .expect("batch initialize");

    for _ in 0..100 {
        let prepared =
            prepare_incoming_message(json!([{"jsonrpc":"2.0","id":7,"method":"ping"}]), &state)
                .expect("reused external ID after cleanup");
        let internal_id = prepared.messages[0]["id"].clone();
        let cancellation = prepare_incoming_message(
            json!({
                "jsonrpc":"2.0",
                "method":"notifications/cancelled",
                "params":{"requestId":7}
            }),
            &state,
        )
        .expect("cancellation");
        assert!(cancellation.messages.is_empty());
        assert!(
            collect_batch_response(
                json!({"jsonrpc":"2.0","id":internal_id,"result":{}}),
                &state,
            )
            .is_none()
        );
        let state = state.lock().expect("state");
        assert!(state.request_batches.is_empty());
        assert!(state.external_batch_requests.is_empty());
        assert!(state.pending_batches.is_empty());
        assert!(
            state
                .batch_cancellations
                .lock()
                .expect("cancellations")
                .is_empty()
        );
    }

    assert!(
        prepare_incoming_message(
            json!({
                "jsonrpc":"2.0",
                "id":"palladin-internal-batch:0",
                "method":"ping"
            }),
            &state,
        )
        .is_err()
    );
}

#[test]
fn forged_internal_cancellation_is_consumed_without_bypassing_bridge_cleanup() {
    let state = Arc::new(std::sync::Mutex::new(ProtocolBridgeState::default()));
    prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{"protocolVersion":"2025-03-26"}
        }),
        &state,
    )
    .expect("batch initialize");
    let prepared =
        prepare_incoming_message(json!([{"jsonrpc":"2.0","id":7,"method":"ping"}]), &state)
            .expect("request batch");
    let internal_id = prepared.messages[0]["id"].clone();

    let forged = prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "method":"notifications/cancelled",
            "params":{"requestId":internal_id}
        }),
        &state,
    )
    .expect("reserved cancellation is safely consumed");
    assert!(forged.messages.is_empty());
    {
        let state = state.lock().expect("state");
        let internal_key = serde_json::to_string(&internal_id).expect("internal key");
        assert!(
            !state
                .request_batches
                .get(&internal_key)
                .expect("tracked request")
                .cancellation
                .is_cancelled()
        );
    }

    let legitimate = prepare_incoming_message(
        json!({
            "jsonrpc":"2.0",
            "method":"notifications/cancelled",
            "params":{"requestId":7}
        }),
        &state,
    )
    .expect("legitimate cancellation");
    assert!(legitimate.messages.is_empty());
    assert!(
        collect_batch_response(
            json!({"jsonrpc":"2.0","id":internal_id,"result":{}}),
            &state,
        )
        .is_none()
    );
    let state = state.lock().expect("state");
    assert!(state.request_batches.is_empty());
    assert!(state.external_batch_requests.is_empty());
    assert!(state.pending_batches.is_empty());
    assert!(
        state
            .batch_cancellations
            .lock()
            .expect("cancellations")
            .is_empty()
    );
}

#[derive(Clone)]
struct CancelApplication {
    cancelled: Arc<Mutex<bool>>,
}

impl McpApplication for CancelApplication {
    fn search<'a>(
        &'a self,
        _input: SearchInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("unused") })
    }

    fn get<'a>(
        &'a self,
        _input: GetInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            cancellation.cancelled().await;
            *self.cancelled.lock().await = true;
            ToolOutcome::error("cancelled")
        })
    }

    fn report_stale<'a>(
        &'a self,
        _input: ReportStaleInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("unused") })
    }
}

#[tokio::test]
async fn cancellation_stops_a_tool_and_suppresses_its_late_response() {
    let cancelled = Arc::new(Mutex::new(false));
    let server = PalladinMcpServer::new(CancelApplication {
        cancelled: cancelled.clone(),
    })
    .expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(async move {
        let running = server
            .serve((
                BoundedLineReader::new(server_read, MAX_FRAME_BYTES),
                server_write,
            ))
            .await
            .expect("initialize");
        running.waiting().await.expect("serve");
    });
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cancel-test","version":"1"}}
        }),
    )
    .await;
    receive(&mut client_read).await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"get_credential","arguments":{"profile":"fixture","vaultId":"vault","entryId":"entry","noWait":true}}
        }),
    )
    .await;
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":2,"reason":"synthetic cancellation"}
        }),
    )
    .await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
    )
    .await;
    let response = receive(&mut client_read).await;
    assert_eq!(
        response["id"], 3,
        "cancelled request must not emit a response"
    );
    for _ in 0..50 {
        if *cancelled.lock().await {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(*cancelled.lock().await);
    client_write
        .shutdown()
        .await
        .expect("shutdown client input");
    drop(client_write);
    server_task.await.expect("server task");
}

#[tokio::test]
async fn cancellation_inside_a_2025_03_batch_emits_the_remaining_response_array() {
    let cancelled = Arc::new(Mutex::new(false));
    let server = PalladinMcpServer::new(CancelApplication {
        cancelled: cancelled.clone(),
    })
    .expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"batch-cancel-test","version":"1"}}
        }),
    )
    .await;
    receive(&mut client_read).await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut client_write,
        &json!([
            {
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"get_credential","arguments":{"profile":"fixture","vaultId":"vault","entryId":"entry","noWait":true}}
            },
            {
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"search_entries","arguments":{"profile":"fixture","query":"fixture"}}
            }
        ]),
    )
    .await;
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":2,"reason":"synthetic batch cancellation"}
        }),
    )
    .await;
    let response_batch = receive(&mut client_read).await;
    let responses = response_batch.as_array().expect("response batch");
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["id"], 3);
    for _ in 0..50 {
        if *cancelled.lock().await {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(*cancelled.lock().await);
    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task
        .await
        .expect("server task")
        .expect("serve batch cancellation");
}

#[derive(Clone)]
struct LateApplication {
    started: Arc<Notify>,
    release: Arc<Notify>,
    completed: Arc<Notify>,
}

impl McpApplication for LateApplication {
    fn search<'a>(
        &'a self,
        _input: SearchInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("search-result") })
    }

    fn get<'a>(
        &'a self,
        input: GetInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            self.completed.notify_one();
            ToolOutcome::success(format!("late-get-result:{}", input.profile))
        })
    }

    fn report_stale<'a>(
        &'a self,
        _input: ReportStaleInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("unused") })
    }
}

#[tokio::test]
async fn late_response_after_batch_cancellation_never_escapes_as_a_standalone_frame() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let completed = Arc::new(Notify::new());
    let server = PalladinMcpServer::new(LateApplication {
        started: started.clone(),
        release: release.clone(),
        completed: completed.clone(),
    })
    .expect("server");
    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"late-batch-test","version":"1"}}
        }),
    )
    .await;
    receive(&mut client_read).await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(
        &mut client_write,
        &json!([
            {
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"get_credential","arguments":{"profile":"fixture","vaultId":"vault","entryId":"entry","noWait":true}}
            },
            {
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"search_entries","arguments":{"profile":"fixture","query":"fixture"}}
            }
        ]),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("get started");
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":2,"reason":"synthetic late completion"}
        }),
    )
    .await;
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), completed.notified())
        .await
        .expect("late get completed");
    let response_batch = receive(&mut client_read).await;
    let responses = response_batch.as_array().expect("response batch");
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["id"], 3);
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
    )
    .await;
    let response = receive(&mut client_read).await;
    assert_eq!(
        response["id"], 2,
        "cancelled external ID must be reusable after deterministic cleanup"
    );

    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task
        .await
        .expect("server task")
        .expect("serve late batch cancellation");
}

async fn send(writer: &mut (impl AsyncWrite + Unpin), value: &Value) {
    let mut bytes = serde_json::to_vec(value).expect("serialize");
    bytes.push(b'\n');
    writer.write_all(&bytes).await.expect("write request");
    writer.flush().await.expect("flush request");
}

async fn receive(reader: &mut BufReader<impl AsyncRead + Unpin>) -> Value {
    let mut line = String::new();
    // Only against a hang: the largest answers take seconds on a busy machine.
    tokio::time::timeout(Duration::from_secs(60), reader.read_line(&mut line))
        .await
        .expect("response timeout")
        .expect("read response");
    assert!(line.ends_with('\n'));
    serde_json::from_str(&line).expect("every stdout line is one JSON-RPC message")
}

#[test]
fn every_tool_requires_an_explicit_profile() {
    assert!(parse_input::<PairAgentInput>(json!({})).is_err());
    assert!(parse_input::<SearchInput>(json!({"query":"fixture"})).is_err());
    let credential = json!({"vaultId":"vault", "entryId":"entry"});
    assert!(parse_input::<GetInput>(credential.clone()).is_err());
    assert!(parse_input::<ExecInput>(credential.clone()).is_err());
    assert!(parse_input::<InjectInput>(credential).is_err());
    assert!(
        parse_input::<ReportStaleInput>(json!({
            "vaultId":"vault", "entryId":"entry", "code":"manual"
        }))
        .is_err()
    );
}

#[tokio::test]
async fn one_connection_routes_each_tool_profile_and_rejects_invalid_selection() {
    assert_connection_profiles(None).await;
}

#[tokio::test]
async fn broker_assignment_rejects_missing_or_different_profiles_for_every_tool() {
    assert_connection_profiles(Some("first")).await;
}

async fn assert_connection_profiles(authorized_profile: Option<&str>) {
    let application = FakeApplication::default();
    let profiles = application.profiles.clone();
    let server = PalladinMcpServer::new(application).expect("server");
    let server = match authorized_profile {
        Some(profile) => server.with_authorized_profile(
            palladin_core::profiles::ProfileName::parse(profile).expect("broker assignment"),
        ),
        None => server,
    };
    let (client, transport) = tokio::io::duplex(128 * 1024);
    let (read, write) = tokio::io::split(transport);
    let task = tokio::spawn(serve_io(server, read, write));
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    send(
        &mut write,
        &json!({
            "jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
                "protocolVersion":"2025-11-25", "capabilities":{},
                "clientInfo":{"name":"profile-routing-test","version":"1"}
            }
        }),
    )
    .await;
    receive(&mut read).await;
    send(
        &mut write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    let fixtures = [
        ("list_browser_sessions", json!({})),
        ("pair_agent", json!({})),
        ("search_entries", json!({"query":"fixture"})),
        (
            "get_credential",
            json!({"vaultId":"vault","entryId":"entry"}),
        ),
        (
            "exec_with_credential",
            json!({"vaultId":"vault","entryId":"entry"}),
        ),
        (
            "inject_credential",
            json!({"vaultId":"vault","entryId":"entry"}),
        ),
        (
            "report_credential_stale",
            json!({"vaultId":"vault","entryId":"entry"}),
        ),
        ("mcp_servers", json!({})),
        ("mcp_tools", json!({"server":"analytics"})),
        ("mcp_call", json!({"server":"analytics","tool":"query"})),
    ];
    let mut id = 2;
    let mut expected = Vec::new();
    for profile in ["first", "second", "first"] {
        for (name, arguments) in &fixtures {
            for invalid in [
                Value::Null,
                json!(""),
                json!(" "),
                json!("../first"),
                json!("con"),
                json!("x".repeat(65)),
            ] {
                let mut args = arguments.clone();
                if !invalid.is_null() {
                    args["profile"] = invalid;
                }
                send(&mut write, &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
                let rejected = receive(&mut read).await;
                assert_eq!(rejected["id"], id);
                assert_eq!(rejected["error"]["code"], -32602);
                assert_eq!(*profiles.lock().await, expected);
                id += 1;
            }
            let mut args = arguments.clone();
            args["profile"] = json!(profile);
            send(&mut write, &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
            let result = receive(&mut read).await;
            assert_eq!(result["id"], id);
            if authorized_profile.is_some_and(|authorized| authorized != profile) {
                assert_eq!(result["error"]["code"], -32602);
            } else {
                assert!(result.get("error").is_none());
                expected.push(profile.to_owned());
            }
            assert_eq!(*profiles.lock().await, expected);
            id += 1;
        }
    }
    write.shutdown().await.expect("shutdown");
    drop(write);
    task.await.expect("server task").expect("server result");
}

#[tokio::test]
async fn overlapping_profile_request_cannot_change_an_in_flight_operation() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let server = PalladinMcpServer::new(LateApplication {
        started: started.clone(),
        release: release.clone(),
        completed: Arc::new(Notify::new()),
    })
    .expect("server");
    let (client, transport) = tokio::io::duplex(128 * 1024);
    let (read, write) = tokio::io::split(transport);
    let task = tokio::spawn(serve_io(server, read, write));
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    send(&mut write, &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"profile-overlap","version":"1"}
    }})).await;
    receive(&mut read).await;
    send(
        &mut write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    send(&mut write, &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"get_credential","arguments":{"profile":"first","vaultId":"vault","entryId":"entry"}
    }})).await;
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("first started");
    send(
        &mut write,
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"search_entries","arguments":{"profile":"second","query":"fixture"}
        }}),
    )
    .await;
    let busy = receive(&mut read).await;
    assert_eq!(busy["id"], 3);
    assert_eq!(busy["error"]["code"], -32603);
    release.notify_one();
    let first = receive(&mut read).await;
    assert_eq!(first["id"], 2);
    assert_eq!(
        first["result"]["content"][0]["text"],
        "late-get-result:first"
    );
    write.shutdown().await.expect("shutdown");
    drop(write);
    task.await.expect("server task").expect("server result");
}

#[test]
fn browser_discovery_accepts_only_an_explicit_agent_profile() {
    let input =
        parse_input::<BrowserSessionsInput>(json!({"profile": "fixture"})).expect("profile");
    validate_profile(&input.profile).expect("valid profile");
    for invalid in [
        json!({}),
        json!({"profile":"fixture", "targetUrl":"https://example.test"}),
        json!({"profile":"fixture", "token":"synthetic-canary"}),
    ] {
        assert!(parse_input::<BrowserSessionsInput>(invalid).is_err());
    }
}

#[tokio::test]
async fn newer_version_is_a_separate_block_and_there_is_no_update_tool() {
    let directory = tempfile::tempdir().expect("directory");
    let state = directory.path().join("update-check.json");
    std::fs::write(&state, r#"{"latest":"999.0.0","nextCheckAt":1}"#).expect("state");
    let server = PalladinMcpServer::new(FakeApplication::default())
        .expect("server")
        .with_update_state(state);
    assert!(
        server
            .tools
            .iter()
            .all(|tool| !tool.name.contains("update"))
    );

    let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let server_task = tokio::spawn(serve_io(server, server_read, server_write));
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut client_read = BufReader::new(client_read);
    send(
        &mut client_write,
        &json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{
                "protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"update-fixture","version":"synthetic"}
            }
        }),
    )
    .await;
    let _ = receive(&mut client_read).await;
    send(
        &mut client_write,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    let search = json!({"profile":"fixture","query":"github"});
    let mut results = Vec::new();
    for (id, name, arguments) in [
        (
            2,
            "mcp_call",
            json!({"profile":"fixture","server":"analytics","tool":"small"}),
        ),
        (3, "search_entries", search.clone()),
        (4, "search_entries", search),
    ] {
        send(
            &mut client_write,
            &json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":name,"arguments":arguments}
            }),
        )
        .await;
        results.push(receive(&mut client_read).await["result"]["content"].clone());
    }
    let foreign = results.remove(0);
    assert_eq!(foreign.as_array().map(Vec::len), Some(1));
    assert_eq!(results[0].as_array().map(Vec::len), Some(2));
    assert_eq!(results[0][0], results[1][0]);
    let notice = results[0][1]["text"].as_str().expect("notice");
    assert!(notice.contains("999.0.0") && notice.contains("Do not run the update yourself"));
    assert_eq!(results[1].as_array().map(Vec::len), Some(1));

    client_write.shutdown().await.expect("shutdown input");
    drop(client_write);
    server_task.await.expect("task").expect("server");
}

#[test]
fn a_foreign_result_keeps_its_content_or_becomes_text() {
    let result = json!({
        "content": [{ "type": "text", "text": "ok" }],
        "structuredContent": { "rows": 1 },
        "isError": true,
    });
    let passed = ToolOutcome::foreign(result.clone()).into_mcp();
    let mut passed = serde_json::to_value(passed).expect("JSON");
    passed.as_object_mut().expect("object").remove("resultType");
    assert_eq!(passed, result);

    let unknown = json!({ "content": [{ "type": "hologram" }], "isError": true });
    let passed = ToolOutcome::foreign(unknown).into_mcp();
    assert_eq!(passed.is_error, Some(true));
    let text = serde_json::to_string(&passed.content).expect("JSON");
    assert!(text.contains("hologram"));
}

#[test]
fn released_secrets_are_values_and_not_account_names() {
    let secret = json!({
        "username": "person@example.com",
        "password": "synthetic-password",
        "url": "https://service.example.com",
        "apiToken": "synthetic-token",
        "fields": [
            { "id": "a", "label": "PIN", "type": "concealed", "value": "synthetic-pin" },
        ],
    });
    let parsed =
        palladin_credential::secret::parse_secret(secret.to_string().as_bytes()).expect("secret");
    let released = super::released_secrets(&parsed);
    for value in ["synthetic-password", "synthetic-token", "synthetic-pin"] {
        assert!(released.contains(&value), "{value}");
    }
    for value in ["person@example.com", "https://service.example.com"] {
        assert!(!released.contains(&value), "{value}");
    }
}

#[tokio::test]
async fn a_large_foreign_answer_does_not_silence_the_other_tools() {
    let application = FakeApplication::default();
    let server = PalladinMcpServer::new(application).expect("server");
    let (client, transport) = tokio::io::duplex(128 * 1024);
    let (read, write) = tokio::io::split(transport);
    let task = tokio::spawn(serve_io(server, read, write));
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    let hello = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        },
    });
    send(&mut write, &hello).await;
    receive(&mut read).await;
    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    send(&mut write, &initialized).await;
    let arguments = json!({ "profile": "first", "server": "analytics", "tool": "large" });
    for (id, name, arguments) in [
        (2, "mcp_call", arguments),
        (
            3,
            "search_entries",
            json!({ "profile": "first", "query": "fixture" }),
        ),
    ] {
        let call = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        });
        send(&mut write, &call).await;
        let answer = receive(&mut read).await;
        assert_eq!(answer["id"], id);
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert_eq!(text.len() > MAX_FRAME_BYTES, name == "mcp_call");
    }
    write.shutdown().await.expect("shutdown");
    drop(write);
    task.await.expect("server task").expect("server result");
}

#[test]
fn only_palladin_writes_its_mark() {
    let failure = palladin_runtime::McpFailure {
        code: "not-granted",
        message: "synthetic".to_owned(),
    };
    let text = ToolOutcome::mcp_failure(&failure).text;
    assert_eq!(text, "[Palladin] synthetic (not-granted)");
}

/// A tool that runs until it is cancelled, and a sign-in that still has to be saved.
#[derive(Clone, Default)]
struct BusyApplication {
    steps: Arc<std::sync::Mutex<Vec<&'static str>>>,
    started: Arc<Notify>,
}

impl McpApplication for BusyApplication {
    fn search<'a>(
        &'a self,
        _input: SearchInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            self.started.notify_one();
            cancellation.cancelled().await;
            // A call still has to write its audit event.
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.steps.lock().expect("steps").push("tool ended");
            ToolOutcome::error("cancelled")
        })
    }

    fn get<'a>(&'a self, _: GetInput, _: CancellationToken) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("unused") })
    }

    fn report_stale<'a>(
        &'a self,
        _: ReportStaleInput,
        _: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::success("unused") })
    }

    fn maintain(
        &self,
        stop: CancellationToken,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            stop.cancelled().await;
            self.steps.lock().expect("steps").push("audit sent");
        })
    }

    fn finish(&self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {
            // Longer than the grace for tools would allow in a real save.
            tokio::time::sleep(Duration::from_millis(200)).await;
            self.steps.lock().expect("steps").push("sign-in saved");
        })
    }
}

#[tokio::test]
async fn stopping_cancels_tools_then_sends_the_audit_then_saves_sign_ins() {
    // `rmcp` cancels single requests by itself, but knows nothing about a batch.
    for (signal, batch) in [(true, false), (false, false), (true, true), (false, true)] {
        let application = BusyApplication::default();
        let server = PalladinMcpServer::new(application.clone()).expect("server");
        let stop = CancellationToken::new();
        let (client, transport) = tokio::io::duplex(128 * 1024);
        let (read, write) = tokio::io::split(transport);
        let task = tokio::spawn(serve_until(server, stop.clone(), read, write));
        let (read, mut write) = tokio::io::split(client);
        let mut read = BufReader::new(read);
        let hello = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" },
            },
        });
        send(&mut write, &hello).await;
        receive(&mut read).await;
        let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        send(&mut write, &initialized).await;
        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "search_entries",
                "arguments": { "profile": "first", "query": "fixture" },
            },
        });
        send(&mut write, &if batch { json!([call]) } else { call }).await;
        application.started.notified().await;
        if signal {
            stop.cancel();
        } else {
            write.shutdown().await.expect("shutdown");
            drop((read, write));
        }
        let ended = tokio::time::timeout(Duration::from_secs(10), task).await;
        let _ = ended.expect("in time").expect("server task");
        assert_eq!(
            *application.steps.lock().expect("steps"),
            ["tool ended", "audit sent", "sign-in saved"]
        );
    }
}
