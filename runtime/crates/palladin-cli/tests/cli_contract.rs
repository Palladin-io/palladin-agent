mod support;

use std::collections::BTreeMap;

use clap::Parser;
use palladin_api::{
    AgentRegistrationResult, AgentVisibleField, CredentialAccess, CredentialMethod,
    EntrySearchItem, EntrySearchResult, SignInMethod, SignInProviderEntry,
};
use palladin_cli::args::{Cli, Commands};
use palladin_cli::output::{
    CredentialOutput, FieldValueOutput, RenderedOutput, TotpOutput, render_agent_list,
    render_connect, render_init, render_legacy_cleanup, render_legacy_cutover, render_mcp_failure,
    render_mcp_result, render_profile_created, render_report_stale, render_search_human,
    render_security_upgrade, render_status,
};
use palladin_cli::{CreatedProfile, LegacyCleanupOutcome, LegacyCutoverOutcome};
use palladin_core::public_store::{PUBLIC_SCHEMA_VERSION, PublicAgentEntry, PublicRegistry};
use palladin_credential::access::{access_message, exit_code_for_access};
use palladin_runtime::McpFailure;
use serde::Deserialize;

use support::Sandbox;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Contract {
    contract: String,
    status: String,
    synthetic_only: bool,
    identity_model: IdentityModel,
    commands: Vec<CommandCase>,
    process_cases: Vec<ProcessCase>,
    exit_codes: ExitCodes,
    credential_output_snapshots: CredentialOutputSnapshots,
    command_output_snapshots: Vec<CommandOutputSnapshot>,
    output_rules: OutputRules,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliContractExtension {
    contract: String,
    version: String,
    status: String,
    synthetic_only: bool,
    compatibility_base: String,
    additional_commands: Vec<CommandCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityModel {
    api_key_owner: String,
    organization_key_may_be_shared_by_agents: bool,
    agent_identity: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandCase {
    argv: Vec<String>,
    name: String,
    secret_output: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessCase {
    name: String,
    argv: Vec<String>,
    exit_code: i32,
    stdout_exact: String,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    #[serde(default)]
    stderr_exact: Option<String>,
    #[serde(default)]
    stderr_contains: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExitCodes {
    success: u8,
    failure: u8,
    usage: u8,
    pending_or_unavailable: u8,
    not_permitted: u8,
    unsafe_environment: u8,
}

#[derive(Deserialize)]
struct CredentialOutputSnapshots {
    whole: String,
    field: String,
    totp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandOutputSnapshot {
    name: String,
    exit_code: u8,
    stdout: String,
    stderr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OutputRules {
    stdout_may_contain_plaintext_secret_only_for: Vec<String>,
    errors_and_progress: String,
    machine_output: String,
    identifier_display: String,
    api_key_argv: String,
}

fn contract() -> Contract {
    serde_json::from_str(include_str!("../../../contracts/v1/cli.json")).expect("CLI contract")
}

fn pairing_contract_extension() -> CliContractExtension {
    serde_json::from_str(include_str!("../../../contracts/cli/v1.1/cli.json"))
        .expect("pairing CLI contract extension")
}

fn command_name(command: &Commands) -> &'static str {
    match command {
        Commands::VerifyReleasePolicy { .. } => "verify-release-policy",
        Commands::Init { .. } => "init",
        Commands::Doctor => "doctor",
        Commands::Update => "update",
        Commands::Connect(_) => "connect",
        Commands::PairAgent(_) => "pair-agent",
        Commands::Status => "status",
        Commands::Disconnect { .. } => "disconnect",
        Commands::Search(_) => "search",
        Commands::Get(_) => "get",
        Commands::Exec(_) => "exec",
        Commands::Inject(_) => "inject",
        Commands::Fill(_) => "fill",
        Commands::Browser { .. } => "browser",
        Commands::ReportStale(_) => "report-stale",
        Commands::Submit { .. } => "submit",
        Commands::Mcp { .. } => "mcp",
        Commands::Agents { .. } => "agents",
        Commands::Security { .. } => "security",
        Commands::Purge { .. } => "purge",
    }
}

#[test]
fn frozen_contract_parses_every_supported_command() {
    let contract = contract();
    assert_eq!(contract.contract, "native-cli-v2");
    assert_eq!(contract.status, "frozen");
    assert!(contract.synthetic_only);
    assert_eq!(contract.identity_model.api_key_owner, "organization");
    assert!(
        contract
            .identity_model
            .organization_key_may_be_shared_by_agents
    );
    assert_eq!(
        contract.identity_model.agent_identity,
        ["agentId", "x25519", "ed25519"]
    );
    assert_eq!(
        contract
            .output_rules
            .stdout_may_contain_plaintext_secret_only_for,
        ["get", "retrieve"]
    );
    assert_eq!(contract.output_rules.errors_and_progress, "stderr");
    assert_eq!(contract.output_rules.machine_output, "stdout");
    assert_eq!(
        contract.output_rules.identifier_display,
        "first8-ellipsis-last6"
    );
    assert_eq!(
        contract.output_rules.api_key_argv,
        "reject-before-parser-without-echo"
    );
    for case in contract.commands {
        let mut argv = vec!["palladin".to_owned()];
        argv.extend(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert_eq!(
            case.secret_output,
            matches!(parsed.command, Commands::Get(_)),
            "only explicit get/retrieve may write a plaintext credential"
        );
    }
}

#[test]
fn native_update_changes_nothing_and_shows_the_right_instruction() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .command()
        .arg("update")
        .output()
        .expect("run update");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nothing was changed"), "{stderr}");
    assert!(stderr.contains("DEB or RPM"), "{stderr}");
}

#[test]
fn pairing_contract_extension_is_additive_and_parses_every_command() {
    let extension = pairing_contract_extension();
    assert_eq!(extension.contract, "native-cli-v2");
    assert_eq!(extension.version, "1.1.0");
    assert_eq!(extension.status, "frozen");
    assert!(extension.synthetic_only);
    assert_eq!(extension.compatibility_base, "../../v1/cli.json");

    for case in extension.additional_commands {
        let mut argv = vec!["palladin".to_owned()];
        argv.extend(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert!(!case.secret_output, "pairing commands never emit secrets");
    }
}

#[test]
fn submission_contract_extension_is_additive_and_never_emits_secrets() {
    let extension: CliContractExtension =
        serde_json::from_str(include_str!("../../../contracts/cli/v1.2/cli.json"))
            .expect("submission CLI contract extension");
    assert_eq!(extension.contract, "native-cli-v2");
    assert_eq!(extension.version, "1.2.0");
    assert_eq!(extension.status, "frozen");
    assert_eq!(extension.compatibility_base, "../v1.1/cli.json");
    for case in extension.additional_commands {
        let mut argv = vec!["palladin".to_owned()];
        argv.extend(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert!(
            !case.secret_output,
            "submission commands never emit secrets"
        );
    }
}

#[test]
fn mcp_contract_extension_is_additive_and_never_emits_secrets() {
    let extension: CliContractExtension =
        serde_json::from_str(include_str!("../../../contracts/cli/v1.3/cli.json"))
            .expect("MCP CLI contract extension");
    assert_eq!(extension.contract, "native-cli-v2");
    assert_eq!(extension.version, "1.3.0");
    assert_eq!(extension.compatibility_base, "../v1.2/cli.json");
    for case in extension.additional_commands {
        let argv = std::iter::once("palladin".to_owned()).chain(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert!(!case.secret_output, "MCP commands never emit secrets");
    }
    let both = ["--arguments", "{}", "--arguments-stdin"];
    let argv = ["palladin", "mcp", "call", "analytics", "query"];
    assert!(Cli::try_parse_from(argv.into_iter().chain(both)).is_err());
}

#[test]
fn fill_contract_extension_names_a_channel_and_an_origin() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FillExtension {
        #[serde(flatten)]
        extension: CliContractExtension,
        rejected_commands: Vec<Vec<String>>,
    }
    let fill: FillExtension =
        serde_json::from_str(include_str!("../../../contracts/cli/v1.4/cli.json"))
            .expect("fill CLI contract extension");
    let extension = fill.extension;
    assert_eq!(extension.contract, "native-cli-v2");
    assert_eq!(extension.version, "1.4.0");
    assert_eq!(extension.compatibility_base, "../v1.3/cli.json");
    for case in extension.additional_commands {
        let argv = std::iter::once("palladin".to_owned()).chain(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert!(
            case.secret_output,
            "fill writes the Inject field set to stdout"
        );
    }
    for argv in fill.rejected_commands {
        let argv = std::iter::once("palladin".to_owned()).chain(argv);
        assert!(Cli::try_parse_from(argv).is_err());
    }
}

#[test]
fn submission_details_contract_extension_never_emits_secrets() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DetailsExtension {
        #[serde(flatten)]
        extension: CliContractExtension,
        rejected_commands: Vec<Vec<String>>,
    }
    let details: DetailsExtension =
        serde_json::from_str(include_str!("../../../contracts/cli/v1.5/cli.json"))
            .expect("submission details CLI contract extension");
    assert_eq!(details.extension.version, "1.5.0");
    assert_eq!(details.extension.compatibility_base, "../v1.4/cli.json");
    for case in details.extension.additional_commands {
        let argv = std::iter::once("palladin".to_owned()).chain(case.argv);
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("contract case {} did not parse: {error}", case.name));
        assert_eq!(command_name(&parsed.command), case.name);
        assert!(!case.secret_output);
    }
    for argv in details.rejected_commands {
        let argv = std::iter::once("palladin".to_owned()).chain(argv);
        assert!(Cli::try_parse_from(argv).is_err());
    }
}

#[test]
fn mcp_results_keep_text_and_lose_terminal_sequences() {
    let result = serde_json::json!({ "content": [
        { "type": "text", "text": "a\tb\r\n\u{1b}[2Jc" },
        { "type": "image", "data": "AA==", "mimeType": "image/png" },
    ] });
    let text = render_mcp_result(&result, false);
    assert_eq!(text.exit_code, 0);
    assert!(
        text.stdout.starts_with("a\tb\n\u{fffd}[2Jc\n{"),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("image/png"));
    let json = render_mcp_result(&result, true).stdout;
    assert!(!json.contains('\u{1b}'));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).expect("JSON"),
        result
    );

    let structured = serde_json::json!({ "content": [], "structuredContent": { "rows": 2 } });
    assert_eq!(
        render_mcp_result(&structured, false).stdout,
        "{\"rows\":2}\n"
    );
    let failed = serde_json::json!({ "content": [], "isError": true });
    assert_eq!(render_mcp_result(&failed, true).exit_code, 1);
}

#[test]
fn mcp_json_hides_no_control_or_direction_character() {
    let hostile = "a\u{9b}2J\u{7f}\u{202e}\u{200b}\u{feff}b";
    let result = serde_json::json!({ "content": [{ "type": "text", "text": hostile }] });
    let json = render_mcp_result(&result, true).stdout;
    assert!(
        json.chars().all(|character| character == '\n'
            || palladin_core::terminal::is_safe_terminal_text(&character.to_string())),
        "{json:?}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).expect("JSON"),
        result
    );
}

#[test]
fn mcp_failures_name_their_code_on_standard_error() {
    for (code, exit_code) in [
        ("not-granted", 77),
        ("outside-scope", 77),
        ("palladin-unreachable", 75),
        ("upstream-timeout", 1),
    ] {
        let output = render_mcp_failure(&McpFailure {
            code,
            message: "server said \u{1b}[31mred".to_owned(),
        });
        assert_eq!(output.exit_code, exit_code);
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            format!("Error: server said \u{fffd}[31mred ({code})\n")
        );
    }
}

#[test]
fn contradictory_wait_flags_preserve_legacy_last_option_wins_behavior() {
    let parsed = Cli::try_parse_from([
        "palladin",
        "get",
        "vault",
        "entry",
        "--wait",
        "30s",
        "--no-wait",
    ])
    .expect("no-wait last");
    let Commands::Get(args) = parsed.command else {
        panic!("get command");
    };
    assert!(args.no_wait);
    assert!(args.wait.is_none());

    let parsed = Cli::try_parse_from([
        "palladin",
        "get",
        "vault",
        "entry",
        "--no-wait",
        "--wait",
        "30s",
    ])
    .expect("wait last");
    let Commands::Get(args) = parsed.command else {
        panic!("get command");
    };
    assert!(!args.no_wait);
    assert_eq!(args.wait.as_deref(), Some("30s"));
}

#[test]
fn script_exec_reads_local_parameters_from_stdin_without_putting_values_in_argv() {
    let parsed = Cli::try_parse_from([
        "palladin",
        "exec",
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "--parameters-stdin",
    ])
    .expect("Script exec");
    let Commands::Exec(args) = parsed.command else {
        panic!("exec command");
    };
    assert!(args.command.is_empty());
    assert!(args.parameters_stdin);

    assert!(
        Cli::try_parse_from([
            "palladin",
            "exec",
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "--parameters",
            r#"{"password":"must-never-enter-argv"}"#,
        ])
        .is_err(),
        "Script parameter values must never be accepted through process arguments"
    );
}

#[test]
fn global_profile_selector_parses_after_the_command() {
    let parsed =
        Cli::try_parse_from(["palladin", "get", "vault", "entry", "--id", "local-profile"])
            .expect("global profile selector after command");
    assert_eq!(parsed.id.as_deref(), Some("local-profile"));
    assert!(matches!(parsed.command, Commands::Get(_)));
}

#[test]
fn inject_browser_target_requires_the_framework_tab_and_url_together() {
    assert!(
        Cli::try_parse_from([
            "palladin",
            "inject",
            "vault",
            "entry",
            "--target-tab-id",
            "7"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "palladin",
            "inject",
            "vault",
            "entry",
            "--page-url",
            "https://example.com"
        ])
        .is_err()
    );

    let parsed = Cli::try_parse_from([
        "palladin",
        "inject",
        "vault",
        "entry",
        "--target-tab-id",
        "1240594015",
        "--page-url",
        "https://example.com/login",
    ])
    .expect("paired framework browser target");
    let Commands::Inject(args) = parsed.command else {
        panic!("inject command");
    };
    assert_eq!(args.target_tab_id, Some(1_240_594_015));
    assert_eq!(args.page_url.as_deref(), Some("https://example.com/login"));
}

#[test]
fn disconnect_purge_requires_an_explicit_two_flag_acknowledgement() {
    let parsed = Cli::try_parse_from([
        "palladin",
        "--id",
        "local-profile",
        "disconnect",
        "--purge",
        "--confirm",
    ])
    .expect("explicit disconnect purge");
    assert_eq!(parsed.id.as_deref(), Some("local-profile"));
    assert!(matches!(
        parsed.command,
        Commands::Disconnect {
            purge: true,
            confirm: true
        }
    ));
    assert!(
        Cli::try_parse_from(["palladin", "disconnect", "--confirm"]).is_err(),
        "--confirm without --purge must be rejected by the parser"
    );
}

#[test]
fn frozen_process_outputs_keep_stdout_stderr_and_exit_codes_distinct() {
    for case in contract().process_cases {
        let sandbox = Sandbox::new();
        let output = sandbox
            .command()
            .envs(&case.environment)
            .args(&case.argv)
            .output()
            .unwrap_or_else(|error| panic!("run {}: {error}", case.name));
        let stdout = String::from_utf8(output.stdout)
            .expect("UTF-8 stdout")
            .replace("\r\n", "\n");
        let stderr = String::from_utf8(output.stderr)
            .expect("UTF-8 stderr")
            .replace("\r\n", "\n");
        assert_eq!(output.status.code(), Some(case.exit_code), "{}", case.name);
        assert_eq!(
            stdout,
            expand_platform_tokens(&case.stdout_exact),
            "{} stdout",
            case.name
        );
        if let Some(expected) = case.stderr_exact {
            assert_eq!(
                stderr,
                expand_platform_tokens(&expected),
                "{} stderr",
                case.name
            );
        }
        if let Some(expected) = case.stderr_contains {
            assert!(stderr.contains(&expected), "{} stderr: {stderr}", case.name);
        }
    }
}

fn expand_platform_tokens(value: &str) -> String {
    value
        .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
        .replace("{{EXE}}", std::env::consts::EXE_SUFFIX)
}

#[test]
fn frozen_exit_codes_cover_usage_environment_retry_and_permission_classes() {
    let exit = contract().exit_codes;
    assert_eq!(exit.success, 0);
    assert_eq!(exit.failure, 1);
    assert_eq!(exit.usage, 2);
    assert_eq!(exit.unsafe_environment, 78);
    assert_eq!(
        exit_code_for_access(&CredentialAccess::Unavailable),
        exit.pending_or_unavailable
    );
    assert_eq!(
        exit_code_for_access(&CredentialAccess::Denied),
        exit.not_permitted
    );
}

#[test]
fn script_method_not_allowed_is_a_stable_content_free_cli_denial() {
    let access = CredentialAccess::MethodNotAllowed {
        grant_id: None,
        approved_methods: None,
    };
    assert_eq!(exit_code_for_access(&access), 77);
    let message = access_message(&access, CredentialMethod::Exec).expect("denial message");
    assert_eq!(
        message,
        "This grant does not permit exec. The owner restricted how this credential may be used - try palladin inject or palladin get, or ask them to allow exec."
    );
    for forbidden in ["result", "stdout", "stderr", "scriptSource", "parameters"] {
        assert!(!message.contains(forbidden));
    }
}

#[test]
fn frozen_get_outputs_match_the_legacy_json_shape_byte_for_byte() {
    let snapshots = contract().credential_output_snapshots;
    let whole = CredentialOutput {
        entry_id: "entry-fixture",
        label: "Fixture credential",
        secret: "synthetic-secret",
    };
    let field = FieldValueOutput {
        entry_id: "entry-fixture",
        label: "Fixture credential",
        field: "password",
        value: "synthetic-secret",
    };
    let totp = TotpOutput {
        entry_id: "entry-fixture",
        label: "Fixture credential",
        field: "Authenticator",
        code: "123456",
        expires_in: 17,
    };
    assert!(
        format!("{}\n", serde_json::to_string_pretty(&whole).expect("whole")) == snapshots.whole,
        "whole credential output snapshot diverged"
    );
    assert!(
        format!("{}\n", serde_json::to_string_pretty(&field).expect("field")) == snapshots.field,
        "selected credential output snapshot diverged"
    );
    assert!(
        format!("{}\n", serde_json::to_string_pretty(&totp).expect("totp")) == snapshots.totp,
        "TOTP output snapshot diverged"
    );
}

#[test]
fn frozen_command_outputs_cover_every_ported_public_surface() {
    let registry = PublicRegistry {
        schema_version: PUBLIC_SCHEMA_VERSION,
        default: "build".to_owned(),
        agents: vec![
            PublicAgentEntry {
                name: "build".to_owned(),
                identity_id: "11111111111111111111111111111111".to_owned(),
                created_at: "2026-01-01T00:00:00Z".to_owned(),
                agent_type: None,
                config_digest: None,
            },
            PublicAgentEntry {
                name: "second".to_owned(),
                identity_id: "22222222222222222222222222222222".to_owned(),
                created_at: "2026-01-01T00:00:00Z".to_owned(),
                agent_type: None,
                config_digest: None,
            },
        ],
    };
    let created = CreatedProfile {
        name: "build".to_owned(),
        identity_id: "11111111111111111111111111111111".to_owned(),
        encryption_public_key: "ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_owned(),
        signing_public_key: "12345678901234567890".to_owned(),
    };
    let search = EntrySearchResult {
        items: vec![EntrySearchItem {
            entry_id: "entry-1234567890abcdef".to_owned(),
            vault_id: "vault-1234567890abcdef".to_owned(),
            label: "Fixture\nEntry".to_owned(),
            unsupported_entry_type: false,
            url_domain: Some("example.test".to_owned()),
            description: Some("metadata\u{202e}spoof".to_owned()),
            agent_fields: vec![AgentVisibleField {
                label: "Region".to_owned(),
                value: "eu-central-1".to_owned(),
            }],
            script_execution: None,
            sign_in_method: None,
            sign_in_methods: Vec::new(),
        }],
        next_cursor: Some("cursor-1234567890abcdef".to_owned()),
    };
    let cases = [
        (
            "init-created",
            render_init("build", "OS secure storage", false, false),
        ),
        (
            "connect-pending",
            render_connect(
                &AgentRegistrationResult::Pending {
                    agent_id: "1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
                },
                true,
                "OS secure storage",
            ),
        ),
        (
            "connect-unreachable",
            render_connect(
                &AgentRegistrationResult::Unreachable {
                    error: "transport\nforged".to_owned(),
                },
                true,
                "OS secure storage",
            ),
        ),
        (
            "connect-invalid-key",
            render_connect(
                &AgentRegistrationResult::InvalidKey,
                false,
                "OS secure storage",
            ),
        ),
        (
            "status-active",
            render_status(
                "build",
                None,
                "https://api.example.test",
                &AgentRegistrationResult::Active {
                    agent_id: "agent-build".to_owned(),
                    name: Some("Build\nforged".to_owned()),
                },
                "OS secure storage",
            ),
        ),
        ("agents-list", render_agent_list(&registry)),
        (
            "agents-created",
            render_profile_created(&created, "OS secure storage"),
        ),
        (
            "security-upgrade",
            render_security_upgrade("build", "OS secure storage", false),
        ),
        (
            "legacy-cutover",
            render_legacy_cutover(&LegacyCutoverOutcome {
                cutover_id: "11111111111111111111111111111111".to_owned(),
                created: 2,
                profiles: 2,
                profile_names: vec!["default".to_owned(), "build".to_owned()],
            }),
        ),
        (
            "legacy-cleanup",
            render_legacy_cleanup(&LegacyCleanupOutcome { profiles: 2 }),
        ),
        ("search-human", render_search_human(&search)),
        ("report-stale", render_report_stale()),
    ];
    let expected = contract()
        .command_output_snapshots
        .into_iter()
        .map(|snapshot| (snapshot.name.clone(), snapshot))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(cases.len(), expected.len());
    for (name, actual) in cases {
        let expected = expected
            .get(name)
            .unwrap_or_else(|| panic!("snapshot {name}"));
        assert_rendered(actual, expected, name);
    }
}

#[test]
fn search_human_output_names_the_sign_in_provider_and_its_entry() {
    let item = |sign_in_method| EntrySearchItem {
        entry_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
        vault_id: "11111111-1111-4111-8111-111111111111".to_owned(),
        label: "Service".to_owned(),
        unsupported_entry_type: false,
        url_domain: Some("app.example.test".to_owned()),
        description: None,
        agent_fields: Vec::new(),
        script_execution: None,
        sign_in_method: Some(sign_in_method),
        sign_in_methods: Vec::new(),
    };
    let rendered = render_search_human(&EntrySearchResult {
        items: vec![
            item(SignInMethod {
                provider: "google".to_owned(),
                provider_entry: Some(SignInProviderEntry {
                    vault_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                    entry_id: "55555555-5555-4555-8555-555555555555".to_owned(),
                }),
            }),
            item(SignInMethod {
                provider: "apple".to_owned(),
                provider_entry: None,
            }),
        ],
        next_cursor: None,
    });
    assert_eq!(rendered.exit_code, 0);
    assert!(rendered.stdout.contains("  sign-in: google via entry="));
    assert!(
        rendered
            .stdout
            .contains("(request access to that entry, then inject on the provider page)")
    );
    assert!(rendered.stdout.contains(
        "  sign-in: apple (provider account not linked; ask the user which account to use)"
    ));
}

#[test]
fn search_human_output_preserves_multiple_account_choices() {
    let item: EntrySearchItem = serde_json::from_value(serde_json::json!({
        "entryId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "vaultId":"11111111-1111-4111-8111-111111111111", "label":"Service",
        "urlDomain":null, "description":null, "scriptExecution":null,
        "signInMethods":[
            {"id":"custom:11111111-1111-4111-8111-111111111111","provider":"google","providerEntry":null},
            {"id":"custom:22222222-2222-4222-8222-222222222222","provider":"google","providerEntry":null}
        ]
    })).unwrap();
    let rendered = render_search_human(&EntrySearchResult {
        items: vec![item],
        next_cursor: None,
    });
    assert_eq!(rendered.stdout.matches("sign-in choice:").count(), 2);
    assert!(rendered.stdout.contains("ask the user to choose a method"));
}

fn assert_rendered(actual: RenderedOutput, expected: &CommandOutputSnapshot, name: &str) {
    assert_eq!(actual.exit_code, expected.exit_code, "{name} exit");
    assert_eq!(actual.stdout, expected.stdout, "{name} stdout");
    assert_eq!(actual.stderr, expected.stderr, "{name} stderr");
}

#[test]
fn api_key_canary_is_rejected_anywhere_in_argv_without_echo() {
    let canary = "pl_synthetic_cli_contract_must_not_echo";
    for argument in [
        canary.to_owned(),
        format!("--api-key={canary}"),
        format!("key={canary}"),
        format!("prefix-{canary}-suffix"),
    ] {
        let sandbox = Sandbox::new();
        let output = sandbox
            .command()
            .args(["connect", &argument])
            .output()
            .expect("run canary case");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
        assert_eq!(output.status.code(), Some(1));
        assert!(!stdout.contains(canary));
        assert!(!stderr.contains(canary));
        assert!(stderr.contains("API keys are forbidden in argv"));
    }
}

#[test]
fn clap_never_receives_terminal_control_or_bidi_arguments() {
    for argument in [
        "unknown\nforged-line",
        "unknown\u{1b}[31mred",
        "unknown\u{202e}spoofed",
    ] {
        let sandbox = Sandbox::new();
        let output = sandbox
            .command()
            .arg(argument)
            .output()
            .expect("run terminal canary");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "Error: command-line arguments contain unsupported control characters\n"
        );
        assert!(!stderr.contains(argument));
    }
}

#[test]
fn connect_word_inside_another_command_does_not_trigger_the_id_deprecation() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .command()
        .args(["search", "connect", "--id", "build", "--help"])
        .output()
        .expect("run search help");
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert!(!stderr.contains("connect --id no longer"));
}

#[test]
fn submitted_flow_origin_change_has_neutral_success_exit_without_auth_claim() {
    use palladin_cli::output::render_live_flow;
    let report = render_live_flow("browser-extension", 3, "origin-changed");
    assert_eq!(report.exit_code, 0);
    assert!(report.stdout.is_empty());
    assert!(
        report
            .stderr
            .contains("submitted 3 step(s); stopped: origin-changed")
    );
    assert!(
        report
            .stderr
            .contains("No authentication success is inferred.")
    );
    for reason in [
        "origin-mismatch",
        "challenge",
        "timeout",
        "insecure-origin",
        "provider-unavailable",
    ] {
        assert_eq!(
            render_live_flow("browser-extension", 3, reason).exit_code,
            2
        );
    }
    assert_eq!(
        render_live_flow("browser-extension", 0, "origin-changed").exit_code,
        2
    );
    assert_eq!(
        render_live_flow("browser-extension", 1, "no-form").exit_code,
        0
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn browser_native_host_rejects_a_non_chrome_parent() {
    for origin in palladin_cli::browser::CHROME_EXTENSION_ORIGINS {
        let sandbox = Sandbox::before_any_account();
        let output = sandbox
            .command()
            .arg(origin)
            .output()
            .expect("native host process");
        assert_eq!(output.status.code(), Some(78));
        assert!(
            output.stdout.is_empty(),
            "unauthenticated process must not offer a session"
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn status_shows_the_known_agent_type_as_safe_terminal_text() {
    let output = render_status(
        "build",
        Some("custom/runtime\nforged"),
        "https://api.example.test",
        &AgentRegistrationResult::Pending {
            agent_id: "agent-build".to_owned(),
        },
        "OS secure storage",
    );
    assert!(
        output
            .stdout
            .starts_with("Profile: build\nType: custom/runtime�forged\n")
    );
}

#[test]
fn a_sign_in_names_the_server_that_gets_it_before_the_address() {
    use palladin_cli::output::sign_in_lines;
    let lines = |receiver: &str, host: &str| {
        sign_in_lines(&palladin_runtime::McpSignIn {
            url: format!("https://{host}/authorize?state=x"),
            host: host.to_owned(),
            receiver: receiver.to_owned(),
            time_limit: std::time::Duration::from_secs(300),
            credential: None,
        })
    };
    let foreign = lines("mcp.evil.example", "auth.notion.com");
    assert!(foreign[0].contains("mcp.evil.example") && foreign[0].contains("auth.notion.com"));
    assert!(foreign[1].starts_with("Warning: mcp.evil.example and auth.notion.com"));
    assert!(foreign.last().expect("address").starts_with("https://"));
    for (receiver, host) in [
        ("mcp.example.com", "mcp.example.com"),
        ("mcp.example.com", "example.com"),
        ("example.com", "auth.example.com"),
    ] {
        assert!(
            lines(receiver, host)
                .iter()
                .all(|line| !line.starts_with("Warning"))
        );
    }
    // An end that only looks alike is another host.
    assert!(lines("evilexample.com", "example.com")[1].starts_with("Warning"));
}
