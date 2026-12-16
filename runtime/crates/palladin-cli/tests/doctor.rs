mod support;

use std::process::{Command, Output};

use support::Sandbox;

fn assert_unbrokered_linux_refused(output: &Output) -> bool {
    if !cfg!(all(target_os = "linux", not(feature = "local-development"))) {
        return false;
    }
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Error: OS secure storage is unavailable; no file or environment fallback is allowed\n"
    );
    true
}

fn runtime(sandbox: &Sandbox) -> Command {
    let mut command = sandbox.command();
    // Without a Hardened installation the Linux worker would select Convenience
    // automatically; an explicit Hardened requirement must refuse instead.
    if cfg!(target_os = "linux") {
        command.env("PALLADIN_KEY_PROTECTION", "hardened");
    }
    command
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn version_works_without_reading_project_files() {
    let project = tempfile::tempdir().expect("temp project");
    std::fs::write(
        project.path().join("palladin-plugin.js"),
        "throw 'must not load'",
    )
    .expect("malicious fixture");

    let output = runtime(&Sandbox::new())
        .current_dir(project.path())
        .arg("--version")
        .output()
        .expect("run version");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        concat!("palladin ", env!("CARGO_PKG_VERSION"), "\n")
    );
    assert!(output.stderr.is_empty());
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn deprecated_cdp_is_rejected_before_profile_or_grant_access() {
    let project = tempfile::tempdir().expect("temp project");
    let output = runtime(&Sandbox::new())
        .current_dir(project.path())
        .args([
            "inject",
            "vault-fixture",
            "entry-fixture",
            "--cdp",
            "http://127.0.0.1:9222",
        ])
        .output()
        .expect("run deprecated Inject");

    assert_eq!(output.status.code(), Some(78));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(stderr.contains("unauthenticated CDP endpoint"));
    assert!(stderr.contains("no profile was opened and no credential was requested"));
    assert!(!project.path().join("profiles").exists());
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn doctor_is_secretless_in_a_clean_environment() {
    let project = tempfile::tempdir().expect("temp project");
    let output = runtime(&Sandbox::new())
        .current_dir(project.path())
        .arg("doctor")
        .output()
        .expect("run doctor");

    if assert_unbrokered_linux_refused(&output) {
        return;
    }

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("identity-opened: no"));
    assert!(stdout.contains("project-runtime-dependencies: disabled"));
    assert!(stdout.contains("environment: safe"));
    assert!(output.stderr.is_empty());
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn doctor_reports_only_the_name_of_a_dangerous_variable() {
    let synthetic_value = "synthetic-value-must-not-appear";
    let output = runtime(&Sandbox::new())
        .env("NODE_OPTIONS", synthetic_value)
        .arg("doctor")
        .output()
        .expect("run unsafe doctor");

    if assert_unbrokered_linux_refused(&output) {
        return;
    }

    assert_eq!(output.status.code(), Some(78));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stdout.contains("environment: unsafe"));
    assert!(stdout.contains("dangerous-variable-names: NODE_OPTIONS"));
    assert!(!stdout.contains(synthetic_value));
    assert!(!stderr.contains(synthetic_value));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn doctor_reports_legacy_environment_names_without_values() {
    let synthetic = "pl_legacy_value_must_never_appear";
    let output = runtime(&Sandbox::new())
        .env("CLAW_VAULT_PRIVATE_KEY_BUILD", synthetic)
        .env("PALLADIN_SIGNING_KEY", synthetic)
        .arg("doctor")
        .output()
        .expect("run legacy environment doctor");

    if assert_unbrokered_linux_refused(&output) {
        return;
    }

    assert_eq!(output.status.code(), Some(78));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stdout.contains(
        "legacy-environment: detected - unset names: CLAW_VAULT_PRIVATE_KEY_BUILD, PALLADIN_SIGNING_KEY"
    ));
    assert!(
        stdout.contains(
            "dangerous-variable-names: CLAW_VAULT_PRIVATE_KEY_BUILD,PALLADIN_SIGNING_KEY"
        )
    );
    assert!(!stdout.contains(synthetic));
    assert!(!stderr.contains(synthetic));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn mcp_startup_failure_never_writes_plain_text_to_protocol_stdout() {
    let synthetic_value = "synthetic-value-must-not-appear";
    let output = runtime(&Sandbox::new())
        .env("NODE_OPTIONS", synthetic_value)
        .args(["mcp", "serve"])
        .output()
        .expect("run unsafe MCP server");

    assert_eq!(output.status.code(), Some(78));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("dangerous-variable-names: NODE_OPTIONS"));
    assert!(!stderr.contains(synthetic_value));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn legacy_positional_api_key_is_rejected_without_echoing_it() {
    let synthetic = "pl_synthetic_must_not_appear";
    let output = runtime(&Sandbox::new())
        .args(["connect", synthetic])
        .output()
        .expect("run connect");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(!stdout.contains(synthetic));
    assert!(!stderr.contains(synthetic));
    assert!(stderr.contains("forbidden in argv"));
}

#[cfg(unix)]
#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn api_key_inside_non_utf8_argv_is_rejected_before_clap_can_echo_it() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let argument = OsString::from_vec(b"--fixture=\xffpl_synthetic_non_utf8".to_vec());
    let output = runtime(&Sandbox::new())
        .args([OsString::from("connect"), argument])
        .output()
        .expect("run non-UTF-8 argv");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    let leaked_argument =
        stdout.contains("pl_synthetic_non_utf8") || stderr.contains("pl_synthetic_non_utf8");
    assert!(!leaked_argument, "CLI echoed a secret-shaped argument");
    assert!(stderr.contains("forbidden in argv"));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn connect_help_has_no_api_key_positional_argument() {
    let output = runtime(&Sandbox::new())
        .args(["connect", "--help"])
        .output()
        .expect("connect help");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let exposes_api_key_argument = stdout.to_ascii_lowercase().contains("<api-key>");
    assert!(
        !exposes_api_key_argument,
        "connect help exposed the legacy API key argument"
    );
    let has_stdin_only_api_key_option = stdout.contains("--api-key-stdin");
    assert!(
        has_stdin_only_api_key_option,
        "connect help omitted the stdin-only API key option"
    );
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn invalid_stdin_api_key_is_not_echoed() {
    use std::io::Write;
    use std::process::Stdio;

    let synthetic = "synthetic-invalid-key-must-not-appear";
    let mut child = runtime(&Sandbox::new())
        .args(["connect", "--api-key-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn connect");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{synthetic}\n").as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(!stdout.contains(synthetic));
    assert!(!stderr.contains(synthetic));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn secret_shaped_stdin_is_never_echoed_for_lf_crlf_or_no_final_newline() {
    use std::io::Write;
    use std::process::Stdio;

    for suffix in ["\n", "\r\n", ""] {
        let synthetic = "pl_synthetic_stdin_contract_must_not_echo";
        let mut child = runtime(&Sandbox::new())
            .args(["connect", "--api-key-stdin", "--host", "not-a-valid-url"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn connect");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(format!("{synthetic}{suffix}").as_bytes())
            .expect("write stdin");
        let output = child.wait_with_output().expect("wait");
        if assert_unbrokered_linux_refused(&output) {
            continue;
        }
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8(output.stdout).expect("stdout");
        let stderr = String::from_utf8(output.stderr).expect("stderr");
        assert!(!stdout.contains(synthetic));
        assert!(!stderr.contains(synthetic));
        assert!(
            stderr.contains("API host is not permitted by this build's pinned-origin policy"),
            "unexpected stderr: {stderr}"
        );
    }
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn stdin_api_key_length_limit_fails_without_echo() {
    use std::io::Write;
    use std::process::Stdio;

    let synthetic = format!("pl_{}", "s".repeat(4_094));
    let mut child = runtime(&Sandbox::new())
        .args(["connect", "--api-key-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn connect");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(synthetic.as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    if assert_unbrokered_linux_refused(&output) {
        return;
    }
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(!stdout.contains(&synthetic));
    assert!(!stderr.contains(&synthetic));
    assert!(stderr.contains("too long"));
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn palladin_home_is_rejected_without_revealing_its_value() {
    let synthetic = "/synthetic/private/path/must-not-appear";
    let output = runtime(&Sandbox::new())
        .env("PALLADIN_HOME", synthetic)
        .arg("agents")
        .arg("list")
        .output()
        .expect("run agents list");
    assert_eq!(output.status.code(), Some(78));
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(stdout.contains("PALLADIN_HOME"));
    assert!(!stdout.contains(synthetic));
    assert!(!stderr.contains(synthetic));
}

/// A test that starts the program by itself could reach the profiles of whoever runs it.
#[test]
fn only_the_sandbox_starts_the_program() {
    let tests = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let name = concat!("CARGO_BIN_", "EXE");
    for file in std::fs::read_dir(tests).expect("tests") {
        let path = file.expect("file").path();
        if path.is_file() {
            let source = std::fs::read_to_string(&path).expect("source");
            assert!(!source.contains(name), "{}", path.display());
        }
    }
}
