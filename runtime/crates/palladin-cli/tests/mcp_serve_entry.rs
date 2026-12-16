#![cfg(unix)]
//! `palladin mcp serve --entry` as an MCP client starts it.

mod support;

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use support::Sandbox;

const ENTRY: &str = "5a000000-0000-4000-8000-000000000003";
const VAULT: &str = "5a000000-0000-4000-8000-000000000002";

fn palladin(home: &Sandbox, arguments: &[&str]) -> Command {
    let mut command = home.command();
    command
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn a_termination_signal_ends_the_server_while_its_client_is_connected() {
    for arguments in [
        vec![
            "--id", "missing", "mcp", "serve", "--entry", ENTRY, "--vault", VAULT,
        ],
        vec!["mcp", "serve"],
    ] {
        ends_with_a_signal(&arguments);
    }
}

fn ends_with_a_signal(arguments: &[&str]) {
    let home = Sandbox::new();
    let mut child = palladin(&home, arguments).spawn().expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut ask = |message: serde_json::Value| {
        writeln!(stdin, "{message}").expect("write");
        let mut line = String::new();
        stdout.read_line(&mut line).expect("line");
        serde_json::from_str::<serde_json::Value>(&line).expect("JSON")
    };
    let hello = ask(serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        },
    }));
    assert!(hello["result"]["capabilities"]["tools"].is_object());
    let pong = ask(serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }));
    assert_eq!(pong["result"], serde_json::json!({}));

    let signal = Command::new("/bin/kill")
        .arg(child.id().to_string())
        .status();
    assert!(signal.expect("signal").success());
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if started.elapsed() > Duration::from_secs(10) {
            child.kill().expect("kill");
            panic!("the server waited for its client");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
    drop(stdin);
}

#[test]
#[ignore = "starts the program; off until the account directory guard is verified"]
fn the_transparent_server_needs_a_profile_and_both_ids() {
    let home = Sandbox::new();
    for (arguments, message) in [
        (
            vec!["mcp", "serve", "--entry", ENTRY, "--vault", VAULT],
            "palladin --id <name> mcp serve",
        ),
        (
            vec!["--id", "a", "mcp", "serve", "--entry", ENTRY],
            "--vault",
        ),
        (
            vec!["--id", "a", "mcp", "serve", "--vault", VAULT],
            "--entry",
        ),
        (
            vec![
                "--id", "a", "mcp", "serve", "--entry", "x", "--vault", VAULT,
            ],
            "--entry",
        ),
        // Without --entry every tool call names its profile.
        (vec!["--id", "a", "mcp", "serve"], "Remove --id"),
    ] {
        let child = palladin(&home, &arguments).spawn().expect("spawn");
        let output = child.wait_with_output().expect("output");
        assert!(!output.status.success(), "{arguments:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{arguments:?}: {stderr}");
    }
}
