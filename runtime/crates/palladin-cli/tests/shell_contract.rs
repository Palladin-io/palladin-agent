mod support;

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output};

use support::Sandbox;

/// A copy in a directory with spaces in its name, which is inside the sandbox.
fn runtime_copy() -> (Sandbox, PathBuf) {
    let sandbox = Sandbox::new();
    let directory = sandbox.home().join("palladin shell contract");
    std::fs::create_dir(&directory).expect("directory");
    let target = directory.join(if cfg!(windows) {
        "palladin-runtime.exe"
    } else {
        "palladin runtime"
    });
    std::fs::copy(sandbox.program(), &target).expect("copy runtime");
    (sandbox, target)
}

/// The shell keeps its environment, but the program in it gets the directory of the sandbox.
fn isolated(sandbox: &Sandbox, program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    sandbox.isolate(&mut command);
    command
}

fn assert_version(output: Output, shell: &str) {
    assert!(output.status.success(), "{shell}: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
    assert_eq!(
        stdout,
        concat!("palladin ", env!("CARGO_PKG_VERSION"), "\n"),
        "{shell} stdout"
    );
    assert!(output.stderr.is_empty(), "{shell} stderr: {output:?}");
}

fn assert_usage_error(output: Output, shell: &str) {
    assert_eq!(output.status.code(), Some(2), "{shell}: {output:?}");
    assert!(output.stdout.is_empty(), "{shell} stdout: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n");
    assert!(
        stderr.starts_with("error: unrecognized subcommand 'definitely-unknown'\n"),
        "{shell} stderr: {stderr}"
    );
}

#[cfg(unix)]
fn unix_shell(sandbox: &Sandbox, shell: &Path, runtime: &Path) -> Output {
    isolated(sandbox, shell)
        .args(["-c", "\"$1\" --version", "palladin-shell"])
        .arg(runtime)
        .output()
        .expect("run Unix shell")
}

#[cfg(unix)]
fn unix_shell_usage_error(sandbox: &Sandbox, shell: &Path, runtime: &Path) -> Output {
    isolated(sandbox, shell)
        .args(["-c", "\"$1\" definitely-unknown", "palladin-shell"])
        .arg(runtime)
        .output()
        .expect("run Unix shell usage error")
}

#[cfg(unix)]
#[test]
fn bash_and_zsh_preserve_path_quoting_stdout_and_exit_code() {
    let (sandbox, runtime) = runtime_copy();
    assert_version(
        unix_shell(&sandbox, Path::new("/bin/bash"), &runtime),
        "bash",
    );
    assert_usage_error(
        unix_shell_usage_error(&sandbox, Path::new("/bin/bash"), &runtime),
        "bash",
    );

    let zsh = Path::new("/bin/zsh");
    if zsh.exists() {
        assert_version(unix_shell(&sandbox, zsh, &runtime), "zsh");
        assert_usage_error(unix_shell_usage_error(&sandbox, zsh, &runtime), "zsh");
    }
}

#[cfg(windows)]
#[test]
fn cmd_and_powershell_preserve_path_quoting_stdout_and_exit_code() {
    let (sandbox, runtime) = runtime_copy();
    let directory = runtime.parent().expect("directory");
    assert!(directory.to_string_lossy().contains(' '));
    let cmd = std::env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into());
    assert_version(
        isolated(&sandbox, &cmd)
            .current_dir(directory)
            .args(["/D", "/S", "/C", ".\\palladin-runtime.exe --version"])
            .output()
            .expect("run cmd"),
        "cmd",
    );
    assert_usage_error(
        isolated(&sandbox, cmd)
            .current_dir(directory)
            .args([
                "/D",
                "/S",
                "/C",
                ".\\palladin-runtime.exe definitely-unknown",
            ])
            .output()
            .expect("run cmd usage error"),
        "cmd",
    );

    assert_version(
        isolated(&sandbox, "powershell.exe")
            .env("PALLADIN_TEST_RUNTIME", &runtime)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "& $env:PALLADIN_TEST_RUNTIME --version",
            ])
            .output()
            .expect("run PowerShell"),
        "PowerShell",
    );
    assert_usage_error(
        isolated(&sandbox, "powershell.exe")
            .env("PALLADIN_TEST_RUNTIME", &runtime)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "& $env:PALLADIN_TEST_RUNTIME definitely-unknown; exit $LASTEXITCODE",
            ])
            .output()
            .expect("run PowerShell usage error"),
        "PowerShell",
    );
}
