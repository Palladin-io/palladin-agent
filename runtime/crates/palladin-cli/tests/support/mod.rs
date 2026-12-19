//! The only way for a test to start the program. Before anything is started, the guard makes sure
//! that the program can only find a temporary account directory, so a test can neither read nor
//! change the profiles and MCP clients of whoever runs it.

// Each test file uses another part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const ACCOUNT_DIRECTORY: &str = "PALLADIN_TEST_ACCOUNT_DIRECTORY";

pub struct Sandbox(tempfile::TempDir);

impl Sandbox {
    /// Panics, without starting anything, when the guard finds a reason.
    pub fn new() -> Self {
        static PROGRAM: OnceLock<Result<(), String>> = OnceLock::new();
        let sandbox = Self(tempfile::tempdir().expect("sandbox"));
        let program = PROGRAM.get_or_init(|| knows_the_account_directory(&built_program()));
        if let Err(reason) = program.clone().and_then(|()| is_temporary(sandbox.home())) {
            panic!("the program was not started: {reason}");
        }
        sandbox
    }

    /// Without the guard, also in a release build: only for a program that ends before it looks
    /// for an account directory. CI tests the Chrome parent rejection of the release build, which
    /// `main.rs` runs before anything else.
    pub fn before_any_account() -> Self {
        Self(tempfile::tempdir().expect("sandbox"))
    }

    pub fn home(&self) -> &Path {
        self.0.path()
    }

    pub fn program(&self) -> PathBuf {
        built_program()
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(self.program());
        command.env_clear();
        // Programs do not start without it on Windows.
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        self.isolate(&mut command);
        command
    }

    /// For a shell that starts the program.
    pub fn isolate(&self, command: &mut Command) {
        let home = self.home();
        // Not USERPROFILE: Windows finds the account's own directory through it, and the program
        // refuses a test directory that is the account's own.
        command.env("HOME", home).env(ACCOUNT_DIRECTORY, home);
    }
}

/// To look at, not to start.
pub fn built_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_palladin"))
}

/// Reads the file only. A release build does not know the variable and would use the directory of
/// the account.
pub fn knows_the_account_directory(program: &Path) -> Result<(), String> {
    let bytes = std::fs::read(program).map_err(|error| error.to_string())?;
    let name = ACCOUNT_DIRECTORY.as_bytes();
    bytes
        .windows(name.len())
        .any(|window| window == name)
        .then_some(())
        .ok_or_else(|| format!("it does not know {ACCOUNT_DIRECTORY}"))
}

/// Asks the code that the program itself uses.
#[cfg(debug_assertions)]
pub fn is_temporary(directory: &Path) -> Result<(), String> {
    let root = palladin_platform::root_for_test(Some(directory), Some(directory))
        .map_err(|error| error.to_string())?;
    let real = |path: &Path| path.canonicalize().map_err(|error| error.to_string());
    let home = real(root.parent().ok_or("no account directory")?)?;
    let temporary = real(&std::env::temp_dir())?;
    (home.starts_with(&temporary) && home != temporary)
        .then_some(())
        .ok_or_else(|| format!("{} is not a temporary directory", home.display()))
}

#[cfg(not(debug_assertions))]
pub fn is_temporary(_: &Path) -> Result<(), String> {
    Ok(())
}
