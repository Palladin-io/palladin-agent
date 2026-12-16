//! The only way for a test to start the program. It gets a temporary account directory and home,
//! so it can neither read nor change the profiles and MCP clients of whoever runs the tests.
// Each test file uses another part of it.
#![allow(dead_code)]

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

pub struct Sandbox(tempfile::TempDir);

impl Sandbox {
    /// Fails before any test starts the program when it would use another directory.
    pub fn new() -> Self {
        static CHECKED: OnceLock<()> = OnceLock::new();
        CHECKED.get_or_init(|| {
            if !cfg!(debug_assertions) {
                panic!("a release build would use the real account directory");
            }
            Self::unchecked().check();
        });
        Self::unchecked()
    }

    /// For a program that ends before it looks for a directory. CI also runs that test with a
    /// release build, which knows no other directory than that of the account.
    pub fn unchecked() -> Self {
        Self(tempfile::tempdir().expect("sandbox"))
    }

    pub fn home(&self) -> &Path {
        self.0.path()
    }

    pub fn program() -> &'static Path {
        panic!("no test starts the program until the account directory guard is verified")
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(Self::program());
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
        let home = self.0.path();
        command
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("PALLADIN_TEST_ACCOUNT_DIRECTORY", home);
    }

    /// The program leaves its lock next to the profiles, so this proves which directory it uses.
    /// A program that ignored the name would refuse the foreign home instead.
    fn check(&self) {
        let output = self.command().args(["agents", "list"]).output();
        let output = output.expect("run the program");
        assert!(
            self.home()
                .join("..palladin.palladin-runtime.lock")
                .is_file()
                || cfg!(all(target_os = "linux", not(feature = "local-development"))),
            "the program does not use the directory of the sandbox: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
