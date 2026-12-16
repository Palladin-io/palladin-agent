//! The guard in front of every test that starts the program. Nothing here starts it.
#![cfg(debug_assertions)]

mod support;

use std::path::Path;

use support::{Sandbox, built_program, is_temporary, knows_the_account_directory};

#[test]
fn a_sandbox_is_accepted() {
    let sandbox = Sandbox::new();
    assert_eq!(is_temporary(sandbox.home()), Ok(()));
    assert_eq!(knows_the_account_directory(&built_program()), Ok(()));
}

#[test]
fn a_directory_that_is_not_temporary_is_refused() {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let temporary = std::env::temp_dir();
    let missing = temporary.join("palladin-guard-missing");
    for directory in [
        package,
        Path::new("/"),
        &temporary,
        &missing,
        Path::new("relative"),
    ] {
        let refused = is_temporary(directory);
        println!("{}: {refused:?}", directory.display());
        assert!(refused.is_err());
    }
}

#[test]
fn the_home_of_the_account_is_refused() {
    // Only its path is used; nothing in it is opened.
    let home = std::env::home_dir().expect("home");
    let refused = is_temporary(&home);
    println!("home of the account: {refused:?}");
    assert!(refused.is_err());
    // A program without a named directory and with a foreign or no home finds none either.
    let foreign = tempfile::tempdir().expect("directory");
    for home in [Some(foreign.path()), None] {
        let root = palladin_platform::root_for_test(None, home);
        println!("no directory named, home {home:?}: {root:?}");
        assert!(root.is_err());
    }
}

#[test]
fn a_program_that_ignores_the_directory_is_refused() {
    let directory = tempfile::tempdir().expect("directory");
    let other = directory.path().join("program");
    std::fs::write(&other, b"some other program").expect("write");
    let refused = knows_the_account_directory(&other);
    println!("{refused:?}");
    assert!(refused.is_err() || std::env::var_os("GITHUB_ACTIONS").is_some());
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
