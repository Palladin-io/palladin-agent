use std::os::unix::fs::PermissionsExt;
use std::process::Command;

/// `sun_path` holds only 104 bytes on macOS, so a socket root must not inherit the length of
/// `TMPDIR`. `/tmp` is shared, hence the explicit owner-only mode.
pub fn socket_root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("short socket root")
}

const LONG_TMPDIR_CHILD: &str = "PALLADIN_LONG_TMPDIR_TEST_CHILD";

#[test]
fn longest_browser_socket_binds_under_a_long_tmpdir() {
    let root = socket_root();
    if std::env::var_os(LONG_TMPDIR_CHILD).is_some() {
        let mode = root.path().metadata().expect("root").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let socket = root.path().join(format!("b-{}.sock", "a".repeat(32)));
        std::os::unix::net::UnixListener::bind(socket).expect("bind");
        return;
    }
    let long_tmpdir = root.path().join("t".repeat(120));
    std::fs::create_dir(&long_tmpdir).expect("long TMPDIR");
    let (_, module) = module_path!().split_once("::").expect("module path");
    let test = format!("{module}::longest_browser_socket_binds_under_a_long_tmpdir");
    let output = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &test])
        .env("TMPDIR", &long_tmpdir)
        .env(LONG_TMPDIR_CHILD, "1")
        .output()
        .expect("child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
