use std::path::Path;

use crate::PlatformError;

/// Browser executable names that may launch the Linux Native Messaging host.
///
/// `google-chrome*` and `chromium-browser` are commonly wrapper scripts that `exec` the real
/// binary, so the running browser process usually reports `chrome` or `chromium`; the snap
/// Chromium binary is also named `chrome`.
const CHROME_EXECUTABLE_NAMES: &[&str] = &[
    "chrome",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
];

/// Check that the direct parent of a Linux Native Messaging host looks like the user's Chrome.
///
/// Linux has no code-signing attestation equivalent to the macOS check. This is a consistency
/// check, not a security boundary: any process of the same user can rename a binary, and in the
/// Linux Convenience tier it can read the host identity files directly anyway. The boundary stays
/// grant approval, the extension's exact tab/URL/origin checks and the encrypted hops.
#[cfg(target_os = "linux")]
pub fn authenticate_chrome_native_messaging_parent() -> Result<(), PlatformError> {
    let parent = nix::unistd::getppid().as_raw();
    if parent <= 1 {
        return Err(PlatformError::BrowserHostParentInvalid);
    }
    let process = Path::new("/proc").join(parent.to_string());
    let executable = std::fs::read_link(process.join("exe"))
        .map_err(|_| PlatformError::BrowserHostParentInvalid)?;
    let status = std::fs::read_to_string(process.join("status"))
        .map_err(|_| PlatformError::BrowserHostParentInvalid)?;
    let uid = nix::unistd::getuid().as_raw();
    if nix::unistd::geteuid().as_raw() != uid {
        return Err(PlatformError::BrowserHostParentInvalid);
    }
    validate_chrome_parent(&executable, &status, uid)
}

pub(crate) fn validate_chrome_parent(
    executable: &Path,
    proc_status: &str,
    expected_uid: u32,
) -> Result<(), PlatformError> {
    let name = executable
        .file_name()
        .and_then(|name| name.to_str())
        // A browser updated in place keeps running from the unlinked image.
        .map(|name| name.strip_suffix(" (deleted)").unwrap_or(name))
        .ok_or(PlatformError::BrowserHostParentInvalid)?;
    if !executable.is_absolute() || !CHROME_EXECUTABLE_NAMES.contains(&name) {
        return Err(PlatformError::BrowserHostParentInvalid);
    }
    let uids = proc_status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or(PlatformError::BrowserHostParentInvalid)?;
    let uids: Vec<_> = uids.split_whitespace().collect();
    // Real, effective, saved and filesystem UIDs must all belong to the current user.
    if uids.len() != 4 || uids.iter().any(|uid| uid.parse() != Ok(expected_uid)) {
        return Err(PlatformError::BrowserHostParentInvalid);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const STATUS_1000: &str =
        "Name:\tchrome\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";

    #[test]
    fn known_chrome_binaries_of_the_same_user_are_accepted() {
        for executable in [
            "/opt/google/chrome/chrome",
            "/opt/google/chrome/chrome (deleted)",
            "/usr/lib/chromium/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/snap/chromium/3000/usr/lib/chromium-browser/chrome",
            "/home/box/.cache/ms-playwright/chromium-1200/chrome-linux/chrome",
        ] {
            assert!(
                validate_chrome_parent(Path::new(executable), STATUS_1000, 1000).is_ok(),
                "must accept {executable}"
            );
        }
    }

    #[test]
    fn other_executables_are_rejected() {
        for executable in [
            "/usr/bin/bash",
            "/usr/bin/python3",
            "/usr/bin/node",
            "/opt/google/chrome/chrome-sandbox",
            "/opt/google/chrome/chrome_crashpad_handler",
            "/usr/bin/firefox",
            "/usr/bin/chromiumx",
            "chrome",
            "/memfd:chrome (deleted)",
        ] {
            assert!(
                validate_chrome_parent(Path::new(executable), STATUS_1000, 1000).is_err(),
                "must reject {executable}"
            );
        }
    }

    #[test]
    fn a_parent_of_another_user_is_rejected() {
        let chrome = Path::new("/opt/google/chrome/chrome");
        assert!(validate_chrome_parent(chrome, STATUS_1000, 1001).is_err());
        for status in [
            "Uid:\t0\t1000\t1000\t1000\n",
            "Uid:\t1000\t0\t1000\t1000\n",
            "Uid:\t1000\t1000\t0\t1000\n",
            "Uid:\t1000\t1000\t1000\t0\n",
            "Uid:\t1000\t1000\t1000\n",
            "Uid:\tx\t1000\t1000\t1000\n",
            "Name:\tchrome\n",
            "",
        ] {
            assert!(
                validate_chrome_parent(chrome, status, 1000).is_err(),
                "must reject {status:?}"
            );
        }
    }
}
