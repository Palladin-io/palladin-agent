use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const NATIVE_HOST_NAME: &str = "io.palladin";
const LEGACY_NATIVE_HOST_NAMES: &[&str] = &["io.palladin.browser_bridge", "io.palladin.debug"];
const STORE_CHROME_EXTENSION_ORIGIN: &str = "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/";
pub const CHROME_EXTENSION_ORIGINS: &[&str] = &[
    STORE_CHROME_EXTENSION_ORIGIN,
    "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/",
];

const NATIVE_HOST_DESCRIPTION: &str = "Palladin authenticated Chrome Inject host";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChromeExtensionOrigin(&'static str);

impl ChromeExtensionOrigin {
    // The caller must authenticate Chrome's parent process before trusting this argv binding.
    pub fn from_native_arguments(mut arguments: impl Iterator<Item = OsString>) -> Option<Self> {
        let argument = arguments.next()?;
        if arguments.next().is_some() {
            return None;
        }
        CHROME_EXTENSION_ORIGINS
            .iter()
            .copied()
            .find(|origin| argument == *origin)
            .map(Self)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// How the Chrome-launched Linux worker selects its key-protection tier.
///
/// The launcher repeats an explicit Convenience request only when the installing process used one.
/// An automatic selection leaves the variable unset, so the worker re-evaluates the host and still
/// fails closed when Linux Hardened is installed but unusable. Hardened is never written: browser
/// commands are refused under Hardened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostKeyProtection {
    Automatic,
    ExplicitConvenience,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeHostManifest {
    name: String,
    description: String,
    path: String,
    #[serde(rename = "type")]
    host_type: String,
    allowed_origins: Vec<String>,
}

/// Installs the host manifest and returns every manifest path written.
pub fn install_manifest(
    palladin_root: &Path,
    chrome_user_data_dir: Option<&Path>,
    key_protection: HostKeyProtection,
) -> Result<Vec<PathBuf>, BrowserInstallError> {
    require_supported_platform()?;
    let directories = manifest_directories(palladin_root, chrome_user_data_dir)?;
    let host = install_host_executable(palladin_root, key_protection)?;
    directories
        .iter()
        .map(|directory| write_manifest(directory, &host))
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn install_host_executable(
    _palladin_root: &Path,
    _key_protection: HostKeyProtection,
) -> Result<PathBuf, BrowserInstallError> {
    current_executable()
}

#[cfg(not(target_os = "linux"))]
fn current_executable() -> Result<PathBuf, BrowserInstallError> {
    let executable =
        fs::canonicalize(std::env::current_exe().map_err(|_| BrowserInstallError::Executable)?)
            .map_err(|_| BrowserInstallError::Executable)?;
    let executable_metadata =
        fs::symlink_metadata(&executable).map_err(|_| BrowserInstallError::Executable)?;
    if !executable_metadata.file_type().is_file() || executable_metadata.file_type().is_symlink() {
        return Err(BrowserInstallError::Executable);
    }
    Ok(executable)
}

fn write_manifest(directory: &Path, executable: &Path) -> Result<PathBuf, BrowserInstallError> {
    fs::create_dir_all(directory).map_err(|_| BrowserInstallError::Directory)?;
    validate_owner_directory(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(|_| BrowserInstallError::Directory)?;
    }
    for name in LEGACY_NATIVE_HOST_NAMES {
        remove_manifest_file(&directory.join(format!("{name}.json")))?;
    }
    let destination = directory.join(format!("{NATIVE_HOST_NAME}.json"));
    let manifest = NativeHostManifest {
        name: NATIVE_HOST_NAME.to_owned(),
        description: NATIVE_HOST_DESCRIPTION.to_owned(),
        path: executable
            .to_str()
            .ok_or(BrowserInstallError::Executable)?
            .to_owned(),
        host_type: "stdio".to_owned(),
        allowed_origins: CHROME_EXTENSION_ORIGINS
            .iter()
            .map(|origin| (*origin).to_owned())
            .collect(),
    };
    let mut bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| BrowserInstallError::Manifest)?;
    bytes.push(b'\n');
    write_owner_file(directory, &destination, &bytes, 0o600)?;
    Ok(destination)
}

fn write_owner_file(
    directory: &Path,
    destination: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(), BrowserInstallError> {
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(BrowserInstallError::Manifest)?;
    let temporary = directory.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|_| BrowserInstallError::Manifest)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| BrowserInstallError::Manifest)?;
    drop(file);
    fs::rename(&temporary, destination).map_err(|_| BrowserInstallError::Manifest)
}

pub fn manifest_status(
    palladin_root: &Path,
    chrome_user_data_dir: Option<&Path>,
    key_protection: HostKeyProtection,
) -> Result<bool, BrowserInstallError> {
    require_supported_platform()?;
    let Some(host) = expected_host_executable(palladin_root, key_protection)? else {
        return Ok(false);
    };
    let mut installed = true;
    for directory in manifest_directories(palladin_root, chrome_user_data_dir)? {
        installed &= manifest_matches(&directory.join(format!("{NATIVE_HOST_NAME}.json")), &host)?;
    }
    Ok(installed)
}

#[cfg(not(target_os = "linux"))]
fn expected_host_executable(
    _palladin_root: &Path,
    _key_protection: HostKeyProtection,
) -> Result<Option<PathBuf>, BrowserInstallError> {
    fs::canonicalize(std::env::current_exe().map_err(|_| BrowserInstallError::Executable)?)
        .map(Some)
        .map_err(|_| BrowserInstallError::Executable)
}

fn manifest_matches(path: &Path, executable: &Path) -> Result<bool, BrowserInstallError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(BrowserInstallError::Manifest),
    };
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(BrowserInstallError::Manifest);
    }
    let bytes = fs::read(path).map_err(|_| BrowserInstallError::Manifest)?;
    if bytes.len() > 16 * 1024 {
        return Err(BrowserInstallError::Manifest);
    }
    let manifest: NativeHostManifest =
        serde_json::from_slice(&bytes).map_err(|_| BrowserInstallError::Manifest)?;
    Ok(manifest.name == NATIVE_HOST_NAME
        && manifest.description == NATIVE_HOST_DESCRIPTION
        && manifest.host_type == "stdio"
        && manifest.allowed_origins == CHROME_EXTENSION_ORIGINS
        && Path::new(&manifest.path) == executable)
}

pub fn remove_manifest(
    palladin_root: &Path,
    chrome_user_data_dir: Option<&Path>,
) -> Result<bool, BrowserInstallError> {
    require_supported_platform()?;
    let directories = match manifest_directories(palladin_root, chrome_user_data_dir) {
        Err(BrowserInstallError::NoLinuxBrowser) => Vec::new(),
        directories => directories?,
    };
    let mut removed = false;
    for directory in directories {
        for name in std::iter::once(&NATIVE_HOST_NAME).chain(LEGACY_NATIVE_HOST_NAMES) {
            removed |= remove_manifest_file(&directory.join(format!("{name}.json")))?;
        }
    }
    Ok(removed)
}

fn remove_manifest_file(path: &Path) -> Result<bool, BrowserInstallError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            fs::remove_file(path).map_err(|_| BrowserInstallError::Manifest)?;
            Ok(true)
        }
        Ok(_) => Err(BrowserInstallError::Manifest),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(BrowserInstallError::Manifest),
    }
}

#[must_use]
pub fn local_socket_path(palladin_root: &Path) -> PathBuf {
    palladin_root.join("browser-bridge.sock")
}

// Chrome started with --user-data-dir reads user-level Native Messaging manifests
// only from that directory, so an isolated profile such as OpenClaw's needs its own copy.
fn manifest_directories(
    palladin_root: &Path,
    chrome_user_data_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, BrowserInstallError> {
    if let Some(user_data_dir) = chrome_user_data_dir {
        if !user_data_dir.is_absolute() {
            return Err(BrowserInstallError::UserDataDirectory);
        }
        validate_owner_directory(user_data_dir)
            .map_err(|_| BrowserInstallError::UserDataDirectory)?;
        return Ok(vec![user_data_dir.join("NativeMessagingHosts")]);
    }
    // The root is derived from the passwd home directory, never from $HOME.
    let home = palladin_root
        .parent()
        .ok_or(BrowserInstallError::Directory)?;
    #[cfg(target_os = "linux")]
    {
        linux_default_manifest_directories(home)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(vec![
            home.join("Library")
                .join("Application Support")
                .join("Google")
                .join("Chrome")
                .join("NativeMessagingHosts"),
        ])
    }
}

/// Default Linux user data directories of Google Chrome and Chromium.
///
/// Only browsers that have already created their configuration directory receive a manifest, so
/// installation never creates a browser profile directory as a side effect.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn linux_default_manifest_directories(home: &Path) -> Result<Vec<PathBuf>, BrowserInstallError> {
    let mut directories = Vec::new();
    for browser in LINUX_BROWSER_CONFIG_DIRECTORIES {
        let user_data_dir = home.join(".config").join(browser);
        match fs::symlink_metadata(&user_data_dir) {
            Ok(_) => {
                validate_owner_directory(&user_data_dir)?;
                directories.push(user_data_dir.join("NativeMessagingHosts"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(BrowserInstallError::Directory),
        }
    }
    if directories.is_empty() {
        return Err(BrowserInstallError::NoLinuxBrowser);
    }
    Ok(directories)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
const LINUX_BROWSER_CONFIG_DIRECTORIES: &[&str] = &["google-chrome", "chromium"];
#[cfg(target_os = "linux")]
const LINUX_HOST_LAUNCHER: &str = "chrome-native-host";
#[cfg(any(target_os = "linux", all(test, unix)))]
const POLICY_ENVELOPE_ENVIRONMENT: &str = "PALLADIN_VERSION_POLICY_ENVELOPE_BASE64";
#[cfg(any(target_os = "linux", all(test, unix)))]
const MAX_LAUNCHER_BYTES: usize = 256 * 1024;

/// Chrome starts a Native Messaging host with its own environment and no arguments other than
/// the caller origin. The npm worker additionally needs the explicit Convenience request and the
/// public signed release policy that its client normally passes, so the manifest points to an
/// owner-only launcher that `exec`s the exact worker image (keeping Chrome as its direct parent).
#[cfg(target_os = "linux")]
fn install_host_executable(
    palladin_root: &Path,
    key_protection: HostKeyProtection,
) -> Result<PathBuf, BrowserInstallError> {
    use std::os::unix::fs::DirBuilderExt;

    // A host-only installation can precede the first Agent profile, so the root may not exist yet.
    match fs::DirBuilder::new().mode(0o700).create(palladin_root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(BrowserInstallError::Launcher),
    }
    validate_owner_directory(palladin_root)?;
    let launcher = linux_host_launcher(key_protection)?;
    let path = palladin_root.join(LINUX_HOST_LAUNCHER);
    write_owner_file(palladin_root, &path, launcher.as_bytes(), 0o700)
        .map_err(|_| BrowserInstallError::Launcher)?;
    Ok(path)
}

/// Returns the launcher path only while it still starts this exact worker with this release
/// policy; an upgraded runtime therefore reports the host as not installed until reinstalled.
#[cfg(target_os = "linux")]
fn expected_host_executable(
    palladin_root: &Path,
    key_protection: HostKeyProtection,
) -> Result<Option<PathBuf>, BrowserInstallError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let path = palladin_root.join(LINUX_HOST_LAUNCHER);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BrowserInstallError::Launcher),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX_LAUNCHER_BYTES as u64
    {
        return Err(BrowserInstallError::Launcher);
    }
    let current = fs::read_to_string(&path).map_err(|_| BrowserInstallError::Launcher)?;
    Ok((current == linux_host_launcher(key_protection)?).then_some(path))
}

#[cfg(target_os = "linux")]
fn linux_host_launcher(key_protection: HostKeyProtection) -> Result<String, BrowserInstallError> {
    let envelope = match std::env::var(POLICY_ENVELOPE_ENVIRONMENT) {
        Ok(envelope) => Some(envelope),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err(BrowserInstallError::Launcher),
    };
    render_linux_host_launcher(
        &linux_worker_executable()?,
        envelope.as_deref(),
        key_protection,
    )
}

/// The npm client runs the worker from a sealed memfd, so `/proc/self/exe` is not a launchable
/// path. The on-disk worker beside the client is accepted only when its bytes equal this image.
#[cfg(target_os = "linux")]
fn linux_worker_executable() -> Result<PathBuf, BrowserInstallError> {
    let image = fs::read_link("/proc/self/exe").map_err(|_| BrowserInstallError::Executable)?;
    let candidate = if fs::symlink_metadata(&image).is_ok_and(|metadata| metadata.is_file()) {
        image
    } else {
        let parent = fs::read_link(format!("/proc/{}/exe", nix::unistd::getppid()))
            .map_err(|_| BrowserInstallError::Executable)?;
        parent
            .parent()
            .ok_or(BrowserInstallError::Executable)?
            .join("palladin-worker")
    };
    let candidate = fs::canonicalize(candidate).map_err(|_| BrowserInstallError::Executable)?;
    let metadata = fs::symlink_metadata(&candidate).map_err(|_| BrowserInstallError::Executable)?;
    if !metadata.file_type().is_file()
        || file_sha256(&candidate)? != file_sha256(Path::new("/proc/self/exe"))?
    {
        return Err(BrowserInstallError::Executable);
    }
    Ok(candidate)
}

#[cfg(target_os = "linux")]
fn file_sha256(path: &Path) -> Result<[u8; 32], BrowserInstallError> {
    use sha2::{Digest, Sha256};

    let mut file = fs::File::open(path).map_err(|_| BrowserInstallError::Executable)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|_| BrowserInstallError::Executable)?;
    Ok(hasher.finalize().into())
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn render_linux_host_launcher(
    worker: &Path,
    policy_envelope: Option<&str>,
    key_protection: HostKeyProtection,
) -> Result<String, BrowserInstallError> {
    let worker = worker.to_str().ok_or(BrowserInstallError::Executable)?;
    if !worker.starts_with('/') || worker.chars().any(|c| c == '\'' || c.is_control()) {
        return Err(BrowserInstallError::Executable);
    }
    let policy = match policy_envelope {
        Some(envelope)
            if !envelope.is_empty()
                && envelope.len() <= MAX_LAUNCHER_BYTES / 2
                && envelope
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte)) =>
        {
            format!(
                "{POLICY_ENVELOPE_ENVIRONMENT}='{envelope}'\nexport {POLICY_ENVELOPE_ENVIRONMENT}\n"
            )
        }
        Some(_) => return Err(BrowserInstallError::Launcher),
        None => format!("unset {POLICY_ENVELOPE_ENVIRONMENT}\n"),
    };
    let variable = palladin_platform::convenience_file_store::KEY_PROTECTION_ENVIRONMENT;
    let protection = match key_protection {
        HostKeyProtection::Automatic => format!("unset {variable}\n"),
        HostKeyProtection::ExplicitConvenience => {
            format!("{variable}=convenience\nexport {variable}\n")
        }
    };
    Ok(format!(
        "#!/bin/sh\n# Generated by `palladin browser install`: Chrome or Chromium starts this Palladin Native Messaging host.\n{protection}{policy}exec '{worker}' \"$@\"\n"
    ))
}

fn validate_owner_directory(path: &Path) -> Result<(), BrowserInstallError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| BrowserInstallError::Directory)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(BrowserInstallError::Directory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != nix::unistd::geteuid().as_raw() {
            return Err(BrowserInstallError::Directory);
        }
    }
    let canonical = fs::canonicalize(path).map_err(|_| BrowserInstallError::Directory)?;
    if canonical != path {
        return Err(BrowserInstallError::Directory);
    }
    Ok(())
}

fn require_supported_platform() -> Result<(), BrowserInstallError> {
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        Ok(())
    } else {
        Err(BrowserInstallError::UnsupportedPlatform)
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum BrowserInstallError {
    #[error(
        "the authenticated browser host is currently supported only for Google Chrome on macOS and for Google Chrome or Chromium on Linux Convenience"
    )]
    UnsupportedPlatform,
    #[error(
        "the authenticated browser host is unavailable under Linux Hardened because the dedicated Agent account does not run your browser; browser Inject on Linux is available only with Convenience key protection, for example in a hosted AI sandbox that runs its own Chrome"
    )]
    LinuxHardened,
    #[error(
        "no Google Chrome or Chromium configuration directory was found in ~/.config; start the browser once, or pass --chrome-user-data-dir <absolute path> for a browser started with --user-data-dir"
    )]
    NoLinuxBrowser,
    #[error("the Palladin native executable path is invalid")]
    Executable,
    #[error("the Palladin Linux browser host launcher could not be written safely")]
    Launcher,
    #[error("the Chrome Native Messaging directory is not owner-controlled")]
    Directory,
    #[error("the Chrome Native Messaging manifest is invalid")]
    Manifest,
    #[error(
        "the Chrome user data directory must be an existing absolute directory owned by the current user, without symlinks"
    )]
    UserDataDirectory,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_arguments_accept_both_exact_palladin_origins() {
        let parse = |arguments: &[&str]| {
            ChromeExtensionOrigin::from_native_arguments(arguments.iter().map(OsString::from))
        };
        assert_eq!(
            parse(&["chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/"])
                .expect("store origin")
                .as_str(),
            "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/"
        );
        let development = "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/";
        assert_eq!(
            parse(&[development]).expect("development origin").as_str(),
            development
        );
        for origin in CHROME_EXTENSION_ORIGINS {
            assert_eq!(parse(&[origin]).expect("allowed origin").as_str(), *origin);
            assert!(parse(&[origin, "extra"]).is_none());
        }
        assert!(parse(&[]).is_none());
        for invalid in [
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
            "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf",
            "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf.evil/",
            "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/popup.html",
            "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/?source=store",
            "https://ecejlpkceehnckgenjafoppffmbmmagf/",
            "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba",
            "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba.evil/",
            "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/popup.html",
            "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/?source=development",
            "https://hmljnknogdeonphikmeofcbkikmpokba/",
        ] {
            assert!(parse(&[invalid]).is_none(), "must reject {invalid}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn manifest_lifecycle_is_exact_and_tampering_fails_status() {
        let temporary = tempfile::tempdir().expect("temporary home");
        let home = std::fs::canonicalize(temporary.path()).expect("canonical home");
        let root = home.join(".palladin");
        std::fs::create_dir(&root).expect("root");
        let [manifest_directory] = manifest_directories(&root, None)
            .expect("manifest directory")
            .try_into()
            .expect("one default directory");
        std::fs::create_dir_all(&manifest_directory).expect("create manifest directory");
        let legacy_manifests: Vec<_> = LEGACY_NATIVE_HOST_NAMES
            .iter()
            .map(|name| manifest_directory.join(format!("{name}.json")))
            .collect();
        for path in &legacy_manifests {
            std::fs::write(path, b"legacy").expect("legacy manifest");
        }
        let [manifest] = install_manifest(&root, None, HostKeyProtection::Automatic)
            .expect("install")
            .try_into()
            .expect("one manifest");
        assert!(legacy_manifests.iter().all(|path| !path.exists()));
        assert_eq!(
            manifest.file_name().and_then(std::ffi::OsStr::to_str),
            Some("io.palladin.json")
        );
        assert!(manifest_status(&root, None, HostKeyProtection::Automatic).expect("status"));

        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest).expect("manifest"))
                .expect("manifest json");
        assert_eq!(
            value["allowed_origins"],
            serde_json::json!([
                "chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/",
                "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/"
            ])
        );
        for origins in [
            serde_json::json!(["chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/"]),
            serde_json::json!([STORE_CHROME_EXTENSION_ORIGIN]),
            serde_json::json!([
                STORE_CHROME_EXTENSION_ORIGIN,
                "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
            ]),
        ] {
            value["allowed_origins"] = origins.clone();
            std::fs::write(&manifest, serde_json::to_vec(&value).expect("encode")).expect("tamper");
            assert!(
                !manifest_status(&root, None, HostKeyProtection::Automatic)
                    .expect("tampered status")
            );
        }
        assert!(remove_manifest(&root, None).expect("remove"));
        assert!(!manifest.exists());
        for path in &legacy_manifests {
            std::fs::write(path, b"legacy").expect("legacy manifest");
        }
        assert!(remove_manifest(&root, None).expect("remove legacy-only installation"));
        assert!(legacy_manifests.iter().all(|path| !path.exists()));
        assert!(!remove_manifest(&root, None).expect("already removed"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn symlinked_manifest_directory_is_rejected() {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().expect("temporary home");
        let home = std::fs::canonicalize(temporary.path()).expect("canonical home");
        let root = home.join(".palladin");
        std::fs::create_dir(&root).expect("root");
        let chrome = home.join("Library/Application Support/Google/Chrome");
        std::fs::create_dir_all(&chrome).expect("chrome directory");
        let target = home.join("redirected");
        std::fs::create_dir(&target).expect("target");
        symlink(&target, chrome.join("NativeMessagingHosts")).expect("symlink");
        assert_eq!(
            install_manifest(&root, None, HostKeyProtection::Automatic),
            Err(BrowserInstallError::Directory)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn custom_chrome_user_data_dir_receives_its_own_exact_manifest() {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().expect("temporary home");
        let home = std::fs::canonicalize(temporary.path()).expect("canonical home");
        let root = home.join(".palladin");
        std::fs::create_dir(&root).expect("root");
        let user_data = home.join(".openclaw/browser/openclaw/user-data");
        std::fs::create_dir_all(&user_data).expect("user data");

        let [manifest] = install_manifest(&root, Some(&user_data), HostKeyProtection::Automatic)
            .expect("install")
            .try_into()
            .expect("one manifest");
        assert_eq!(
            manifest,
            user_data.join("NativeMessagingHosts/io.palladin.json")
        );
        assert!(
            manifest_status(&root, Some(&user_data), HostKeyProtection::Automatic)
                .expect("custom status")
        );
        assert!(
            !manifest_status(&root, None, HostKeyProtection::Automatic)
                .expect("default status untouched")
        );
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest).expect("manifest"))
                .expect("manifest json");
        assert_eq!(
            value["allowed_origins"],
            serde_json::json!(CHROME_EXTENSION_ORIGINS)
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&manifest)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(remove_manifest(&root, Some(&user_data)).expect("remove"));
        assert!(!manifest.exists());

        let redirected = home.join("redirected-profile");
        std::fs::create_dir(&redirected).expect("redirected");
        let linked = home.join("linked-profile");
        symlink(&redirected, &linked).expect("symlink");
        for rejected in [
            linked.as_path(),
            Path::new("relative/user-data"),
            &home.join("missing-profile"),
        ] {
            assert_eq!(
                install_manifest(&root, Some(rejected), HostKeyProtection::Automatic),
                Err(BrowserInstallError::UserDataDirectory),
                "must reject {}",
                rejected.display()
            );
        }
        assert!(!redirected.join("NativeMessagingHosts").exists());
    }

    #[cfg(unix)]
    #[test]
    fn linux_default_directories_cover_only_existing_owned_browser_profiles() {
        let temporary = tempfile::tempdir().expect("temporary home");
        let home = std::fs::canonicalize(temporary.path()).expect("canonical home");
        assert_eq!(
            linux_default_manifest_directories(&home),
            Err(BrowserInstallError::NoLinuxBrowser)
        );

        let chrome = home.join(".config/google-chrome");
        std::fs::create_dir_all(&chrome).expect("chrome profile");
        assert_eq!(
            linux_default_manifest_directories(&home).expect("chrome only"),
            vec![chrome.join("NativeMessagingHosts")]
        );

        let chromium = home.join(".config/chromium");
        std::fs::create_dir(&chromium).expect("chromium profile");
        assert_eq!(
            linux_default_manifest_directories(&home).expect("both browsers"),
            vec![
                chrome.join("NativeMessagingHosts"),
                chromium.join("NativeMessagingHosts")
            ]
        );
        assert!(!chrome.join("NativeMessagingHosts").exists());

        std::fs::remove_dir(&chromium).expect("remove chromium");
        let redirected = home.join("redirected");
        std::fs::create_dir(&redirected).expect("redirected");
        std::os::unix::fs::symlink(&redirected, &chromium).expect("symlink");
        assert_eq!(
            linux_default_manifest_directories(&home),
            Err(BrowserInstallError::Directory)
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_launcher_execs_the_exact_worker_with_the_installing_selection_and_policy() {
        let worker = Path::new(
            "/home/box/.npm-global/lib/node_modules/@palladin/runtime-linux-x64-gnu/bin/palladin-worker",
        );
        let explicit = render_linux_host_launcher(
            worker,
            Some("eyJzaWduZWQiOnt9fQ=="),
            HostKeyProtection::ExplicitConvenience,
        )
        .expect("explicit launcher");
        assert_eq!(
            explicit,
            format!(
                "#!/bin/sh\n# Generated by `palladin browser install`: Chrome or Chromium starts this Palladin Native Messaging host.\nPALLADIN_KEY_PROTECTION=convenience\nexport PALLADIN_KEY_PROTECTION\nPALLADIN_VERSION_POLICY_ENVELOPE_BASE64='eyJzaWduZWQiOnt9fQ=='\nexport PALLADIN_VERSION_POLICY_ENVELOPE_BASE64\nexec '{}' \"$@\"\n",
                worker.display()
            )
        );

        // Automatic selection must not turn into an explicit request that would bypass the
        // worker's "Hardened installed but unusable fails closed" rule.
        let automatic = render_linux_host_launcher(
            worker,
            Some("eyJzaWduZWQiOnt9fQ=="),
            HostKeyProtection::Automatic,
        )
        .expect("automatic launcher");
        assert!(automatic.contains("\nunset PALLADIN_KEY_PROTECTION\n"));
        assert!(!automatic.contains("PALLADIN_KEY_PROTECTION=convenience"));
        assert!(!automatic.contains("hardened"));
        assert!(automatic.contains(
            "\nPALLADIN_VERSION_POLICY_ENVELOPE_BASE64='eyJzaWduZWQiOnt9fQ=='\nexport PALLADIN_VERSION_POLICY_ENVELOPE_BASE64\n"
        ));

        let development = render_linux_host_launcher(worker, None, HostKeyProtection::Automatic)
            .expect("development launcher");
        assert!(development.contains("\nunset PALLADIN_VERSION_POLICY_ENVELOPE_BASE64\n"));

        for rejected in [
            "relative/palladin-worker",
            "/tmp/it's/palladin-worker",
            "/tmp/line\nbreak/palladin-worker",
        ] {
            assert_eq!(
                render_linux_host_launcher(Path::new(rejected), None, HostKeyProtection::Automatic),
                Err(BrowserInstallError::Executable),
                "must reject {rejected:?}"
            );
        }
        for envelope in ["", "abc'; rm -rf ~; '", "abc\ndef", "abc$(id)"] {
            assert_eq!(
                render_linux_host_launcher(
                    worker,
                    Some(envelope),
                    HostKeyProtection::ExplicitConvenience
                ),
                Err(BrowserInstallError::Launcher),
                "must reject {envelope:?}"
            );
        }
    }
}
