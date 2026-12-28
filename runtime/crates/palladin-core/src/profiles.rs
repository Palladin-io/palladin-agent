use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::public_store::{
    LegacyPublicProfileConfigV2, LegacyPublicRegistryV2, PUBLIC_SCHEMA_VERSION, PublicAgentEntry,
    PublicProfileConfig, PublicRegistry, PublicStoreError, is_opaque_id, is_profile_name,
    load_json, load_legacy_profile_config_v2, load_legacy_registry_v2, load_private_blob,
    load_profile_config, load_registry, save_json_atomic, save_private_blob_atomic,
    save_profile_config, save_registry,
};

const CLEANUP_SCHEMA_VERSION: u32 = 1;
const DISCOVERY_CACHE_FILE: &str = "discovery-cache.bin";
const BROWSER_PAIRING_STATE_FILE: &str = "browser-pairing-state.json";
const MCP_AUDIT_QUEUE_FILE: &str = "mcp-audit-queue.jsonl";
const MCP_AUDIT_SCHEDULE_FILE: &str = "mcp-audit-schedule.json";
const MCP_AUDIT_LOCK_FILE: &str = "mcp-audit-queue.lock";
/// The MCP clients this profile keeps configured, and which of their entries are its own.
const MCP_CLIENTS_FILE: &str = "mcp-clients.json";
const MCP_CLIENTS_LOCK_FILE: &str = "mcp-clients.lock";
const MAX_MCP_CLIENTS_BYTES: usize = 1024 * 1024;
const MCP_CALL_LOCK_PREFIX: &str = "mcp-call-";
const MCP_CALL_LOCK_SUFFIX: &str = ".lock";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CleanupJournal {
    pub schema_version: u32,
    pub operations: Vec<CleanupOperation>,
}

impl Default for CleanupJournal {
    fn default() -> Self {
        Self {
            schema_version: CLEANUP_SCHEMA_VERSION,
            operations: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum CleanupOperation {
    CreateIdentity {
        identity_id: String,
    },
    CreateOrganizationCredential {
        organization_credential_id: String,
    },
    DeleteProfile {
        identity_id: String,
        organization_credential_ids: Vec<String>,
    },
    Purge {
        identity_ids: Vec<String>,
        organization_credential_ids: Vec<String>,
    },
}

impl CleanupJournal {
    fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != CLEANUP_SCHEMA_VERSION
            || self.operations.iter().any(|operation| match operation {
                CleanupOperation::CreateIdentity { identity_id } => !is_opaque_id(identity_id),
                CleanupOperation::DeleteProfile {
                    identity_id,
                    organization_credential_ids,
                } => {
                    !is_opaque_id(identity_id)
                        || organization_credential_ids
                            .iter()
                            .any(|value| !is_opaque_id(value))
                }
                CleanupOperation::CreateOrganizationCredential {
                    organization_credential_id,
                } => !is_opaque_id(organization_credential_id),
                CleanupOperation::Purge {
                    identity_ids,
                    organization_credential_ids,
                } => {
                    identity_ids.iter().any(|value| !is_opaque_id(value))
                        || organization_credential_ids
                            .iter()
                            .any(|value| !is_opaque_id(value))
                }
            })
        {
            return Err(ProfileError::InvalidCleanupJournal);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProfileName(String);

impl ProfileName {
    pub fn parse(value: &str) -> Result<Self, ProfileError> {
        if !is_profile_name(value) {
            return Err(ProfileError::InvalidProfileName);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub struct ProfileRepository {
    root: PathBuf,
}

pub struct TransactionLock {
    file: File,
}

impl Drop for TransactionLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Shows other processes that this one still runs an MCP tool call. The operating system
/// releases the lock even when the process is killed. Dropping it removes the file.
pub struct McpCallLock {
    _file: File,
    path: PathBuf,
}

/// Protects the MCP audit queue only, so that other work on the profile and the queue do not
/// wait for each other.
pub struct McpAuditLock {
    _file: File,
}

/// Lets one process at a time change the configuration of MCP clients for a profile.
pub struct McpClientsLock {
    _file: File,
}

impl Drop for McpCallLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl ProfileRepository {
    pub fn new(root: PathBuf) -> Result<Self, ProfileError> {
        if !root.is_absolute() || root.file_name().is_none() || root.parent().is_none() {
            return Err(ProfileError::InvalidRoot);
        }
        Ok(Self { root })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_registry(&self) -> Result<PublicRegistry, ProfileError> {
        let path = self.root.join("registry.json");
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(load_registry(&path)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(PublicRegistry::default())
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn save_registry(&self, registry: &PublicRegistry) -> Result<(), ProfileError> {
        ensure_private_directory(&self.root)?;
        Ok(save_registry(&self.root.join("registry.json"), registry)?)
    }

    pub fn load_legacy_registry_v2(&self) -> Result<LegacyPublicRegistryV2, ProfileError> {
        Ok(load_legacy_registry_v2(&self.root.join("registry.json"))?)
    }

    pub fn acquire_transaction_lock(&self) -> Result<TransactionLock, ProfileError> {
        self.acquire_lock(true)
    }

    /// Acquire the repository rendezvous lock in shared mode. Browser transport operations use
    /// this only while revalidating their secure-store lifecycle token and forwarding a bounded
    /// request. Destructive lifecycle changes take the exclusive transaction lock, which makes
    /// successful revocation linearizable across processes.
    pub fn acquire_shared_transaction_lock(&self) -> Result<TransactionLock, ProfileError> {
        self.acquire_lock(false)
    }

    /// Try to acquire the shared repository rendezvous lock without waiting past `max_wait`.
    /// A timeout is a normal fail-closed result so callers can bind the wait to an authorization
    /// deadline instead of letting filesystem lock contention extend a secret-bearing operation.
    pub fn acquire_shared_transaction_lock_for(
        &self,
        max_wait: Duration,
    ) -> Result<Option<TransactionLock>, ProfileError> {
        let file = self.open_transaction_lock_file()?;
        let started = Instant::now();
        loop {
            match fs2::FileExt::try_lock_shared(&file) {
                Ok(()) => return Ok(Some(TransactionLock { file })),
                Err(error) if is_lock_contention(&error) => {
                    let Some(remaining) = max_wait.checked_sub(started.elapsed()) else {
                        return Ok(None);
                    };
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn acquire_lock(&self, exclusive: bool) -> Result<TransactionLock, ProfileError> {
        let file = self.open_transaction_lock_file()?;
        if exclusive {
            fs2::FileExt::lock_exclusive(&file)?;
        } else {
            fs2::FileExt::lock_shared(&file)?;
        }
        Ok(TransactionLock { file })
    }

    fn open_transaction_lock_file(&self) -> Result<File, ProfileError> {
        let path = self.transaction_lock_path()?;
        let parent = path.parent().ok_or(ProfileError::InvalidRoot)?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.file_type().is_dir() || parent_metadata.file_type().is_symlink() {
            return Err(
                private_path_error("transaction lock parent is not a real directory").into(),
            );
        }
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let file = options.open(path)?;
        validate_private_file(&file.metadata()?, "transaction lock")?;
        Ok(file)
    }

    pub fn load_config(&self, identity_id: &str) -> Result<PublicProfileConfig, ProfileError> {
        Ok(load_profile_config(&self.config_path(identity_id)?)?)
    }

    pub fn save_config(
        &self,
        identity_id: &str,
        config: &PublicProfileConfig,
    ) -> Result<(), ProfileError> {
        let path = self.config_path(identity_id)?;
        let parent = path.parent().ok_or(ProfileError::InvalidRoot)?;
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.root.join("identities"))?;
        ensure_private_directory(parent)?;
        Ok(save_profile_config(&path, config)?)
    }

    pub fn load_discovery_cache(
        &self,
        identity_id: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProfileError> {
        Ok(load_private_blob(
            &self.discovery_cache_path(identity_id)?,
            max_bytes,
        )?)
    }

    pub fn save_discovery_cache(
        &self,
        identity_id: &str,
        bytes: &[u8],
    ) -> Result<(), ProfileError> {
        let path = self.discovery_cache_path(identity_id)?;
        let parent = path.parent().ok_or(ProfileError::InvalidRoot)?;
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.root.join("identities"))?;
        ensure_private_directory(parent)?;
        Ok(save_private_blob_atomic(&path, bytes)?)
    }

    pub fn remove_discovery_cache_if_present(&self, identity_id: &str) -> Result<(), ProfileError> {
        remove_known_file_if_present(&self.discovery_cache_path(identity_id)?, "discovery cache")?;
        Ok(())
    }

    /// Load the value-free, signed browser-pairing recovery record without following links.
    /// Signature and semantic verification belong to the runtime because the repository never
    /// receives access to identity keys.
    pub fn load_browser_pairing_state(
        &self,
        identity_id: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ProfileError> {
        let path = self.browser_pairing_state_path(identity_id)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(Some(load_private_blob(&path, max_bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn save_browser_pairing_state(
        &self,
        identity_id: &str,
        bytes: &[u8],
    ) -> Result<(), ProfileError> {
        let path = self.browser_pairing_state_path(identity_id)?;
        let parent = path.parent().ok_or(ProfileError::InvalidRoot)?;
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.root.join("identities"))?;
        ensure_private_directory(parent)?;
        Ok(save_private_blob_atomic(&path, bytes)?)
    }

    pub fn remove_browser_pairing_state_if_present(
        &self,
        identity_id: &str,
    ) -> Result<(), ProfileError> {
        remove_known_file_if_present(
            &self.browser_pairing_state_path(identity_id)?,
            "browser pairing state",
        )?;
        Ok(())
    }

    /// `None` while another process holds the lock. It never waits: a caller that already sent a
    /// tool call must stay able to stop.
    pub fn try_lock_mcp_audit(
        &self,
        identity_id: &str,
    ) -> Result<Option<McpAuditLock>, ProfileError> {
        let file = self.try_lock_mcp_file(identity_id, MCP_AUDIT_LOCK_FILE)?;
        Ok(file.map(|file| McpAuditLock { _file: file }))
    }

    /// Held while the configuration of MCP clients changes. `None` while another process does it.
    pub fn try_lock_mcp_clients(
        &self,
        identity_id: &str,
    ) -> Result<Option<McpClientsLock>, ProfileError> {
        let file = self.try_lock_mcp_file(identity_id, MCP_CLIENTS_LOCK_FILE)?;
        Ok(file.map(|file| McpClientsLock { _file: file }))
    }

    /// Empty when no client was configured yet.
    pub fn load_mcp_clients(&self, identity_id: &str) -> Result<Vec<u8>, ProfileError> {
        self.load_optional_blob(identity_id, MCP_CLIENTS_FILE, MAX_MCP_CLIENTS_BYTES)
    }

    /// The caller holds the lock of [`Self::try_lock_mcp_clients`].
    pub fn save_mcp_clients(&self, identity_id: &str, clients: &[u8]) -> Result<(), ProfileError> {
        let path = self.identity_directory(identity_id)?.join(MCP_CLIENTS_FILE);
        Ok(save_private_blob_atomic(&path, clients)?)
    }

    fn try_lock_mcp_file(
        &self,
        identity_id: &str,
        name: &str,
    ) -> Result<Option<File>, ProfileError> {
        let directory = self.identity_directory(identity_id)?;
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.root.join("identities"))?;
        ensure_private_directory(&directory)?;
        let mut options = OpenOptions::new();
        let file =
            open_private_lock_file(&directory.join(name), options.create(true).truncate(false))?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(file)),
            Err(error) if is_lock_contention(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Adds one line to the queue of unsent MCP audit events and syncs it to disk. The caller
    /// holds the audit lock. A line cut off by a crash is closed first, so it can only
    /// damage itself.
    pub fn append_mcp_audit_line(&self, identity_id: &str, line: &str) -> Result<(), ProfileError> {
        let directory = self.identity_directory(identity_id)?;
        let mut options = OpenOptions::new();
        options.create(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(directory.join(MCP_AUDIT_QUEUE_FILE))?;
        validate_private_file(&file.metadata()?, "MCP audit queue")?;
        let mut record = format!("{line}\n");
        if file.metadata()?.len() > 0 {
            let mut last = [0_u8];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                record.insert(0, '\n');
            }
        }
        file.write_all(record.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    /// Passes every line to `read`. A line longer than `max_line_bytes` arrives cut to that
    /// length, so a huge one costs time but neither memory nor the lines after it.
    pub fn read_mcp_audit_queue(
        &self,
        identity_id: &str,
        max_line_bytes: usize,
        mut read: impl FnMut(&[u8]),
    ) -> Result<(), ProfileError> {
        let path = self
            .identity_directory(identity_id)?
            .join(MCP_AUDIT_QUEUE_FILE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => validate_private_file(&metadata, "MCP audit queue")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(&path)?;
        validate_private_file(&file.metadata()?, "MCP audit queue")?;
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            let end = available.iter().position(|byte| *byte == b'\n');
            let part = &available[..end.unwrap_or(available.len())];
            let room = max_line_bytes.saturating_sub(line.len());
            line.extend_from_slice(&part[..part.len().min(room)]);
            let consumed = part.len() + usize::from(end.is_some());
            reader.consume(consumed);
            if end.is_some() {
                read(&line);
                line.clear();
            }
        }
        if !line.is_empty() {
            read(&line);
        }
        Ok(())
    }

    pub fn replace_mcp_audit_queue(
        &self,
        identity_id: &str,
        lines: &[u8],
    ) -> Result<(), ProfileError> {
        let path = self
            .identity_directory(identity_id)?
            .join(MCP_AUDIT_QUEUE_FILE);
        if lines.is_empty() {
            remove_known_file_if_present(&path, "MCP audit queue")?;
        } else {
            save_private_blob_atomic(&path, lines)?;
        }
        Ok(())
    }

    /// The caller holds the audit lock here and in the two methods below, so no process can see
    /// the file before it is locked.
    pub fn lock_mcp_call(
        &self,
        identity_id: &str,
        instance_id: &str,
    ) -> Result<McpCallLock, ProfileError> {
        let path = self.mcp_call_lock_path(identity_id, instance_id)?;
        let file = open_private_lock_file(&path, OpenOptions::new().create_new(true))?;
        fs2::FileExt::try_lock_exclusive(&file)?;
        Ok(McpCallLock { _file: file, path })
    }

    /// Instances whose process still runs, and those whose process ended without cleaning up. Only
    /// a process that holds its own lock runs: an unusable file of that name proves nothing and
    /// must not stop the audit log.
    pub fn mcp_call_instances(
        &self,
        identity_id: &str,
    ) -> Result<(BTreeSet<String>, Vec<String>), ProfileError> {
        let (mut running, mut ended) = (BTreeSet::new(), Vec::new());
        for entry in fs::read_dir(self.identity_directory(identity_id)?)? {
            let name = entry?.file_name();
            let Some(instance_id) = mcp_call_instance(&name) else {
                continue;
            };
            let path = self.mcp_call_lock_path(identity_id, instance_id)?;
            let file = match open_private_lock_file(&path, &mut OpenOptions::new()) {
                Ok(file) => file,
                // Its process ended properly since the directory was read.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    ended.push(instance_id.to_owned());
                    continue;
                }
            };
            match fs2::FileExt::try_lock_exclusive(&file) {
                Err(error) if is_lock_contention(&error) => {
                    running.insert(instance_id.to_owned());
                }
                _ => ended.push(instance_id.to_owned()),
            }
        }
        Ok((running, ended))
    }

    pub fn remove_mcp_call_lock(
        &self,
        identity_id: &str,
        instance_id: &str,
    ) -> Result<(), ProfileError> {
        let path = self.mcp_call_lock_path(identity_id, instance_id)?;
        Ok(remove_known_file_if_present(&path, "MCP call lock")?)
    }

    fn mcp_call_lock_path(
        &self,
        identity_id: &str,
        instance_id: &str,
    ) -> Result<PathBuf, ProfileError> {
        if !is_opaque_id(instance_id) {
            return Err(ProfileError::InvalidIdentityId);
        }
        let name = format!("{MCP_CALL_LOCK_PREFIX}{instance_id}{MCP_CALL_LOCK_SUFFIX}");
        Ok(self.identity_directory(identity_id)?.join(name))
    }

    /// When the processes of this profile may next send their queued MCP audit events.
    pub fn load_mcp_audit_schedule(&self, identity_id: &str) -> Result<Vec<u8>, ProfileError> {
        self.load_optional_blob(identity_id, MCP_AUDIT_SCHEDULE_FILE, 1024)
    }

    pub fn save_mcp_audit_schedule(
        &self,
        identity_id: &str,
        schedule: &[u8],
    ) -> Result<(), ProfileError> {
        let path = self
            .identity_directory(identity_id)?
            .join(MCP_AUDIT_SCHEDULE_FILE);
        Ok(save_private_blob_atomic(&path, schedule)?)
    }

    /// Empty when the file does not exist.
    fn load_optional_blob(
        &self,
        identity_id: &str,
        file: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProfileError> {
        let path = self.identity_directory(identity_id)?.join(file);
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(load_private_blob(&path, max_bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn load_legacy_config_v2(
        &self,
        identity_id: &str,
    ) -> Result<LegacyPublicProfileConfigV2, ProfileError> {
        Ok(load_legacy_profile_config_v2(
            &self.config_path(identity_id)?,
        )?)
    }

    #[must_use]
    pub fn config_exists(&self, identity_id: &str) -> bool {
        self.config_path(identity_id).is_ok_and(|path| {
            fs::symlink_metadata(path).is_ok_and(|metadata| {
                metadata.file_type().is_file()
                    && !metadata.file_type().is_symlink()
                    && validate_private_file(&metadata, "profile config").is_ok()
            })
        })
    }

    pub fn config_exists_strict(&self, identity_id: &str) -> Result<bool, ProfileError> {
        let path = self.config_path(identity_id)?;
        let identities = self.root.join("identities");
        let identity = path.parent().ok_or(ProfileError::InvalidRoot)?;
        for (directory, kind) in [
            (self.root.as_path(), "profile root"),
            (identities.as_path(), "identities directory"),
            (identity, "identity directory"),
        ] {
            match fs::symlink_metadata(directory) {
                Ok(metadata) => validate_private_directory(&metadata, kind)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                validate_private_file(&metadata, "profile config")?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub fn remove_identity_directory(&self, identity_id: &str) -> Result<(), ProfileError> {
        let directory = self.identity_directory(identity_id)?;
        let identities = self.root.join("identities");
        for (parent, kind) in [
            (self.root.as_path(), "profile root"),
            (identities.as_path(), "identities directory"),
        ] {
            match fs::symlink_metadata(parent) {
                Ok(metadata) => validate_private_directory(&metadata, kind)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => {
                validate_private_directory(&metadata, "identity directory")?;
                validate_identity_directory_contents(&directory)?;
                remove_known_file_if_present(
                    &directory.join(DISCOVERY_CACHE_FILE),
                    "discovery cache",
                )?;
                remove_known_file_if_present(
                    &directory.join(BROWSER_PAIRING_STATE_FILE),
                    "browser pairing state",
                )?;
                for entry in fs::read_dir(&directory)? {
                    let name = entry?.file_name();
                    if mcp_call_instance(&name).is_some() {
                        remove_known_file_if_present(&directory.join(name), "MCP call lock")?;
                    }
                }
                for file in [
                    MCP_AUDIT_QUEUE_FILE,
                    MCP_AUDIT_SCHEDULE_FILE,
                    MCP_AUDIT_LOCK_FILE,
                    MCP_CLIENTS_FILE,
                    MCP_CLIENTS_LOCK_FILE,
                ] {
                    remove_known_file_if_present(&directory.join(file), "MCP file")?;
                }
                remove_known_file_if_present(&directory.join("config.json"), "profile config")?;
                fs::remove_dir(directory)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub fn purge_public_data(&self) -> Result<(), ProfileError> {
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) => {
                validate_private_directory(&metadata, "profile root")?;
                validate_public_root_contents(&self.root)?;
                for (name, kind) in [
                    ("registry.json", "public registry"),
                    ("cleanup-journal.json", "cleanup journal"),
                    ("integrity-journal.json", "integrity journal"),
                    ("runtime-config.json", "runtime configuration"),
                    ("form-map-cache.json", "Form Discovery Map cache"),
                ] {
                    remove_known_file_if_present(&self.root.join(name), kind)?;
                }
                let identities = self.root.join("identities");
                match fs::symlink_metadata(&identities) {
                    Ok(metadata) => {
                        validate_private_directory(&metadata, "identities directory")?;
                        fs::remove_dir(identities)?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                fs::remove_dir(&self.root)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Validates every public path that a full purge is allowed to remove.
    ///
    /// This preflight must run before any secure-store deletion. It accepts only the
    /// identity directories already committed in the authenticated registry and only
    /// their known public config file. The same validation is repeated while replaying
    /// the authenticated purge journal so a crash cannot bypass the ordering invariant.
    pub fn preflight_public_purge(&self, identity_ids: &[String]) -> Result<(), ProfileError> {
        let expected = identity_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if expected.len() != identity_ids.len()
            || expected
                .iter()
                .any(|identity_id| !is_opaque_id(identity_id))
        {
            return Err(ProfileError::InvalidIdentityId);
        }
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) => {
                validate_private_directory(&metadata, "profile root")?;
                validate_public_root_before_purge(&self.root, &expected)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub fn load_cleanup_journal(&self) -> Result<CleanupJournal, ProfileError> {
        let path = self.cleanup_journal_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(CleanupJournal::default());
            }
            Err(error) => return Err(error.into()),
        }
        let journal: CleanupJournal = load_json(&path)?;
        journal.validate()?;
        Ok(journal)
    }

    pub fn save_cleanup_journal(&self, journal: &CleanupJournal) -> Result<(), ProfileError> {
        journal.validate()?;
        ensure_private_directory(&self.root)?;
        save_json_atomic(&self.cleanup_journal_path(), journal)?;
        Ok(())
    }

    pub fn remove_cleanup_journal(&self) -> Result<(), ProfileError> {
        let path = self.cleanup_journal_path();
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                validate_private_file(&metadata, "cleanup journal")?;
                fs::remove_file(path)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    #[must_use]
    pub fn cleanup_pending(&self) -> bool {
        path_present_no_follow(&self.cleanup_journal_path())
    }

    #[must_use]
    pub fn legacy_artifacts_present(&self) -> bool {
        ["config.json", "agent.key", "agent.pub", "signing.key"]
            .iter()
            .any(|name| path_present_no_follow(&self.root.join(name)))
            || path_present_no_follow(&self.root.join("agents"))
            || (path_present_no_follow(&self.root.join("registry.json"))
                && self.load_registry().is_err())
    }

    fn config_path(&self, identity_id: &str) -> Result<PathBuf, ProfileError> {
        Ok(self.identity_directory(identity_id)?.join("config.json"))
    }

    fn discovery_cache_path(&self, identity_id: &str) -> Result<PathBuf, ProfileError> {
        Ok(self
            .identity_directory(identity_id)?
            .join(DISCOVERY_CACHE_FILE))
    }

    fn browser_pairing_state_path(&self, identity_id: &str) -> Result<PathBuf, ProfileError> {
        Ok(self
            .identity_directory(identity_id)?
            .join(BROWSER_PAIRING_STATE_FILE))
    }

    fn identity_directory(&self, identity_id: &str) -> Result<PathBuf, ProfileError> {
        if !is_opaque_id(identity_id) {
            return Err(ProfileError::InvalidIdentityId);
        }
        Ok(self.root.join("identities").join(identity_id))
    }

    fn cleanup_journal_path(&self) -> PathBuf {
        self.root.join("cleanup-journal.json")
    }

    fn transaction_lock_path(&self) -> Result<PathBuf, ProfileError> {
        let parent = self.root.parent().ok_or(ProfileError::InvalidRoot)?;
        let name = self
            .root
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(ProfileError::InvalidRoot)?;
        Ok(parent.join(format!(".{name}.palladin-runtime.lock")))
    }
}

/// The instance ID of a `mcp-call-<instance>.lock` file name.
fn mcp_call_instance(name: &std::ffi::OsStr) -> Option<&str> {
    name.to_str()?
        .strip_prefix(MCP_CALL_LOCK_PREFIX)?
        .strip_suffix(MCP_CALL_LOCK_SUFFIX)
        .filter(|instance_id| is_opaque_id(instance_id))
}

fn open_private_lock_file(path: &Path, options: &mut OpenOptions) -> Result<File, std::io::Error> {
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    validate_private_file(&file.metadata()?, "MCP lock file")?;
    Ok(file)
}

fn is_lock_contention(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(windows)]
    {
        // Stable Win32 system error values returned by LockFileEx/CreateFile contention. Rust
        // currently classifies ERROR_LOCK_VIOLATION as Uncategorized rather than WouldBlock.
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        matches!(
            error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
    }
    #[cfg(not(windows))]
    false
}

pub fn add_profile(
    registry: &PublicRegistry,
    name: &ProfileName,
    identity_id: String,
    created_at: String,
    agent_type: Option<String>,
) -> Result<PublicRegistry, ProfileError> {
    if registry
        .agents
        .iter()
        .any(|agent| agent.name == name.as_str())
    {
        return Err(ProfileError::AlreadyExists);
    }
    if !is_opaque_id(&identity_id)
        || registry
            .agents
            .iter()
            .any(|agent| agent.identity_id == identity_id)
    {
        return Err(ProfileError::InvalidIdentityId);
    }

    let mut updated = registry.clone();
    updated.agents.push(PublicAgentEntry {
        name: name.as_str().to_owned(),
        identity_id,
        created_at,
        agent_type: agent_type
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        config_digest: None,
    });
    if updated.agents.len() == 1 {
        updated.default = name.as_str().to_owned();
    }
    updated.schema_version = PUBLIC_SCHEMA_VERSION;
    Ok(updated)
}

pub fn rename_profile(
    registry: &PublicRegistry,
    old_name: &ProfileName,
    new_name: &ProfileName,
) -> Result<PublicRegistry, ProfileError> {
    if registry
        .agents
        .iter()
        .any(|agent| agent.name == new_name.as_str())
    {
        return Err(ProfileError::AlreadyExists);
    }
    if !registry
        .agents
        .iter()
        .any(|agent| agent.name == old_name.as_str())
    {
        return Err(ProfileError::NotFound);
    }
    let mut updated = registry.clone();
    for agent in &mut updated.agents {
        if agent.name == old_name.as_str() {
            agent.name = new_name.as_str().to_owned();
        }
    }
    if updated.default == old_name.as_str() {
        updated.default = new_name.as_str().to_owned();
    }
    Ok(updated)
}

pub fn delete_profile(
    registry: &PublicRegistry,
    name: &ProfileName,
) -> Result<(PublicRegistry, PublicAgentEntry), ProfileError> {
    if registry.default == name.as_str() {
        return Err(ProfileError::DefaultCannotBeDeleted);
    }
    let entry = registry
        .agents
        .iter()
        .find(|agent| agent.name == name.as_str())
        .cloned()
        .ok_or(ProfileError::NotFound)?;
    let mut updated = registry.clone();
    updated.agents.retain(|agent| agent.name != name.as_str());
    Ok((updated, entry))
}

/// Removes one profile for an explicit local identity purge.
///
/// Unlike ordinary profile deletion, this operation may remove the default or last
/// profile. When another profile remains, it becomes the default deterministically.
pub fn purge_profile(
    registry: &PublicRegistry,
    name: &ProfileName,
) -> Result<(PublicRegistry, PublicAgentEntry), ProfileError> {
    let entry = registry
        .agents
        .iter()
        .find(|agent| agent.name == name.as_str())
        .cloned()
        .ok_or(ProfileError::NotFound)?;
    let mut updated = registry.clone();
    updated.agents.retain(|agent| agent.name != name.as_str());
    if updated.default == name.as_str() {
        updated.default = updated
            .agents
            .first()
            .map_or_else(|| "default".to_owned(), |agent| agent.name.clone());
    }
    Ok((updated, entry))
}

pub fn set_default(
    registry: &PublicRegistry,
    name: &ProfileName,
) -> Result<PublicRegistry, ProfileError> {
    if !registry
        .agents
        .iter()
        .any(|agent| agent.name == name.as_str())
    {
        return Err(ProfileError::NotFound);
    }
    let mut updated = registry.clone();
    updated.default = name.as_str().to_owned();
    Ok(updated)
}

pub fn set_profile_type(
    registry: &PublicRegistry,
    name: &ProfileName,
    agent_type: Option<&str>,
) -> Result<PublicRegistry, ProfileError> {
    if !registry
        .agents
        .iter()
        .any(|agent| agent.name == name.as_str())
    {
        return Err(ProfileError::NotFound);
    }
    let normalized = agent_type
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let mut updated = registry.clone();
    for agent in &mut updated.agents {
        if agent.name == name.as_str() {
            agent.agent_type.clone_from(&normalized);
        }
    }
    Ok(updated)
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error(
        "profile name must use lowercase letters, digits, hyphens, or underscores and cannot be a reserved device name"
    )]
    InvalidProfileName,
    #[error("profile already exists")]
    AlreadyExists,
    #[error("profile was not found")]
    NotFound,
    #[error("the default profile cannot be deleted; set another default first")]
    DefaultCannotBeDeleted,
    #[error("identity identifier is invalid")]
    InvalidIdentityId,
    #[error("cleanup journal contains invalid public recovery metadata")]
    InvalidCleanupJournal,
    #[error("profile root must be an absolute OS-account path")]
    InvalidRoot,
    #[error("public profile store operation failed")]
    Store(#[from] PublicStoreError),
    #[error("profile filesystem operation failed")]
    Io(#[from] std::io::Error),
}

fn ensure_private_directory(path: &Path) -> Result<(), std::io::Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory(&metadata, "profile directory"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "profile directory has no parent",
                )
            })?;
            let parent_metadata = fs::symlink_metadata(parent)?;
            if !parent_metadata.file_type().is_dir() || parent_metadata.file_type().is_symlink() {
                return Err(private_path_error(
                    "profile directory parent is not a real directory",
                ));
            }
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            // Private from the first moment, also for another process that creates it too.
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let metadata = fs::symlink_metadata(path)?;
            validate_private_directory(&metadata, "profile directory")
        }
        Err(error) => Err(error),
    }
}

fn path_present_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn validate_identity_directory_contents(directory: &Path) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name() != "config.json"
            && entry.file_name() != DISCOVERY_CACHE_FILE
            && entry.file_name() != BROWSER_PAIRING_STATE_FILE
            && entry.file_name() != MCP_AUDIT_QUEUE_FILE
            && entry.file_name() != MCP_AUDIT_SCHEDULE_FILE
            && entry.file_name() != MCP_AUDIT_LOCK_FILE
            && entry.file_name() != MCP_CLIENTS_FILE
            && entry.file_name() != MCP_CLIENTS_LOCK_FILE
            && mcp_call_instance(&entry.file_name()).is_none()
        {
            return Err(private_path_error(
                "identity directory contains an unexpected artifact",
            ));
        }
        validate_private_file(&fs::symlink_metadata(entry.path())?, "profile artifact")?;
    }
    Ok(())
}

fn validate_public_root_contents(root: &Path) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let metadata = fs::symlink_metadata(entry.path())?;
        match name.to_str() {
            Some("registry.json") => validate_private_file(&metadata, "public registry")?,
            Some("cleanup-journal.json") => validate_private_file(&metadata, "cleanup journal")?,
            Some("integrity-journal.json") => {
                validate_private_file(&metadata, "integrity journal")?
            }
            Some("runtime-config.json") => {
                validate_private_file(&metadata, "runtime configuration")?
            }
            Some("form-map-cache.json") => {
                validate_private_file(&metadata, "Form Discovery Map cache")?
            }
            Some("identities") => {
                validate_private_directory(&metadata, "identities directory")?;
                if fs::read_dir(entry.path())?.next().transpose()?.is_some() {
                    return Err(private_path_error(
                        "identities directory is not empty during public purge",
                    ));
                }
            }
            _ => {
                return Err(private_path_error(
                    "profile root contains an unexpected artifact",
                ));
            }
        }
    }
    Ok(())
}

fn validate_public_root_before_purge(
    root: &Path,
    expected_identity_ids: &BTreeSet<&str>,
) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let metadata = fs::symlink_metadata(entry.path())?;
        match name.to_str() {
            Some("registry.json") => validate_private_file(&metadata, "public registry")?,
            Some("cleanup-journal.json") => validate_private_file(&metadata, "cleanup journal")?,
            Some("integrity-journal.json") => {
                validate_private_file(&metadata, "integrity journal")?
            }
            Some("runtime-config.json") => {
                validate_private_file(&metadata, "runtime configuration")?
            }
            Some("form-map-cache.json") => {
                validate_private_file(&metadata, "Form Discovery Map cache")?
            }
            Some("identities") => {
                validate_private_directory(&metadata, "identities directory")?;
                for identity_entry in fs::read_dir(entry.path())? {
                    let identity_entry = identity_entry?;
                    let identity_name = identity_entry
                        .file_name()
                        .into_string()
                        .map_err(|_| private_path_error("identity directory name is invalid"))?;
                    if !expected_identity_ids.contains(identity_name.as_str()) {
                        return Err(private_path_error(
                            "identities directory contains an unexpected identity",
                        ));
                    }
                    let identity_metadata = fs::symlink_metadata(identity_entry.path())?;
                    validate_private_directory(&identity_metadata, "identity directory")?;
                    validate_identity_directory_contents(&identity_entry.path())?;
                }
            }
            _ => {
                return Err(private_path_error(
                    "profile root contains an unexpected artifact",
                ));
            }
        }
    }
    Ok(())
}

fn remove_known_file_if_present(path: &Path, kind: &str) -> Result<(), std::io::Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_private_file(&metadata, kind)?;
            fs::remove_file(path)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn validate_private_directory(metadata: &fs::Metadata, kind: &str) -> Result<(), std::io::Error> {
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(private_path_error(&format!(
            "{kind} is not a real directory"
        )));
    }
    #[cfg(unix)]
    validate_unix_metadata(metadata, 0o700, kind)?;
    Ok(())
}

fn validate_private_file(metadata: &fs::Metadata, kind: &str) -> Result<(), std::io::Error> {
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(private_path_error(&format!("{kind} is not a regular file")));
    }
    #[cfg(unix)]
    validate_unix_metadata(metadata, 0o600, kind)?;
    Ok(())
}

#[cfg(unix)]
fn validate_unix_metadata(
    metadata: &fs::Metadata,
    expected_mode: u32,
    kind: &str,
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o777 != expected_mode
    {
        return Err(private_path_error(&format!(
            "{kind} must be owned by the current user with mode {expected_mode:o}"
        )));
    }
    Ok(())
}

fn private_path_error(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::BROWSER_PAIRING_STATE_FILE;
    use super::MCP_AUDIT_QUEUE_FILE;
    use super::{ProfileName, ProfileRepository, add_profile, is_lock_contention, rename_profile};
    use crate::public_store::PublicRegistry;

    const IDENTITY_ID: &str = "11111111111111111111111111111111";

    fn private_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("tempdir");
        make_private_directory(directory.path());
        directory
    }

    fn make_private_directory(path: &std::path::Path) {
        std::fs::create_dir_all(path).expect("create private directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("private directory permissions");
        }
    }

    fn write_private_file(path: &std::path::Path, bytes: &[u8]) {
        std::fs::write(path, bytes).expect("write private file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("private file permissions");
        }
    }

    fn identity_directory(root: &std::path::Path) -> std::path::PathBuf {
        let identities = root.join("identities");
        make_private_directory(&identities);
        let identity = identities.join(IDENTITY_ID);
        make_private_directory(&identity);
        identity
    }

    #[test]
    fn browser_pairing_state_round_trips_and_is_removed_with_the_identity() {
        let root = private_tempdir();
        let state = root.path().join("state");
        let repository = ProfileRepository::new(state.clone()).expect("repository");
        let payload = br#"{"schemaVersion":1}"#;

        repository
            .save_browser_pairing_state(IDENTITY_ID, payload)
            .expect("save pairing state");
        assert_eq!(
            repository
                .load_browser_pairing_state(IDENTITY_ID, 1024)
                .expect("load pairing state")
                .as_deref(),
            Some(payload.as_slice())
        );

        repository
            .remove_identity_directory(IDENTITY_ID)
            .expect("remove identity");
        assert!(
            repository
                .load_browser_pairing_state(IDENTITY_ID, 1024)
                .expect("missing pairing state")
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn browser_pairing_state_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let state = root.path().join("state");
        let repository = ProfileRepository::new(state.clone()).expect("repository");
        let identity = identity_directory(&state);
        let target = root.path().join("target");
        write_private_file(&target, b"outside");
        symlink(&target, identity.join(BROWSER_PAIRING_STATE_FILE)).expect("pairing symlink");

        assert!(
            repository
                .load_browser_pairing_state(IDENTITY_ID, 1024)
                .is_err()
        );
        assert!(repository.remove_identity_directory(IDENTITY_ID).is_err());
        assert_eq!(std::fs::read(&target).expect("target"), b"outside");
    }

    #[test]
    fn mcp_audit_lines_survive_a_torn_write_and_go_with_the_identity() {
        let root = private_tempdir();
        let state = root.path().join("state");
        let repository = ProfileRepository::new(state.clone()).expect("repository");
        let load = || {
            let mut text = String::new();
            repository
                .read_mcp_audit_queue(IDENTITY_ID, 8, |line| {
                    text.push_str(std::str::from_utf8(line).expect("text"));
                    text.push('\n');
                })
                .expect("queue");
            text
        };
        assert_eq!(load(), "");
        let lock = repository
            .try_lock_mcp_audit(IDENTITY_ID)
            .expect("lock file");
        assert!(lock.is_some());
        assert!(
            repository
                .try_lock_mcp_audit(IDENTITY_ID)
                .expect("lock file")
                .is_none()
        );
        drop(lock);
        let append = |line: &str| {
            repository
                .append_mcp_audit_line(IDENTITY_ID, line)
                .expect("append");
        };
        append("first");
        append("second");
        assert_eq!(load(), "first\nsecond\n");
        let queue = identity_directory(&state).join(MCP_AUDIT_QUEUE_FILE);
        write_private_file(&queue, b"first\n{\"torn");
        append("third");
        assert_eq!(load(), "first\n{\"torn\nthird\n");

        write_private_file(&queue, &[&[b'x'; 100_000][..], b"\n\nlast"].concat());
        assert_eq!(load(), "xxxxxxxx\n\nlast\n");

        repository
            .save_mcp_audit_schedule(IDENTITY_ID, b"{}")
            .expect("schedule");
        repository
            .replace_mcp_audit_queue(IDENTITY_ID, b"third\n")
            .expect("replace");
        assert_eq!(load(), "third\n");
        repository
            .remove_identity_directory(IDENTITY_ID)
            .expect("remove identity");
        assert!(!queue.exists());
    }

    #[test]
    fn a_held_mcp_call_lock_means_running_and_a_left_one_means_ended() {
        const RUNNING: &str = "22222222222222222222222222222222";
        const ENDED: &str = "33333333333333333333333333333333";
        let root = private_tempdir();
        let state = root.path().join("state");
        let repository = ProfileRepository::new(state.clone()).expect("repository");
        drop(
            repository
                .try_lock_mcp_audit(IDENTITY_ID)
                .expect("directory"),
        );
        let lock = repository
            .lock_mcp_call(IDENTITY_ID, RUNNING)
            .expect("lock");
        // What a killed process leaves behind.
        let left = identity_directory(&state).join(format!("mcp-call-{ENDED}.lock"));
        write_private_file(&left, b"");
        let instances = || {
            repository
                .mcp_call_instances(IDENTITY_ID)
                .expect("instances")
        };
        assert_eq!(
            instances(),
            (
                std::collections::BTreeSet::from([RUNNING.to_owned()]),
                vec![ENDED.to_owned()]
            )
        );
        drop(lock);
        repository
            .remove_mcp_call_lock(IDENTITY_ID, ENDED)
            .expect("remove");
        assert_eq!(instances(), (std::collections::BTreeSet::new(), Vec::new()));
        write_private_file(&left, b"");
        repository
            .remove_identity_directory(IDENTITY_ID)
            .expect("remove identity");
        assert!(repository.lock_mcp_call(IDENTITY_ID, "../escape").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_mcp_audit_queue_rejects_symlinks_and_foreign_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = private_tempdir();
        let state = root.path().join("state");
        make_private_directory(&state);
        let repository = ProfileRepository::new(state.clone()).expect("repository");
        let queue = identity_directory(&state).join(MCP_AUDIT_QUEUE_FILE);
        let target = root.path().join("target");
        write_private_file(&target, b"outside");
        symlink(&target, &queue).expect("symlink");
        assert!(
            repository
                .append_mcp_audit_line(IDENTITY_ID, "line")
                .is_err()
        );
        assert!(
            repository
                .read_mcp_audit_queue(IDENTITY_ID, 1024, |_| {})
                .is_err()
        );
        assert_eq!(std::fs::read(&target).expect("target"), b"outside");

        std::fs::remove_file(&queue).expect("remove symlink");
        write_private_file(&queue, b"line\n");
        std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o644))
            .expect("permissions");
        assert!(
            repository
                .append_mcp_audit_line(IDENTITY_ID, "line")
                .is_err()
        );
    }

    #[test]
    fn profile_names_are_cross_platform_safe() {
        assert!(ProfileName::parse("build-agent_1").is_ok());
        for invalid in ["../escape", "Build", "con", "nul", "a/b", ""] {
            assert!(ProfileName::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn shared_transaction_lock_respects_a_bounded_authorization_wait() {
        let root = private_tempdir();
        let state = root.path().join("state");
        let owner = ProfileRepository::new(state.clone()).expect("owner repository");
        let contender = ProfileRepository::new(state).expect("contender repository");
        let exclusive = owner.acquire_transaction_lock().expect("exclusive lock");

        let started = std::time::Instant::now();
        assert!(
            contender
                .acquire_shared_transaction_lock_for(std::time::Duration::from_millis(25))
                .expect("bounded shared wait")
                .is_none()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));

        drop(exclusive);
        assert!(
            contender
                .acquire_shared_transaction_lock_for(std::time::Duration::from_millis(25))
                .expect("shared lock after release")
                .is_some()
        );
    }

    #[test]
    fn lock_contention_classification_is_platform_exact() {
        assert!(is_lock_contention(&std::io::Error::from(
            std::io::ErrorKind::WouldBlock
        )));
        assert!(!is_lock_contention(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        #[cfg(windows)]
        {
            assert!(is_lock_contention(&std::io::Error::from_raw_os_error(32)));
            assert!(is_lock_contention(&std::io::Error::from_raw_os_error(33)));
            assert!(!is_lock_contention(&std::io::Error::from_raw_os_error(34)));
        }
    }

    #[test]
    fn aliases_are_decoupled_from_stable_identity_directories() {
        let root = tempfile::tempdir().expect("root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
                .expect("private root");
        }
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let old = ProfileName::parse("old").expect("old");
        let new = ProfileName::parse("new").expect("new");
        let identity = "11111111111111111111111111111111";
        let registry = add_profile(
            &PublicRegistry::default(),
            &old,
            identity.to_owned(),
            "2026-07-13T00:00:00Z".to_owned(),
            None,
        )
        .expect("add");
        repository.save_registry(&registry).expect("save");
        let renamed = rename_profile(&registry, &old, &new).expect("rename");
        repository.save_registry(&renamed).expect("save rename");
        assert_eq!(renamed.agents[0].identity_id, identity);
        assert_eq!(renamed.agents[0].name, "new");
    }

    #[cfg(unix)]
    #[test]
    fn repository_refuses_a_symlinked_profile_root() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let parent = tempfile::tempdir().expect("parent");
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private parent");
        let real = parent.path().join("real");
        std::fs::create_dir(&real).expect("real root");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))
            .expect("private real root");
        let linked = parent.path().join("linked");
        symlink(&real, &linked).expect("root symlink");
        let repository = ProfileRepository::new(linked).expect("repository shape");

        assert!(
            repository
                .save_registry(&PublicRegistry::default())
                .is_err()
        );
        assert!(!real.join("registry.json").exists());
    }

    #[test]
    fn identity_removal_deletes_only_the_known_config_and_empty_directory() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        write_private_file(&identity.join("config.json"), b"{}");

        repository
            .remove_identity_directory(IDENTITY_ID)
            .expect("remove identity directory");

        assert!(!identity.exists());
        assert!(root.path().join("identities").is_dir());
    }

    #[test]
    fn strict_config_presence_distinguishes_missing_and_valid_private_configs() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        assert!(
            !repository
                .config_exists_strict(IDENTITY_ID)
                .expect("missing config")
        );

        let identity = identity_directory(root.path());
        write_private_file(&identity.join("config.json"), b"{}");
        assert!(
            repository
                .config_exists_strict(IDENTITY_ID)
                .expect("valid config")
        );
    }

    #[test]
    fn strict_config_presence_rejects_a_nonregular_config() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        make_private_directory(&identity.join("config.json"));

        assert!(repository.config_exists_strict(IDENTITY_ID).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn strict_config_presence_rejects_symlinks_and_unsafe_parent_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let linked_root = private_tempdir();
        let linked_repository =
            ProfileRepository::new(linked_root.path().to_path_buf()).expect("repository");
        let real_identities = linked_root.path().join("real-identities");
        make_private_directory(&real_identities);
        symlink(&real_identities, linked_root.path().join("identities"))
            .expect("identities symlink");
        assert!(linked_repository.config_exists_strict(IDENTITY_ID).is_err());

        let weak_root = private_tempdir();
        let weak_repository =
            ProfileRepository::new(weak_root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(weak_root.path());
        write_private_file(&identity.join("config.json"), b"{}");
        std::fs::set_permissions(
            weak_root.path().join("identities"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("weaken identities permissions");
        assert!(weak_repository.config_exists_strict(IDENTITY_ID).is_err());
    }

    #[test]
    fn identity_removal_fails_closed_on_unexpected_contents() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        let config = identity.join("config.json");
        let unexpected = identity.join("unexpected.json");
        write_private_file(&config, b"{}");
        write_private_file(&unexpected, b"{}");

        assert!(repository.remove_identity_directory(IDENTITY_ID).is_err());
        assert!(config.exists(), "preflight must preserve the known config");
        assert!(unexpected.exists());
        assert!(identity.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn identity_removal_rejects_a_symlinked_config_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        let target = root.path().join("target.json");
        write_private_file(&target, b"protected");
        symlink(&target, identity.join("config.json")).expect("config symlink");

        assert!(repository.remove_identity_directory(IDENTITY_ID).is_err());
        assert_eq!(std::fs::read(&target).expect("target"), b"protected");
        assert!(identity.exists());
    }

    #[cfg(unix)]
    #[test]
    fn identity_removal_rejects_a_symlinked_identities_parent() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let real_identities = root.path().join("real-identities");
        let identity = real_identities.join(IDENTITY_ID);
        make_private_directory(&identity);
        let config = identity.join("config.json");
        write_private_file(&config, b"protected");
        symlink(&real_identities, root.path().join("identities")).expect("identities symlink");

        assert!(repository.remove_identity_directory(IDENTITY_ID).is_err());
        assert_eq!(std::fs::read(&config).expect("config target"), b"protected");
        assert!(identity.is_dir());
    }

    #[test]
    fn public_purge_removes_only_known_private_artifacts_and_empty_directories() {
        let root = private_tempdir();
        let root_path = root.path().to_path_buf();
        let repository = ProfileRepository::new(root_path.clone()).expect("repository");
        make_private_directory(&root_path.join("identities"));
        for name in [
            "registry.json",
            "cleanup-journal.json",
            "integrity-journal.json",
            "runtime-config.json",
            "form-map-cache.json",
        ] {
            write_private_file(&root_path.join(name), b"{}");
        }

        repository.purge_public_data().expect("purge public data");

        assert!(!root_path.exists());
    }

    #[test]
    fn public_purge_fails_closed_before_deleting_an_unexpected_artifact() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let registry = root.path().join("registry.json");
        let unexpected = root.path().join("notes.txt");
        write_private_file(&registry, b"{}");
        write_private_file(&unexpected, b"do not delete");

        assert!(repository.purge_public_data().is_err());
        assert!(registry.exists(), "preflight must preserve known artifacts");
        assert_eq!(
            std::fs::read(&unexpected).expect("unexpected artifact"),
            b"do not delete"
        );
    }

    #[test]
    fn public_purge_preflight_accepts_only_committed_identity_directories() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        write_private_file(&identity.join("config.json"), b"{}");
        write_private_file(&root.path().join("registry.json"), b"{}");

        repository
            .preflight_public_purge(&[IDENTITY_ID.to_owned()])
            .expect("known public layout");

        let unexpected_identity = root
            .path()
            .join("identities")
            .join("22222222222222222222222222222222");
        make_private_directory(&unexpected_identity);
        assert!(
            repository
                .preflight_public_purge(&[IDENTITY_ID.to_owned()])
                .is_err()
        );
        assert!(identity.join("config.json").exists());
        assert!(unexpected_identity.exists());
    }

    #[test]
    fn public_purge_rejects_a_nonempty_identities_directory() {
        let root = private_tempdir();
        let repository = ProfileRepository::new(root.path().to_path_buf()).expect("repository");
        let identity = identity_directory(root.path());
        write_private_file(&identity.join("config.json"), b"{}");

        assert!(repository.purge_public_data().is_err());
        assert!(identity.join("config.json").exists());
    }
}
