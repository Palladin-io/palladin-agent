//! Convenience key storage for sandboxes without an OS secret service.
//!
//! Any process running as the same user can read these files. The owner chose
//! to allow this tier when explicitly requested, or automatically in the npm
//! Linux client on a host without any Linux Hardened installation, and to
//! disclose it to the approving user; it is never a fallback from a present
//! Hardened installation or store.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use secrecy::SecretSlice;
use zeroize::Zeroizing;

use crate::secure_store::{SecretSlot, SecretStore, StoreError, valid_opaque_id};

/// Environment variable that selects the Linux key-protection tier.
pub const KEY_PROTECTION_ENVIRONMENT: &str = "PALLADIN_KEY_PROTECTION";
const MAX_SECRET_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyProtectionRequest {
    /// Unset: Hardened when installed, otherwise Convenience.
    Automatic,
    Convenience,
    /// Require Hardened and never use Convenience.
    Hardened,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "PALLADIN_KEY_PROTECTION must be unset, convenience, or hardened; unset uses Linux Hardened when it is installed and Convenience when it is not"
)]
pub struct InvalidKeyProtectionRequest;

pub fn key_protection_request() -> Result<KeyProtectionRequest, InvalidKeyProtectionRequest> {
    parse_key_protection_request(std::env::var_os(KEY_PROTECTION_ENVIRONMENT).as_deref())
}

fn parse_key_protection_request(
    value: Option<&OsStr>,
) -> Result<KeyProtectionRequest, InvalidKeyProtectionRequest> {
    match value.map(OsStr::to_str) {
        None => Ok(KeyProtectionRequest::Automatic),
        Some(Some("convenience")) => Ok(KeyProtectionRequest::Convenience),
        Some(Some("hardened")) => Ok(KeyProtectionRequest::Hardened),
        Some(_) => Err(InvalidKeyProtectionRequest),
    }
}

#[derive(Clone, Debug)]
pub struct ConvenienceFileSecretStore {
    directory: PathBuf,
    owner_uid: u32,
}

impl ConvenienceFileSecretStore {
    /// Opens an owner-only secret directory, creating it when absent. It is kept
    /// outside the public profile root, which must stay empty before first init.
    pub fn open(directory: &Path) -> Result<Self, StoreError> {
        let owner_uid = nix::unistd::getuid().as_raw();
        ensure_private_directory(directory, owner_uid)?;
        Ok(Self {
            directory: directory.to_path_buf(),
            owner_uid,
        })
    }

    fn path(&self, owner_id: &str, slot: SecretSlot) -> Result<PathBuf, StoreError> {
        if !valid_opaque_id(owner_id) {
            return Err(StoreError::InvalidOwner);
        }
        Ok(self
            .directory
            .join(format!("{owner_id}.{}", slot.account_suffix())))
    }

    fn verify_file(&self, file: &File) -> Result<u64, StoreError> {
        let metadata = file.metadata().map_err(|_| StoreError::Unavailable)?;
        if !metadata.is_file()
            || metadata.uid() != self.owner_uid
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.len() == 0
            || metadata.len() > MAX_SECRET_BYTES
        {
            return Err(StoreError::Unavailable);
        }
        Ok(metadata.len())
    }
}

impl SecretStore for ConvenienceFileSecretStore {
    fn get(&self, owner_id: &str, slot: SecretSlot) -> Result<Option<SecretSlice<u8>>, StoreError> {
        let path = self.path(owner_id, slot)?;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Unavailable),
        };
        let length = self.verify_file(&file)?;
        let mut secret = Zeroizing::new(Vec::with_capacity(
            usize::try_from(length).map_err(|_| StoreError::Unavailable)?,
        ));
        file.read_to_end(&mut secret)
            .map_err(|_| StoreError::Unavailable)?;
        if secret.len() as u64 != length {
            return Err(StoreError::Unavailable);
        }
        Ok(Some(SecretSlice::from(secret.to_vec())))
    }

    fn set(&self, owner_id: &str, slot: SecretSlot, secret: &[u8]) -> Result<(), StoreError> {
        if secret.is_empty() || secret.len() as u64 > MAX_SECRET_BYTES {
            return Err(StoreError::InvalidSecret);
        }
        let path = self.path(owner_id, slot)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| StoreError::Unavailable)?;
        let temporary = self.directory.join(format!(".{}.tmp", hex::encode(nonce)));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)
                .map_err(|_| StoreError::Unavailable)?;
            file.write_all(secret)
                .map_err(|_| StoreError::Unavailable)?;
            file.sync_all().map_err(|_| StoreError::Unavailable)?;
            fs::rename(&temporary, &path).map_err(|_| StoreError::Unavailable)?;
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| StoreError::Unavailable)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn delete(&self, owner_id: &str, slot: SecretSlot) -> Result<(), StoreError> {
        match fs::remove_file(self.path(owner_id, slot)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::Unavailable),
        }
    }
}

fn ensure_private_directory(path: &Path, owner_uid: u32) -> Result<(), StoreError> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(StoreError::Unavailable),
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| StoreError::Unavailable)?;
    if !metadata.is_dir() || metadata.uid() != owner_uid {
        return Err(StoreError::Unavailable);
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError::Unavailable)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn key_protection_request_accepts_only_known_values() {
        assert_eq!(
            parse_key_protection_request(None),
            Ok(KeyProtectionRequest::Automatic)
        );
        assert_eq!(
            parse_key_protection_request(Some(OsStr::new("convenience"))),
            Ok(KeyProtectionRequest::Convenience)
        );
        assert_eq!(
            parse_key_protection_request(Some(OsStr::new("hardened"))),
            Ok(KeyProtectionRequest::Hardened)
        );
        for invalid in ["", "Convenience", "HARDENED", "auto", " convenience"] {
            assert_eq!(
                parse_key_protection_request(Some(OsStr::new(invalid))),
                Err(InvalidKeyProtectionRequest)
            );
        }
    }

    const OWNER: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn stores_owner_only_files_and_round_trips() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = ConvenienceFileSecretStore::open(&root.path().join("secrets")).expect("store");
        store
            .set(OWNER, SecretSlot::Ed25519SecretKey, b"secret-bytes")
            .expect("set");

        let value = store
            .get(OWNER, SecretSlot::Ed25519SecretKey)
            .expect("get")
            .expect("present");
        assert!(value.expose_secret() == b"secret-bytes".as_slice());
        let directory = fs::metadata(root.path().join("secrets")).expect("dir");
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);
        let file = fs::metadata(root.path().join("secrets").join(format!(
            "{OWNER}.{}",
            SecretSlot::Ed25519SecretKey.account_suffix()
        )))
        .expect("file");
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
        assert!(
            store
                .get(OWNER, SecretSlot::X25519PrivateKey)
                .expect("absent")
                .is_none()
        );

        store
            .delete(OWNER, SecretSlot::Ed25519SecretKey)
            .expect("delete");
        store
            .delete(OWNER, SecretSlot::Ed25519SecretKey)
            .expect("idempotent");
        assert!(
            store
                .get(OWNER, SecretSlot::Ed25519SecretKey)
                .expect("gone")
                .is_none()
        );
    }

    #[test]
    fn rejects_invalid_owners_and_widened_or_linked_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = ConvenienceFileSecretStore::open(&root.path().join("secrets")).expect("store");
        assert!(matches!(
            store.set("../escape", SecretSlot::Ed25519SecretKey, b"x"),
            Err(StoreError::InvalidOwner)
        ));

        store
            .set(OWNER, SecretSlot::Ed25519SecretKey, b"secret")
            .expect("set");
        let path = root.path().join("secrets").join(format!(
            "{OWNER}.{}",
            SecretSlot::Ed25519SecretKey.account_suffix()
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(matches!(
            store.get(OWNER, SecretSlot::Ed25519SecretKey),
            Err(StoreError::Unavailable)
        ));

        let target = root.path().join("elsewhere");
        fs::write(&target, b"planted").expect("write");
        let linked = root.path().join("secrets").join(format!(
            "{OWNER}.{}",
            SecretSlot::X25519PrivateKey.account_suffix()
        ));
        symlink(&target, &linked).expect("symlink");
        assert!(matches!(
            store.get(OWNER, SecretSlot::X25519PrivateKey),
            Err(StoreError::Unavailable)
        ));
    }

    #[test]
    fn tightens_a_widened_secret_directory() {
        let root = tempfile::tempdir().expect("tempdir");
        let secrets = root.path().join("secrets");
        fs::create_dir(&secrets).expect("dir");
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o755)).expect("chmod");
        ConvenienceFileSecretStore::open(&root.path().join("secrets")).expect("store");
        assert_eq!(
            fs::metadata(&secrets).expect("dir").permissions().mode() & 0o777,
            0o700
        );
    }
}
