use secrecy::SecretSlice;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OsCredentialUnavailable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OsCredentialDeletion {
    Deleted,
    Missing,
}

/// One generic credential in the operating-system store, addressed by service and account.
pub(crate) struct OsCredential<'a> {
    service: &'a str,
    account: &'a str,
}

impl<'a> OsCredential<'a> {
    pub(crate) fn new(service: &'a str, account: &'a str) -> Self {
        Self { service, account }
    }

    fn reachable(&self) -> Result<(), OsCredentialUnavailable> {
        crate::account_key_store_allowed()
            .then_some(())
            .ok_or(OsCredentialUnavailable)
    }

    pub(crate) fn get(&self) -> Result<Option<SecretSlice<u8>>, OsCredentialUnavailable> {
        self.reachable()?;
        backend::get(self.service, self.account).map(|secret| secret.map(into_secret_slice))
    }

    pub(crate) fn set(&self, secret: &[u8]) -> Result<(), OsCredentialUnavailable> {
        self.reachable()?;
        backend::set(self.service, self.account, secret)
    }

    pub(crate) fn delete(&self) -> Result<OsCredentialDeletion, OsCredentialUnavailable> {
        self.reachable()?;
        backend::delete(self.service, self.account)
    }
}

// An exact-length copy keeps `SecretSlice` from reallocating; the source buffer is wiped on drop.
fn into_secret_slice(secret: Zeroizing<Vec<u8>>) -> SecretSlice<u8> {
    SecretSlice::from(secret.as_slice().to_vec())
}

#[cfg(target_os = "linux")]
use crate::linux_secret_service as backend;

#[cfg(any(target_os = "macos", windows))]
mod backend {
    use keyring_core::Entry;
    use keyring_core::api::CredentialStoreApi;
    use zeroize::Zeroizing;

    use super::{OsCredentialDeletion, OsCredentialUnavailable};

    // The exact stores and default configurations the keyring 4 `v1` facade used, so existing
    // Keychain and Credential Manager items keep their identity.
    #[cfg(target_os = "macos")]
    use apple_native_keyring_store::keychain::Store as NativeStore;
    #[cfg(windows)]
    use windows_native_keyring_store::Store as NativeStore;

    pub(super) fn entry(service: &str, account: &str) -> Result<Entry, OsCredentialUnavailable> {
        NativeStore::new()
            .and_then(|store| store.build(service, account, None))
            .map_err(|_| OsCredentialUnavailable)
    }

    pub(super) fn get(
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, OsCredentialUnavailable> {
        match entry(service, account)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(_) => Err(OsCredentialUnavailable),
        }
    }

    pub(super) fn set(
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), OsCredentialUnavailable> {
        entry(service, account)?
            .set_secret(secret)
            .map_err(|_| OsCredentialUnavailable)
    }

    pub(super) fn delete(
        service: &str,
        account: &str,
    ) -> Result<OsCredentialDeletion, OsCredentialUnavailable> {
        match entry(service, account)?.delete_credential() {
            Ok(()) => Ok(OsCredentialDeletion::Deleted),
            Err(keyring_core::Error::NoEntry) => Ok(OsCredentialDeletion::Missing),
            Err(_) => Err(OsCredentialUnavailable),
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use apple_native_keyring_store::keychain::{Cred, MacKeychainDomain};

    #[test]
    fn keychain_entries_keep_the_keyring_v1_identity() {
        let entry = super::backend::entry("palladin", "owner:private-key").expect("entry");
        let cred = entry
            .as_any()
            .downcast_ref::<Cred>()
            .expect("keychain cred");

        assert_eq!(cred.domain, MacKeychainDomain::User);
        assert_eq!(cred.service, "palladin");
        assert_eq!(cred.account, "owner:private-key");
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn credential_manager_entries_keep_the_keyring_v1_identity() {
        let entry = super::backend::entry("palladin", "owner:private-key").expect("entry");

        // The store's credential type is crate-private; its Debug form exposes every identity field.
        assert!(format!("{entry:?}").contains(
            r#"Cred { target_name: "owner:private-key.palladin", specifiers: Some(("palladin", "owner:private-key")), persistence: Enterprise }"#
        ));
    }
}
