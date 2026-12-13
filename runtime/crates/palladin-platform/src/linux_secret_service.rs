//! Linux Secret Service adapter on `secret-service` 6 (Zbus 6).
//!
//! It replaces `zbus-secret-service-keyring-store` 1.0.1, which pins the unmaintained Zbus 5
//! crates (RUSTSEC-2026-0370/0371/0372), and keeps that store's item schema so existing items,
//! including those written by the legacy TypeScript client, keep their identity.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use secret_service::{EncryptionType, Item, SecretService};
use zeroize::Zeroizing;

use crate::os_credential::{OsCredentialDeletion, OsCredentialUnavailable};

// Secrets cross the session bus only inside the DH-negotiated AES session; Plain is never offered.
const SESSION_ENCRYPTION: EncryptionType = EncryptionType::Dh;
const SERVICE_ATTRIBUTE: &str = "service";
const ACCOUNT_ATTRIBUTE: &str = "username";
const CONTENT_TYPE: &str = "application/octet-stream";
const DEFAULT_COLLECTION_ALIAS: &str = "default";
// Bounds the whole exchange, including a provider prompt that would otherwise wait indefinitely.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn get(
    service: &str,
    account: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, OsCredentialUnavailable> {
    run(async {
        let secret_service = connect().await?;
        match unique_item(&secret_service, service, account).await? {
            Some(item) => item
                .get_secret()
                .await
                .map(|secret| Some(Zeroizing::new(secret)))
                .map_err(|_| OsCredentialUnavailable),
            None => Ok(None),
        }
    })
}

pub(crate) fn set(
    service: &str,
    account: &str,
    secret: &[u8],
) -> Result<(), OsCredentialUnavailable> {
    run(async {
        let secret_service = connect().await?;
        if let Some(item) = unique_item(&secret_service, service, account).await? {
            return item
                .set_secret(secret, CONTENT_TYPE)
                .await
                .map_err(|_| OsCredentialUnavailable);
        }
        let collection = secret_service
            .get_collection_by_alias(DEFAULT_COLLECTION_ALIAS)
            .await
            .map_err(|_| OsCredentialUnavailable)?;
        if collection
            .is_locked()
            .await
            .map_err(|_| OsCredentialUnavailable)?
        {
            return Err(OsCredentialUnavailable);
        }
        collection
            .create_item(
                &item_label(service, account),
                item_attributes(service, account),
                secret,
                true,
                CONTENT_TYPE,
            )
            .await
            .map(drop)
            .map_err(|_| OsCredentialUnavailable)
    })
}

pub(crate) fn delete(
    service: &str,
    account: &str,
) -> Result<OsCredentialDeletion, OsCredentialUnavailable> {
    run(async {
        let secret_service = connect().await?;
        match unique_item(&secret_service, service, account).await? {
            Some(item) => item
                .delete()
                .await
                .map(|()| OsCredentialDeletion::Deleted)
                .map_err(|_| OsCredentialUnavailable),
            None => Ok(OsCredentialDeletion::Missing),
        }
    })
}

async fn connect() -> Result<SecretService<'static>, OsCredentialUnavailable> {
    SecretService::connect(SESSION_ENCRYPTION)
        .await
        .map_err(|_| OsCredentialUnavailable)
}

async fn unique_item<'s>(
    secret_service: &'s SecretService<'_>,
    service: &str,
    account: &str,
) -> Result<Option<Item<'s>>, OsCredentialUnavailable> {
    let found = secret_service
        .search_items(item_attributes(service, account))
        .await
        .map_err(|_| OsCredentialUnavailable)?;
    select_unique(found.unlocked, found.locked.len())
}

// A locked match is never unlocked through a prompt and duplicates are never guessed between:
// both fail closed rather than reading, overwriting or deleting the wrong item.
fn select_unique<T>(unlocked: Vec<T>, locked: usize) -> Result<Option<T>, OsCredentialUnavailable> {
    if locked > 0 || unlocked.len() > 1 {
        return Err(OsCredentialUnavailable);
    }
    Ok(unlocked.into_iter().next())
}

fn item_attributes<'a>(service: &'a str, account: &'a str) -> HashMap<&'a str, &'a str> {
    HashMap::from([(SERVICE_ATTRIBUTE, service), (ACCOUNT_ATTRIBUTE, account)])
}

fn item_label(service: &str, account: &str) -> String {
    format!("keyring:{account}@{service}")
}

fn run<T>(
    operation: impl Future<Output = Result<T, OsCredentialUnavailable>>,
) -> Result<T, OsCredentialUnavailable> {
    run_within(OPERATION_TIMEOUT, operation)
}

// Runs on this thread's own Zbus runtime, independent of any Tokio runtime that called it.
fn run_within<T>(
    limit: Duration,
    operation: impl Future<Output = Result<T, OsCredentialUnavailable>>,
) -> Result<T, OsCredentialUnavailable> {
    zruntime::block_on(async {
        let runtime = zruntime::SharedRuntime::current().map_err(|_| OsCredentialUnavailable)?;
        runtime
            .timeout(limit, operation)
            .await
            .map_err(|_| OsCredentialUnavailable)?
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::pending;
    use std::time::Duration;

    use secret_service::EncryptionType;

    use super::{
        CONTENT_TYPE, OsCredentialUnavailable, SESSION_ENCRYPTION, item_attributes, item_label,
        run_within, select_unique,
    };

    #[test]
    fn session_is_always_dh_encrypted() {
        assert_eq!(SESSION_ENCRYPTION, EncryptionType::Dh);
        assert_ne!(SESSION_ENCRYPTION, EncryptionType::Plain);
    }

    #[test]
    fn items_keep_the_zbus_keyring_store_schema() {
        assert_eq!(
            item_attributes("palladin", "owner:private-key"),
            HashMap::from([("service", "palladin"), ("username", "owner:private-key")])
        );
        assert_eq!(
            item_label("palladin", "owner:private-key"),
            "keyring:owner:private-key@palladin"
        );
        assert_eq!(CONTENT_TYPE, "application/octet-stream");
    }

    #[test]
    fn only_a_single_unlocked_match_is_selected() {
        assert_eq!(select_unique::<u8>(vec![], 0), Ok(None));
        assert_eq!(select_unique(vec![7], 0), Ok(Some(7)));
        assert_eq!(select_unique(vec![7, 8], 0), Err(OsCredentialUnavailable));
        assert_eq!(select_unique::<u8>(vec![], 1), Err(OsCredentialUnavailable));
        assert_eq!(select_unique(vec![7], 1), Err(OsCredentialUnavailable));
    }

    #[test]
    fn a_stalled_exchange_fails_closed_at_the_deadline() {
        let result = run_within(
            Duration::from_millis(20),
            pending::<Result<(), OsCredentialUnavailable>>(),
        );

        assert_eq!(result, Err(OsCredentialUnavailable));
    }

    #[test]
    fn runs_synchronously_from_a_tokio_worker() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let result = runtime.block_on(async {
            tokio::spawn(async { run_within(Duration::from_secs(5), async { Ok(7) }) })
                .await
                .expect("task")
        });

        assert_eq!(result, Ok(7));
    }
}
