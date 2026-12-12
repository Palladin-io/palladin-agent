use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use palladin_cli::{
    EncryptionKeyMigration, InvocationSurface, OperationConnection, OperationDescriptor,
    RuntimeError, RuntimeService,
};
use palladin_core::host::ApiHost;
use palladin_core::profiles::ProfileRepository;
use palladin_core::secret::OrganizationApiKey;
use palladin_crypto::{Ed25519Identity, EncryptionIdentity, X25519Identity};
use palladin_platform::secure_store::{SecretSlot, SecretStore, StoreError};
use secrecy::{ExposeSecret, SecretSlice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn operation_connection() -> OperationConnection {
    OperationConnection::new().expect("operation connection")
}

#[derive(Clone, Default)]
struct MemoryStore {
    state: Arc<Mutex<MemoryState>>,
}

#[derive(Default)]
struct MemoryState {
    secrets: BTreeMap<(String, SecretSlot), Vec<u8>>,
    operations: Vec<StoreOperation>,
    fail_set: Option<SecretSlot>,
    fail_delete: Option<(String, SecretSlot)>,
    fail_delete_slot: Option<SecretSlot>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum StoreOperation {
    Get(String, SecretSlot),
    Set(String, SecretSlot),
    Delete(String, SecretSlot),
}

impl MemoryStore {
    fn any_secret_contains(&self, needle: &[u8]) -> bool {
        self.state
            .lock()
            .expect("store")
            .secrets
            .values()
            .any(|secret| secret.windows(needle.len()).any(|window| window == needle))
    }

    fn contains(&self, owner: &str, slot: SecretSlot) -> bool {
        self.state
            .lock()
            .expect("store")
            .secrets
            .contains_key(&(owner.to_owned(), slot))
    }

    fn count_slot(&self, slot: SecretSlot) -> usize {
        self.state
            .lock()
            .expect("store")
            .secrets
            .keys()
            .filter(|(_, candidate)| *candidate == slot)
            .count()
    }

    fn secret(&self, owner: &str, slot: SecretSlot) -> Vec<u8> {
        self.state
            .lock()
            .expect("store")
            .secrets
            .get(&(owner.to_owned(), slot))
            .cloned()
            .expect("secret fixture")
    }

    fn fail_delete(&self, owner: &str, slot: SecretSlot) {
        self.state.lock().expect("store").fail_delete = Some((owner.to_owned(), slot));
    }

    fn fail_set(&self, slot: SecretSlot) {
        self.state.lock().expect("store").fail_set = Some(slot);
    }

    fn fail_delete_slot(&self, slot: SecretSlot) {
        self.state.lock().expect("store").fail_delete_slot = Some(slot);
    }

    fn clear_failure(&self) {
        let mut state = self.state.lock().expect("store");
        state.fail_set = None;
        state.fail_delete = None;
        state.fail_delete_slot = None;
    }

    fn clear_operations(&self) {
        self.state.lock().expect("store").operations.clear();
    }

    fn operations(&self) -> Vec<StoreOperation> {
        self.state.lock().expect("store").operations.clone()
    }
}

impl SecretStore for MemoryStore {
    fn get(&self, owner_id: &str, slot: SecretSlot) -> Result<Option<SecretSlice<u8>>, StoreError> {
        let mut state = self.state.lock().expect("store");
        state
            .operations
            .push(StoreOperation::Get(owner_id.to_owned(), slot));
        Ok(state
            .secrets
            .get(&(owner_id.to_owned(), slot))
            .cloned()
            .map(Into::into))
    }

    fn set(&self, owner_id: &str, slot: SecretSlot, secret: &[u8]) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("store");
        state
            .operations
            .push(StoreOperation::Set(owner_id.to_owned(), slot));
        if state.fail_set == Some(slot) {
            return Err(StoreError::Unavailable);
        }
        state
            .secrets
            .insert((owner_id.to_owned(), slot), secret.to_vec());
        Ok(())
    }

    fn delete(&self, owner_id: &str, slot: SecretSlot) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("store");
        state
            .operations
            .push(StoreOperation::Delete(owner_id.to_owned(), slot));
        if state.fail_delete.as_ref() == Some(&(owner_id.to_owned(), slot))
            || state.fail_delete_slot == Some(slot)
        {
            return Err(StoreError::Unavailable);
        }
        state.secrets.remove(&(owner_id.to_owned(), slot));
        Ok(())
    }
}

#[test]
fn only_generation_zero_can_repair_a_missing_empty_registry() {
    let root = tempfile::tempdir().expect("root");
    let service = service(root.path(), MemoryStore::default());
    assert!(service.registry().expect("bootstrap").agents.is_empty());
    std::fs::remove_file(root.path().join("registry.json")).expect("remove empty registry");
    assert!(
        service
            .registry()
            .expect("repair empty registry")
            .agents
            .is_empty()
    );
    assert!(root.path().join("registry.json").is_file());

    service.create_profile("build", None).expect("profile");
    std::fs::remove_file(root.path().join("registry.json")).expect("remove committed registry");
    assert!(service.registry().is_err());
}

#[tokio::test]
async fn multiple_agents_share_one_organization_credential_reference_safely() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let first = service.create_profile("first", None).expect("first");
    let second = service.create_profile("second", None).expect("second");
    let (host, _) = response_server(vec![
        Response::pending("agent-first"),
        Response::pending("agent-second"),
    ])
    .await;

    service
        .connect(
            Some("first"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect first");
    service
        .connect(
            Some("second"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect second");

    let first_config = service
        .repository()
        .load_config(&first.identity_id)
        .expect("first config");
    let second_config = service
        .repository()
        .load_config(&second.identity_id)
        .expect("second config");
    assert_eq!(
        first_config.organization_credential_id,
        second_config.organization_credential_id
    );
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);
    assert!(!read_public_files(root.path()).contains("pl_shared_organization_fixture"));
    #[cfg(unix)]
    for directory in [
        root.path().to_path_buf(),
        root.path().join("identities"),
        root.path().join("identities").join(&first.identity_id),
    ] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(directory)
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    service
        .set_default_profile("second")
        .expect("default second");
    service
        .delete_profile("first", "fixture-host", &operation_connection())
        .expect("delete first");
    assert!(store.contains(
        &second_config.organization_credential_id,
        SecretSlot::OrganizationApiKey
    ));

    service.create_profile("third", None).expect("third");
    service.set_default_profile("third").expect("default third");
    service
        .delete_profile("second", "fixture-host", &operation_connection())
        .expect("delete second");
    assert!(!store.contains(
        &second_config.organization_credential_id,
        SecretSlot::OrganizationApiKey
    ));
}

#[tokio::test]
async fn explicit_profile_purge_preserves_shared_organization_key_until_last_agent() {
    const TRUST_OWNER: &str = "00000000000000000000000000000000";

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let first = service.create_profile("first", None).expect("first");
    let second = service.create_profile("second", None).expect("second");
    let (host, _) = response_server(vec![
        Response::pending("agent-first"),
        Response::pending("agent-second"),
    ])
    .await;
    for profile in ["first", "second"] {
        service
            .connect(
                Some(profile),
                OrganizationApiKey::new("pl_shared_profile_purge_fixture".to_owned()),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .expect("connect");
    }
    let organization_id = service
        .repository()
        .load_config(&second.identity_id)
        .expect("second config")
        .organization_credential_id;
    store
        .set(
            TRUST_OWNER,
            SecretSlot::VersionPolicyTrustStateV1,
            br#"{"schemaVersion":1,"highestSequence":1,"policyDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .expect("version policy trust fixture");
    store
        .set(
            palladin_platform::secure_store::BROWSER_HOST_IDENTITY_OWNER_ID,
            SecretSlot::BrowserHostHybridSigningKeyV1,
            &[7_u8; 64],
        )
        .expect("browser host identity fixture");

    let removed = service
        .purge_profile(Some("first"), "fixture-host", &operation_connection())
        .expect("purge default profile");
    assert_eq!(removed.identity_id, first.identity_id);
    assert!(!store.contains(&first.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(!store.contains(&first.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(store.contains(&second.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&second.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(store.contains(&organization_id, SecretSlot::OrganizationApiKey));
    assert!(store.contains(TRUST_OWNER, SecretSlot::VersionPolicyTrustStateV1));
    assert!(store.contains(
        palladin_platform::secure_store::BROWSER_HOST_IDENTITY_OWNER_ID,
        SecretSlot::BrowserHostHybridSigningKeyV1,
    ));
    let registry = service.registry().expect("remaining registry");
    assert_eq!(registry.default, "second");

    let removed = service
        .purge_profile(None, "fixture-host", &operation_connection())
        .expect("purge last profile");
    assert_eq!(removed.identity_id, second.identity_id);
    assert!(!store.contains(&organization_id, SecretSlot::OrganizationApiKey));
    assert!(store.contains(TRUST_OWNER, SecretSlot::VersionPolicyTrustStateV1));
    assert!(store.contains(
        palladin_platform::secure_store::BROWSER_HOST_IDENTITY_OWNER_ID,
        SecretSlot::BrowserHostHybridSigningKeyV1,
    ));
    assert!(
        service
            .registry()
            .expect("empty registry")
            .agents
            .is_empty()
    );
}

#[test]
fn trust_state_reads_n_minus_one_writes_n_and_future_schema_fails_without_mutation() {
    const TRUST_OWNER: &str = "00000000000000000000000000000000";

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    service.registry().expect("bootstrap");
    let profile = service.create_profile("build", None).expect("profile");
    let encryption_before = store.secret(&profile.identity_id, SecretSlot::EncryptionKeyV4);
    let signing_before = store.secret(&profile.identity_id, SecretSlot::Ed25519SecretKey);

    let mut previous: serde_json::Value =
        serde_json::from_slice(&store.secret(TRUST_OWNER, SecretSlot::IntegrityTrustStateV1))
            .expect("trust JSON");
    previous["trust_schema_version"] = serde_json::json!(1);
    store
        .set(
            TRUST_OWNER,
            SecretSlot::IntegrityTrustStateV1,
            &serde_json::to_vec(&previous).expect("previous JSON"),
        )
        .expect("install N-1 trust fixture");
    store.clear_operations();
    service.registry().expect("current reads N-1");
    assert_only_integrity_reads(&store.operations(), "N-1 trust state");

    service
        .rename_profile("build", "renamed")
        .expect("authenticated journal migration to N");
    let current: serde_json::Value =
        serde_json::from_slice(&store.secret(TRUST_OWNER, SecretSlot::IntegrityTrustStateV1))
            .expect("current trust JSON");
    assert_eq!(current["trust_schema_version"], serde_json::json!(2));
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(
        store.secret(&profile.identity_id, SecretSlot::EncryptionKeyV4) == encryption_before,
        "trust migration must preserve the existing X25519 slot bytes"
    );
    assert!(
        store.secret(&profile.identity_id, SecretSlot::Ed25519SecretKey) == signing_before,
        "trust migration must preserve the existing Ed25519 slot bytes"
    );
    assert_eq!(store.count_slot(SecretSlot::IntegrityTrustStateV1), 1);

    let registry_before = std::fs::read(root.path().join("registry.json")).expect("registry");
    let mut future = current;
    future["trust_schema_version"] = serde_json::json!(3);
    store
        .set(
            TRUST_OWNER,
            SecretSlot::IntegrityTrustStateV1,
            &serde_json::to_vec(&future).expect("future JSON"),
        )
        .expect("install future trust fixture");
    store.clear_operations();
    assert!(service.registry().is_err());
    assert_only_integrity_reads(&store.operations(), "future trust state");
    assert_eq!(
        std::fs::read(root.path().join("registry.json")).expect("registry after rejection"),
        registry_before
    );
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
}

#[tokio::test]
async fn failed_old_organization_cleanup_is_journaled_and_retried() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let (first_host, _) = response_server(vec![Response::active("agent-build")]).await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_first_organization".to_owned()),
            ApiHost::parse(&first_host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("first connect");
    let first_config = service
        .repository()
        .load_config(&profile.identity_id)
        .expect("first config");
    store.fail_delete(
        &first_config.organization_credential_id,
        SecretSlot::OrganizationApiKey,
    );

    let (second_host, _) = response_server(vec![
        Response::active("agent-build"),
        Response::active("agent-build"),
    ])
    .await;
    assert!(
        service
            .connect(
                Some("build"),
                OrganizationApiKey::new("pl_second_organization".to_owned()),
                ApiHost::parse(&second_host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .is_err()
    );
    let journaled = service
        .repository()
        .load_config(&profile.identity_id)
        .expect("journaled config");
    assert_ne!(
        journaled.organization_credential_id,
        first_config.organization_credential_id
    );
    assert!(journaled.retired_organization_credential_ids.is_empty());
    assert!(service.integrity_recovery_pending());

    store.clear_failure();
    service
        .status(Some("build"), "fixture-host", &operation_connection())
        .await
        .expect("status cleanup");
    let cleaned = service
        .repository()
        .load_config(&profile.identity_id)
        .expect("cleaned config");
    assert!(cleaned.retired_organization_credential_ids.is_empty());
    assert!(!store.contains(
        &first_config.organization_credential_id,
        SecretSlot::OrganizationApiKey
    ));
}

#[tokio::test]
async fn failed_reconnect_preserves_working_config_and_removes_unused_candidate_key() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let (host, _) = response_server(vec![Response::active("agent-build")]).await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_working_organization_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("initial connect");
    let before = service
        .repository()
        .load_config(&profile.identity_id)
        .expect("config before");

    let unavailable = unused_loopback_host().await;
    let outcome = service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_replacement_fixture".to_owned()),
            ApiHost::parse(&unavailable).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("clean unreachable");
    assert!(!outcome.config_saved);
    let after = service
        .repository()
        .load_config(&profile.identity_id)
        .expect("config after");
    assert_eq!(after, before);
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);
}

#[test]
fn rename_changes_only_alias_and_partial_delete_is_recoverable() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let first = service.create_profile("first", None).expect("first");
    service.create_profile("second", None).expect("second");

    service.rename_profile("first", "renamed").expect("rename");
    let renamed = service.resolve_profile(Some("renamed")).expect("renamed");
    assert_eq!(renamed.identity_id, first.identity_id);
    assert!(store.contains(&first.identity_id, SecretSlot::EncryptionKeyV4));

    service
        .set_default_profile("second")
        .expect("default second");
    store.fail_delete(&first.identity_id, SecretSlot::Ed25519SecretKey);
    assert!(
        service
            .delete_profile("renamed", "fixture-host", &operation_connection())
            .is_err()
    );
    let registry = service.repository().load_registry().expect("registry");
    assert!(!registry.agents.iter().any(|agent| agent.name == "renamed"));
    assert!(!store.contains(&first.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&first.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(service.integrity_recovery_pending());

    store.clear_failure();
    service
        .recover_pending_operations()
        .expect("recover deletion");
    assert!(!store.contains(&first.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(!service.integrity_recovery_pending());
}

#[test]
fn failed_identity_creation_keeps_a_durable_cleanup_record_until_recovered() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    store.fail_set(SecretSlot::Ed25519SecretKey);
    store.fail_delete_slot(SecretSlot::EncryptionKeyV4);

    assert!(service.create_profile("broken", None).is_err());
    assert_eq!(
        service
            .repository()
            .load_registry()
            .expect("registry")
            .agents
            .len(),
        0
    );
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 1);
    assert!(service.integrity_recovery_pending());

    store.clear_failure();
    service
        .recover_pending_operations()
        .expect("recover creation");
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 0);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 0);
    assert!(!service.integrity_recovery_pending());
}

#[tokio::test]
async fn failed_candidate_api_key_cleanup_is_durable_and_retryable() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    store.fail_delete_slot(SecretSlot::OrganizationApiKey);
    let (host, _) = response_server(vec![Response::invalid_key()]).await;

    assert!(
        service
            .connect(
                Some("build"),
                OrganizationApiKey::new("pl_invalid_cleanup_fixture".to_owned()),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .is_err()
    );
    assert!(!service.repository().config_exists(&profile.identity_id));
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);
    assert!(service.integrity_recovery_pending());

    store.clear_failure();
    service
        .recover_pending_operations()
        .expect("recover API key");
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 0);
    assert!(!service.integrity_recovery_pending());
}

#[tokio::test]
async fn invalid_key_is_not_persisted_in_public_or_secure_storage() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let (host, _) = response_server(vec![Response::invalid_key()]).await;
    let outcome = service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_invalid_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("invalid result");
    assert!(matches!(
        outcome.registration,
        palladin_api::AgentRegistrationResult::InvalidKey
    ));
    assert!(!service.repository().config_exists(&profile.identity_id));
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 0);
}

#[tokio::test]
async fn every_public_binding_tamper_fails_before_identity_or_api_key_access() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let (host, _) = response_server(vec![Response::active("agent-build")]).await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_integrity_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");

    let config_path = root
        .path()
        .join("identities")
        .join(&profile.identity_id)
        .join("config.json");
    let registry_path = root.path().join("registry.json");
    let original_config = std::fs::read(&config_path).expect("config bytes");
    let original_registry = std::fs::read(&registry_path).expect("registry bytes");

    for field in [
        "schemaVersion",
        "identityId",
        "host",
        "organizationCredentialId",
        "retiredOrganizationCredentialIds",
        "agentId",
        "agentActive",
        "encryptionPublicKey",
        "signingPublicKey",
        "bindingSignature",
    ] {
        let mut value: serde_json::Value =
            serde_json::from_slice(&original_config).expect("config JSON");
        match field {
            "schemaVersion" => value[field] = serde_json::json!(2),
            "identityId" => value[field] = serde_json::json!("33333333333333333333333333333333"),
            "host" => value[field] = serde_json::json!("https://attacker.test"),
            "organizationCredentialId" => {
                value[field] = serde_json::json!("44444444444444444444444444444444");
            }
            "retiredOrganizationCredentialIds" => {
                value[field] = serde_json::json!(["55555555555555555555555555555555"]);
            }
            "agentId" => value[field] = serde_json::json!("attacker-agent"),
            "agentActive" => value[field] = serde_json::json!(false),
            "encryptionPublicKey" => {
                value[field] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            }
            "signingPublicKey" => {
                value[field] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            }
            "bindingSignature" => {
                value[field] = serde_json::json!(
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                )
            }
            _ => unreachable!(),
        }
        std::fs::write(
            &config_path,
            serde_json::to_vec_pretty(&value).expect("JSON"),
        )
        .expect("tamper config");
        store.clear_operations();
        assert!(
            service
                .open_session(
                    Some("build"),
                    "fixture-host",
                    &operation_connection(),
                    OperationDescriptor::SearchEntries {
                        surface: InvocationSurface::Cli,
                        query: "tamper-check".to_owned(),
                        cursor: None,
                        page_size: None,
                    },
                )
                .await
                .is_err(),
            "field {field} must fail closed"
        );
        assert_only_integrity_reads(&store.operations(), field);
        std::fs::write(&config_path, &original_config).expect("restore config");
    }

    for field in [
        "schemaVersion",
        "default",
        "name",
        "identityId",
        "createdAt",
        "type",
        "configDigest",
    ] {
        let mut value: serde_json::Value =
            serde_json::from_slice(&original_registry).expect("registry JSON");
        match field {
            "schemaVersion" => value[field] = serde_json::json!(2),
            "default" => value[field] = serde_json::json!("attacker"),
            "name" => value["agents"][0][field] = serde_json::json!("attacker"),
            "identityId" => {
                value["agents"][0][field] = serde_json::json!("66666666666666666666666666666666");
            }
            "createdAt" => value["agents"][0][field] = serde_json::json!("2026-07-14T00:00:00Z"),
            "type" => value["agents"][0][field] = serde_json::json!("attacker"),
            "configDigest" => value["agents"][0][field] = serde_json::json!("a".repeat(64)),
            _ => unreachable!(),
        }
        std::fs::write(
            &registry_path,
            serde_json::to_vec_pretty(&value).expect("JSON"),
        )
        .expect("tamper registry");
        store.clear_operations();
        assert!(
            service.registry().is_err(),
            "field {field} must fail closed"
        );
        assert_only_integrity_reads(&store.operations(), field);
        std::fs::write(&registry_path, &original_registry).expect("restore registry");
    }
}

#[cfg(unix)]
#[test]
fn unsafe_unconnected_config_fails_before_identity_access() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let config_path = root
        .path()
        .join("identities")
        .join(&profile.identity_id)
        .join("config.json");
    std::fs::create_dir_all(config_path.parent().expect("config parent"))
        .expect("identity directory");
    for directory in [
        root.path().join("identities"),
        config_path.parent().expect("config parent").to_path_buf(),
    ] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("private directory");
    }
    let target = root.path().join("attacker-config.json");
    write_private_fixture(&target, br#"{}"#);
    symlink(&target, &config_path).expect("config symlink");

    store.clear_operations();
    assert!(
        service
            .verify_identity(Some("build"), "fixture-host", &operation_connection())
            .is_err()
    );
    assert_only_integrity_reads(&store.operations(), "symlinked unconnected config");

    std::fs::remove_file(&config_path).expect("remove symlink");
    std::fs::write(&config_path, br#"{}"#).expect("weak config");
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644))
        .expect("weak permissions");
    store.clear_operations();
    assert!(
        service
            .verify_identity(Some("build"), "fixture-host", &operation_connection())
            .is_err()
    );
    assert_only_integrity_reads(&store.operations(), "weak unconnected config");
}

#[test]
fn an_unpinned_public_journal_can_never_authorize_secret_deletion() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let journal = root.path().join("integrity-journal.json");
    std::fs::write(&journal, br#"{"secretDeletions":[{"kind":"identity","identityId":"11111111111111111111111111111111"}]}"#)
        .expect("forged journal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600))
            .expect("private forged journal");
    }
    store.clear_operations();
    service
        .registry()
        .expect("committed state ignores forged journal");
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(
        !store
            .operations()
            .iter()
            .any(|operation| matches!(operation, StoreOperation::Delete(_, _)))
    );
}

#[cfg(unix)]
#[test]
fn authenticated_recovery_rejects_weak_or_symlinked_journal_without_more_deletes() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    store.fail_delete(&profile.identity_id, SecretSlot::Ed25519SecretKey);
    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(service.integrity_recovery_pending());
    store.clear_failure();

    let journal = root.path().join("integrity-journal.json");
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644))
        .expect("weaken journal");
    store.clear_operations();
    assert!(service.recover_pending_operations().is_err());
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert_only_integrity_reads(&store.operations(), "weak journal permissions");

    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600))
        .expect("restore journal mode");
    let real = root.path().join("real-integrity-journal.json");
    std::fs::rename(&journal, &real).expect("move real journal");
    symlink(&real, &journal).expect("journal symlink");
    store.clear_operations();
    assert!(service.recover_pending_operations().is_err());
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert_only_integrity_reads(&store.operations(), "symlinked journal");
}

#[test]
fn explicit_v2_upgrade_rotates_slots_and_restored_v2_metadata_cannot_downgrade() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let root = tempfile::tempdir().expect("root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private root");
    }
    let identity_id = "11111111111111111111111111111111";
    let organization_id = "22222222222222222222222222222222";
    let encryption = X25519Identity::from_private_bytes(vec![7; 32]).expect("encryption");
    let signing = Ed25519Identity::from_seed(vec![8; 32]).expect("signing");
    let registry = serde_json::json!({
        "schemaVersion": 2,
        "default": "build",
        "agents": [{
            "name": "build",
            "identityId": identity_id,
            "createdAt": "2026-07-13T00:00:00Z",
            "type": "coding"
        }]
    });
    let config = serde_json::json!({
        "schemaVersion": 2,
        "host": "https://api.palladin.io",
        "organizationCredentialId": organization_id,
        "retiredOrganizationCredentialIds": [],
        "agentId": "agent-build",
        "encryptionPublicKey": STANDARD.encode(encryption.public_key()),
        "signingPublicKey": STANDARD.encode(signing.public_key())
    });
    let registry_bytes = serde_json::to_vec_pretty(&registry).expect("registry JSON");
    write_private_fixture(&root.path().join("registry.json"), &registry_bytes);
    let identity_root = root.path().join("identities").join(identity_id);
    std::fs::create_dir_all(&identity_root).expect("identity root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            root.path().join("identities"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("identities mode");
        std::fs::set_permissions(&identity_root, std::fs::Permissions::from_mode(0o700))
            .expect("identity mode");
    }
    write_private_fixture(
        &identity_root.join("config.json"),
        &serde_json::to_vec_pretty(&config).expect("config JSON"),
    );

    let store = MemoryStore::default();
    store
        .set(
            identity_id,
            SecretSlot::LegacyX25519PrivateKeyV2,
            encryption.private_key_for_secure_storage(),
        )
        .expect("legacy encryption");
    store
        .set(
            identity_id,
            SecretSlot::LegacyEd25519SecretKeyV2,
            signing
                .libsodium_secret_for_secure_storage()
                .expose_secret(),
        )
        .expect("legacy signing");
    store
        .set(
            organization_id,
            SecretSlot::LegacyOrganizationApiKeyV2,
            b"pl_legacy_fixture",
        )
        .expect("legacy API key");
    let service = service(root.path(), store.clone());

    let legacy_cleanup = root.path().join("cleanup-journal.json");
    write_private_fixture(&legacy_cleanup, br#"{"schemaVersion":1,"operations":[]}"#);
    assert!(matches!(
        service.upgrade_security(Some("build"), "fixture-host", &operation_connection()),
        Err(RuntimeError::LegacyCleanupPending)
    ));
    assert!(
        legacy_cleanup.is_file(),
        "upgrade must preserve legacy recovery state"
    );
    service
        .repository()
        .remove_cleanup_journal()
        .expect("simulate previous-version recovery");

    store.fail_set(SecretSlot::Ed25519SecretKey);
    assert!(
        service
            .upgrade_security(Some("build"), "fixture-host", &operation_connection())
            .is_err(),
        "interrupted secret copy must leave an authenticated recovery plan"
    );
    assert!(service.integrity_recovery_pending());
    assert!(store.contains(identity_id, SecretSlot::LegacyX25519PrivateKeyV2));
    assert!(store.contains(identity_id, SecretSlot::LegacyEd25519SecretKeyV2));
    assert!(store.contains(organization_id, SecretSlot::LegacyOrganizationApiKeyV2));

    store.clear_failure();
    store.fail_delete(identity_id, SecretSlot::LegacyEd25519SecretKeyV2);
    assert!(
        service.recover_pending_operations().is_err(),
        "partial legacy identity deletion must remain recoverable"
    );
    assert!(!store.contains(identity_id, SecretSlot::LegacyX25519PrivateKeyV2));
    assert!(store.contains(identity_id, SecretSlot::LegacyEd25519SecretKeyV2));
    assert!(store.contains(identity_id, SecretSlot::X25519PrivateKey));
    assert!(store.contains(identity_id, SecretSlot::Ed25519SecretKey));
    assert!(store.contains(organization_id, SecretSlot::OrganizationApiKey));
    store
        .delete(organization_id, SecretSlot::LegacyOrganizationApiKeyV2)
        .expect("simulate crash after legacy organization deletion");

    store.clear_failure();
    service
        .recover_pending_operations()
        .expect("replay partially deleted migration");
    let outcome = service
        .upgrade_security(Some("build"), "fixture-host", &operation_connection())
        .expect("completed migration");
    assert!(!outcome.migrated);
    assert!(store.contains(identity_id, SecretSlot::X25519PrivateKey));
    assert!(store.contains(organization_id, SecretSlot::OrganizationApiKey));
    assert!(!store.contains(identity_id, SecretSlot::LegacyX25519PrivateKeyV2));
    assert!(!store.contains(identity_id, SecretSlot::LegacyEd25519SecretKeyV2));
    assert!(!store.contains(organization_id, SecretSlot::LegacyOrganizationApiKeyV2));

    write_private_fixture(&root.path().join("registry.json"), &registry_bytes);
    store.clear_operations();
    assert!(
        service.registry().is_err(),
        "restored v2 registry must fail closed"
    );
    assert_only_integrity_reads(&store.operations(), "restored v2 registry");
}

#[tokio::test]
async fn existing_agent_requests_use_its_signing_identity_with_the_shared_organization_key() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store);
    service.create_profile("build", None).expect("profile");
    let (connect_host, requests) = response_server(vec![
        Response::active("agent-build"),
        Response::active("agent-build"),
    ])
    .await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            ApiHost::parse(&connect_host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");

    service
        .status(Some("build"), "fixture-host", &operation_connection())
        .await
        .expect("status");

    let request = requests.lock().expect("requests")[1].to_ascii_lowercase();
    assert!(request.contains("x-agent-id: agent-build\r\n"));
    assert!(request.contains("x-agent-signature: "));
    assert!(request.contains("x-agent-timestamp: "));
    assert!(request.contains("x-agent-nonce: "));
}

#[tokio::test]
async fn explicit_purge_removes_native_shared_and_identity_slots() {
    const TRUST_OWNER: &str = "00000000000000000000000000000000";

    let root = tempfile::tempdir().expect("root");
    let root_path = root.path().to_path_buf();
    let store = MemoryStore::default();
    let service = service(&root_path, store.clone());
    service.create_profile("first", None).expect("first");
    service.create_profile("second", None).expect("second");
    let (host, _) = response_server(vec![
        Response::pending("agent-first"),
        Response::pending("agent-second"),
    ])
    .await;
    for profile in ["first", "second"] {
        service
            .connect(
                Some(profile),
                OrganizationApiKey::new("pl_shared_for_purge".to_owned()),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .expect("connect");
    }
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);
    store
        .set(
            TRUST_OWNER,
            SecretSlot::VersionPolicyTrustStateV1,
            br#"{"schemaVersion":1,"highestSequence":1,"policyDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .expect("version policy trust fixture");
    service
        .purge("fixture-host", &operation_connection())
        .expect("purge");
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 0);
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 0);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 0);
    assert!(!store.contains(TRUST_OWNER, SecretSlot::VersionPolicyTrustStateV1));
    assert!(!store.contains(
        palladin_platform::secure_store::BROWSER_HOST_IDENTITY_OWNER_ID,
        SecretSlot::BrowserHostHybridSigningKeyV1,
    ));
    assert!(!root_path.exists());
}

#[test]
fn purge_rejects_unexpected_public_artifacts_before_any_secret_deletion() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    write_private_fixture(&root.path().join("unexpected.txt"), b"preserve me");
    store.clear_operations();

    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(
        !store
            .operations()
            .iter()
            .any(|operation| matches!(operation, StoreOperation::Delete(_, _))),
        "public preflight must complete before any secure-store deletion"
    );
    assert_eq!(
        std::fs::read(root.path().join("unexpected.txt")).expect("unexpected artifact"),
        b"preserve me"
    );
}

#[test]
fn purge_recovery_preflights_again_before_replaying_any_mutation() {
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    store.fail_delete(&profile.identity_id, SecretSlot::EncryptionKeyV4);
    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));

    write_private_fixture(&root.path().join("unexpected.txt"), b"preserve after crash");
    let registry_before = std::fs::read(root.path().join("registry.json")).expect("registry");
    store.clear_failure();
    store.clear_operations();
    assert!(service.recover_pending_operations().is_err());
    assert_only_integrity_reads(&store.operations(), "purge replay preflight");
    assert_eq!(
        std::fs::read(root.path().join("registry.json")).expect("registry after replay rejection"),
        registry_before
    );
    assert!(store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert_eq!(
        std::fs::read(root.path().join("unexpected.txt")).expect("unexpected artifact"),
        b"preserve after crash"
    );
}

#[tokio::test]
async fn partial_purge_is_journaled_and_retried_before_public_data_is_removed() {
    let root = tempfile::tempdir().expect("root");
    let root_path = root.path().to_path_buf();
    let store = MemoryStore::default();
    let service = service(&root_path, store.clone());
    let profile = service.create_profile("build", None).expect("profile");
    let (host, _) = response_server(vec![Response::pending("agent-build")]).await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_purge_recovery_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");
    store.fail_delete(&profile.identity_id, SecretSlot::Ed25519SecretKey);

    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(!store.contains(&profile.identity_id, SecretSlot::EncryptionKeyV4));
    assert!(store.contains(&profile.identity_id, SecretSlot::Ed25519SecretKey));
    assert!(service.integrity_recovery_pending());
    assert!(root_path.exists());

    store.clear_failure();
    service.recover_pending_operations().expect("recover purge");
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 0);
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 0);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 0);
    assert!(!root_path.exists());
}

#[tokio::test]
async fn transaction_lock_serializes_two_runtime_processes_through_connect_commit() {
    let root = tempfile::tempdir().expect("root");
    let root_path = root.path().to_path_buf();
    let store = MemoryStore::default();
    let first_service = service(&root_path, store.clone());
    first_service
        .create_profile("build", None)
        .expect("profile");
    let (host, request_received, release_response) = gated_pending_server("agent-build").await;

    let first = tokio::spawn(async move {
        first_service
            .connect(
                Some("build"),
                OrganizationApiKey::new("pl_concurrent_organization_fixture".to_owned()),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
    });
    request_received.await.expect("request received");

    let second_root = root_path.clone();
    let second_store = store.clone();
    let mut second =
        tokio::task::spawn_blocking(move || service(&second_root, second_store).registry());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err(),
        "second runtime must wait for the first transaction"
    );

    release_response.send(()).expect("release response");
    first.await.expect("first task").expect("first connect");
    let registry = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second runtime resumed")
        .expect("second task")
        .expect("registry");
    assert_eq!(registry.agents.len(), 1);
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);
}

#[test]
fn purge_refuses_to_silently_delete_legacy_layout() {
    let root = tempfile::tempdir().expect("root");
    let legacy = root.path().join("agent.key");
    std::fs::write(&legacy, "synthetic-legacy-material").expect("legacy fixture");
    let service = service(root.path(), MemoryStore::default());
    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(legacy.exists());
}

#[test]
fn purge_detects_nested_keychain_only_legacy_profile() {
    let root = tempfile::tempdir().expect("root");
    let legacy = root.path().join("agents").join("orphan");
    std::fs::create_dir_all(&legacy).expect("legacy directory");
    std::fs::write(
        legacy.join("config.json"),
        r#"{"host":"https://api.example.test"}"#,
    )
    .expect("legacy config");
    let service = service(root.path(), MemoryStore::default());

    assert!(service.repository().legacy_artifacts_present());
    assert!(
        service
            .purge("fixture-host", &operation_connection())
            .is_err()
    );
    assert!(legacy.exists());
}

#[tokio::test]
async fn typescript_cutover_creates_fresh_profiles_and_resumes_cleanup_without_reading_legacy_secrets()
 {
    let home = tempfile::tempdir().expect("home");
    make_private_directory(home.path());
    let root = home.path().join(".palladin");
    make_private_directory(&root);
    let agents = root.join("agents");
    make_private_directory(&agents);
    for name in ["Default", "build"] {
        let profile = agents.join(name);
        make_private_directory(&profile);
        write_private_fixture(
            &profile.join("config.json"),
            b"pl_old_plaintext_must_never_be_parsed",
        );
        write_private_fixture(&profile.join("agent.key"), b"old-x25519-private-key");
        write_private_fixture(&profile.join("signing.key"), b"old-ed25519-private-key");
    }
    write_private_fixture(
        &root.join("registry.json"),
        br#"{"default":"Default","agents":[{"name":"Default","createdAt":"2026-01-01T00:00:00Z"},{"name":"build","createdAt":"2026-01-01T00:00:00Z","type":"ci"}]}"#,
    );

    let store = MemoryStore::default();
    let runtime = service(&root, store.clone());
    assert!(matches!(
        runtime.cutover_legacy_typescript(false),
        Err(RuntimeError::LegacyCutoverConfirmationRequired)
    ));
    assert!(root.join("registry.json").is_file());

    let outcome = runtime
        .cutover_legacy_typescript(true)
        .expect("fresh cutover");
    assert_eq!(outcome.profiles, 2);
    assert_eq!(outcome.created, 2);
    assert_eq!(outcome.profile_names, ["default", "build"]);
    let archive = home.path().join(".palladin-typescript-legacy");
    assert!(archive.join("agents/Default/config.json").is_file());
    assert_eq!(runtime.registry().expect("registry").default, "default");
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 2);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 2);
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 0);
    assert!(store.operations().iter().all(|operation| !matches!(
        operation,
        StoreOperation::Get(
            _,
            SecretSlot::LegacyX25519PrivateKeyV2
                | SecretSlot::LegacyEd25519SecretKeyV2
                | SecretSlot::LegacyOrganizationApiKeyV2
        )
    )));
    {
        let state = store.state.lock().expect("store");
        assert!(state.secrets.iter().all(|((_, slot), value)| {
            !matches!(
                slot,
                SecretSlot::X25519PrivateKey | SecretSlot::Ed25519SecretKey
            ) || (value.as_slice() != b"old-x25519-private-key"
                && value.as_slice() != b"old-ed25519-private-key")
        }));
    }

    let resumed = runtime
        .cutover_legacy_typescript(true)
        .expect("resume cutover");
    assert_eq!(resumed.cutover_id, outcome.cutover_id);
    assert_eq!(resumed.created, 0);

    let called_before_connect = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&called_before_connect);
    assert!(matches!(
        runtime.cleanup_legacy_typescript(true, "ffffffffffffffffffffffffffffffff", |_| Ok(())),
        Err(RuntimeError::LegacyCutoverIdMismatch)
    ));
    assert!(matches!(
        runtime.cleanup_legacy_typescript(true, &outcome.cutover_id, move |profile| {
            captured.lock().expect("calls").push(profile.to_owned());
            Ok(())
        }),
        Err(RuntimeError::LegacyProfilesNotConnected)
    ));
    assert!(called_before_connect.lock().expect("calls").is_empty());
    assert!(archive.is_dir());

    let (host, requests) = response_server(vec![
        Response::pending("fresh-default-agent"),
        Response::pending("fresh-build-agent"),
        Response::active("fresh-default-agent"),
        Response::deactivated("fresh-build-agent"),
        Response::active("fresh-default-agent"),
        Response::active("fresh-build-agent"),
    ])
    .await;
    for profile in ["default", "build"] {
        runtime
            .connect(
                Some(profile),
                OrganizationApiKey::new("pl_new_shared_organization_key".to_owned()),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .expect("connect fresh Agent");
    }
    assert_eq!(requests.lock().expect("requests").len(), 2);
    assert_eq!(store.count_slot(SecretSlot::OrganizationApiKey), 1);

    let deletion_calls = Arc::new(Mutex::new(Vec::new()));
    let no_confirmation_calls = Arc::clone(&deletion_calls);
    assert!(matches!(
        runtime.cleanup_legacy_typescript(false, &outcome.cutover_id, move |profile| {
            no_confirmation_calls
                .lock()
                .expect("calls")
                .push(profile.to_owned());
            Ok(())
        }),
        Err(RuntimeError::LegacyCleanupConfirmationRequired)
    ));
    assert!(deletion_calls.lock().expect("calls").is_empty());

    let pending_calls = Arc::clone(&deletion_calls);
    assert!(matches!(
        runtime.cleanup_legacy_typescript(true, &outcome.cutover_id, move |profile| {
            pending_calls
                .lock()
                .expect("calls")
                .push(profile.to_owned());
            Ok(())
        }),
        Err(RuntimeError::LegacyProfilesNotConnected)
    ));
    assert!(deletion_calls.lock().expect("calls").is_empty());

    runtime
        .status(Some("default"), "fixture-host", &operation_connection())
        .await
        .expect("active default status");
    runtime
        .status(Some("build"), "fixture-host", &operation_connection())
        .await
        .expect("deactivated build status");
    let deactivated_calls = Arc::clone(&deletion_calls);
    assert!(matches!(
        runtime.cleanup_legacy_typescript(true, &outcome.cutover_id, move |profile| {
            deactivated_calls
                .lock()
                .expect("calls")
                .push(profile.to_owned());
            Ok(())
        }),
        Err(RuntimeError::LegacyProfilesNotConnected)
    ));
    assert!(deletion_calls.lock().expect("calls").is_empty());

    for profile in ["default", "build"] {
        let status = runtime
            .status(Some(profile), "fixture-host", &operation_connection())
            .await
            .expect("active status before cleanup");
        assert!(matches!(
            status.registration,
            palladin_api::AgentRegistrationResult::Active { .. }
        ));
        assert!(status.config.agent_active);
    }

    let first_calls = Arc::clone(&deletion_calls);
    assert!(
        runtime
            .cleanup_legacy_typescript(true, &outcome.cutover_id, move |profile| {
                first_calls.lock().expect("calls").push(profile.to_owned());
                if profile == "build" {
                    Err(StoreError::Unavailable)
                } else {
                    Ok(())
                }
            })
            .is_err()
    );
    assert!(archive.is_dir(), "failed cleanup must preserve the archive");

    let resumed_service = service(&root, store.clone());
    let retry_calls = Arc::clone(&deletion_calls);
    let cleaned = resumed_service
        .cleanup_legacy_typescript(true, &outcome.cutover_id, move |profile| {
            retry_calls.lock().expect("calls").push(profile.to_owned());
            Ok(())
        })
        .expect("resume cleanup");
    assert_eq!(cleaned.profiles, 2);
    assert!(!archive.exists());
    assert_eq!(
        *deletion_calls.lock().expect("calls"),
        ["Default", "build", "Default", "build"]
    );
}

#[test]
fn interrupted_typescript_cutover_restarts_with_the_same_plan_and_fresh_identity() {
    let home = tempfile::tempdir().expect("home");
    make_private_directory(home.path());
    let root = home.path().join(".palladin");
    make_private_directory(&root);
    write_private_fixture(&root.join("config.json"), b"pl_old_must_not_be_read");
    write_private_fixture(&root.join("agent.key"), b"old-private-key");

    let store = MemoryStore::default();
    store.fail_set(SecretSlot::Ed25519SecretKey);
    let first = service(&root, store.clone());
    assert!(first.cutover_legacy_typescript(true).is_err());
    let archive = home.path().join(".palladin-typescript-legacy");
    assert!(archive.join("config.json").is_file());
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 0);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 0);

    store.clear_failure();
    let restarted = service(&root, store.clone());
    let outcome = restarted
        .cutover_legacy_typescript(true)
        .expect("resume cutover");
    assert_eq!(outcome.profiles, 1);
    assert_eq!(outcome.created, 1);
    assert_eq!(outcome.profile_names, ["default"]);
    assert_eq!(store.count_slot(SecretSlot::EncryptionKeyV4), 1);
    assert_eq!(store.count_slot(SecretSlot::Ed25519SecretKey), 1);
    assert!(store.operations().iter().all(|operation| !matches!(
        operation,
        StoreOperation::Get(
            _,
            SecretSlot::LegacyX25519PrivateKeyV2
                | SecretSlot::LegacyEd25519SecretKeyV2
                | SecretSlot::LegacyOrganizationApiKeyV2
        )
    )));
}

fn service(path: &std::path::Path, store: MemoryStore) -> RuntimeService<MemoryStore> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("private profile root");
    }
    RuntimeService::new(
        ProfileRepository::new(path.to_path_buf()).expect("repository"),
        store,
    )
}

fn assert_only_integrity_reads(operations: &[StoreOperation], field: &str) {
    assert!(!operations.is_empty(), "{field}: trust root was not read");
    assert!(
        operations.iter().all(|operation| matches!(
            operation,
            StoreOperation::Get(owner, SecretSlot::IntegrityTrustStateV1)
                if owner == "00000000000000000000000000000000"
        )),
        "{field}: unexpected secure-store access: {operations:?}"
    );
}

fn write_private_fixture(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("private fixture");
    }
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

struct Response {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

impl Response {
    fn pending(agent_id: &str) -> Self {
        Self {
            status: 401,
            headers: vec![("X-Agent-Id", agent_id.to_owned())],
            body: String::new(),
        }
    }

    fn active(agent_id: &str) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: format!(r#"{{"agentId":"{agent_id}","name":null,"status":"active"}}"#),
        }
    }

    fn deactivated(agent_id: &str) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: format!(r#"{{"agentId":"{agent_id}","name":null,"status":"deactivated"}}"#),
        }
    }

    fn invalid_key() -> Self {
        Self {
            status: 401,
            headers: Vec::new(),
            body: String::new(),
        }
    }
}

async fn response_server(responses: Vec<Response>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    tokio::spawn(async move {
        for response in responses {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut bytes = vec![0u8; 8192];
            let read = stream.read(&mut bytes).await.expect("read");
            bytes.truncate(read);
            captured
                .lock()
                .expect("requests")
                .push(String::from_utf8_lossy(&bytes).into_owned());
            let reason = match response.status {
                200 => "OK",
                401 => "Unauthorized",
                _ => "Error",
            };
            let mut wire = format!(
                "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                response.status,
                response.body.len()
            );
            for (name, value) in response.headers {
                wire.push_str(&format!("{name}: {value}\r\n"));
            }
            wire.push_str("\r\n");
            wire.push_str(&response.body);
            stream.write_all(wire.as_bytes()).await.expect("write");
        }
    });
    (format!("http://{address}"), requests)
}

async fn gated_pending_server(
    agent_id: &'static str,
) -> (String, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let (request_sender, request_receiver) = oneshot::channel();
    let (release_sender, release_receiver) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut bytes = vec![0u8; 8192];
        let _read = stream.read(&mut bytes).await.expect("read");
        request_sender.send(()).expect("signal request");
        release_receiver.await.expect("release");
        let response = format!(
            "HTTP/1.1 401 Unauthorized\r\nX-Agent-Id: {agent_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.expect("write");
    });
    (
        format!("http://{address}"),
        request_receiver,
        release_sender,
    )
}

async fn unused_loopback_host() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    drop(listener);
    tokio::time::sleep(Duration::from_millis(5)).await;
    format!("http://{address}")
}

fn read_public_files(root: &std::path::Path) -> String {
    fn walk(path: &std::path::Path, output: &mut String) {
        for entry in std::fs::read_dir(path).expect("read public directory") {
            let entry = entry.expect("entry");
            if entry.path().is_dir() {
                walk(&entry.path(), output);
            } else {
                output.push_str(&std::fs::read_to_string(entry.path()).expect("public UTF-8"));
            }
        }
    }
    let mut output = String::new();
    walk(root, &mut output);
    output
}

#[tokio::test]
async fn mcp_requests_bind_each_profile_to_its_saved_host_and_identity_without_changing_default() {
    use palladin_mcp::{McpApplication, NativeApplication, SearchInput};
    use tokio_util::sync::CancellationToken;

    let root = tempfile::tempdir().expect("root");
    let service = Arc::new(service(root.path(), MemoryStore::default()));
    let search_response = || Response {
        status: 200,
        headers: Vec::new(),
        body: r#"{"agentAccessEpoch":1,"items":[]}"#.into(),
    };
    let mut captured = Vec::new();
    for alias in ["first", "second"] {
        service.create_profile(alias, None).expect("profile");
        let (host, requests) = response_server(vec![
            Response::active(alias),
            search_response(),
            search_response(),
        ])
        .await;
        service
            .connect(
                Some(alias),
                OrganizationApiKey::new(format!("pl_synthetic_{alias}")),
                ApiHost::parse(&host).expect("host"),
                None,
                None,
                "fixture-host",
                &operation_connection(),
            )
            .await
            .expect("connect");
        captured.push((alias, requests));
    }
    service.set_default_profile("second").expect("default");
    let application = NativeApplication::new(
        service.clone(),
        "fixture-host".into(),
        operation_connection(),
        ApiHost::parse("https://api.palladin.io").expect("pairing host"),
    );
    let request = |profile: &str| SearchInput {
        profile: profile.into(),
        query: "fixture".into(),
        cursor: None,
        page_size: Some(1),
    };
    for alias in ["first", "second", "first", "second"] {
        application
            .search(request(alias), CancellationToken::new())
            .await;
    }
    application
        .search(request("missing"), CancellationToken::new())
        .await;
    for (alias, requests) in captured {
        let requests = requests.lock().expect("requests");
        assert_eq!(
            requests.len(),
            3,
            "unknown profile must not reach either host"
        );
        for request in &requests[1..] {
            let request = request.to_ascii_lowercase();
            assert!(request.starts_with("get /api/agent/vault-manifests"));
            assert!(request.contains(&format!("x-agent-id: {alias}\r\n")));
            assert!(request.contains("x-agent-signature: "));
        }
    }
    let registry = service.registry().expect("registry");
    assert_eq!(registry.default, "second");
    assert_eq!(registry.agents.len(), 2);
    for profile in registry.agents {
        assert!(
            service
                .repository()
                .load_config(&profile.identity_id)
                .expect("config")
                .discovery_cache
                .is_some(),
            "each selected profile must complete discovery with its own encrypted cache"
        );
    }
}

const SUBMISSION_FIXTURE: &str =
    include_str!("../../../contracts/agent-submission/v1/fixture.json");

/// Routes the Agent API by request line so connect and submission share the saved profile host.
type SharedManifests = Arc<Mutex<Vec<serde_json::Value>>>;

/// Serves manifests from a shared, append-only list, honoring `afterRevision`.
async fn submission_router() -> (String, Arc<Mutex<Vec<String>>>, SharedManifests) {
    const AGENT: &str = "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b";
    let shared: SharedManifests = Arc::new(Mutex::new(vec![successor_approver_manifest(0)]));
    let registered = Arc::new(Mutex::new(None::<serde_json::Value>));
    let served = Arc::clone(&shared);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut bytes = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let read = stream.read(&mut buffer).await.expect("read");
                bytes.extend_from_slice(&buffer[..read]);
                let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.trim().parse::<usize>().expect("length"));
                if bytes.len() >= end + 4 + length || read == 0 {
                    break;
                }
            }
            let request = String::from_utf8(bytes).expect("UTF-8 request");
            let body = if request.starts_with("GET /api/agent/me ") {
                format!(r#"{{"agentId":"{AGENT}","name":null,"status":"active"}}"#)
            } else if request.contains("/submission-target ") {
                serde_json::json!({
                    "vaultId": "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
                    "entryId": "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f",
                    "entryRevision": "7",
                })
                .to_string()
            } else if request.starts_with("GET /api/agent/approver-manifests") {
                let line = request.lines().next().unwrap_or_default();
                let after = line
                    .split_once("afterRevision=")
                    .and_then(|(_, rest)| rest.split_once(' '))
                    .map_or(0, |(revision, _)| {
                        revision.parse::<u64>().expect("revision")
                    });
                let manifests = served
                    .lock()
                    .expect("manifests")
                    .iter()
                    .filter(|manifest| {
                        manifest["manifestRevision"]
                            .as_str()
                            .and_then(|revision| revision.parse::<u64>().ok())
                            .is_some_and(|revision| revision > after)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                serde_json::json!({
                    "organizationId": "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a",
                    "agentKeyVersion": 1,
                    "agentAccessEpoch": "1",
                    "manifests": manifests,
                })
                .to_string()
            } else if request.starts_with("POST /api/agent/signing-key ") {
                let body: serde_json::Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").expect("body").1)
                        .expect("signing key JSON");
                let publication = palladin_crypto::SigningKeyPublication {
                    signature_suite_id: body["signingKey"]["signatureSuiteId"]
                        .as_str()
                        .expect("suite")
                        .to_owned(),
                    key_kind: 2,
                    key_version: 2,
                    public_key: body["signingKey"]["publicKey"]
                        .as_str()
                        .expect("public key")
                        .to_owned(),
                };
                serde_json::json!({
                    "signatureSuiteId": publication.signature_suite_id,
                    "keyVersion": 2,
                    "keyFingerprint": base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        publication.fingerprint().expect("fingerprint"),
                    ),
                })
                .to_string()
            } else if request.starts_with("POST /api/agent/encryption-key ") {
                let body: serde_json::Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").expect("body").1)
                        .expect("key JSON");
                let key = palladin_crypto::RecipientPublicKey::new(
                    body["wrapperSuiteId"].as_str().expect("suite"),
                    base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        body["publicKey"].as_str().expect("public key"),
                    )
                    .expect("public key encoding"),
                )
                .expect("registered suite");
                let status = serde_json::json!({
                    "wrapperSuiteId": key.suite_id(),
                    "keyVersion": 2,
                    "keyFingerprint": base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        key.fingerprint(palladin_crypto::RecipientKeyKind::AgentEncryption),
                    ),
                    "previousKeyEnvelopeCount": null,
                });
                *registered.lock().expect("registered") = Some(status.clone());
                status.to_string()
            } else if request.starts_with("GET /api/agent/encryption-key ") {
                let mut status = registered
                    .lock()
                    .expect("registered")
                    .clone()
                    .expect("registered key");
                status["previousKeyEnvelopeCount"] = serde_json::json!(0);
                status.to_string()
            } else if request.starts_with("GET /api/agent/submissions ") {
                r#"{"items":[]}"#.to_owned()
            } else if request.starts_with("POST /api/agent/submissions ") {
                let submitted: serde_json::Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").expect("body").1)
                        .expect("submission JSON");
                serde_json::json!({
                    "submissionId": submitted["submissionId"],
                    "state": "pending",
                    "submissionRevision": "1",
                })
                .to_string()
            } else {
                panic!(
                    "unexpected request: {}",
                    request.lines().next().unwrap_or_default()
                );
            };
            captured.lock().expect("requests").push(request);
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(wire.as_bytes()).await.expect("write");
        }
    });
    (format!("http://{address}"), requests, shared)
}

#[tokio::test]
async fn generated_submission_pins_the_approver_in_signed_profile_and_never_reveals_the_secret() {
    use base64::Engine as _;
    use palladin_credential::generator::PasswordPolicy;
    use palladin_crypto::{
        AgentEntrySubmission, SubmissionAuthority, SubmissionContent, SubmissionEntryType,
        SubmissionRecipient, open_agent_submission,
    };
    use palladin_runtime::{SubmissionRequest, SubmissionRequestTarget, SubmissionSecret};

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let created = service.create_profile("build", None).expect("profile");
    replace_with_legacy_x25519_key(&store, &created.identity_id);
    let (host, requests, _) = submission_router().await;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");
    let request = SubmissionRequest {
        target: SubmissionRequestTarget::New {
            suggested_vault_id: None,
        },
        entry_type: Some(SubmissionEntryType::Credential),
        label: Some("Example Account"),
        url: Some("https://example.invalid/login"),
        username: Some("agent@example.invalid"),
    };
    let session = service
        .open_session(
            Some("build"),
            "fixture-host",
            &operation_connection(),
            OperationDescriptor::SubmitEntry {
                surface: InvocationSurface::Cli,
                request_digest: request.digest(true),
            },
        )
        .await
        .expect("session");
    let signing_public_key: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(session.config().signing_public_key.as_deref().expect("key"))
        .expect("base64")
        .try_into()
        .expect("32 bytes");
    // The active Agent moved its signing key to the hybrid suite (profile schema 4), so the
    // submission below is schema v3 signed by that key; its Ed25519 key no longer verifies it.
    assert!(session.config().is_hybrid());
    let hybrid_key = session.config().signing_key.clone().expect("hybrid key");
    let hybrid_publication = palladin_crypto::SigningKeyPublication {
        signature_suite_id: hybrid_key.signature_suite_id,
        key_kind: palladin_crypto::AGENT_SIGNING_KEY_KIND,
        key_version: hybrid_key.key_version,
        public_key: hybrid_key.public_key,
    };
    let result = session
        .submit_entry(
            request,
            SubmissionSecret::Generate(PasswordPolicy::default()),
        )
        .await
        .expect("submission");
    drop(session);
    assert!(result.outcome.is_ok());

    let post = requests
        .lock()
        .expect("requests")
        .iter()
        .find(|request| request.starts_with("POST /api/agent/submissions "))
        .cloned()
        .expect("submission POST");
    assert!(
        post.to_ascii_lowercase()
            .contains("\r\nx-agent-signature-version: 2\r\n")
    );
    let rotation: serde_json::Value = serde_json::from_str(
        requests
            .lock()
            .expect("requests")
            .iter()
            .find(|request| request.starts_with("POST /api/agent/encryption-key "))
            .expect("encryption key rotation")
            .split_once("\r\n\r\n")
            .expect("body")
            .1,
    )
    .expect("rotation JSON");
    // The session rotated the signing key first, so the rotation statement is hybrid (v2).
    assert_eq!(rotation["signatureSuiteId"], "palladin-ed25519-mldsa65-v1");
    assert_eq!(
        rotation["keyBindingSignature"]
            .as_str()
            .expect("signature")
            .len(),
        4498
    );
    let approver = approver_message_key(1);
    let submission = AgentEntrySubmission::from_value(
        &serde_json::from_str(post.split_once("\r\n\r\n").expect("body").1).expect("JSON"),
    )
    .expect("strict transport");
    assert_eq!(
        submission.signing_key(),
        Some(("palladin-ed25519-mldsa65-v1", 2))
    );
    assert!(
        submission
            .verify_agent_signature(palladin_crypto::AgentSigningAuthority {
                ed25519: &signing_public_key,
                hybrid: None,
            })
            .is_err()
    );
    let opened = open_agent_submission(
        &submission,
        &SubmissionAuthority {
            organization_id: submission.identity.organization_id,
            agent_id: submission.identity.agent_id,
            agent_signing: palladin_crypto::AgentSigningAuthority {
                ed25519: &signing_public_key,
                hybrid: Some(&hybrid_publication),
            },
            recipient: SubmissionRecipient::ApproverGroup {
                key_version: 1,
                identity: &approver,
            },
        },
    )
    .expect("approver opens");
    let SubmissionContent::Credential { password, .. } = opened.content else {
        panic!("credential");
    };
    let password = password.expose_secret().to_owned();
    assert_eq!(password.len(), 24);

    for json in [false, true] {
        let output = palladin_cli::output::render_submission_result(&result, json);
        assert_eq!(output.exit_code, 0);
        assert!(!output.stdout.contains(&password) && !output.stderr.contains(&password));
        if json {
            let value: serde_json::Value = serde_json::from_str(&output.stdout).expect("JSON");
            let keys = value
                .as_object()
                .expect("object")
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(
                keys,
                [
                    "message",
                    "siteStatus",
                    "submissionId",
                    "submissionState",
                    "submissionStatus"
                ]
            );
            assert_eq!(value["submissionStatus"], "saved");
            assert_eq!(value["siteStatus"], "not-attempted");
        }
    }
    for request in requests.lock().expect("requests").iter() {
        assert!(!request.contains(&password));
    }
    let public = read_public_files(root.path());
    assert!(!public.contains(&password));
    assert!(
        !store.any_secret_contains(password.as_bytes()),
        "the secret never reaches secure storage either"
    );
    assert!(public.contains("approverTrustAnchor"));

    let restarted = self::service(root.path(), store.clone());
    let reopened = restarted
        .open_session(
            Some("build"),
            "fixture-host",
            &operation_connection(),
            OperationDescriptor::SubmissionStatus {
                surface: InvocationSurface::Cli,
                submission_id: None,
            },
        )
        .await
        .expect("pinned profile verifies");
    let anchor = reopened
        .config()
        .approver_trust_anchor
        .clone()
        .expect("approver pin committed to the signed profile");
    assert_eq!(anchor.key_version, 1);
    assert_eq!(anchor.manifest_revision, "1");
    drop(reopened);

    let update = SubmissionRequest {
        target: SubmissionRequestTarget::Update {
            vault_id: "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
            entry_id: "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f",
        },
        entry_type: Some(SubmissionEntryType::Credential),
        label: None,
        url: None,
        username: None,
    };
    let update_session = service
        .open_session(
            Some("build"),
            "fixture-host",
            &operation_connection(),
            OperationDescriptor::SubmitEntry {
                surface: InvocationSurface::Cli,
                request_digest: update.digest(true),
            },
        )
        .await
        .expect("update session");
    let updated = update_session
        .submit_entry(
            update,
            SubmissionSecret::Generate(PasswordPolicy::default()),
        )
        .await
        .expect("update");
    drop(update_session);
    assert!(updated.outcome.is_ok(), "{updated:?}");
    let requests_seen = requests.lock().expect("requests").clone();
    assert!(
        requests_seen
            .iter()
            .any(|request| request.contains("/submission-target "))
    );
    assert!(
        requests_seen.iter().all(|request| !request
            .lines()
            .next()
            .unwrap_or_default()
            .contains("/credential")),
        "an update never reaches credential delivery or creates an access request"
    );

    let config_path =
        find_file_containing(root.path(), "approverTrustAnchor").expect("pinned config");
    let original = std::fs::read(&config_path).expect("config");
    let mut rolled_back: serde_json::Value = serde_json::from_slice(&original).expect("JSON");
    rolled_back
        .as_object_mut()
        .expect("config")
        .remove("approverTrustAnchor");
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&rolled_back).unwrap(),
    )
    .unwrap();
    assert!(
        service
            .open_session(
                Some("build"),
                "fixture-host",
                &operation_connection(),
                OperationDescriptor::SubmissionStatus {
                    surface: InvocationSurface::Cli,
                    submission_id: None,
                },
            )
            .await
            .is_err(),
        "removing the pin is a rollback and must fail integrity verification"
    );
}

fn find_file_containing(path: &std::path::Path, needle: &str) -> Option<std::path::PathBuf> {
    std::fs::read_dir(path)
        .expect("directory")
        .find_map(|entry| {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                find_file_containing(&path, needle)
            } else {
                std::fs::read_to_string(&path)
                    .is_ok_and(|text| text.contains(needle))
                    .then_some(path)
            }
        })
}

async fn submit_session(
    service: &RuntimeService<MemoryStore>,
    request_digest: [u8; 32],
) -> palladin_cli::RuntimeSession<'_> {
    service
        .open_session(
            Some("build"),
            "fixture-host",
            &operation_connection(),
            OperationDescriptor::SubmitEntry {
                surface: InvocationSurface::Cli,
                request_digest,
            },
        )
        .await
        .expect("session")
}

fn fixture_seed(name: &str) -> [u8; 32] {
    let fixture: serde_json::Value = serde_json::from_str(SUBMISSION_FIXTURE).expect("fixture");
    hex::decode(fixture["deterministicInputs"][name].as_str().expect("seed"))
        .expect("hex")
        .try_into()
        .expect("seed length")
}

/// A deterministic X-Wing approver message key for the fixture approver `version`.
fn approver_message_key(version: u32) -> EncryptionIdentity {
    let mut stored = b"PLDNEK01".to_vec();
    stored.push(17);
    stored.extend_from_slice(b"palladin-xwing-v1");
    stored.extend_from_slice(&fixture_seed(&format!("approverV{version}X25519Seed")));
    EncryptionIdentity::from_secure_storage(&stored).expect("X-Wing approver key")
}

/// Re-publishes fixture approver manifest `index` as a v2 successor with an X-Wing message key,
/// signed by its own approver key and without rotation continuity.
fn successor_approver_manifest(index: usize) -> serde_json::Value {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let fixture: serde_json::Value = serde_json::from_str(SUBMISSION_FIXTURE).expect("fixture");
    let version = u32::try_from(index + 1).expect("version");
    let message_key = approver_message_key(version);
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut manifest = fixture["approverManifests"][index].clone();
    let object = manifest.as_object_mut().expect("manifest");
    for field in [
        "signature",
        "continuitySignature",
        "previousSigningKeyFingerprint",
    ] {
        object.remove(field);
    }
    object.insert(
        "schema".into(),
        serde_json::json!("palladin.organization-approver-manifest.v2"),
    );
    object.insert(
        "messageKeySuiteId".into(),
        serde_json::json!(message_key.suite_id()),
    );
    object.insert(
        "messagePublicKey".into(),
        serde_json::json!(encode(message_key.public_key())),
    );
    object.insert(
        "messageKeyFingerprint".into(),
        serde_json::json!(encode(&message_key.fingerprint(
            palladin_crypto::RecipientKeyKind::OrganizationApproverMessage
        ))),
    );
    let mut input = b"PLDNSUB1SIG:APPROVER-MANIFEST:\x00\x02".to_vec();
    input.extend(serde_jcs::to_vec(&manifest).expect("JCS"));
    let signing = ed25519_dalek::SigningKey::from_bytes(&fixture_seed(&format!(
        "approverV{version}Ed25519Seed"
    )));
    manifest["signature"] = serde_json::json!(encode(&signing.sign(&input).to_bytes()));
    manifest
}

#[tokio::test]
async fn re_bootstrapped_approver_key_needs_explicit_re_trust_that_survives_restart() {
    use palladin_credential::generator::PasswordPolicy;
    use palladin_crypto::SubmissionEntryType;
    use palladin_runtime::{
        SubmissionHint, SubmissionNotSaved, SubmissionRequest, SubmissionRequestTarget,
        SubmissionSecret,
    };

    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let first = service(root.path(), store.clone());
    first.create_profile("build", None).expect("profile");
    let (host, requests, manifests) = submission_router().await;
    first
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_shared_organization_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");
    let request = SubmissionRequest {
        target: SubmissionRequestTarget::New {
            suggested_vault_id: None,
        },
        entry_type: Some(SubmissionEntryType::Credential),
        label: Some("Example Account"),
        url: None,
        username: Some("agent@example.invalid"),
    };
    let digest = request.digest(true);
    let session = submit_session(&first, digest).await;
    assert!(
        session
            .submit_entry(
                request,
                SubmissionSecret::Generate(PasswordPolicy::default())
            )
            .await
            .expect("pinning submission")
            .outcome
            .is_ok()
    );
    drop(session);

    let re_bootstrap = successor_approver_manifest(1);
    let fingerprint = palladin_core::terminal::shorten_identifier(
        re_bootstrap["signingKeyFingerprint"]
            .as_str()
            .expect("fingerprint"),
    );
    manifests.lock().expect("manifests").push(re_bootstrap);
    let posts_before = requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|request| request.starts_with("POST"))
        .count();
    let restarted = service(root.path(), store.clone());
    let session = submit_session(&restarted, digest).await;
    let refused = session
        .submit_entry(
            request,
            SubmissionSecret::Generate(PasswordPolicy::default()),
        )
        .await
        .expect("refused submission");
    drop(session);
    assert_eq!(
        refused.outcome,
        Err(SubmissionNotSaved::ApproverKeyUntrusted)
    );
    assert_eq!(
        refused.hints,
        vec![SubmissionHint::ApproverReintroduction {
            signing_key_fingerprint: fingerprint.clone(),
        }]
    );
    assert_eq!(
        requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|request| request.starts_with("POST"))
            .count(),
        posts_before,
        "nothing is uploaded to a re-created key before re-trust"
    );

    let config_path =
        find_file_containing(root.path(), "approverTrustAnchor").expect("pinned config");
    let pinned_v1 = std::fs::read(&config_path).expect("config");
    let key = restarted
        .open_session(
            Some("build"),
            "fixture-host",
            &operation_connection(),
            OperationDescriptor::TrustApprovers {
                signing_key_fingerprint: fingerprint.clone(),
            },
        )
        .await
        .expect("trust session")
        .trust_approvers(&fingerprint)
        .await
        .expect("explicit re-trust");
    assert_eq!(key.key_version, 2);

    let after_restart = service(root.path(), store.clone());
    let session = submit_session(&after_restart, digest).await;
    assert_eq!(
        session
            .config()
            .approver_trust_anchor
            .as_ref()
            .map(|anchor| anchor.key_version),
        Some(2),
        "the re-trusted pin is durable across a process restart"
    );
    let saved = session
        .submit_entry(
            request,
            SubmissionSecret::Generate(PasswordPolicy::default()),
        )
        .await
        .expect("submission after re-trust");
    drop(session);
    assert!(saved.outcome.is_ok());
    let last_post = requests
        .lock()
        .expect("requests")
        .iter()
        .rev()
        .find(|request| request.starts_with("POST"))
        .cloned()
        .expect("post");
    let body: serde_json::Value =
        serde_json::from_str(last_post.split_once("\r\n\r\n").expect("body").1).expect("JSON");
    assert_eq!(body["approverKeyVersion"], 2);

    std::fs::write(&config_path, pinned_v1).expect("roll back pin");
    assert!(
        service(root.path(), store)
            .open_session(
                Some("build"),
                "fixture-host",
                &operation_connection(),
                OperationDescriptor::SubmissionStatus {
                    surface: InvocationSurface::Cli,
                    submission_id: None,
                },
            )
            .await
            .is_err(),
        "restoring the pre-re-trust pin is a detected rollback"
    );
}

#[derive(Default)]
struct KeyDirectory {
    registered: Option<(String, String)>,
    previous_key_envelope_count: u64,
    reject_next_registration: bool,
    registration_bodies: Vec<String>,
}

async fn key_upgrade_router(
    agent_id: &'static str,
) -> (String, Arc<Mutex<KeyDirectory>>, Arc<Mutex<Vec<String>>>) {
    let directory = Arc::new(Mutex::new(KeyDirectory::default()));
    let served = Arc::clone(&directory);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut bytes = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let read = stream.read(&mut buffer).await.expect("read");
                bytes.extend_from_slice(&buffer[..read]);
                let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.trim().parse::<usize>().expect("length"));
                if bytes.len() >= end + 4 + length || read == 0 {
                    break;
                }
            }
            let request = String::from_utf8(bytes).expect("UTF-8 request");
            captured.lock().expect("requests").push(request.clone());
            let (status, body) = {
                let mut directory = served.lock().expect("directory");
                if request.starts_with("GET /api/agent/me ") {
                    (
                        200,
                        format!(r#"{{"agentId":"{agent_id}","name":null,"status":"active"}}"#),
                    )
                } else if request.starts_with("POST /api/agent/encryption-key ") {
                    let (_, body) = request.split_once("\r\n\r\n").expect("body");
                    directory.registration_bodies.push(body.to_owned());
                    let body: serde_json::Value = serde_json::from_str(body).expect("JSON body");
                    let suite = body["wrapperSuiteId"].as_str().expect("suite").to_owned();
                    let key = palladin_crypto::RecipientPublicKey::new(
                        &suite,
                        base64::Engine::decode(
                            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                            body["publicKey"].as_str().expect("public key"),
                        )
                        .expect("public key encoding"),
                    )
                    .expect("registered suite");
                    let fingerprint = base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        key.fingerprint(palladin_crypto::RecipientKeyKind::AgentEncryption),
                    );
                    let reported = if std::mem::take(&mut directory.reject_next_registration) {
                        "A".repeat(43)
                    } else {
                        directory.registered = Some((suite.clone(), fingerprint.clone()));
                        fingerprint
                    };
                    (
                        200,
                        serde_json::json!({
                            "wrapperSuiteId": suite,
                            "keyVersion": 2,
                            "keyFingerprint": reported,
                            "previousKeyEnvelopeCount": null,
                        })
                        .to_string(),
                    )
                } else if request.starts_with("GET /api/agent/encryption-key ") {
                    let (suite, fingerprint) =
                        directory.registered.clone().expect("registered key");
                    (
                        200,
                        serde_json::json!({
                            "wrapperSuiteId": suite,
                            "keyVersion": 2,
                            "keyFingerprint": fingerprint,
                            "previousKeyEnvelopeCount": directory.previous_key_envelope_count,
                        })
                        .to_string(),
                    )
                } else if request.starts_with("GET /api/agent/submissions ") {
                    (200, r#"{"items":[]}"#.to_owned())
                } else {
                    (404, String::new())
                }
            };
            let wire = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(wire.as_bytes()).await.expect("write");
        }
    });
    (format!("http://{address}"), directory, requests)
}

/// An Agent enrolled with X25519 before CVT-690; every new profile starts with X-Wing.
fn replace_with_legacy_x25519_key(store: &MemoryStore, identity_id: &str) -> String {
    let legacy = X25519Identity::generate().expect("legacy key");
    store
        .set(
            identity_id,
            SecretSlot::X25519PrivateKey,
            legacy.private_key_for_secure_storage(),
        )
        .expect("legacy slot");
    store
        .delete(identity_id, SecretSlot::EncryptionKeyV4)
        .expect("X-Wing slot");
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        legacy.public_key(),
    )
}

#[tokio::test]
async fn active_agent_upgrades_to_x_wing_and_deletes_the_previous_key_only_when_unused() {
    const AGENT: &str = "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c";
    let root = tempfile::tempdir().expect("root");
    let store = MemoryStore::default();
    let service = service(root.path(), store.clone());
    let created = service.create_profile("build", None).expect("profile");
    let legacy_public_key = replace_with_legacy_x25519_key(&store, &created.identity_id);
    let (host, directory, requests) = key_upgrade_router(AGENT).await;
    directory
        .lock()
        .expect("directory")
        .reject_next_registration = true;
    service
        .connect(
            Some("build"),
            OrganizationApiKey::new("pl_key_upgrade_fixture".to_owned()),
            ApiHost::parse(&host).expect("host"),
            None,
            None,
            "fixture-host",
            &operation_connection(),
        )
        .await
        .expect("connect");
    let connection = operation_connection();
    let status = || service.status(Some("build"), "fixture-host", &connection);
    let legacy_key = status().await.expect("first status");
    assert_eq!(legacy_key.encryption_key, EncryptionKeyMigration::Deferred);
    // The connect-time profile still names the pre-suite key; the rejected registration is
    // deferred without changing it, and the stored candidate is reused on retry.
    assert_eq!(
        legacy_key.config.encryption_public_key.as_deref(),
        Some(legacy_public_key.as_str())
    );
    assert!(store.contains(&created.identity_id, SecretSlot::EncryptionKeyV4));

    let upgraded = status().await.expect("upgrade status");
    assert_eq!(
        upgraded.encryption_key,
        EncryptionKeyMigration::AwaitingRewrap {
            remaining_envelopes: None
        }
    );
    let bodies = directory
        .lock()
        .expect("directory")
        .registration_bodies
        .clone();
    assert_eq!(bodies.len(), 2);
    let public_key = |body: &str| {
        serde_json::from_str::<serde_json::Value>(body).expect("body")["publicKey"].clone()
    };
    assert_eq!(public_key(&bodies[0]), public_key(&bodies[1]));
    assert_eq!(
        upgraded.config.previous_encryption_public_key.as_deref(),
        Some(legacy_public_key.as_str())
    );
    let current = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        upgraded
            .config
            .encryption_public_key
            .as_deref()
            .expect("current key"),
    )
    .expect("current key encoding");
    assert_eq!(current.len(), 1216);
    assert!(store.contains(&created.identity_id, SecretSlot::X25519PrivateKey));

    directory
        .lock()
        .expect("directory")
        .previous_key_envelope_count = 1;
    let waiting = status().await.expect("waiting status");
    assert_eq!(
        waiting.encryption_key,
        EncryptionKeyMigration::AwaitingRewrap {
            remaining_envelopes: Some(1)
        }
    );
    assert!(store.contains(&created.identity_id, SecretSlot::X25519PrivateKey));

    directory
        .lock()
        .expect("directory")
        .previous_key_envelope_count = 0;
    // Any authenticated session advances the migration; no explicit command is needed.
    service
        .open_session(
            Some("build"),
            "fixture-host",
            &connection,
            OperationDescriptor::SearchEntries {
                surface: InvocationSurface::Cli,
                query: "example".to_owned(),
                cursor: None,
                page_size: None,
            },
        )
        .await
        .expect("session");
    let completed = status().await.expect("completed status");
    assert_eq!(completed.encryption_key, EncryptionKeyMigration::Current);
    assert_eq!(completed.config.previous_encryption_public_key, None);
    assert_eq!(
        completed.config.registration_public_key.as_deref(),
        Some(legacy_public_key.as_str())
    );
    assert!(!store.contains(&created.identity_id, SecretSlot::X25519PrivateKey));
    assert!(store.contains(&created.identity_id, SecretSlot::EncryptionKeyV4));

    let before = requests.lock().expect("requests").len();
    let current = status().await.expect("current status");
    assert_eq!(current.encryption_key, EncryptionKeyMigration::Current);
    let after = requests.lock().expect("requests").clone();
    let identifier = format!("x-agent-key: {}\r\n", legacy_public_key).to_ascii_lowercase();
    assert!(
        after
            .iter()
            .all(|request| request.to_ascii_lowercase().contains(&identifier)),
        "the registration key stays the Agent identifier after rotation"
    );
    assert!(
        after[before..]
            .iter()
            .all(|request| !request.contains("/api/agent/encryption-key")),
        "a current key needs no further upgrade requests"
    );
    assert!(
        after
            .iter()
            .filter(|request| request.contains("/api/agent/encryption-key"))
            .all(|request| request.to_ascii_lowercase().contains("x-agent-signature: ")),
        "every key directory request is signed by the Agent"
    );
}
