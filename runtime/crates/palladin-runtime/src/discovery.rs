use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_api::{
    AgentVisibleField, EntrySearchItem, EntrySearchResult, ScriptExecutionDiscovery,
    SignInAlternative, SignInMethod, SignInProviderEntry,
};
use palladin_crypto::ScriptExecutionMetadata;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::RuntimeError;

const MAX_INDEX_ENTRIES: usize = 10_000;
const MAX_LOGICAL_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_PAGE_SIZE: usize = 200;
const DEFAULT_PAGE_SIZE: usize = 50;
const CURSOR_BYTES: usize = 49;
const DURABLE_CACHE_SCHEMA_VERSION: u32 = 2;
const MAX_DURABLE_CACHE_BYTES: usize = MAX_LOGICAL_INDEX_BYTES + 4 * 1024 * 1024;
const SIGN_IN_DISCOVERY_FIELD_ID: &str = "signIn";
// AgentDiscovery ciphertext is capped at 16 KiB by AadProfile in
// palladin-crypto/vault_v2.rs; subtract the XChaCha20-Poly1305 tag.
const MAX_DISCOVERY_FIELD_BYTES: usize = 16 * 1024 - 16;
const MCP_ENTRY_TYPE: &str = "mcp";
/// Runtimes up to 0.0.24 refuse a longer one, unlike the description of a Script.
const MAX_MCP_DESCRIPTION_BYTES: usize = 2_048;
const MCP_HOST_FIELD_ID: &str = "mcp.host";
const MCP_CATALOG_KEY_FIELD_ID: &str = "mcp.catalogKey";
const SIGN_IN_SCHEMA: &str = "palladin.signin.v1";
const SIGN_IN_PROVIDERS: [&str; 5] = ["google", "apple", "microsoft", "github", "facebook"];

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableDiscoveryCache {
    schema_version: u32,
    profile_identity_id: String,
    agent_id: String,
    entries: Vec<DurableIndexedEntry>,
    checkpoints: Vec<DurableEntryCheckpoint>,
    vaults: Vec<DurableVaultState>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableIndexedEntry {
    vault_id: String,
    entry_id: String,
    label: String,
    approved_fields: Vec<AgentVisibleField>,
    entry_type: String,
    script_execution: Option<ScriptExecutionMetadata>,
    /// The fields were dropped because this runtime did not know `entry_type`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unsupported: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableEntryCheckpoint {
    vault_id: String,
    entry_id: String,
    revision: u64,
    envelope_digest: [u8; 32],
    live: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableVaultState {
    vault_id: String,
    vdk_version: u32,
    applied_sequence: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DiscoveryPlaintext {
    pub schema: String,
    pub agent_label: String,
    pub capabilities: Vec<String>,
    pub fields: Vec<DiscoveryField>,
    pub entry_type: String,
    pub execution: Option<ScriptExecutionMetadata>,
}

/// The part of Discovery every Entry type shares; other properties are ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveryName {
    schema: String,
    agent_label: String,
    entry_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiscoveryField {
    pub id: String,
    pub value: String,
}

impl Drop for DiscoveryPlaintext {
    fn drop(&mut self) {
        self.schema.zeroize();
        self.agent_label.zeroize();
        self.entry_type.zeroize();
        if let Some(execution) = &mut self.execution {
            execution.description.zeroize();
            for parameter in &mut execution.parameters {
                parameter.name.zeroize();
                parameter.description.zeroize();
            }
        }
        for capability in &mut self.capabilities {
            capability.zeroize();
        }
        for field in &mut self.fields {
            field.id.zeroize();
            field.value.zeroize();
        }
    }
}

impl DiscoveryPlaintext {
    /// Reads only the name of a type added after this runtime: its other metadata may have a new
    /// shape or hold key material, and must not abort Discovery of the remaining Entries.
    pub(crate) fn parse(plaintext: &[u8]) -> Result<Self, RuntimeError> {
        let name: DiscoveryName =
            serde_json::from_slice(plaintext).map_err(|_| RuntimeError::InvalidDiscoveryPayload)?;
        let name_only = Self {
            schema: name.schema,
            agent_label: name.agent_label,
            capabilities: Vec::new(),
            fields: Vec::new(),
            entry_type: name.entry_type,
            execution: None,
        };
        if !is_known_entry_type(&name_only.entry_type) {
            return Ok(name_only);
        }
        serde_json::from_slice(plaintext).map_err(|_| RuntimeError::InvalidDiscoveryPayload)
    }

    pub(crate) fn validate(&self) -> Result<(), RuntimeError> {
        let mut field_ids = BTreeSet::new();
        let mut capabilities = BTreeSet::new();
        let known = is_known_entry_type(&self.entry_type);
        if self.schema != "palladin.agent-discovery.v1"
            || self.agent_label.trim().is_empty()
            || self.agent_label.len() > 512
            || !(known || is_entry_type_name(&self.entry_type))
            || (self.entry_type == MCP_ENTRY_TYPE && !self.is_mcp_server())
            || (self.entry_type != MCP_ENTRY_TYPE && known == self.capabilities.is_empty())
            || !known && !self.fields.is_empty()
            || self.capabilities.len() > 3
            || self.capabilities.iter().any(|capability| {
                !matches!(capability.as_str(), "get" | "exec" | "inject")
                    || !capabilities.insert(capability)
            })
            || self.fields.len() > 64
            || self.fields.iter().any(|field| {
                field.id.trim().is_empty()
                    || field.id.len() > 128
                    || !field_ids.insert(field.id.as_str())
                    || field.value.len() > discovery_field_limit(&field.id)
            })
            || (self.entry_type == "script"
                && (self.capabilities.as_slice() != ["exec"]
                    || self
                        .execution
                        .as_ref()
                        .is_some_and(|execution| execution.validate().is_err())))
            || (self.entry_type != "script" && self.execution.is_some())
        {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        Ok(())
    }

    /// `AgentDiscovery` of an MCP server: no capability and exactly these fields in this order.
    fn is_mcp_server(&self) -> bool {
        let fields = self
            .fields
            .iter()
            .map(|field| (field.id.as_str(), field.value.as_str()))
            .collect::<Vec<_>>();
        let fields = match fields.as_slice() {
            [("description", text), fields @ ..]
                if !text.is_empty() && text.len() <= MAX_MCP_DESCRIPTION_BYTES =>
            {
                fields
            }
            fields => fields,
        };
        self.capabilities.is_empty()
            && matches!(
                fields,
                [
                    ("mcp.authKind", "oauth" | "header"),
                    (MCP_CATALOG_KEY_FIELD_ID, key),
                    (MCP_HOST_FIELD_ID, host),
                ] if is_stored_host(host)
                    && URL_SAFE_NO_PAD.decode(key).is_ok_and(|key| key.len() == 32)
            )
    }
}

/// The host in the one form the core stores: what the URL standard gives for it, in ASCII and
/// without port or path. The core decides, so every client reads the same host.
fn is_stored_host(host: &str) -> bool {
    let address = format!("https://{host}");
    !host.contains(':')
        && palladin_crypto::mcp_objects::server_origin(&address)
            .is_ok_and(|origin| origin == address)
}

#[derive(Clone)]
struct IndexedEntry {
    vault_id: String,
    entry_id: String,
    label: String,
    url_domain: Option<String>,
    approved_fields: Vec<AgentVisibleField>,
    entry_type: String,
    script_execution: Option<ScriptExecutionMetadata>,
    unsupported: bool,
    searchable: String,
}

/// One MCP server that Discovery shows.
pub(crate) struct DiscoveredMcpServer {
    pub(crate) vault_id: String,
    pub(crate) entry_id: String,
    pub(crate) label: String,
    pub(crate) host: Option<String>,
}

#[derive(Clone, Copy)]
struct EntryRevisionCheckpoint {
    revision: u64,
    envelope_digest: [u8; 32],
    live: bool,
}

impl Drop for IndexedEntry {
    fn drop(&mut self) {
        self.vault_id.zeroize();
        self.entry_id.zeroize();
        self.label.zeroize();
        self.url_domain.zeroize();
        for field in &mut self.approved_fields {
            field.label.zeroize();
            field.value.zeroize();
        }
        self.entry_type.zeroize();
        if let Some(execution) = &mut self.script_execution {
            execution.description.zeroize();
            for parameter in &mut execution.parameters {
                parameter.name.zeroize();
                parameter.description.zeroize();
            }
        }
        self.searchable.zeroize();
    }
}

impl IndexedEntry {
    fn logical_bytes(&self) -> usize {
        self.vault_id
            .len()
            .saturating_add(self.entry_id.len())
            .saturating_add(self.label.len())
            .saturating_add(self.url_domain.as_ref().map_or(0, String::len))
            .saturating_add(self.searchable.len())
            .saturating_add(self.entry_type.len())
            .saturating_add(self.script_execution.as_ref().map_or(0, |execution| {
                execution.description.len()
                    + execution
                        .parameters
                        .iter()
                        .map(|parameter| parameter.name.len() + parameter.description.len())
                        .sum::<usize>()
            }))
            .saturating_add(
                self.approved_fields
                    .iter()
                    .map(|field| field.label.len().saturating_add(field.value.len()))
                    .sum::<usize>(),
            )
    }
}

#[derive(Clone)]
pub(crate) struct LocalDiscoveryIndex {
    owner: Option<(String, String)>,
    entries: BTreeMap<(String, String), IndexedEntry>,
    entry_checkpoints: BTreeMap<(String, String), EntryRevisionCheckpoint>,
    vault_versions: BTreeMap<String, u32>,
    applied_sequences: BTreeMap<String, String>,
    logical_bytes: usize,
    /// Catalog keys of MCP servers, only in an index made for reading catalogs.
    catalog_keys: Option<BTreeMap<(String, String), SecretString>>,
}

impl LocalDiscoveryIndex {
    pub(crate) fn new() -> Self {
        Self {
            owner: None,
            entries: BTreeMap::new(),
            entry_checkpoints: BTreeMap::new(),
            vault_versions: BTreeMap::new(),
            applied_sequences: BTreeMap::new(),
            logical_bytes: 0,
            catalog_keys: None,
        }
    }

    /// For one look at a catalog: this index must be neither shared nor cached.
    pub(crate) fn with_catalog_keys() -> Self {
        Self {
            catalog_keys: Some(BTreeMap::new()),
            ..Self::new()
        }
    }

    pub(crate) fn catalog_key(&self, vault_id: &str, entry_id: &str) -> Option<&SecretString> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        self.catalog_keys.as_ref()?.get(&key)
    }

    pub(crate) fn encode_durable_cache(&self) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
        let (profile_identity_id, agent_id) = self
            .owner
            .as_ref()
            .ok_or(RuntimeError::InvalidDiscoveryPayload)?;
        let cache = DurableDiscoveryCache {
            schema_version: DURABLE_CACHE_SCHEMA_VERSION,
            profile_identity_id: profile_identity_id.clone(),
            agent_id: agent_id.clone(),
            entries: self
                .entries
                .values()
                .map(|entry| DurableIndexedEntry {
                    vault_id: entry.vault_id.clone(),
                    entry_id: entry.entry_id.clone(),
                    label: entry.label.clone(),
                    approved_fields: entry.approved_fields.clone(),
                    entry_type: entry.entry_type.clone(),
                    script_execution: entry.script_execution.clone(),
                    unsupported: entry.unsupported,
                })
                .collect(),
            checkpoints: self
                .entry_checkpoints
                .iter()
                .map(
                    |((vault_id, entry_id), checkpoint)| DurableEntryCheckpoint {
                        vault_id: vault_id.clone(),
                        entry_id: entry_id.clone(),
                        revision: checkpoint.revision,
                        envelope_digest: checkpoint.envelope_digest,
                        live: checkpoint.live,
                    },
                )
                .collect(),
            vaults: self
                .vault_versions
                .iter()
                .map(|(vault_id, vdk_version)| DurableVaultState {
                    vault_id: vault_id.clone(),
                    vdk_version: *vdk_version,
                    applied_sequence: self.applied_sequences.get(vault_id).cloned(),
                })
                .collect(),
        };
        let encoded = Zeroizing::new(
            serde_json::to_vec(&cache).map_err(|_| RuntimeError::InvalidDiscoveryPayload)?,
        );
        if encoded.len() > MAX_DURABLE_CACHE_BYTES {
            return Err(RuntimeError::DiscoveryIndexLimitExceeded);
        }
        Ok(encoded)
    }

    pub(crate) fn decode_durable_cache(
        encoded: &[u8],
        expected_profile_identity_id: &str,
        expected_agent_id: &str,
    ) -> Result<Self, RuntimeError> {
        if encoded.is_empty() || encoded.len() > MAX_DURABLE_CACHE_BYTES {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        let cache: DurableDiscoveryCache =
            serde_json::from_slice(encoded).map_err(|_| RuntimeError::InvalidDiscoveryPayload)?;
        if cache.schema_version != DURABLE_CACHE_SCHEMA_VERSION
            || cache.profile_identity_id != expected_profile_identity_id
            || cache.agent_id != expected_agent_id
            || !valid_cache_text(&cache.profile_identity_id, 256)
            || !valid_cache_text(&cache.agent_id, 256)
            || cache.entries.len() > MAX_INDEX_ENTRIES
            || cache.checkpoints.len() > MAX_INDEX_ENTRIES
            || cache.vaults.len() > MAX_INDEX_ENTRIES
        {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }

        let mut index = Self::new();
        index.owner = Some((cache.profile_identity_id, cache.agent_id));
        for vault in cache.vaults {
            if !valid_cache_text(&vault.vault_id, 256)
                || vault.vdk_version == 0
                || vault
                    .applied_sequence
                    .as_deref()
                    .is_some_and(|sequence| !is_canonical_sequence(sequence))
                || index
                    .vault_versions
                    .insert(vault.vault_id.clone(), vault.vdk_version)
                    .is_some()
            {
                return Err(RuntimeError::InvalidDiscoveryPayload);
            }
            if let Some(sequence) = vault.applied_sequence {
                index.applied_sequences.insert(vault.vault_id, sequence);
            }
        }
        for checkpoint in cache.checkpoints {
            let key = (checkpoint.vault_id, checkpoint.entry_id);
            if checkpoint.revision == 0
                || !valid_cache_text(&key.0, 256)
                || !valid_cache_text(&key.1, 256)
                || !index.vault_versions.contains_key(&key.0)
                || index
                    .entry_checkpoints
                    .insert(
                        key,
                        EntryRevisionCheckpoint {
                            revision: checkpoint.revision,
                            envelope_digest: checkpoint.envelope_digest,
                            live: checkpoint.live,
                        },
                    )
                    .is_some()
            {
                return Err(RuntimeError::InvalidDiscoveryPayload);
            }
        }
        for entry in cache.entries {
            let key = (entry.vault_id.clone(), entry.entry_id.clone());
            if !valid_cache_entry(&entry)
                || !index
                    .entry_checkpoints
                    .get(&key)
                    .is_some_and(|checkpoint| checkpoint.live)
                || index.entries.contains_key(&key)
            {
                return Err(RuntimeError::InvalidDiscoveryPayload);
            }
            let url_domain = entry
                .approved_fields
                .iter()
                .find(|field| is_url_domain_field(&field.label))
                .map(|field| field.value.clone());
            let searchable = searchable_text(&entry.label, &entry.approved_fields);
            let indexed = IndexedEntry {
                vault_id: entry.vault_id,
                entry_id: entry.entry_id,
                label: entry.label,
                url_domain,
                approved_fields: entry.approved_fields,
                entry_type: entry.entry_type,
                script_execution: entry.script_execution,
                unsupported: entry.unsupported,
                searchable,
            };
            if indexed.unsupported && is_known_entry_type(&indexed.entry_type) {
                // An upgraded runtime learned this type: fetch the dropped fields again.
                index.applied_sequences.remove(&key.0);
            }
            index.logical_bytes = index
                .logical_bytes
                .checked_add(indexed.logical_bytes())
                .ok_or(RuntimeError::DiscoveryIndexLimitExceeded)?;
            if index.logical_bytes > MAX_LOGICAL_INDEX_BYTES {
                return Err(RuntimeError::DiscoveryIndexLimitExceeded);
            }
            index.entries.insert(key, indexed);
        }
        if index
            .entry_checkpoints
            .iter()
            .any(|(key, checkpoint)| checkpoint.live != index.entries.contains_key(key))
        {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        Ok(index)
    }

    pub(crate) fn scope_to_identity(&mut self, profile_identity_id: &str, agent_id: &str) {
        let matches = self
            .owner
            .as_ref()
            .is_some_and(|(profile, agent)| profile == profile_identity_id && agent == agent_id);
        if !matches {
            self.purge();
            self.owner = Some((profile_identity_id.to_owned(), agent_id.to_owned()));
        }
    }

    pub(crate) fn is_scoped_to(&self, profile_identity_id: &str, agent_id: &str) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|(profile, agent)| profile == profile_identity_id && agent == agent_id)
    }

    pub(crate) fn prepare_vault(&mut self, vault_id: &str, vdk_version: u32) -> bool {
        if self.vault_versions.get(vault_id) == Some(&vdk_version) {
            return self.applied_sequences.contains_key(vault_id);
        }
        self.remove_vault(vault_id);
        self.vault_versions.insert(vault_id.to_owned(), vdk_version);
        false
    }

    pub(crate) fn applied_sequence(&self, vault_id: &str) -> Option<&str> {
        self.applied_sequences.get(vault_id).map(String::as_str)
    }

    pub(crate) fn mark_applied(&mut self, vault_id: &str, sequence: String) {
        self.applied_sequences.insert(vault_id.to_owned(), sequence);
    }

    pub(crate) fn require_resnapshot(&mut self, vault_id: &str) {
        self.applied_sequences.remove(vault_id);
    }

    pub(crate) fn retain_vaults(&mut self, authorized: &std::collections::BTreeSet<String>) {
        self.entries
            .retain(|(vault, _), _| authorized.contains(vault));
        self.entry_checkpoints
            .retain(|(vault, _), _| authorized.contains(vault));
        self.vault_versions
            .retain(|vault, _| authorized.contains(vault));
        self.applied_sequences
            .retain(|vault, _| authorized.contains(vault));
        self.recount_logical_bytes();
    }

    pub(crate) fn purge(&mut self) {
        self.owner = None;
        self.entries.clear();
        self.entry_checkpoints.clear();
        self.vault_versions.clear();
        self.applied_sequences.clear();
        self.logical_bytes = 0;
    }

    pub(crate) fn clear_live_heads_and_cursors(&mut self) {
        self.entries.clear();
        self.applied_sequences.clear();
        self.logical_bytes = 0;
    }

    pub(crate) fn remove_vault(&mut self, vault_id: &str) {
        self.entries.retain(|(vault, _), _| vault != vault_id);
        self.entry_checkpoints
            .retain(|(vault, _), _| vault != vault_id);
        self.vault_versions.remove(vault_id);
        self.applied_sequences.remove(vault_id);
        self.recount_logical_bytes();
    }

    pub(crate) fn replace_vault(
        &mut self,
        vault_id: &str,
        heads: Vec<(String, u64, [u8; 32], DiscoveryPlaintext)>,
    ) -> Result<(), RuntimeError> {
        let mut next = self.clone();
        next.entries.retain(|(vault, _), _| vault != vault_id);
        next.applied_sequences.remove(vault_id);
        next.recount_logical_bytes();
        let mut snapshot_heads = BTreeSet::new();
        for (entry_id, revision, envelope_digest, plaintext) in heads {
            next.upsert_snapshot(vault_id, &entry_id, revision, envelope_digest, plaintext)?;
            snapshot_heads.insert((vault_id.to_owned(), entry_id));
        }
        for (key, checkpoint) in &mut next.entry_checkpoints {
            if key.0 == vault_id && !snapshot_heads.contains(key) {
                checkpoint.live = false;
            }
        }
        next.recount_logical_bytes();
        *self = next;
        Ok(())
    }

    pub(crate) fn upsert(
        &mut self,
        vault_id: &str,
        entry_id: &str,
        revision: u64,
        envelope_digest: [u8; 32],
        plaintext: DiscoveryPlaintext,
    ) -> Result<(), RuntimeError> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        if revision == 0
            || self
                .entry_checkpoints
                .get(&key)
                .is_some_and(|checkpoint| revision <= checkpoint.revision)
        {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        self.store_entry(key, revision, envelope_digest, plaintext)
    }

    fn upsert_snapshot(
        &mut self,
        vault_id: &str,
        entry_id: &str,
        revision: u64,
        envelope_digest: [u8; 32],
        plaintext: DiscoveryPlaintext,
    ) -> Result<(), RuntimeError> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        if revision == 0 {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        if let Some(checkpoint) = self.entry_checkpoints.get(&key)
            && (revision < checkpoint.revision
                || (revision == checkpoint.revision
                    && (!checkpoint.live || envelope_digest != checkpoint.envelope_digest)))
        {
            return Err(RuntimeError::InvalidDiscoveryPayload);
        }
        self.store_entry(key, revision, envelope_digest, plaintext)
    }

    fn store_entry(
        &mut self,
        key: (String, String),
        revision: u64,
        envelope_digest: [u8; 32],
        mut plaintext: DiscoveryPlaintext,
    ) -> Result<(), RuntimeError> {
        plaintext.validate()?;
        let unsupported = !is_known_entry_type(&plaintext.entry_type);
        // A key: it must not reach search results, the search text or the cache.
        if plaintext.entry_type == MCP_ENTRY_TYPE {
            for field in &mut plaintext.fields {
                if field.id == MCP_CATALOG_KEY_FIELD_ID {
                    if let Some(keys) = &mut self.catalog_keys {
                        keys.insert(key.clone(), field.value.as_str().into());
                    }
                    field.value.zeroize();
                }
            }
            plaintext
                .fields
                .retain(|field| field.id != MCP_CATALOG_KEY_FIELD_ID);
        }
        let url_domain = plaintext
            .fields
            .iter()
            .find(|field| is_url_domain_field(&field.id))
            .map(|field| field.value.clone());
        let approved_fields = std::mem::take(&mut plaintext.fields)
            .into_iter()
            .map(|field| AgentVisibleField {
                label: field.id,
                value: field.value,
            })
            .collect::<Vec<_>>();
        let searchable = searchable_text(&plaintext.agent_label, &approved_fields);
        let entry = IndexedEntry {
            vault_id: key.0.clone(),
            entry_id: key.1.clone(),
            label: std::mem::take(&mut plaintext.agent_label),
            url_domain,
            approved_fields,
            entry_type: std::mem::take(&mut plaintext.entry_type),
            script_execution: plaintext.execution.take(),
            unsupported,
            searchable,
        };
        let replaced_bytes = self
            .entries
            .get(&key)
            .map_or(0, IndexedEntry::logical_bytes);
        let next_count =
            self.entry_checkpoints.len() + usize::from(!self.entry_checkpoints.contains_key(&key));
        let next_bytes = self
            .logical_bytes
            .saturating_sub(replaced_bytes)
            .saturating_add(entry.logical_bytes());
        if next_count > MAX_INDEX_ENTRIES || next_bytes > MAX_LOGICAL_INDEX_BYTES {
            return Err(RuntimeError::DiscoveryIndexLimitExceeded);
        }
        self.entries.insert(key.clone(), entry);
        self.entry_checkpoints.insert(
            key,
            EntryRevisionCheckpoint {
                revision,
                envelope_digest,
                live: true,
            },
        );
        self.logical_bytes = next_bytes;
        Ok(())
    }

    pub(crate) fn remove(&mut self, vault_id: &str, entry_id: &str) {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        if let Some(entry) = self.entries.remove(&key) {
            self.logical_bytes = self.logical_bytes.saturating_sub(entry.logical_bytes());
        }
        if let Some(checkpoint) = self.entry_checkpoints.get_mut(&key) {
            checkpoint.live = false;
        }
    }

    pub(crate) fn search(
        &self,
        query: &str,
        cursor: Option<&str>,
        page_size: Option<u32>,
    ) -> Result<EntrySearchResult, RuntimeError> {
        let query = query.trim().to_lowercase();
        if query.is_empty() || query.len() > 512 {
            return Err(RuntimeError::InvalidDiscoveryQuery);
        }
        let page_size = usize::try_from(page_size.unwrap_or(DEFAULT_PAGE_SIZE as u32))
            .map_err(|_| RuntimeError::InvalidDiscoveryQuery)?;
        if !(1..=MAX_PAGE_SIZE).contains(&page_size) {
            return Err(RuntimeError::InvalidDiscoveryQuery);
        }
        let query_digest: [u8; 16] = Sha256::digest(query.as_bytes())[..16]
            .try_into()
            .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?;
        let after = cursor
            .map(|cursor| self.decode_cursor(cursor, query_digest))
            .transpose()?;
        let matches = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.searchable.contains(&query))
            .collect::<Vec<_>>();
        let offset = after.map_or(Ok(0), |after| {
            matches
                .iter()
                .position(|(key, _)| **key == after)
                .map(|position| position + 1)
                .ok_or(RuntimeError::InvalidDiscoveryCursor)
        })?;
        let items = matches
            .iter()
            .skip(offset)
            .take(page_size)
            .map(|(_, entry)| EntrySearchItem {
                entry_id: entry.entry_id.clone(),
                vault_id: entry.vault_id.clone(),
                label: entry.label.clone(),
                unsupported_entry_type: entry.unsupported,
                url_domain: entry.url_domain.clone(),
                description: entry
                    .script_execution
                    .as_ref()
                    .map(|execution| execution.description.clone()),
                agent_fields: entry
                    .approved_fields
                    .iter()
                    .filter(|field| !matches!(field.label.as_str(), "signIn" | "signInMethods"))
                    .cloned()
                    .collect(),
                sign_in_method: sign_in_method(&entry.entry_type, &entry.approved_fields),
                sign_in_methods: sign_in_methods(&entry.entry_type, &entry.approved_fields),
                script_execution: entry.script_execution.as_ref().and_then(|execution| {
                    let checkpoint = self
                        .entry_checkpoints
                        .get(&(entry.vault_id.clone(), entry.entry_id.clone()))?;
                    Some(ScriptExecutionDiscovery {
                        contract_version: execution.contract_version,
                        script_revision: checkpoint.revision.to_string(),
                        description: execution.description.clone(),
                        parameters: execution.parameters.clone(),
                        return_result_to_agent: execution.effective_return_result_to_agent(),
                    })
                }),
            })
            .collect::<Vec<_>>();
        let next_offset = offset.saturating_add(items.len());
        let next_cursor = (next_offset < matches.len())
            .then(|| {
                let (key, _) = matches
                    .get(next_offset - 1)
                    .ok_or(RuntimeError::InvalidDiscoveryCursor)?;
                self.encode_cursor(key, query_digest)
            })
            .transpose()?;
        Ok(EntrySearchResult { items, next_cursor })
    }

    pub(crate) fn field_at_revision(
        &self,
        vault_id: &str,
        entry_id: &str,
        revision: u64,
        field_id: &str,
    ) -> Result<Option<String>, RuntimeError> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        let Some(checkpoint) = self.entry_checkpoints.get(&key) else {
            return Ok(None);
        };
        if !checkpoint.live {
            return Ok(None);
        }
        if checkpoint.revision != revision {
            return Err(RuntimeError::DiscoveryRevisionMismatch);
        }
        let entry = self
            .entries
            .get(&key)
            .ok_or(RuntimeError::InvalidDiscoveryPayload)?;
        Ok(entry
            .approved_fields
            .iter()
            .find(|field| field.label == field_id)
            .map(|field| field.value.clone()))
    }

    #[cfg(test)]
    pub(crate) fn script_execution(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ScriptExecutionDiscovery, RuntimeError> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        let checkpoint = self
            .entry_checkpoints
            .get(&key)
            .filter(|checkpoint| checkpoint.live)
            .ok_or(RuntimeError::ScriptExecutionMetadataUnavailable)?;
        let entry = self
            .entries
            .get(&key)
            .filter(|entry| entry.entry_type == "script")
            .ok_or(RuntimeError::ScriptExecutionMetadataUnavailable)?;
        let execution = entry
            .script_execution
            .as_ref()
            .ok_or(RuntimeError::ScriptExecutionMetadataUnavailable)?;
        Ok(ScriptExecutionDiscovery {
            contract_version: execution.contract_version,
            script_revision: checkpoint.revision.to_string(),
            description: execution.description.clone(),
            parameters: execution.parameters.clone(),
            return_result_to_agent: execution.effective_return_result_to_agent(),
        })
    }

    pub(crate) fn entry_type(&self, vault_id: &str, entry_id: &str) -> Option<&str> {
        let key = (vault_id.to_owned(), entry_id.to_owned());
        self.entry_checkpoints
            .get(&key)
            .filter(|checkpoint| checkpoint.live)?;
        self.entries
            .get(&key)
            .map(|entry| entry.entry_type.as_str())
    }

    /// The rpId of a live passkey Entry; `None` for another type or an unknown Entry.
    pub(crate) fn passkey_rp_id(&self, vault_id: &str, entry_id: &str) -> Option<&str> {
        if self.entry_type(vault_id, entry_id)? != "passkey" {
            return None;
        }
        self.entries
            .get(&(vault_id.to_owned(), entry_id.to_owned()))?
            .approved_fields
            .iter()
            .find(|field| field.label == "passkey.rpId")
            .map(|field| field.value.as_str())
    }

    pub(crate) fn mcp_servers(&self) -> Vec<DiscoveredMcpServer> {
        self.entries
            .values()
            .filter(|entry| entry.entry_type == MCP_ENTRY_TYPE)
            .map(|entry| DiscoveredMcpServer {
                vault_id: entry.vault_id.clone(),
                entry_id: entry.entry_id.clone(),
                label: entry.label.clone(),
                host: entry.url_domain.clone(),
            })
            .collect()
    }

    /// The `(vault, entry)` of the MCP server an Agent names by Entry ID or exact label.
    pub(crate) fn mcp_server(&self, reference: &str) -> Result<(String, String), RuntimeError> {
        let servers = |matches: &dyn Fn(&IndexedEntry) -> bool| {
            self.entries
                .values()
                .filter(|entry| entry.entry_type == MCP_ENTRY_TYPE && matches(entry))
                .map(|entry| (entry.vault_id.clone(), entry.entry_id.clone()))
                .collect::<Vec<_>>()
        };
        let mut found = match Uuid::try_parse(reference) {
            Ok(id) => servers(&|entry| entry.entry_id == id.to_string()),
            Err(_) => servers(&|entry| entry.label == reference),
        };
        match found.len() {
            0 => Err(RuntimeError::McpServerNotFound),
            1 => Ok(found.remove(0)),
            _ => Err(RuntimeError::AmbiguousMcpServer(
                found.into_iter().map(|(_, entry_id)| entry_id).collect(),
            )),
        }
    }

    pub(crate) fn is_unsupported(&self, vault_id: &str, entry_id: &str) -> bool {
        self.entries
            .get(&(vault_id.to_owned(), entry_id.to_owned()))
            .is_some_and(|entry| entry.unsupported && !is_known_entry_type(&entry.entry_type))
    }

    fn encode_cursor(
        &self,
        key: &(String, String),
        query_digest: [u8; 16],
    ) -> Result<String, RuntimeError> {
        let mut bytes = Vec::with_capacity(CURSOR_BYTES);
        bytes.push(1);
        bytes.extend_from_slice(
            Uuid::parse_str(&key.0)
                .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?
                .as_bytes(),
        );
        bytes.extend_from_slice(
            Uuid::parse_str(&key.1)
                .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?
                .as_bytes(),
        );
        bytes.extend_from_slice(&query_digest);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn decode_cursor(
        &self,
        cursor: &str,
        query_digest: [u8; 16],
    ) -> Result<(String, String), RuntimeError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?;
        if bytes.len() != CURSOR_BYTES
            || bytes[0] != 1
            || bytes[33..] != query_digest
            || URL_SAFE_NO_PAD.encode(&bytes) != cursor
        {
            return Err(RuntimeError::InvalidDiscoveryCursor);
        }
        let vault_id = Uuid::from_bytes(
            bytes[1..17]
                .try_into()
                .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?,
        );
        let entry_id = Uuid::from_bytes(
            bytes[17..33]
                .try_into()
                .map_err(|_| RuntimeError::InvalidDiscoveryCursor)?,
        );
        Ok((vault_id.to_string(), entry_id.to_string()))
    }

    fn recount_logical_bytes(&mut self) {
        self.logical_bytes = self.entries.values().map(IndexedEntry::logical_bytes).sum();
    }
}

fn is_known_entry_type(name: &str) -> bool {
    matches!(
        name,
        "key" | "credential" | "script" | "creditCard" | "passkey" | MCP_ENTRY_TYPE
    )
}

fn is_url_domain_field(id: &str) -> bool {
    matches!(id, "credential.urlDomain" | MCP_HOST_FIELD_ID)
}

/// The naming rule of `palladin-crypto` for Entry types added later.
fn is_entry_type_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn discovery_field_limit(id: &str) -> usize {
    // Clients allow a Script description of 4096 characters.
    if matches!(id, "signInMethods" | "description") {
        MAX_DISCOVERY_FIELD_BYTES
    } else {
        2_048
    }
}

fn valid_cache_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.contains('\0')
}

fn valid_cache_entry(entry: &DurableIndexedEntry) -> bool {
    valid_cache_text(&entry.vault_id, 256)
        && valid_cache_text(&entry.entry_id, 256)
        && valid_cache_text(&entry.label, 512)
        && if entry.unsupported {
            is_entry_type_name(&entry.entry_type)
                && entry.approved_fields.is_empty()
                && entry.script_execution.is_none()
        } else {
            is_known_entry_type(&entry.entry_type)
        }
        && (entry.entry_type == "script" || entry.script_execution.is_none())
        && entry
            .script_execution
            .as_ref()
            .is_none_or(|execution| execution.validate().is_ok())
        && entry.approved_fields.len() <= 64
        && entry.approved_fields.iter().all(|field| {
            valid_cache_text(&field.label, 128)
                && field.value.len() <= discovery_field_limit(&field.label)
                && !field.value.contains('\0')
        })
        && entry
            .approved_fields
            .iter()
            .map(|field| field.label.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            == entry.approved_fields.len()
}

fn searchable_text(label: &str, approved_fields: &[AgentVisibleField]) -> String {
    let mut searchable = label.to_lowercase();
    for field in approved_fields {
        searchable.push('\u{0}');
        searchable.push_str(&field.label.to_lowercase());
        searchable.push('\u{0}');
        searchable.push_str(&field.value.to_lowercase());
    }
    searchable
}

/// Derived at read time from the approved Discovery fields so durable caches
/// written before this field existed remain valid. A malformed value is
/// dropped without failing the Entry: it only guides which Credential the
/// Agent asks the user to approve and never grants access by itself.
fn sign_in_method(entry_type: &str, approved_fields: &[AgentVisibleField]) -> Option<SignInMethod> {
    if entry_type != "credential"
        || approved_fields
            .iter()
            .any(|field| field.label == "signInMethods")
    {
        return None;
    }
    let field = approved_fields
        .iter()
        .find(|field| field.label == SIGN_IN_DISCOVERY_FIELD_ID)?;
    let value = serde_json::from_str::<serde_json::Value>(&field.value).ok()?;
    let object = value.as_object()?;
    if object.len() != 3 || object.get("schema")?.as_str()? != SIGN_IN_SCHEMA {
        return None;
    }
    let provider = object.get("provider")?.as_str()?;
    if !SIGN_IN_PROVIDERS.contains(&provider) {
        return None;
    }
    let provider_entry = match object.get("entry")? {
        serde_json::Value::Null => None,
        serde_json::Value::Object(entry) if entry.len() == 2 => Some(SignInProviderEntry {
            vault_id: versioned_uuid(entry.get("vaultId")?)?,
            entry_id: versioned_uuid(entry.get("entryId")?)?,
        }),
        _ => return None,
    };
    Some(SignInMethod {
        provider: provider.to_owned(),
        provider_entry,
    })
}

/// The decrypted projection is member-authored input, not a backend domain
/// response. Reject malformed collections as a whole so no alternative is
/// silently hidden or replaced with a legacy singleton.
fn sign_in_methods(entry_type: &str, fields: &[AgentVisibleField]) -> Vec<SignInAlternative> {
    fn decode(fields: &[AgentVisibleField]) -> Option<Vec<SignInAlternative>> {
        let field = fields.iter().find(|field| field.label == "signInMethods")?;
        let value: serde_json::Value = serde_json::from_str(&field.value).ok()?;
        let object = value.as_object()?;
        if object.len() != 2 || object.get("schema")?.as_str()? != "palladin.signin.v2" {
            return None;
        }
        let methods = object.get("methods")?.as_array()?;
        if methods.is_empty() {
            return None;
        }
        let mut result = Vec::with_capacity(methods.len());
        let mut previous = "";
        for method in methods {
            let object = method.as_object()?;
            if object.len() != 3 {
                return None;
            }
            let id = object.get("id")?.as_str()?;
            versioned_uuid(&serde_json::Value::String(
                id.strip_prefix("custom:")?.to_ascii_lowercase(),
            ))?;
            if id <= previous {
                return None;
            }
            previous = id;
            let provider = object.get("provider")?.as_str()?;
            if !SIGN_IN_PROVIDERS.contains(&provider) {
                return None;
            }
            let provider_entry = match object.get("entry")? {
                serde_json::Value::Null => None,
                serde_json::Value::Object(entry) if entry.len() == 2 => Some(SignInProviderEntry {
                    vault_id: versioned_uuid(entry.get("vaultId")?)?,
                    entry_id: versioned_uuid(entry.get("entryId")?)?,
                }),
                _ => return None,
            };
            result.push(SignInAlternative {
                id: id.to_owned(),
                provider: provider.to_owned(),
                provider_entry,
            });
        }
        Some(result)
    }
    if entry_type == "credential" {
        decode(fields).unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn versioned_uuid(value: &serde_json::Value) -> Option<String> {
    let value = value.as_str()?;
    let parsed = Uuid::try_parse(value).ok()?;
    (parsed.hyphenated().to_string() == value
        && (1..=8).contains(&parsed.get_version_num())
        && parsed.get_variant() == uuid::Variant::RFC4122)
        .then(|| value.to_owned())
}

fn is_canonical_sequence(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        DiscoveryField, DiscoveryPlaintext, LocalDiscoveryIndex, MAX_INDEX_ENTRIES,
        MAX_LOGICAL_INDEX_BYTES, MAX_PAGE_SIZE,
    };

    fn account(label: &str, username: &str) -> DiscoveryPlaintext {
        DiscoveryPlaintext {
            schema: "palladin.agent-discovery.v1".to_owned(),
            agent_label: label.to_owned(),
            capabilities: vec!["get".to_owned(), "exec".to_owned()],
            fields: vec![
                DiscoveryField {
                    id: "credential.urlDomain".to_owned(),
                    value: "example.com".to_owned(),
                },
                DiscoveryField {
                    id: "credential.username".to_owned(),
                    value: username.to_owned(),
                },
            ],
            entry_type: "credential".to_owned(),
            execution: None,
        }
    }

    fn script(with_execution: bool) -> DiscoveryPlaintext {
        DiscoveryPlaintext {
            schema: "palladin.agent-discovery.v1".to_owned(),
            agent_label: "List users".to_owned(),
            capabilities: vec!["exec".to_owned()],
            fields: Vec::new(),
            entry_type: "script".to_owned(),
            execution: with_execution.then(|| {
                serde_json::from_value(json!({
                    "contractVersion": 1,
                    "description": "Returns active users for a region.",
                    "parameters": [{
                        "name": "limit",
                        "description": "Maximum number of rows.",
                        "type": "integer",
                        "required": true,
                        "minimum": 1,
                        "maximum": 100
                    }],
                    "returnResultToAgent": true
                }))
                .expect("Script execution metadata")
            }),
        }
    }

    fn envelope_digest(revision: u8) -> [u8; 32] {
        [revision; 32]
    }

    fn mcp_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../contracts/mcp-access/v1/fixture.json"
        ))
        .expect("MCP fixture")
    }

    fn mcp_server(label: &str) -> DiscoveryPlaintext {
        let mut document = mcp_fixture()["entry"]["agentDiscovery"]["described"].clone();
        document["agentLabel"] = json!(label);
        serde_json::from_value(document).expect("discovery")
    }

    #[test]
    fn mcp_discovery_follows_the_shared_vectors() {
        let fixture = mcp_fixture();
        for name in ["oauth", "described"] {
            let document = fixture["entry"]["agentDiscovery"][name].clone();
            let plaintext: DiscoveryPlaintext = serde_json::from_value(document).expect(name);
            assert!(plaintext.validate().is_ok(), "{name}");
        }
        for vector in fixture["entry"]["discoveryNegative"]
            .as_array()
            .expect("vectors")
        {
            let rejected = serde_json::from_value::<DiscoveryPlaintext>(vector["document"].clone())
                .map_or(true, |plaintext| plaintext.validate().is_err());
            assert!(rejected, "{}", vector["name"]);
        }
    }

    #[test]
    fn an_mcp_catalog_key_is_dropped_before_search_and_cache() {
        let document = mcp_fixture()["entry"]["agentDiscovery"]["oauth"].clone();
        let key = document["fields"][1]["value"]
            .as_str()
            .expect("key")
            .to_owned();
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault("vault-a", 1);
        index
            .upsert(
                "vault-a",
                "server",
                1,
                envelope_digest(1),
                mcp_server("analytics"),
            )
            .expect("upsert");
        let found = index.search("analytics", None, None).expect("search").items;
        assert_eq!(found[0].url_domain.as_deref(), Some("mcp.example.com"));
        assert!(!serde_json::to_string(&found).expect("JSON").contains(&key));
        for hidden in [key.as_str(), "mcp.catalogkey"] {
            assert!(
                index
                    .search(hidden, None, None)
                    .expect("search")
                    .items
                    .is_empty()
            );
        }
        let cache = index.encode_durable_cache().expect("cache");
        assert!(!String::from_utf8_lossy(&cache).contains(&key));
        let restored = LocalDiscoveryIndex::decode_durable_cache(&cache, "profile-a", "agent-a")
            .expect("restored");
        assert!(restored.mcp_server("analytics").is_ok());
    }

    #[test]
    fn an_mcp_server_is_named_by_entry_id_or_unambiguous_label() {
        const FIRST: &str = "11111111-1111-4111-8111-111111111111";
        const SECOND: &str = "22222222-2222-4222-8222-222222222222";
        const ACCOUNT: &str = "33333333-3333-4333-8333-333333333333";
        let mut index = LocalDiscoveryIndex::new();
        let mut add = |vault: &str, entry: &str, plaintext| {
            index
                .upsert(vault, entry, 1, envelope_digest(1), plaintext)
                .expect("upsert");
        };
        add("vault-a", FIRST, mcp_server("analytics"));
        add("vault-b", ACCOUNT, account("billing", "alice"));
        assert_eq!(
            index.mcp_server("analytics").expect("label"),
            ("vault-a".to_owned(), FIRST.to_owned())
        );
        assert!(index.mcp_server(&FIRST.to_uppercase()).is_ok());
        for other in ["billing", ACCOUNT, "Analytics", "analytic", SECOND] {
            assert!(matches!(
                index.mcp_server(other),
                Err(crate::RuntimeError::McpServerNotFound)
            ));
        }
        index
            .upsert(
                "vault-b",
                SECOND,
                1,
                envelope_digest(1),
                mcp_server("analytics"),
            )
            .expect("upsert");
        let error = index
            .mcp_server("analytics")
            .expect_err("ambiguous")
            .to_string();
        assert!(error.contains(FIRST) && error.contains(SECOND), "{error}");
    }

    #[test]
    fn local_search_distinguishes_accounts_using_only_approved_fields() {
        let mut index = LocalDiscoveryIndex::new();
        index
            .upsert(
                "11111111-1111-4111-8111-111111111111",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                1,
                envelope_digest(1),
                account("Production", "alice"),
            )
            .unwrap();
        index
            .upsert(
                "11111111-1111-4111-8111-111111111111",
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                1,
                envelope_digest(1),
                account("Production", "bob"),
            )
            .unwrap();
        let alice = index.search("alice", None, None).unwrap();
        assert_eq!(alice.items.len(), 1);
        assert_eq!(
            alice.items[0].entry_id,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        );
        assert_eq!(alice.items[0].agent_fields[1].value, "alice");
    }

    fn with_sign_in(mut plaintext: DiscoveryPlaintext, value: &str) -> DiscoveryPlaintext {
        plaintext.fields.push(DiscoveryField {
            id: "signIn".to_owned(),
            value: value.to_owned(),
        });
        plaintext
    }

    #[test]
    fn sign_in_discovery_becomes_a_structured_provider_reference_and_survives_the_cache() {
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let linked = r#"{"entry":{"entryId":"55555555-5555-4555-8555-555555555555","vaultId":"44444444-4444-4444-8444-444444444444"},"provider":"google","schema":"palladin.signin.v1"}"#;
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault(vault_id, 1);
        for (entry_id, plaintext) in [
            (
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                with_sign_in(account("Linked", "alice"), linked),
            ),
            (
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                with_sign_in(
                    account("Provider only", "bob"),
                    r#"{"entry":null,"provider":"apple","schema":"palladin.signin.v1"}"#,
                ),
            ),
        ] {
            index
                .upsert(vault_id, entry_id, 1, envelope_digest(1), plaintext)
                .unwrap();
        }
        let encoded = index.encode_durable_cache().expect("encode cache");
        let restored = LocalDiscoveryIndex::decode_durable_cache(&encoded, "profile-a", "agent-a")
            .expect("decode cache");

        let items = restored.search("example.com", None, None).unwrap().items;
        let linked = items[0].sign_in_method.as_ref().expect("linked method");
        assert_eq!(linked.provider, "google");
        let provider_entry = linked.provider_entry.as_ref().expect("provider Entry");
        assert_eq!(
            provider_entry.vault_id,
            "44444444-4444-4444-8444-444444444444"
        );
        assert_eq!(
            provider_entry.entry_id,
            "55555555-5555-4555-8555-555555555555"
        );
        let provider_only = items[1].sign_in_method.as_ref().expect("provider method");
        assert_eq!(provider_only.provider, "apple");
        assert!(provider_only.provider_entry.is_none());
        assert!(items.iter().all(|item| {
            item.agent_fields
                .iter()
                .all(|field| field.label != "signIn")
        }));
        let rendered = serde_json::to_value(&items[0]).unwrap();
        assert_eq!(
            rendered["signInMethod"]["providerEntry"]["vaultId"],
            provider_entry.vault_id
        );
    }

    #[test]
    fn collection_discovery_exposes_all_choices_without_a_singleton() {
        let mut plaintext = account("Service", "alice");
        plaintext.fields.push(DiscoveryField { id: "signInMethods".into(), value: serde_json::json!({
            "schema": "palladin.signin.v2", "methods": [
                {"id":"custom:11111111-1111-4111-8111-111111111111", "provider":"google", "entry":null},
                {"id":"custom:22222222-2222-4222-8222-222222222222", "provider":"google", "entry":null}
            ]
        }).to_string() });
        let mut index = LocalDiscoveryIndex::new();
        index
            .upsert(
                "11111111-1111-4111-8111-111111111111",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                1,
                envelope_digest(1),
                plaintext,
            )
            .unwrap();
        let result = index.search("service", None, None).unwrap();
        let item = serde_json::to_value(&result.items[0]).unwrap();
        assert_eq!(item["signInMethods"].as_array().map(Vec::len), Some(2));
        assert!(item.get("signInMethod").is_none());
        assert!(
            result.items[0]
                .agent_fields
                .iter()
                .all(|f| f.label != "signInMethods")
        );
    }

    #[test]
    fn collection_decoder_matches_shared_protocol_vectors() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/federated-signin/v2/fixtures.json"
        ))
        .unwrap();
        for (kind, expected) in [("positive", true), ("negative", false)] {
            for fixture in fixtures[kind].as_array().unwrap() {
                let fields = [palladin_api::AgentVisibleField {
                    label: "signInMethods".into(),
                    value: fixture.to_string(),
                }];
                let methods = super::sign_in_methods("credential", &fields);
                assert_eq!(!methods.is_empty(), expected, "{fixture}");
                assert!(super::sign_in_methods("key", &fields).is_empty());
                if expected {
                    assert_eq!(methods.len(), fixture["methods"].as_array().unwrap().len());
                }
            }
        }
    }

    #[test]
    fn collection_preserves_uppercase_legacy_stable_id() {
        let fields = [palladin_api::AgentVisibleField { label:"signInMethods".into(), value:json!({
            "schema":"palladin.signin.v2", "methods":[{
                "id":"custom:AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "provider":"google", "entry":null
            }]
        }).to_string() }];
        let methods = super::sign_in_methods("credential", &fields);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].id, "custom:AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA");
    }

    #[test]
    fn collection_larger_than_a_singleton_survives_discovery_and_cache() {
        let methods: Vec<_> = (1..=64)
            .map(|n| {
                json!({
                    "id":format!("custom:{n:08x}-1111-4111-8111-111111111111"),
                    "provider":"microsoft", "entry":{
                        "vaultId":"44444444-4444-4444-8444-444444444444",
                        "entryId":"55555555-5555-4555-8555-555555555555"
                    }
                })
            })
            .collect();
        let value = json!({"schema":"palladin.signin.v2","methods":methods}).to_string();
        assert!(value.len() > 2048);
        let mut plaintext = account("Service", "alice");
        plaintext.fields.push(DiscoveryField {
            id: "signInMethods".into(),
            value,
        });
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault("11111111-1111-4111-8111-111111111111", 1);
        index
            .upsert(
                "11111111-1111-4111-8111-111111111111",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                1,
                envelope_digest(1),
                plaintext,
            )
            .unwrap();
        let cache = index.encode_durable_cache().unwrap();
        let restored =
            LocalDiscoveryIndex::decode_durable_cache(&cache, "profile-a", "agent-a").unwrap();
        assert_eq!(
            restored.search("service", None, None).unwrap().items[0]
                .sign_in_methods
                .len(),
            64
        );
        let mut oversized = account("Service", "alice");
        oversized.fields.push(DiscoveryField {
            id: "signInMethods".into(),
            value: "x".repeat(16 * 1024),
        });
        assert!(oversized.validate().is_err());
        let legacy = with_sign_in(account("Legacy", "alice"), &"x".repeat(2049));
        assert!(legacy.validate().is_err());
    }

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    /// Uses a capability, a field shape and a property this runtime does not know.
    fn future_payload(entry_type: &str) -> serde_json::Value {
        json!({
            "schema": "palladin.agent-discovery.v1",
            "agentLabel": "Future entry",
            "capabilities": ["call"],
            "fields": [
                {"id": "future.catalogKey", "value": "synthetic-key-material"},
                {"id": "future.tools", "value": ["list"], "kind": "tools"}
            ],
            "entryType": entry_type,
            "futureProperty": {"version": 2}
        })
    }

    fn future_entry() -> DiscoveryPlaintext {
        DiscoveryPlaintext::parse(future_payload("futureType").to_string().as_bytes())
            .expect("discovery fixture")
    }

    fn index_with(entries: Vec<DiscoveryPlaintext>) -> LocalDiscoveryIndex {
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault(VAULT, 1);
        let heads = entries
            .into_iter()
            .enumerate()
            .map(|(position, entry)| (format!("entry-{position}"), 1, envelope_digest(1), entry))
            .collect();
        index.replace_vault(VAULT, heads).expect("snapshot");
        index.mark_applied(VAULT, "12".to_owned());
        index
    }

    #[test]
    fn an_unknown_entry_type_is_listed_by_name_only_next_to_known_entries() {
        let mut card = account("Company card", "alice");
        card.capabilities = vec!["inject".to_owned()];
        card.entry_type = "creditCard".to_owned();
        let index = index_with(vec![account("Service", "alice"), future_entry(), card]);
        for (label, unsupported) in [
            ("service", false),
            ("future entry", true),
            ("company card", false),
        ] {
            let found = index.search(label, None, None).unwrap().items;
            assert_eq!(found.len(), 1, "{label}");
            assert_eq!(found[0].unsupported_entry_type, unsupported, "{label}");
        }
        let item = &index.search("future entry", None, None).unwrap().items[0];
        assert!(item.agent_fields.is_empty() && item.url_domain.is_none());
        for hidden in ["synthetic-key-material", "future.catalogKey"] {
            assert!(index.search(hidden, None, None).unwrap().items.is_empty());
            let cache = index.encode_durable_cache().unwrap();
            assert!(!String::from_utf8_lossy(&cache).contains(hidden));
        }
        assert!(index.is_unsupported(VAULT, "entry-1"));
        assert!(!index.is_unsupported(VAULT, "entry-0"));
    }

    #[test]
    fn every_entry_type_of_the_crypto_core_is_handled() {
        for entry_type in palladin_crypto::vault_plaintext::ENTRY_TYPES {
            // A bank account is never discoverable or granted to an Agent on its own,
            // so it stays an unsupported type that is refused before any request.
            let handled = entry_type != "bankAccount";
            assert_eq!(
                super::is_known_entry_type(entry_type),
                handled,
                "{entry_type}"
            );
        }
    }

    #[test]
    fn only_a_well_formed_unknown_type_skips_the_strict_contract() {
        assert!(future_entry().validate().is_ok());
        for known in ["key", "credential", "script", "creditCard"] {
            let payload = future_payload(known).to_string();
            assert!(
                DiscoveryPlaintext::parse(payload.as_bytes()).is_err(),
                "{known}"
            );
        }
        let mut known = account("Service", "alice");
        known.capabilities.clear();
        assert!(known.validate().is_err());
        for name in [
            "",
            "FutureType",
            "future type",
            "future-type",
            &"a".repeat(65),
        ] {
            let payload = future_payload(name).to_string();
            let entry = DiscoveryPlaintext::parse(payload.as_bytes()).expect("name");
            assert!(entry.validate().is_err(), "{name}");
        }
        for (property, value) in [
            ("schema", "palladin.agent-discovery.v2"),
            ("agentLabel", " "),
        ] {
            let mut payload = future_payload("futureType");
            payload[property] = json!(value);
            let entry = DiscoveryPlaintext::parse(payload.to_string().as_bytes()).expect("name");
            assert!(entry.validate().is_err(), "{property}");
        }
    }

    /// Metadata exactly as `palladin-crypto` publishes it, with every field an Entry of this
    /// type may expose in Discovery.
    fn published_by_core(
        entry_type: &str,
        content: serde_json::Value,
        discoverable_fields: &[&str],
        private_fields: &[&str],
    ) -> Vec<u8> {
        let mut access = json!({
            "memberLabel": "never", "agentLabel": "discovery", "description": "discovery",
            "icon": "never", "color": "never", "entryType": "discovery", "notes": "never"
        });
        for field in discoverable_fields {
            access[*field] = json!("discovery");
        }
        for field in private_fields {
            access[*field] = json!("never");
        }
        let secret = palladin_crypto::vault_plaintext::checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1",
            "memberLabel": entry_type, "agentLabel": format!("Synthetic {entry_type}"),
            "discoverable": true, "description": "d".repeat(4096),
            "icon": null, "color": null, "entryType": entry_type,
            "agentFieldAccess": access, "content": content
        }))
        .unwrap_or_else(|error| panic!("{entry_type}: {error}"));
        palladin_crypto::vault_plaintext::project_agent_discovery(&secret)
            .expect("projection")
            .expect("discoverable")
            .to_canonical_bytes()
            .expect("canonical JSON")
            .to_vec()
    }

    #[test]
    fn search_accepts_every_entry_type_the_crypto_core_publishes() {
        let published = [
            published_by_core(
                "key",
                json!({"value": "synthetic", "notes": null, "customFields": []}),
                &[],
                &["key.value"],
            ),
            published_by_core(
                "credential",
                json!({
                    "username": "alice", "password": "synthetic", "url": "https://example.com",
                    "urlDomain": "example.com", "totp": null, "notes": null, "customFields": []
                }),
                &["credential.username", "credential.urlDomain"],
                &["credential.password", "credential.url", "credential.totp"],
            ),
            published_by_core(
                "script",
                json!({
                    "source": "true", "interpreter": "bash", "refs": [], "notes": null,
                    "customFields": [],
                    "execution": {
                        "contractVersion": 1, "description": "Synthetic", "parameters": [],
                        "returnResultToAgent": true
                    }
                }),
                &["script.interpreter"],
                &["script.source", "script.refs"],
            ),
            published_by_core(
                "creditCard",
                json!({
                    "cardholderName": "Synthetic", "cardNumber": "4111111111111111",
                    "expiryMonth": "01", "expiryYear": "2040", "billingAddress": null,
                    "notes": null, "customFields": []
                }),
                &[],
                &[
                    "creditCard.cardholderName",
                    "creditCard.cardNumber",
                    "creditCard.expiryMonth",
                    "creditCard.expiryYear",
                    "creditCard.billingAddress",
                ],
            ),
        ];
        let index = index_with(
            published
                .iter()
                .map(|bytes| DiscoveryPlaintext::parse(bytes).expect("Discovery"))
                .collect(),
        );
        let found = index.search("synthetic", None, None).unwrap().items;
        assert_eq!(found.len(), published.len());
        for item in found {
            assert!(!item.unsupported_entry_type, "{}", item.label);
        }
    }

    #[test]
    fn a_passkey_does_not_hide_the_other_entries() {
        let passkey = json!({
            "schema": "palladin.agent-discovery.v1", "entryType": "passkey",
            "agentLabel": "Example passkey", "capabilities": ["inject"],
            "fields": [
                {"id": "passkey.rpId", "value": "example.com"},
                {"id": "passkey.username", "value": "alice"}
            ]
        });
        let index = index_with(vec![
            DiscoveryPlaintext::parse(passkey.to_string().as_bytes()).expect("Discovery"),
            account("Example service", "alice"),
        ]);
        let found = index.search("example", None, None).unwrap().items;
        assert_eq!(
            found
                .iter()
                .map(|item| (item.label.as_str(), item.unsupported_entry_type))
                .collect::<Vec<_>>(),
            [("Example passkey", false), ("Example service", false)]
        );
        assert_eq!(index.passkey_rp_id(VAULT, "entry-0"), Some("example.com"));
        assert_eq!(index.passkey_rp_id(VAULT, "entry-1"), None);
    }

    #[test]
    fn the_cache_refetches_a_vault_once_the_runtime_knows_its_unsupported_type() {
        let cache = index_with(vec![future_entry()])
            .encode_durable_cache()
            .unwrap();
        let decode = |text: &str| {
            LocalDiscoveryIndex::decode_durable_cache(text.as_bytes(), "profile-a", "agent-a")
        };
        let text = std::str::from_utf8(&cache).unwrap();
        let same_version = decode(text).unwrap();
        assert!(same_version.is_unsupported(VAULT, "entry-0"));
        assert_eq!(same_version.applied_sequence(VAULT), Some("12"));
        let upgraded = decode(&text.replace("futureType", "credential")).unwrap();
        assert_eq!(upgraded.applied_sequence(VAULT), None);
        assert!(!upgraded.is_unsupported(VAULT, "entry-0"));
        assert!(decode(&text.replace(r#","unsupported":true"#, "")).is_err());
    }

    #[test]
    fn malformed_collection_never_falls_back_or_leaks_raw_fields() {
        let id = "custom:11111111-1111-4111-8111-111111111111";
        let method = json!({"id":id,"provider":"google","entry":null});
        for value in [
            json!({"schema":"palladin.signin.v3","methods":[method.clone()]}),
            json!({"schema":"palladin.signin.v2","methods":[method.clone(),method.clone()]}),
            json!({"schema":"palladin.signin.v2","methods":[{"id":"hidden","provider":"google","entry":null}]}),
            json!({"schema":"palladin.signin.v2","methods":[{"id":id,"provider":"google","entry":null,"account":"private@example.test"}]}),
            json!({"schema":"palladin.signin.v2","methods":[]}),
        ] {
            let mut plaintext = with_sign_in(
                account("Service", "alice"),
                r#"{"schema":"palladin.signin.v1","provider":"apple","entry":null}"#,
            );
            plaintext.fields.push(DiscoveryField {
                id: "signInMethods".into(),
                value: value.to_string(),
            });
            let mut index = LocalDiscoveryIndex::new();
            index
                .upsert(
                    "11111111-1111-4111-8111-111111111111",
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    1,
                    envelope_digest(1),
                    plaintext,
                )
                .unwrap();
            let item = index.search("service", None, None).unwrap().items.remove(0);
            assert!(item.sign_in_method.is_none());
            assert!(item.sign_in_methods.is_empty());
            assert!(
                item.agent_fields
                    .iter()
                    .all(|f| !matches!(f.label.as_str(), "signIn" | "signInMethods"))
            );
        }
    }

    #[test]
    fn malformed_sign_in_discovery_is_ignored_without_failing_the_entry() {
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let malformed = [
            r#"{"entry":null,"provider":"myspace","schema":"palladin.signin.v1"}"#,
            r#"{"entry":null,"provider":"google","schema":"palladin.signin.v2"}"#,
            r#"{"provider":"google","schema":"palladin.signin.v1"}"#,
            r#"{"account":"a@b.c","entry":null,"provider":"google","schema":"palladin.signin.v1"}"#,
            r#"{"entry":{"entryId":"not-a-uuid","vaultId":"44444444-4444-4444-8444-444444444444"},"provider":"google","schema":"palladin.signin.v1"}"#,
            r#"{"entry":{"entryId":"55555555-5555-4555-8555-55555555555A","vaultId":"44444444-4444-4444-8444-444444444444"},"provider":"google","schema":"palladin.signin.v1"}"#,
            r#"{"entry":{"entryId":"55555555-5555-0555-8555-555555555555","vaultId":"44444444-4444-4444-8444-444444444444"},"provider":"google","schema":"palladin.signin.v1"}"#,
            "google",
        ];
        for value in malformed {
            let mut index = LocalDiscoveryIndex::new();
            index
                .upsert(
                    vault_id,
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    1,
                    envelope_digest(1),
                    with_sign_in(account("Service", "alice"), value),
                )
                .expect("the Entry itself stays valid");
            let items = index.search("service", None, None).unwrap().items;
            assert_eq!(items.len(), 1, "{value}");
            assert!(items[0].sign_in_method.is_none(), "{value}");
            assert!(
                items[0]
                    .agent_fields
                    .iter()
                    .all(|field| field.label != "signIn"),
                "{value}"
            );
        }
    }

    #[test]
    fn script_discovery_exposes_only_description_schema_revision_and_policy() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let entry_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        index
            .upsert(vault_id, entry_id, 7, envelope_digest(7), script(true))
            .expect("Script discovery");

        let result = index.search("users", None, None).expect("search");
        let item = result.items.first().expect("Script result");
        let execution = item.script_execution.as_ref().expect("execution metadata");
        assert_eq!(
            item.description.as_deref(),
            Some("Returns active users for a region.")
        );
        assert_eq!(execution.script_revision, "7");
        assert_eq!(execution.parameters[0].name, "limit");
        assert!(execution.return_result_to_agent);
        let serialized = serde_json::to_string(item).expect("search JSON");
        assert!(!serialized.contains("scriptSource"));
        assert!(!serialized.contains("references"));
        assert!(!serialized.contains("resolved"));
    }

    #[test]
    fn script_metadata_survives_the_encrypted_cache_model_and_legacy_scripts_fail_closed() {
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let current_entry = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let legacy_entry = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault(vault_id, 1);
        index
            .upsert(vault_id, current_entry, 7, envelope_digest(7), script(true))
            .expect("current Script");
        index
            .upsert(vault_id, legacy_entry, 2, envelope_digest(2), script(false))
            .expect("legacy Script remains discoverable");

        let cache = index.encode_durable_cache().expect("cache");
        let restored = LocalDiscoveryIndex::decode_durable_cache(&cache, "profile-a", "agent-a")
            .expect("restore");
        assert_eq!(
            restored
                .script_execution(vault_id, current_entry)
                .expect("metadata")
                .description,
            "Returns active users for a region."
        );
        assert!(matches!(
            restored.script_execution(vault_id, legacy_entry),
            Err(crate::RuntimeError::ScriptExecutionMetadataUnavailable)
        ));
    }

    #[test]
    fn inject_metadata_requires_the_exact_discovery_revision() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let entry_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        index
            .upsert(
                vault_id,
                entry_id,
                7,
                envelope_digest(7),
                account("Production", "alice"),
            )
            .unwrap();

        assert_eq!(
            index
                .field_at_revision(vault_id, entry_id, 7, "credential.username")
                .unwrap()
                .as_deref(),
            Some("alice")
        );
        assert!(matches!(
            index.field_at_revision(vault_id, entry_id, 6, "credential.username"),
            Err(crate::RuntimeError::DiscoveryRevisionMismatch)
        ));
    }

    #[test]
    fn tombstones_and_query_bound_cursors_fail_closed() {
        let mut index = LocalDiscoveryIndex::new();
        for (suffix, entry_id) in [
            ("alice", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            ("bob", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            ("carol", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
        ] {
            index
                .upsert(
                    "11111111-1111-4111-8111-111111111111",
                    entry_id,
                    1,
                    envelope_digest(1),
                    account("Example", suffix),
                )
                .unwrap();
        }
        let first = index.search("example", None, Some(1)).unwrap();
        let cursor = first.next_cursor.unwrap();
        assert!(index.search("different", Some(&cursor), Some(1)).is_err());
        let mut reconstructed = LocalDiscoveryIndex::new();
        for (suffix, entry_id) in [
            ("alice", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            ("bob", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            ("carol", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
        ] {
            reconstructed
                .upsert(
                    "11111111-1111-4111-8111-111111111111",
                    entry_id,
                    1,
                    envelope_digest(1),
                    account("Example", suffix),
                )
                .unwrap();
        }
        assert_eq!(
            reconstructed
                .search("example", Some(&cursor), Some(1))
                .unwrap()
                .items[0]
                .entry_id,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        );
        index.remove(
            "11111111-1111-4111-8111-111111111111",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        );
        assert!(index.search("alice", None, None).unwrap().items.is_empty());
    }

    #[test]
    fn replayed_discovery_revisions_cannot_replace_or_resurrect_a_head() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let entry_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        index
            .upsert(
                vault_id,
                entry_id,
                2,
                envelope_digest(2),
                account("Current", "alice"),
            )
            .expect("current head");

        assert!(
            index
                .upsert(
                    vault_id,
                    entry_id,
                    1,
                    envelope_digest(1),
                    account("Replayed", "mallory"),
                )
                .is_err()
        );
        assert!(
            index
                .upsert(
                    vault_id,
                    entry_id,
                    2,
                    envelope_digest(2),
                    account("Duplicate", "mallory"),
                )
                .is_err()
        );
        assert_eq!(index.search("alice", None, None).unwrap().items.len(), 1);

        index.remove(vault_id, entry_id);
        assert!(
            index
                .upsert(
                    vault_id,
                    entry_id,
                    2,
                    envelope_digest(2),
                    account("Resurrected", "mallory"),
                )
                .is_err()
        );
        index
            .upsert(
                vault_id,
                entry_id,
                3,
                envelope_digest(3),
                account("Recreated", "alice"),
            )
            .expect("strictly newer head");
    }

    #[test]
    fn same_vdk_resnapshot_preserves_revision_high_water_marks() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let entry_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        index.prepare_vault(vault_id, 7);
        index
            .upsert(
                vault_id,
                entry_id,
                2,
                envelope_digest(2),
                account("Current", "alice"),
            )
            .expect("current head");
        index.mark_applied(vault_id, "12".to_owned());
        index.require_resnapshot(vault_id);

        assert!(
            index
                .replace_vault(
                    vault_id,
                    vec![(
                        entry_id.to_owned(),
                        1,
                        envelope_digest(1),
                        account("Replayed", "mallory"),
                    )],
                )
                .is_err()
        );
        assert_eq!(index.search("alice", None, None).unwrap().items.len(), 1);

        index
            .replace_vault(
                vault_id,
                vec![(
                    entry_id.to_owned(),
                    2,
                    envelope_digest(2),
                    account("Current", "alice"),
                )],
            )
            .expect("the already authenticated current head can rebuild the snapshot");
        assert_eq!(index.search("alice", None, None).unwrap().items.len(), 1);
        assert!(
            index
                .search("mallory", None, None)
                .unwrap()
                .items
                .is_empty()
        );

        index.clear_live_heads_and_cursors();
        assert!(index.search("alice", None, None).unwrap().items.is_empty());
        index
            .replace_vault(
                vault_id,
                vec![(
                    entry_id.to_owned(),
                    2,
                    envelope_digest(2),
                    account("Current", "alice"),
                )],
            )
            .expect("the same authenticated envelope can rebuild a cleared live head");
        index.clear_live_heads_and_cursors();
        assert!(
            index
                .replace_vault(
                    vault_id,
                    vec![(
                        entry_id.to_owned(),
                        2,
                        envelope_digest(9),
                        account("Substituted", "mallory"),
                    )],
                )
                .is_err()
        );

        index.require_resnapshot(vault_id);
        index
            .replace_vault(vault_id, Vec::new())
            .expect("a tombstoned head is omitted from the authoritative snapshot");
        assert!(index.search("alice", None, None).unwrap().items.is_empty());
        assert!(
            index
                .upsert(
                    vault_id,
                    entry_id,
                    2,
                    envelope_digest(2),
                    account("Resurrected", "mallory"),
                )
                .is_err()
        );
        index
            .upsert(
                vault_id,
                entry_id,
                3,
                envelope_digest(3),
                account("Recreated", "alice"),
            )
            .expect("a strictly newer revision may recreate the Entry");
    }

    #[test]
    fn deactivation_purge_removes_all_discovery_heads_and_sync_state() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        index.prepare_vault(vault_id, 7);
        index
            .upsert(
                vault_id,
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                1,
                envelope_digest(1),
                account("Private account", "sentinel-user"),
            )
            .unwrap();
        index.mark_applied(vault_id, "42".into());

        index.purge();

        assert!(index.entries.is_empty());
        assert!(index.entry_checkpoints.is_empty());
        assert!(index.owner.is_none());
        assert!(index.vault_versions.is_empty());
        assert!(index.applied_sequences.is_empty());
        assert!(
            index
                .search("sentinel", None, None)
                .unwrap()
                .items
                .is_empty()
        );
    }

    #[test]
    fn changing_profile_or_agent_identity_purges_cached_discovery_state() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault(vault_id, 7);
        index
            .upsert(
                vault_id,
                "entry-a",
                1,
                envelope_digest(1),
                account("Private account", "sentinel-user"),
            )
            .unwrap();
        index.mark_applied(vault_id, "42".into());

        index.scope_to_identity("profile-b", "agent-b");

        assert!(index.entries.is_empty());
        assert!(index.entry_checkpoints.is_empty());
        assert!(index.vault_versions.is_empty());
        assert!(index.applied_sequences.is_empty());
        assert_eq!(
            index.owner,
            Some(("profile-b".to_owned(), "agent-b".to_owned()))
        );
    }

    #[test]
    fn durable_cache_round_trip_preserves_heads_tombstones_and_delta_cursor() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        let live_entry = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let deleted_entry = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        index.scope_to_identity("profile-a", "agent-a");
        index.prepare_vault(vault_id, 7);
        index
            .upsert(
                vault_id,
                live_entry,
                4,
                envelope_digest(4),
                account("Private account", "sentinel-user"),
            )
            .expect("live head");
        index
            .upsert(
                vault_id,
                deleted_entry,
                8,
                envelope_digest(8),
                account("Deleted account", "deleted-user"),
            )
            .expect("head before tombstone");
        index.remove(vault_id, deleted_entry);
        index.mark_applied(vault_id, "42".to_owned());

        let encoded = index.encode_durable_cache().expect("encode cache");
        let restored = LocalDiscoveryIndex::decode_durable_cache(&encoded, "profile-a", "agent-a")
            .expect("decode cache");

        assert_eq!(restored.applied_sequence(vault_id), Some("42"));
        assert_eq!(
            restored.search("sentinel", None, None).unwrap().items.len(),
            1
        );
        assert!(
            restored
                .search("deleted", None, None)
                .unwrap()
                .items
                .is_empty()
        );
        assert!(
            restored
                .entry_checkpoints
                .get(&(vault_id.to_owned(), deleted_entry.to_owned()))
                .is_some_and(|checkpoint| checkpoint.revision == 8 && !checkpoint.live)
        );
    }

    #[test]
    fn durable_cache_rejects_a_different_profile_or_agent_identity() {
        let mut index = LocalDiscoveryIndex::new();
        index.scope_to_identity("profile-a", "agent-a");
        let encoded = index.encode_durable_cache().expect("encode cache");

        assert!(
            LocalDiscoveryIndex::decode_durable_cache(&encoded, "profile-b", "agent-a").is_err()
        );
        assert!(
            LocalDiscoveryIndex::decode_durable_cache(&encoded, "profile-a", "agent-b").is_err()
        );
    }

    #[test]
    fn ten_thousand_head_snapshot_and_one_percent_delta_stay_bounded() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        for position in 1..=MAX_INDEX_ENTRIES {
            let entry_id = uuid::Uuid::from_u128(position as u128).to_string();
            index
                .upsert(
                    vault_id,
                    &entry_id,
                    1,
                    envelope_digest(1),
                    account("entry", &format!("account-{position}")),
                )
                .unwrap();
        }
        for position in 1..=(MAX_INDEX_ENTRIES / 100) {
            let entry_id = uuid::Uuid::from_u128(position as u128).to_string();
            index
                .upsert(
                    vault_id,
                    &entry_id,
                    2,
                    envelope_digest(2),
                    account("entry", &format!("updated-{position}")),
                )
                .unwrap();
        }

        let mut cursor = None;
        let mut pages = 0;
        let mut items = 0;
        loop {
            let page = index
                .search("entry", cursor.as_deref(), Some(MAX_PAGE_SIZE as u32))
                .unwrap();
            pages += 1;
            items += page.items.len();
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        let report = format!(
            "discovery-budget heads={MAX_INDEX_ENTRIES} delta={} pages={pages} logical-bytes={}",
            MAX_INDEX_ENTRIES / 100,
            index.logical_bytes
        );
        assert_eq!(items, MAX_INDEX_ENTRIES, "{report}");
        assert_eq!(pages, MAX_INDEX_ENTRIES / MAX_PAGE_SIZE, "{report}");
        assert!(index.logical_bytes <= MAX_LOGICAL_INDEX_BYTES, "{report}");
    }

    #[test]
    fn index_budget_rejection_is_atomic() {
        let mut index = LocalDiscoveryIndex::new();
        let vault_id = "11111111-1111-4111-8111-111111111111";
        for position in 1..=MAX_INDEX_ENTRIES {
            index
                .upsert(
                    vault_id,
                    &uuid::Uuid::from_u128(position as u128).to_string(),
                    1,
                    envelope_digest(1),
                    account("entry", "bounded"),
                )
                .unwrap();
        }
        let bytes = index.logical_bytes;

        assert!(
            index
                .upsert(
                    vault_id,
                    &uuid::Uuid::from_u128((MAX_INDEX_ENTRIES + 1) as u128).to_string(),
                    1,
                    envelope_digest(1),
                    account("entry", "overflow"),
                )
                .is_err()
        );
        assert_eq!(index.entries.len(), MAX_INDEX_ENTRIES);
        assert_eq!(index.logical_bytes, bytes);
    }

    #[test]
    fn vdk_version_loss_purges_cached_plaintext_and_sync_cursor() {
        let mut index = LocalDiscoveryIndex::new();
        assert!(!index.prepare_vault("vault-a", 6));
        index
            .upsert(
                "vault-a",
                "entry-a",
                1,
                envelope_digest(1),
                account("Production", "alice"),
            )
            .unwrap();
        index.mark_applied("vault-a", "12".to_owned());
        assert!(index.prepare_vault("vault-a", 6));
        assert!(!index.prepare_vault("vault-a", 7));
        assert!(index.applied_sequence("vault-a").is_none());
        assert!(index.entry_checkpoints.is_empty());
        assert!(index.search("alice", None, None).unwrap().items.is_empty());
    }
}
