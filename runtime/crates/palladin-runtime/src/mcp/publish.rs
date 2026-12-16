//! Keeps the catalog that the members see in step with the tools of an MCP server (contract
//! section 4.3): published where changes need no approval, proposed where they do.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use palladin_api::{ApiError, McpCatalogChanges, McpRejection};
use palladin_crypto::mcp_objects::{self, McpDocument, McpObjectContext};
use secrecy::ExposeSecret;
use time::format_description::well_known::Rfc3339;

use super::access::revision;
use super::catalog::{Difference, ToolList};
use super::servers::{Connection, Deadline, McpServers, Opened};
use super::{McpFailure, Stop, off_thread};
use crate::discovery::LocalDiscoveryIndex;
use crate::{McpAuditReport, RuntimeError, RuntimeOperation, RuntimeSession};

/// Other clients may change the catalog at the same time, but not again and again.
const MAX_ATTEMPTS: usize = 3;
/// Calls never wait for this, but the end of a command does.
const SYNC_TIMEOUT: Duration = Duration::from_secs(10);

/// One complete answer of a server to `tools/list`.
pub(super) struct Listed {
    /// The raw responses: they take less memory than parsed tools while they wait.
    pub(super) pages: Vec<String>,
    pub(super) protocol_version: String,
}

impl RuntimeSession<'_> {
    /// Sends what the calls of this process left to report: audit events and changed tools.
    /// Only the audit counts for the result, because the next list shows the tools again.
    pub async fn report_mcp_activity(
        &self,
        servers: &McpServers,
    ) -> Result<McpAuditReport, RuntimeError> {
        let report = self.send_mcp_audit().await?;
        self.share_clock(servers);
        for (_, connection) in servers.connections_of(&self.profile.identity_id) {
            let synchronized = self.sync_mcp_catalog(&connection);
            let _ = tokio::time::timeout(SYNC_TIMEOUT, synchronized).await;
        }
        self.ensure_authorized()?;
        Ok(report)
    }

    /// Those of `tools` that the catalog of the members does not list. `None` when this Agent
    /// cannot read one: the server is not discoverable, or something failed.
    pub async fn unknown_mcp_tools(
        &self,
        server: &str,
        vault: Option<&str>,
        tools: &[&str],
    ) -> Option<Vec<String>> {
        self.ensure_operation(RuntimeOperation::McpRequest).ok()?;
        let listed = tokio::time::timeout(SYNC_TIMEOUT, self.catalog_tool_names(server, vault));
        let listed = listed.await.ok()?.ok()?;
        let unknown = tools.iter().filter(|tool| !listed.contains(**tool));
        Some(unknown.map(|tool| (*tool).to_owned()).collect())
    }

    /// Opens the catalog with the key from Discovery, as an Agent without a grant can. The key is
    /// in no cache, so the Vault is read once more.
    async fn catalog_tool_names(
        &self,
        server: &str,
        vault: Option<&str>,
    ) -> Result<BTreeSet<String>, Stop> {
        let target = self.resolve_mcp_target(server, vault).await?;
        let (vault_id, entry_id) = target.ids();
        let batch = self.prepare_manifest_batch(self.api.list_vault_manifests().await?)?;
        let item = batch
            .items
            .iter()
            .find(|item| item.manifest.vault_id == vault_id)
            .ok_or(RuntimeError::McpServerNotFound)?;
        let mut index = LocalDiscoveryIndex::with_catalog_keys();
        self.sync_discovery_vault(&vault_id, item.manifest.vdk_version, &item.vdk, &mut index)
            .await?;
        let key = index
            .catalog_key(&vault_id, &entry_id)
            .ok_or(RuntimeError::McpServerNotFound)?;
        let response = self.api.get_mcp_catalog(&vault_id, &entry_id).await?;
        let catalog_revision = revision(Some(&response.catalog_revision))?;
        let catalog = mcp_objects::open_object(
            &mcp_objects::decode_key(key.expose_secret())?,
            &McpObjectContext::catalog(target.scope, catalog_revision),
            &response.catalog,
        )?;
        let tools = catalog.as_value()["tools"].as_array();
        let names = tools
            .into_iter()
            .flatten()
            .map(|tool| tool["name"].as_str());
        Ok(names.flatten().map(str::to_owned).collect())
    }

    /// The catalog that a member approved. Anything else means that a member has to look first.
    pub(super) async fn approved_mcp_catalog(
        &self,
        connection: &Connection,
        opened: &Opened,
    ) -> Result<Arc<McpDocument>, Stop> {
        let pending = || Stop::from(McpFailure::approval_pending());
        let approved = opened.access.approved_catalog().ok_or_else(pending)?;
        let known = connection.catalog(|catalog| catalog.stored.clone());
        // `catalogRef` and the digest name exactly what was approved, whatever its revision.
        if let Some((_, document)) = known
            && document.as_value()["catalogRef"] == approved.catalog_ref
            && mcp_objects::approved_tools_digest(&document.as_value()["tools"])?
                == approved.tools_digest
        {
            return Ok(document);
        }
        let (vault_id, entry_id) = opened.target.ids();
        let response = self.api.get_mcp_catalog(&vault_id, &entry_id).await?;
        let catalog_revision = revision(Some(&response.catalog_revision))?;
        let document = mcp_objects::open_approved_catalog(
            &opened.access.catalog_key,
            &McpObjectContext::catalog(opened.target.scope, catalog_revision),
            &response.catalog,
            approved,
        );
        let Ok(document) = document else {
            // A member may have approved a newer catalog since the policy was read.
            connection.recheck();
            return Err(pending());
        };
        let document = Arc::new(document);
        connection.catalog(|catalog| {
            catalog.stored = Some((catalog_revision, Arc::clone(&document)));
        });
        Ok(document)
    }

    /// Compares the newest tool list with the stored catalog and publishes or proposes the
    /// difference. What cannot be sent now is compared again after the next list.
    async fn sync_mcp_catalog(&self, connection: &Connection) -> Result<(), Stop> {
        let Some(opened) = connection.opened() else {
            return Ok(());
        };
        let wait = connection.catalog(|catalog| catalog.propose_after);
        if wait.is_some_and(|wait| !wait.passed()) {
            return Ok(());
        }
        let Some(listed) = connection.catalog(|catalog| catalog.listed.take()) else {
            return Ok(());
        };
        let synchronized = self
            .send_catalog_changes(connection, &opened, &listed)
            .await;
        if synchronized.is_err() {
            connection.catalog(|catalog| {
                catalog.listed.get_or_insert(listed);
            });
        }
        synchronized
    }

    async fn send_catalog_changes(
        &self,
        connection: &Connection,
        opened: &Opened,
        listed: &Arc<Listed>,
    ) -> Result<(), Stop> {
        let access = &opened.access;
        let bytes = listed.pages.iter().map(String::len).sum::<usize>();
        let now = self
            .palladin_time()
            .replace_nanosecond(0)
            .ok()
            .and_then(|now| now.format(&Rfc3339).ok())
            .ok_or(RuntimeError::Clock)?;
        for _ in 0..MAX_ATTEMPTS {
            let (base, stored) = if access.requires_approval {
                // Only what a member approved can be the base of a proposal.
                let stored = self.approved_mcp_catalog(connection, opened).await?;
                let base = connection.catalog(|catalog| catalog.stored.clone());
                (
                    base.map_or(access.catalog_revision, |(base, _)| base),
                    stored,
                )
            } else {
                self.stored_mcp_catalog(connection, opened).await?
            };
            let (list, access_of_list) = (Arc::clone(listed), Arc::clone(access));
            let at = now.clone();
            let difference = off_thread(bytes, move || {
                ToolList::read(&list.pages)?
                    .difference(
                        &stored,
                        &list.protocol_version,
                        &access_of_list.references,
                        &at,
                    )
                    .map_err(|_| McpFailure::invalid_package())
            })
            .await?;
            let Some(difference) = difference else {
                return Ok(());
            };
            // Agents without a grant can read the catalog. A list that shows a secret is refused
            // before it comes here; this covers a secret that was renewed since.
            if connection.protected(opened).occur_in(&difference.document) {
                return Ok(());
            }
            let settled = connection.catalog(|catalog| catalog.settled_ref.clone());
            if access.requires_approval && settled.as_ref() == Some(&difference.catalog_ref) {
                return Ok(());
            }
            match self.send_difference(opened, base, &difference).await {
                Ok(()) | Err(ApiError::McpRejected(McpRejection::CatalogRejected)) => {
                    connection.catalog(|catalog| {
                        catalog.settled_ref = Some(difference.catalog_ref);
                        if !access.requires_approval {
                            catalog.stored = None;
                        }
                    });
                    return Ok(());
                }
                Err(ApiError::McpRejected(McpRejection::CatalogStale)) => {
                    connection.catalog(|catalog| catalog.stored = None);
                }
                // A member turned the approval of changes on or off.
                Err(ApiError::McpRejected(
                    McpRejection::CatalogApprovalRequired | McpRejection::CatalogAutoApproved,
                )) => {
                    connection.recheck();
                    return Ok(());
                }
                Err(error) => {
                    if let ApiError::McpRejected(
                        McpRejection::ProposalLimit {
                            retry_after_seconds,
                        }
                        | McpRejection::RateLimited {
                            retry_after_seconds,
                        },
                    ) = error
                    {
                        let wait = Duration::from_secs(retry_after_seconds);
                        connection.catalog(|catalog| {
                            catalog.propose_after = Some(Deadline::after(wait));
                        });
                    }
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }

    async fn send_difference(
        &self,
        opened: &Opened,
        base: u64,
        difference: &Difference,
    ) -> Result<(), ApiError> {
        let (vault_id, entry_id) = opened.target.ids();
        let scope = opened.target.scope;
        let approval = opened.access.requires_approval;
        let context = if approval {
            McpObjectContext::catalog_proposal(scope, base)
        } else {
            base.checked_add(1)
                .map(|next| McpObjectContext::catalog(scope, next))
                .ok_or(palladin_crypto::CryptoError::InvalidDescriptor)
        };
        let envelope = context
            .and_then(|context| {
                let document = difference.document.clone();
                mcp_objects::seal_object(&opened.access.catalog_key, &context, document)
            })
            .map_err(|_| ApiError::InvalidInput)?;
        let (base, catalog_ref) = (base.to_string(), &difference.catalog_ref);
        let changes: &McpCatalogChanges = &difference.changes;
        if approval {
            self.api
                .propose_mcp_catalog(&vault_id, &entry_id, &base, catalog_ref, &envelope, changes)
                .await
        } else {
            self.api
                .publish_mcp_catalog(&vault_id, &entry_id, &base, catalog_ref, &envelope, changes)
                .await
        }
    }

    async fn stored_mcp_catalog(
        &self,
        connection: &Connection,
        opened: &Opened,
    ) -> Result<(u64, Arc<McpDocument>), Stop> {
        let known = connection.catalog(|catalog| catalog.stored.clone());
        if let Some(known) = known.filter(|(known, _)| *known >= opened.access.catalog_revision) {
            return Ok(known);
        }
        let (vault_id, entry_id) = opened.target.ids();
        let response = self.api.get_mcp_catalog(&vault_id, &entry_id).await?;
        let catalog_revision = revision(Some(&response.catalog_revision))?;
        let document = mcp_objects::open_object(
            &opened.access.catalog_key,
            &McpObjectContext::catalog(opened.target.scope, catalog_revision),
            &response.catalog,
        )?;
        let stored = (catalog_revision, Arc::new(document));
        connection.catalog(|catalog| catalog.stored = Some(stored.clone()));
        Ok(stored)
    }
}
