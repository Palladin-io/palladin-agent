//! One MCP server for a long-running `palladin mcp serve --entry`, and the lists a model may see.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use palladin_crypto::mcp_objects::McpDocument;
use palladin_mcp_upstream::{UpstreamClient, UpstreamError, has_valid_param_headers};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::access::{McpAccess, ProtectedLiterals, upstream_failure};
use super::catalog::{OfferedTool, ToolList};
use super::foreign::passed_on;
use super::publish::Listed;
use super::renewal::Why;
use super::servers::{Connection, Opened, ServerName};
use super::{
    CallError, McpCallOutcome, McpCallRequest, McpFailure, McpServers, Stop, UpstreamTools,
    off_thread,
};
use crate::discovery::McpServerSummary;
use crate::{
    InvocationSurface, McpAuditReport, OperationConnection, OperationDescriptor, RuntimeError,
    RuntimeOperation, RuntimeService, RuntimeSession, SecretStore,
};

/// One server as the configuration of MCP clients needs it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpServerAccess {
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    /// `None` for a server that Discovery does not show.
    pub label: Option<String>,
    /// `None` when Palladin did not say.
    pub granted: Option<bool>,
}

/// What a client may be told about the tools of one server.
#[derive(Debug)]
pub enum McpToolsOutcome {
    /// `tools/list` definitions that the grant covers.
    Listed(Vec<Value>),
    Failed(McpFailure),
}

impl RuntimeSession<'_> {
    /// The MCP servers this Agent can discover. It may have no access to them.
    pub async fn list_mcp_servers(&self) -> Result<Vec<McpServerSummary>, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpTools)?;
        let (_, servers) = self
            .read_synced_discovery(|index| index.mcp_servers())
            .await?;
        self.ensure_authorized()?;
        Ok(servers)
    }

    /// The servers of Discovery and those of `known`, and whether this Agent may use them. It
    /// asks once for each server.
    pub async fn mcp_server_access(
        &self,
        known: &[(Uuid, Uuid)],
    ) -> Result<Vec<McpServerAccess>, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpTools)?;
        let (_, discovered) = self
            .read_synced_discovery(|index| index.mcp_servers())
            .await?;
        let mut servers = BTreeMap::new();
        for server in discovered {
            if let (Ok(vault), Ok(entry)) = (
                Uuid::parse_str(&server.vault_id),
                Uuid::parse_str(&server.entry_id),
            ) {
                servers.insert((vault, entry), Some(server.label));
            }
        }
        for id in known {
            servers.entry(*id).or_default();
        }
        let mut access = Vec::new();
        for ((vault_id, entry_id), label) in servers {
            let answer = self
                .api
                .get_mcp_access(&vault_id.to_string(), &entry_id.to_string())
                .await;
            let granted = match answer.map_err(Stop::from) {
                Ok(_) => Some(true),
                Err(Stop::Failed(failure)) if failure.means_no_access() => Some(false),
                Err(_) => None,
            };
            access.push(McpServerAccess {
                vault_id,
                entry_id,
                label,
                granted,
            });
        }
        self.ensure_authorized()?;
        Ok(access)
    }

    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile.name
    }

    /// The tools of one server that the grant covers, as the server describes them now.
    pub async fn list_mcp_tools(
        &self,
        servers: &McpServers,
        server: &str,
        vault: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<McpToolsOutcome, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpTools)?;
        let operation = self.operation_cancellation(cancellation)?;
        let name = ServerName::new(server, vault);
        let listed = tokio::select! {
            biased;
            () = operation.token().cancelled() => Err(RuntimeError::WaitCancelled.into()),
            listed = self.granted_tools(servers, &name) => listed,
        };
        self.ensure_authorized()?;
        match listed {
            Ok(tools) => Ok(McpToolsOutcome::Listed(tools)),
            Err(Stop::Failed(failure)) => Ok(McpToolsOutcome::Failed(failure)),
            Err(Stop::Unauthorized) => {
                Ok(McpToolsOutcome::Failed(McpFailure::credential_rejected()))
            }
            Err(Stop::Runtime(error)) => Err(error),
        }
    }

    async fn granted_tools(
        &self,
        servers: &McpServers,
        name: &ServerName,
    ) -> Result<Vec<Value>, Stop> {
        self.share_clock(servers);
        let (connection, read) = self.current_mcp_access(servers, name).await?;
        let connection = &connection;
        self.share_clock(servers);
        let mut opened = self
            .with_fresh_tokens(servers, connection, read.clone(), Why::EndsSoon)
            .await?;
        let mut found = self
            .upstream_tools(
                servers,
                connection,
                &opened,
                &connection.protected(&opened),
                None,
            )
            .await;
        if matches!(found, Err(CallError::Unauthorized)) && opened.same_credential(&read) {
            let renewed = match &opened.tokens {
                Some(tokens) => {
                    let why = Why::Rejected(tokens.access_token());
                    self.with_fresh_tokens(servers, connection, opened.clone(), why)
                        .await?
                }
                None => self.renewed_mcp_access(connection, &opened).await?,
            };
            if !renewed.same_credential(&opened) {
                opened = renewed;
                found = self
                    .upstream_tools(
                        servers,
                        connection,
                        &opened,
                        &connection.protected(&opened),
                        None,
                    )
                    .await;
            } else if opened.tokens.is_none() {
                self.report_rejected_key(&opened).await;
            }
        }
        match found {
            Ok(UpstreamTools { tools, .. }) => {
                let tools = tools
                    .into_iter()
                    .map(|tool| opened.access.presented(tool.definition));
                match passed_on(tools.collect())? {
                    Value::Array(tools) => Ok(tools),
                    _ => Ok(Vec::new()),
                }
            }
            Err(CallError::Unauthorized) if opened.access.reconnect_required => {
                Err(McpFailure::reconnect_required().into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Lists the tools of the server and leaves those that the grant covers and that a client may
    /// use, or just the tool named `only`. `protected` are all secrets this process had for the server, which may know the
    /// earlier ones too.
    pub(super) async fn upstream_tools(
        &self,
        servers: &McpServers,
        connection: &Connection,
        opened: &Opened,
        protected: &ProtectedLiterals,
        only: Option<&str>,
    ) -> Result<UpstreamTools, CallError> {
        // Before the server is contacted: without a verified catalog it has nothing to offer.
        let approved = if opened.access.requires_approval {
            Some(self.approved_mcp_catalog(connection, opened).await?)
        } else {
            None
        };
        let network = servers.network(&self.mcp_network);
        let mut upstream: UpstreamClient = opened.connect(&network, self.palladin_time())?;
        let pages = upstream
            .list_tools()
            .await
            .map_err(|error| upstream_failure(error, &[protected]))?;
        let listed = Arc::new(Listed {
            pages,
            protocol_version: upstream.protocol_version().to_owned(),
        });
        let (list, access, protected) = (
            Arc::clone(&listed),
            Arc::clone(&opened.access),
            protected.clone(),
        );
        let only = only.map(str::to_owned);
        let offered = off_thread(upstream.answer_bytes(), move || {
            offered_tools(
                &list,
                &access,
                approved.as_deref(),
                &protected,
                only.as_deref(),
            )
        });
        let (tools, waiting) = offered.await?;
        upstream.release_answers();
        connection.catalog(|catalog| catalog.listed = Some(listed));
        Ok(UpstreamTools {
            upstream,
            tools,
            waiting,
        })
    }
}

/// The tools that the grant covers and that a client may use, and the names that wait for a
/// member.
fn offered_tools(
    listed: &Listed,
    access: &McpAccess,
    approved: Option<&McpDocument>,
    protected: &ProtectedLiterals,
    only: Option<&str>,
) -> Result<(Vec<OfferedTool>, BTreeSet<String>), McpFailure> {
    let mut list = ToolList::read(&listed.pages)?;
    // Its tools could not be shown to the members, so hiding only this one would let the server
    // change the others unseen.
    if list.shows(protected) {
        return Err(McpFailure::new(
            "protected-literal-detected",
            "the MCP server shows a secret of this connection in its tool list, so none of its tools can be used; a member should check this server",
        ));
    }
    if let Some(only) = only {
        list.keep_only(|tool| tool["name"] == only);
    }
    let (mut tools, waiting) = match approved {
        None => (list.current(), BTreeSet::new()),
        Some(approved) => list
            .approved(approved, &access.references)
            .map_err(|_| McpFailure::invalid_package())?,
    };
    tools.retain(|tool| {
        has_valid_param_headers(tool.input_schema()) && access.covers(&tool.definition)
    });
    Ok((tools, waiting))
}

impl McpFailure {
    pub(super) fn credential_rejected() -> Self {
        Self::new(
            UpstreamError::Unauthorized.code(),
            "the MCP server rejected the stored credential; a member must reconnect it in Palladin",
        )
    }

    /// The Agent has no access any more, or never had.
    #[must_use]
    pub fn means_no_access(&self) -> bool {
        matches!(self.code, "not-granted" | "grant-exhausted")
    }
}

/// One MCP server that a process serves to its client for as long as it runs. Every operation
/// opens its own authorized session; only the access material stays between them.
pub struct ServedMcpServer<S> {
    service: Arc<RuntimeService<S>>,
    profile: String,
    hostname: String,
    connection: OperationConnection,
    entry_id: String,
    vault_id: String,
    servers: McpServers,
    /// Opening a session blocks on the profile lock, so two at once could block each other.
    opening: tokio::sync::Mutex<()>,
}

impl<S: SecretStore + Send + Sync + 'static> ServedMcpServer<S> {
    #[must_use]
    pub fn new(
        service: Arc<RuntimeService<S>>,
        profile: String,
        hostname: String,
        connection: OperationConnection,
        entry_id: String,
        vault_id: String,
    ) -> Self {
        Self {
            service,
            profile,
            hostname,
            connection,
            entry_id,
            vault_id,
            servers: McpServers::default(),
            opening: tokio::sync::Mutex::new(()),
        }
    }

    pub async fn list_tools(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<McpToolsOutcome, RuntimeError> {
        self.open(self.tools_descriptor(), cancellation)
            .await?
            .list_mcp_tools(
                &self.servers,
                &self.entry_id,
                Some(&self.vault_id),
                cancellation,
            )
            .await
    }

    pub async fn call_tool(
        &self,
        tool: &str,
        arguments: &Value,
        cancellation: &CancellationToken,
    ) -> Result<McpCallOutcome, RuntimeError> {
        let request = McpCallRequest {
            server: &self.entry_id,
            vault: Some(&self.vault_id),
            tool,
            arguments,
        };
        self.open(request.descriptor(InvocationSurface::Mcp), cancellation)
            .await?
            .call_mcp_tool(&self.servers, request, cancellation)
            .await
    }

    /// Tells Palladin about the calls and about tools that changed.
    pub async fn report(&self) -> Result<McpAuditReport, RuntimeError> {
        self.open(self.tools_descriptor(), &CancellationToken::new())
            .await?
            .report_mcp_activity(&self.servers)
            .await
    }

    /// Renews the sign-in before it ends unused.
    pub async fn keep_alive(&self) -> Result<(), RuntimeError> {
        self.open(self.tools_descriptor(), &CancellationToken::new())
            .await?
            .keep_mcp_servers_alive(&self.servers)
            .await
    }

    /// The memory of this process, for the work that remains before it ends.
    #[must_use]
    pub fn servers(&self) -> &McpServers {
        &self.servers
    }

    fn tools_descriptor(&self) -> OperationDescriptor {
        OperationDescriptor::McpTools {
            surface: InvocationSurface::Mcp,
            server: Some(self.entry_id.clone()),
            vault: Some(self.vault_id.clone()),
        }
    }

    async fn open(
        &self,
        descriptor: OperationDescriptor,
        cancellation: &CancellationToken,
    ) -> Result<RuntimeSession<'_>, RuntimeError> {
        let _opening = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RuntimeError::WaitCancelled),
            opening = self.opening.lock() => opening,
        };
        self.service
            .open_session(
                Some(&self.profile),
                &self.hostname,
                &self.connection,
                descriptor,
            )
            .await
    }
}

impl McpCallRequest<'_> {
    #[must_use]
    pub fn descriptor(&self, surface: InvocationSurface) -> OperationDescriptor {
        OperationDescriptor::McpCall {
            surface,
            server: self.server.to_owned(),
            vault: self.vault.map(str::to_owned),
            tool: self.tool.to_owned(),
            arguments_digest: Sha256::digest(self.arguments.to_string()).into(),
        }
    }
}
