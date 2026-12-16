//! One MCP server for a long-running `palladin mcp serve --entry`, and the lists a model may see.

use std::sync::Arc;

use palladin_mcp_upstream::{UpstreamClient, UpstreamError};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::access::ProtectedLiterals;
use super::foreign::passed_on;
use super::renewal::Why;
use super::servers::{Connection, Opened};
use super::{
    CallError, McpCallOutcome, McpCallRequest, McpFailure, McpServers, Stop, UpstreamTools,
};
use crate::discovery::McpServerSummary;
use crate::{
    InvocationSurface, McpAuditReport, OperationConnection, OperationDescriptor, RuntimeError,
    RuntimeOperation, RuntimeService, RuntimeSession, SecretStore,
};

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
        let connection = servers.connection(&self.profile.identity_id, server, vault);
        let listed = tokio::select! {
            biased;
            () = operation.token().cancelled() => Err(RuntimeError::WaitCancelled.into()),
            listed = self.granted_tools(servers, &connection, server, vault) => listed,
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
        connection: &Arc<Connection>,
        server: &str,
        vault: Option<&str>,
    ) -> Result<Vec<Value>, Stop> {
        self.share_clock(servers);
        let read = self.current_mcp_access(connection, server, vault).await?;
        self.share_clock(servers);
        let mut opened = self
            .with_fresh_tokens(servers, connection, read.clone(), Why::EndsSoon)
            .await?;
        let mut found = self
            .upstream_tools(&opened, &connection.protected(&opened))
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
                    .upstream_tools(&opened, &connection.protected(&opened))
                    .await;
            } else if opened.tokens.is_none() {
                self.report_rejected_key(&opened).await;
            }
        }
        match found {
            Ok(UpstreamTools { tools, .. }) => {
                let tools = tools.into_iter().map(|tool| opened.access.presented(tool));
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

    pub(super) async fn upstream_tools(
        &self,
        opened: &Opened,
        protected: &ProtectedLiterals,
    ) -> Result<UpstreamTools, CallError> {
        if opened.access.requires_approval {
            return Err(McpFailure::approval_pending().into());
        }
        let mut upstream: UpstreamClient =
            opened.connect(&self.mcp_network, self.palladin_time())?;
        let tools = opened.offered_tools(&mut upstream, protected).await?;
        Ok(UpstreamTools { upstream, tools })
    }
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

    pub async fn send_audit(&self) -> Result<McpAuditReport, RuntimeError> {
        self.open(self.tools_descriptor(), &CancellationToken::new())
            .await?
            .send_mcp_audit()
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
