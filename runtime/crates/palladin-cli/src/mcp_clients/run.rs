//! The commands around [`ClientBook`]: they ask Palladin which servers the Agent may use.

use palladin_core::profiles::ProfileRepository;
use palladin_platform::secure_store::SecretStore;
use palladin_runtime::{
    InvocationSurface, McpServer, OperationConnection, OperationDescriptor, RuntimeService,
};

use super::{Added, Changes, Client, ClientBook, Machine, OnTaken};

/// Adds the servers the Agent may use to a client, and remembers that the user agreed to it.
/// `agree` asks the user.
pub async fn install<S: SecretStore + Sync>(
    service: &RuntimeService<S>,
    profile: Option<&str>,
    hostname: &str,
    machine: &Machine,
    client: Client,
    agree: &mut dyn FnMut(&str) -> bool,
) -> Result<Vec<String>, String> {
    let (identity, name) = find(service.repository(), profile)?;
    let servers = ask_palladin(service, &name, hostname).await?;
    let title = client.title();
    let question = format!(
        "Palladin will add the MCP servers that Agent {name} may use to {title} ({}) and keep them \
         up to date whenever access changes. No secret is written. Continue?",
        machine.place(client)
    );
    if !agree(&question) {
        return Err("nothing was changed".to_owned());
    }
    let mut book = open(service.repository(), &identity, &name)?;
    book.agree(machine, client)
        .map_err(|error| error.to_string())?;
    let mut lines = Vec::new();
    let changes = book
        .synchronize(machine, client, &servers, OnTaken::Skip)
        .map_err(|error| error.to_string())?;
    describe(&changes, client, &mut lines);
    if !changes.taken.is_empty() {
        let question = format!(
            "{title} already has {}, which Palladin did not add and does not change. Add the \
             server of Palladin under a longer name?",
            changes.taken.join(", ")
        );
        if agree(&question) {
            let changes = book
                .synchronize(machine, client, &servers, OnTaken::UseOtherName)
                .map_err(|error| error.to_string())?;
            describe(&changes, client, &mut lines);
        }
    }
    if servers.iter().all(|server| server.access.is_none()) {
        lines.push(
            "This Agent has no access to an MCP server yet (not-granted). Servers are added when \
             access is granted; ask for it with palladin mcp request."
                .to_owned(),
        );
    } else if lines.is_empty() {
        lines.push(format!("{title} is up to date."));
    } else {
        lines.push(format!("Restart {title} to load the change."));
    }
    Ok(lines)
}

/// Removes what Palladin added. It works without a connection.
pub fn uninstall(
    repository: &ProfileRepository,
    profile: Option<&str>,
    machine: &Machine,
    client: Client,
) -> Result<Vec<String>, String> {
    let (identity, name) = find(repository, profile)?;
    let removed = open(repository, &identity, &name)?
        .uninstall(machine, client)
        .map_err(|error| error.to_string())?;
    Ok(vec![if removed.is_empty() {
        format!(
            "{} has no unchanged server that Palladin added.",
            client.title()
        )
    } else {
        format!("Removed from {}: {}.", client.title(), removed.join(", "))
    }])
}

/// Brings every client that the user agreed to up to date, for one profile or for all. Returns
/// what the user should know. Without an agreement nothing is read and nobody is asked.
pub async fn synchronize_all<S: SecretStore + Sync>(
    service: &RuntimeService<S>,
    profile: Option<&str>,
    hostname: &str,
    machine: &Machine,
) -> Vec<String> {
    let repository = service.repository();
    let Ok(registry) = repository.load_registry() else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    for agent in registry.agents {
        if profile.is_some_and(|profile| profile != agent.name) {
            continue;
        }
        if !ClientBook::exists(repository, &agent.identity_id) {
            continue;
        }
        // A busy book means that another process does the same right now.
        let Some(clients) = open(repository, &agent.identity_id, &agent.name)
            .ok()
            .map(|book| book.clients(machine))
            .filter(|clients| !clients.is_empty())
        else {
            continue;
        };
        // Without the complete list nothing is removed.
        let Ok(servers) = ask_palladin(service, &agent.name, hostname).await else {
            continue;
        };
        let Ok(mut book) = open(repository, &agent.identity_id, &agent.name) else {
            continue;
        };
        for client in clients {
            // The user may have withdrawn the agreement while Palladin was asked.
            if !book.clients(machine).contains(&client) {
                continue;
            }
            match book.synchronize(machine, client, &servers, OnTaken::Skip) {
                Ok(changes) => {
                    describe(&changes, client, &mut notes);
                    if !changes.taken.is_empty() {
                        notes.push(format!(
                            "{} already has {}, which Palladin did not add; run palladin --id {} \
                             mcp install --client {} to choose another name.",
                            client.title(),
                            changes.taken.join(", "),
                            agent.name,
                            client.argument()
                        ));
                    }
                }
                Err(error) => notes.push(format!("{} was not updated: {error}", client.title())),
            }
        }
    }
    notes
}

fn describe(changes: &Changes, client: Client, lines: &mut Vec<String>) {
    let title = client.title();
    for Added { name, label, host } in &changes.added {
        let label = label.as_deref().map_or_else(
            || "a server that search does not show".to_owned(),
            |label| format!("\"{label}\""),
        );
        let host = host.as_deref().map(|host| format!(" at {host}"));
        lines.push(format!(
            "Added to {title}: {name}, for {label}{}.",
            host.unwrap_or_default()
        ));
    }
    if !changes.removed.is_empty() {
        lines.push(format!(
            "Removed from {title}: {}.",
            changes.removed.join(", ")
        ));
    }
}

fn find(repository: &ProfileRepository, profile: Option<&str>) -> Result<(String, String), String> {
    let registry = repository
        .load_registry()
        .map_err(|error| error.to_string())?;
    let name = profile.unwrap_or(&registry.default);
    let agent = registry.agents.iter().find(|agent| agent.name == name);
    agent
        .map(|agent| (agent.identity_id.clone(), agent.name.clone()))
        .ok_or_else(|| format!("the Agent profile {name} does not exist"))
}

fn open<'a>(
    repository: &'a ProfileRepository,
    identity: &str,
    name: &str,
) -> Result<ClientBook<'a>, String> {
    ClientBook::open(repository, identity, name).map_err(|error| error.to_string())
}

async fn ask_palladin<S: SecretStore + Sync>(
    service: &RuntimeService<S>,
    profile: &str,
    hostname: &str,
) -> Result<Vec<McpServer>, String> {
    let connection = OperationConnection::new().map_err(|error| error.to_string())?;
    let descriptor = OperationDescriptor::McpTools {
        surface: InvocationSurface::Cli,
        server: None,
        vault: None,
    };
    let session = service
        .open_session(Some(profile), hostname, &connection, descriptor)
        .await
        .map_err(|error| error.to_string())?;
    session
        .list_mcp_servers()
        .await
        .map_err(|error| error.to_string())
}
