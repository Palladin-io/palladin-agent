//! The commands around [`ClientBook`]: they ask Palladin which servers the Agent may use.

use palladin_core::profiles::ProfileRepository;
use palladin_platform::secure_store::SecretStore;
use palladin_runtime::{
    InvocationSurface, McpServerAccess, OperationConnection, OperationDescriptor, RuntimeService,
};
use uuid::Uuid;

use super::{Changes, Client, ClientBook, Machine, OnTaken};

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
    let known = open(service.repository(), &identity, &name)?.known();
    let access = ask_palladin(service, &name, hostname, &known).await?;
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
        .synchronize(machine, client, &access, OnTaken::Skip)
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
                .synchronize(machine, client, &access, OnTaken::UseOtherName)
                .map_err(|error| error.to_string())?;
            describe(&changes, client, &mut lines);
        }
    }
    let unanswered = access.iter().filter(|server| server.granted.is_none());
    match unanswered.count() {
        0 if !access.iter().any(|server| server.granted == Some(true)) => lines.push(
            "This Agent has no access to an MCP server yet (not-granted). Servers are added when \
             access is granted; ask for it with palladin mcp request."
                .to_owned(),
        ),
        0 if lines.is_empty() => lines.push(format!("{title} is up to date.")),
        0 => lines.push(format!("Restart {title} to load the change.")),
        count => lines.push(format!(
            "Palladin did not answer for {count} of the servers; they were left as they are."
        )),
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
        let Some((clients, known)) = open(repository, &agent.identity_id, &agent.name)
            .ok()
            .map(|book| (book.clients(machine), book.known()))
            .filter(|(clients, _)| !clients.is_empty())
        else {
            continue;
        };
        let Ok(access) = ask_palladin(service, &agent.name, hostname, &known).await else {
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
            match book.synchronize(machine, client, &access, OnTaken::Skip) {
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
    for (what, names) in [
        ("Added to", &changes.added),
        ("Removed from", &changes.removed),
    ] {
        if !names.is_empty() {
            lines.push(format!("{what} {}: {}.", client.title(), names.join(", ")));
        }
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
    known: &[(Uuid, Uuid)],
) -> Result<Vec<McpServerAccess>, String> {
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
        .mcp_server_access(known)
        .await
        .map_err(|error| error.to_string())
}
