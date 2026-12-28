//! Keeps the MCP servers that an Agent may use in the configuration of MCP clients, one entry for
//! each server. The configuration belongs to the user: only entries that Palladin wrote and that
//! still are as Palladin wrote them are ever changed.

mod json_file;
mod run;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use palladin_core::profiles::ProfileRepository;
use palladin_runtime::McpServer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use self::json_file::read_servers;
pub use self::run::{install, synchronize_all, uninstall};

const PROGRAM: &str = "palladin";
const MAX_NAME_BYTES: usize = 32;
/// A server with such a name would look like a part of Palladin or of the client.
const RESERVED_NAMES: [&str; 6] = ["palladin", "claude", "codex", "copilot", "cursor", "vscode"];
const LOCK_WAIT: Duration = Duration::from_secs(1);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("{0:?} cannot be read; nothing was changed")]
    Unreadable(PathBuf),
    #[error("{0:?} is not valid JSON, so it was left as it is")]
    InvalidJson(PathBuf),
    #[error("the command {0:?} is not installed or cannot be started")]
    NotInstalled(&'static str),
    #[error("{0:?} did not accept the change")]
    Refused(&'static str),
    #[error("the list of configured MCP clients cannot be used: {0}")]
    State(String),
    #[error(
        "this profile already keeps servers in {0}; uninstall them with the same environment first"
    )]
    OtherPlace(String),
    #[error("another palladin process changes the configuration of MCP clients now")]
    Busy,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Client {
    Claude,
    Vscode,
    Codex,
}

impl Client {
    /// As `--client` names it.
    #[must_use]
    pub const fn argument(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Vscode => "vscode",
            Self::Codex => "codex",
        }
    }

    const fn program(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Vscode => "copilot",
            Self::Codex => "codex",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Vscode => "VS Code (GitHub Copilot)",
            Self::Codex => "Codex",
        }
    }
}

/// Where the clients of one user keep their configuration, and how their commands are run.
pub struct Machine {
    home: PathBuf,
    variables: BTreeMap<&'static str, PathBuf>,
    commands: Box<dyn Commands>,
}

/// The commands of clients that change their own configuration. Tests replace them.
pub trait Commands: Send + Sync {
    /// Standard output, or `None` when the command reported an error.
    fn run(&self, program: &'static str, arguments: &[&str])
    -> Result<Option<String>, ClientError>;
}

struct Installed;

impl Commands for Installed {
    fn run(
        &self,
        program: &'static str,
        arguments: &[&str],
    ) -> Result<Option<String>, ClientError> {
        run_bounded(program, arguments, COMMAND_TIMEOUT)
    }
}

fn run_bounded(
    program: &'static str,
    arguments: &[&str],
    limit: Duration,
) -> Result<Option<String>, ClientError> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ClientError::NotInstalled(program))?;
    let (sender, receiver) = std::sync::mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut output = Vec::new();
            let read = stdout.read_to_end(&mut output);
            let _ = sender.send(read.map(|_| output));
        });
    }
    let Ok(Ok(output)) = receiver.recv_timeout(limit) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ClientError::Refused(program));
    };
    let status = child.wait().map_err(|_| ClientError::Refused(program))?;
    Ok(status
        .success()
        .then(|| String::from_utf8_lossy(&output).into_owned()))
}

impl Machine {
    /// The clients of the user who runs this process. They follow `HOME`, but the profiles belong
    /// to the account. With another `HOME` the list of own entries would be compared with the
    /// wrong files, so there is no machine then.
    #[must_use]
    pub fn current() -> Option<Self> {
        let account = palladin_platform::palladin_root().ok()?;
        Self::of_account(account.parent()?, &std::env::home_dir()?)
    }

    fn of_account(account: &Path, home: &Path) -> Option<Self> {
        let home = home.canonicalize().ok()?;
        if home != account.canonicalize().ok()? {
            return None;
        }
        let variables = ["CLAUDE_CONFIG_DIR", "COPILOT_HOME", "CODEX_HOME"]
            .into_iter()
            .filter_map(|name| {
                let value = std::env::var_os(name).filter(|value: &OsString| !value.is_empty())?;
                Some((name, PathBuf::from(value)))
            })
            .collect();
        Some(Self {
            home,
            variables,
            commands: Box::new(Installed),
        })
    }

    #[must_use]
    pub fn with(home: &Path, commands: Box<dyn Commands>) -> Self {
        Self {
            home: home.to_owned(),
            variables: BTreeMap::new(),
            commands,
        }
    }

    /// What the user reads before they agree.
    #[must_use]
    pub fn place(&self, client: Client) -> String {
        self.file(client).display().to_string()
    }

    fn file(&self, client: Client) -> PathBuf {
        let variable = |name: &str| self.variables.get(name).cloned();
        match client {
            Client::Claude => variable("CLAUDE_CONFIG_DIR")
                .unwrap_or_else(|| self.home.clone())
                .join(".claude.json"),
            Client::Vscode => variable("COPILOT_HOME")
                .unwrap_or_else(|| self.home.join(".copilot"))
                .join("mcp-config.json"),
            Client::Codex => variable("CODEX_HOME")
                .unwrap_or_else(|| self.home.join(".codex"))
                .join("config.toml"),
        }
    }

    /// Every server of the client by its name, with its command line. `None` stands for one that
    /// is no plain local command, so it cannot be Palladin's.
    fn servers(
        &self,
        client: Client,
    ) -> Result<BTreeMap<String, Option<Vec<String>>>, ClientError> {
        if client != Client::Codex {
            return Ok(read_servers(&self.file(client))?
                .into_iter()
                .map(|(name, server)| (name, command_line(&server)))
                .collect());
        }
        let listed = self.commands.run("codex", &["mcp", "list", "--json"])?;
        let listed = listed.and_then(|listed| serde_json::from_str::<Vec<Value>>(&listed).ok());
        let listed = listed.ok_or(ClientError::Refused("codex"))?;
        Ok(listed
            .iter()
            .filter_map(|server| {
                let name = server["name"].as_str()?.to_owned();
                Some((name, command_line(transport_of(server))))
            })
            .collect())
    }

    /// One server with everything the client knows about it. The list of Codex leaves out which
    /// tools the user allowed.
    fn entry(&self, client: Client, name: &str) -> Result<Option<Value>, ClientError> {
        let entry = if client == Client::Codex {
            let shown = self
                .commands
                .run("codex", &["mcp", "get", name, "--json"])?;
            let shown = shown.map(|shown| serde_json::from_str::<Value>(&shown));
            let shown = shown.transpose();
            match shown.map_err(|_| ClientError::Refused("codex"))? {
                // The same exit code stands for a missing server and for any other error.
                None if self.servers(client)?.contains_key(name) => {
                    return Err(ClientError::Refused("codex"));
                }
                shown => shown,
            }
        } else {
            let mut servers = read_servers(&self.file(client))?.into_iter();
            servers.find(|(known, _)| known == name).map(|it| it.1)
        };
        Ok(entry.map(without_empty_members))
    }

    /// Adds a server and returns it as the client wrote it. `None` when the name is taken: Codex
    /// would replace that server without asking.
    fn add(
        &self,
        client: Client,
        name: &str,
        command: &[String],
    ) -> Result<Option<Value>, ClientError> {
        if self.entry(client, name)?.is_some() {
            return Ok(None);
        }
        self.add_unchecked(client, name, &command[1..])?;
        let entry = self.entry(client, name)?;
        entry
            .filter(|entry| command_line(transport_of(entry)).as_deref() == Some(command))
            .map(Some)
            .ok_or(ClientError::Refused(client.program()))
    }

    /// Removes an entry that still is as the client wrote it for Palladin. `false` when the user
    /// changed or replaced it. Read again here: other commands may have taken a while.
    fn remove(&self, client: Client, entry: &OwnEntry) -> Result<bool, ClientError> {
        if self.entry(client, &entry.name)?.as_ref() != Some(&entry.written) {
            return Ok(false);
        }
        self.remove_unchecked(client, &entry.name).map(|()| true)
    }

    fn add_unchecked(
        &self,
        client: Client,
        name: &str,
        arguments: &[String],
    ) -> Result<(), ClientError> {
        if client == Client::Claude {
            let server = json!({ "type": "stdio", "command": PROGRAM, "args": arguments });
            let server = server.to_string();
            let command = ["mcp", "add-json", name, &server, "--scope", "user"];
            return self.change(client, &command);
        }
        let mut command = vec!["mcp", "add", name, "--", PROGRAM];
        command.extend(arguments.iter().map(String::as_str));
        self.change(client, &command)
    }

    fn remove_unchecked(&self, client: Client, name: &str) -> Result<(), ClientError> {
        let mut command = vec!["mcp", "remove", name];
        if client == Client::Claude {
            command.extend(["--scope", "user"]);
        }
        self.change(client, &command)
    }

    /// Each client writes its own configuration and says with its exit code whether it did.
    fn change(&self, client: Client, command: &[&str]) -> Result<(), ClientError> {
        let program = client.program();
        let changed = self.commands.run(program, command)?;
        changed.map(|_| ()).ok_or(ClientError::Refused(program))
    }
}

/// Codex has the command one level deeper than the files of the others.
fn transport_of(server: &Value) -> &Value {
    server.get("transport").unwrap_or(server)
}

/// Members without a value come and go with the version of a client.
fn without_empty_members(value: Value) -> Value {
    match value {
        Value::Object(members) => members
            .into_iter()
            .map(|(name, value)| (name, without_empty_members(value)))
            .filter(|(_, value)| match value {
                Value::Null => false,
                Value::Array(items) => !items.is_empty(),
                Value::Object(members) => !members.is_empty(),
                _ => true,
            })
            .collect(),
        value => value,
    }
}

/// `None` also for an entry with more than a command: its user changed it.
fn command_line(server: &Value) -> Option<Vec<String>> {
    let has_environment = match &server["env"] {
        Value::Null => false,
        Value::Object(variables) => !variables.is_empty(),
        _ => true,
    };
    if has_environment || server["cwd"].is_string() {
        return None;
    }
    let mut line = vec![server["command"].as_str()?.to_owned()];
    for argument in server["args"].as_array().into_iter().flatten() {
        line.push(argument.as_str()?.to_owned());
    }
    Some(line)
}

fn arguments(profile: &str, vault: Uuid, entry: Uuid) -> Vec<String> {
    let (entry, vault) = (entry.to_string(), vault.to_string());
    let arguments = [
        "--id", profile, "mcp", "serve", "--entry", &entry, "--vault", &vault,
    ];
    arguments.map(str::to_owned).to_vec()
}

/// What Palladin wrote into the clients of one profile.
#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct State {
    /// Only clients that the user agreed to.
    clients: BTreeMap<Client, Agreement>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Agreement {
    /// The configuration it is for. Variables can point the client to another one.
    place: String,
    entries: Vec<OwnEntry>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnEntry {
    name: String,
    /// The name of the Agent profile in the command, which a rename makes invalid.
    profile: String,
    vault_id: Uuid,
    entry_id: Uuid,
    /// The entry as the client wrote it. Any other one is the user's.
    written: Value,
    /// The user deleted it from the client. It comes back only with another `install`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dismissed: bool,
}

/// The stored state of one profile, locked against other processes.
pub struct ClientBook<'a> {
    repository: &'a ProfileRepository,
    identity_id: String,
    profile: String,
    state: State,
    _lock: palladin_core::profiles::McpClientsLock,
}

/// A name in a client is short and anybody could have chosen it, so the user also sees what the
/// members call the server and where it is.
#[derive(Debug, Eq, PartialEq)]
pub struct Added {
    pub name: String,
    pub label: Option<String>,
    pub host: Option<String>,
}

/// What a synchronization did, for the user.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Changes {
    pub added: Vec<Added>,
    pub removed: Vec<String>,
    /// Servers whose name somebody else uses in this client.
    pub taken: Vec<String>,
}

/// What to do when another server has the name already.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum OnTaken {
    /// Without a person nobody can decide, so nothing is added.
    Skip,
    /// The user agreed to a longer name.
    UseOtherName,
}

impl<'a> ClientBook<'a> {
    pub fn open(
        repository: &'a ProfileRepository,
        identity_id: &str,
        profile: &str,
    ) -> Result<Self, ClientError> {
        let state = |error: &dyn std::fmt::Display| ClientError::State(error.to_string());
        let started = Instant::now();
        let lock = loop {
            let lock = repository
                .try_lock_mcp_clients(identity_id)
                .map_err(|error| state(&error))?;
            match lock {
                Some(lock) => break lock,
                // A synchronization that another process runs is short.
                None if started.elapsed() < LOCK_WAIT => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                None => return Err(ClientError::Busy),
            }
        };
        let stored = repository
            .load_mcp_clients(identity_id)
            .map_err(|error| state(&error))?;
        Ok(Self {
            repository,
            identity_id: identity_id.to_owned(),
            profile: profile.to_owned(),
            state: if stored.is_empty() {
                State::default()
            } else {
                serde_json::from_slice(&stored).map_err(|error| state(&error))?
            },
            _lock: lock,
        })
    }

    /// Whether the user ever agreed to a client. It creates no file.
    #[must_use]
    pub fn exists(repository: &ProfileRepository, identity_id: &str) -> bool {
        repository
            .load_mcp_clients(identity_id)
            .is_ok_and(|stored| !stored.is_empty())
    }

    /// The clients that the user agreed to, with the configuration they use now.
    #[must_use]
    pub fn clients(&self, machine: &Machine) -> Vec<Client> {
        let clients = self.state.clients.iter();
        clients
            .filter(|(client, agreement)| agreement.place == machine.place(**client))
            .map(|(client, _)| *client)
            .collect()
    }

    /// The user agreed to this client. Entries that they deleted before come back.
    pub fn agree(&mut self, machine: &Machine, client: Client) -> Result<(), ClientError> {
        let agreement = self.agreement(machine, client)?;
        agreement.entries.retain(|entry| !entry.dismissed);
        Ok(())
    }

    fn agreement(
        &mut self,
        machine: &Machine,
        client: Client,
    ) -> Result<&mut Agreement, ClientError> {
        let place = machine.place(client);
        let agreement = self.state.clients.entry(client).or_insert(Agreement {
            place: place.clone(),
            entries: Vec::new(),
        });
        if agreement.place != place {
            return Err(ClientError::OtherPlace(agreement.place.clone()));
        }
        Ok(agreement)
    }

    /// Adds the servers the Agent may use and removes those it may not use any more. `servers` is
    /// the complete list of Palladin: a missing server is a lost one.
    pub fn synchronize(
        &mut self,
        machine: &Machine,
        client: Client,
        servers: &[McpServer],
        on_taken: OnTaken,
    ) -> Result<Changes, ClientError> {
        let mut changes = Changes::default();
        let present = machine.servers(client)?;
        let mut names = present.keys().cloned().collect::<BTreeSet<_>>();
        let usable = servers
            .iter()
            .filter(|server| server.access.is_some())
            .collect::<Vec<_>>();
        let profile = self.profile.clone();
        let entries = &mut self.agreement(machine, client)?.entries;
        let mut kept = Vec::<OwnEntry>::new();
        let mut result = Ok(());
        for mut entry in std::mem::take(entries) {
            let is_usable = usable.iter().any(|server| entry.is_for(server));
            entry.dismissed = !names.contains(&entry.name);
            if entry.dismissed {
                if is_usable {
                    kept.push(entry);
                }
                continue;
            }
            // After a rename of the profile the server is added again below.
            if is_usable && entry.profile == profile {
                kept.push(entry);
                continue;
            }
            match machine.remove(client, &entry) {
                Ok(true) => {
                    names.remove(&entry.name);
                    if !is_usable {
                        changes.removed.push(entry.name);
                    }
                }
                // It is the user's now.
                Ok(false) => {}
                Err(error) => {
                    result = Err(error);
                    kept.push(entry);
                }
            }
        }
        for server in usable {
            if result.is_err() {
                break;
            }
            let command = line(&profile, server.vault_id, server.entry_id);
            let is_there = present
                .iter()
                .any(|(name, found)| names.contains(name) && found.as_ref() == Some(&command));
            // Not in the list of own entries: the user wrote it, or the list was lost.
            if is_there || kept.iter().any(|entry| entry.is_for(server)) {
                continue;
            }
            let wanted = name_of(server);
            let other = with_suffix(&wanted, server.entry_id);
            let is_own = |name: &str| kept.iter().any(|entry| entry.name == name);
            let name = if !names.contains(&wanted) && !is_own(&wanted) {
                wanted
            } else if (on_taken == OnTaken::UseOtherName || is_own(&wanted))
                && !names.contains(&other)
            {
                other
            } else {
                changes.taken.push(wanted);
                continue;
            };
            match machine.add(client, &name, &command) {
                Ok(Some(written)) => {
                    names.insert(name.clone());
                    changes.added.push(Added {
                        name: name.clone(),
                        label: server.label.clone(),
                        host: server.host.clone(),
                    });
                    kept.push(OwnEntry {
                        name,
                        profile: profile.clone(),
                        vault_id: server.vault_id,
                        entry_id: server.entry_id,
                        written,
                        dismissed: false,
                    });
                }
                Ok(None) => changes.taken.push(name),
                Err(error) => result = Err(error),
            }
        }
        *entries = kept;
        // Also after an error: what was changed until then has to be known.
        self.save()?;
        result.map(|()| changes)
    }

    /// Removes the entries of this profile that are still as Palladin wrote them, and the consent.
    pub fn uninstall(
        &mut self,
        machine: &Machine,
        client: Client,
    ) -> Result<Vec<String>, ClientError> {
        if !self.state.clients.contains_key(&client) {
            return Ok(Vec::new());
        }
        let entries = std::mem::take(&mut self.agreement(machine, client)?.entries);
        let mut removed = Vec::new();
        let mut entries = entries.into_iter();
        for entry in entries.by_ref() {
            match machine.remove(client, &entry) {
                Ok(true) => removed.push(entry.name),
                Ok(false) => {}
                Err(error) => {
                    let mut left = vec![entry];
                    left.extend(entries);
                    self.agreement(machine, client)?.entries = left;
                    self.save()?;
                    return Err(error);
                }
            }
        }
        self.state.clients.remove(&client);
        self.save()?;
        Ok(removed)
    }

    fn save(&self) -> Result<(), ClientError> {
        let state = serde_json::to_vec(&self.state)
            .map_err(|error| ClientError::State(error.to_string()))?;
        self.repository
            .save_mcp_clients(&self.identity_id, &state)
            .map_err(|error| ClientError::State(error.to_string()))
    }
}

impl OwnEntry {
    fn is_for(&self, server: &McpServer) -> bool {
        (self.vault_id, self.entry_id) == (server.vault_id, server.entry_id)
    }
}

/// The complete command of an entry.
fn line(profile: &str, vault: Uuid, entry: Uuid) -> Vec<String> {
    let mut line = vec![PROGRAM.to_owned()];
    line.extend(arguments(profile, vault, entry));
    line
}

/// The label as every client accepts it: `[a-z0-9-]`, at most 32 characters.
fn name_of(server: &McpServer) -> String {
    let label = server.label.as_deref().unwrap_or_default();
    let mut name = String::new();
    for character in label.to_lowercase().chars() {
        if character.is_ascii_alphanumeric() {
            name.push(character);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    name.truncate(MAX_NAME_BYTES);
    let name = name.trim_end_matches('-');
    if name.is_empty() {
        with_suffix("mcp", server.entry_id)
    } else if RESERVED_NAMES.contains(&name) {
        with_suffix(name, server.entry_id)
    } else {
        name.to_owned()
    }
}

/// Tells two servers with one label apart, the same way every time.
fn with_suffix(name: &str, entry: Uuid) -> String {
    let id = entry.simple().to_string();
    // The last characters: IDs that are ordered by time start alike.
    let suffix = &id[id.len() - 6..];
    let length = name.len().min(MAX_NAME_BYTES - suffix.len() - 1);
    format!("{}-{suffix}", name[..length].trim_end_matches('-'))
}

#[cfg(test)]
mod tests;
