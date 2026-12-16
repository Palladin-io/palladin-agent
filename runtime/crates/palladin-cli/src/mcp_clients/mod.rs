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
use palladin_runtime::McpServerAccess;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use self::json_file::JsonConfig;
pub use self::run::{install, synchronize_all, uninstall};

const PROGRAM: &str = "palladin";
const MAX_NAME_BYTES: usize = 32;
const LOCK_WAIT: Duration = Duration::from_secs(1);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("{0:?} cannot be read; nothing was changed")]
    Unreadable(PathBuf),
    #[error("{0:?} is not valid JSON, so it was left as it is")]
    InvalidJson(PathBuf),
    #[error("{0:?} could not be written and is unchanged")]
    NotWritten(PathBuf),
    #[error("{0:?} was changed by another program at the same time; run the command again")]
    ChangedMeanwhile(PathBuf),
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
    Cursor,
    Vscode,
    Codex,
}

impl Client {
    /// As `--client` names it.
    #[must_use]
    pub const fn argument(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Codex => "codex",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Cursor => "Cursor",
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
            Client::Cursor => self.home.join(".cursor").join("mcp.json"),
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
            let config = JsonConfig::read(&self.file(client))?;
            return Ok(config
                .servers()
                .map(|(name, server)| (name.to_owned(), command_line(&server)))
                .collect());
        }
        let listed = self.commands.run("codex", &["mcp", "list", "--json"])?;
        let listed = listed.and_then(|listed| serde_json::from_str::<Vec<Value>>(&listed).ok());
        let listed = listed.ok_or(ClientError::Refused("codex"))?;
        Ok(listed
            .iter()
            .filter_map(|server| {
                let name = server["name"].as_str()?.to_owned();
                Some((name, command_line(&server["transport"])))
            })
            .collect())
    }

    /// The caller checked that the name is free. Codex would replace a server without asking.
    fn add(&self, client: Client, name: &str, arguments: &[String]) -> Result<(), ClientError> {
        match client {
            Client::Codex => {
                let mut command = vec!["mcp", "add", name, "--", PROGRAM];
                command.extend(arguments.iter().map(String::as_str));
                let added = self.commands.run("codex", &command)?;
                added.map(|_| ()).ok_or(ClientError::Refused("codex"))
            }
            Client::Claude => {
                let server = server(client, arguments).to_string();
                let command = ["mcp", "add-json", name, &server, "--scope", "user"];
                let added = self.commands.run("claude", &command)?;
                added.map(|_| ()).ok_or(ClientError::Refused("claude"))
            }
            Client::Cursor | Client::Vscode => {
                let mut config = JsonConfig::read(&self.file(client))?;
                config.change(name, Some(&server(client, arguments)))?;
                config.write()
            }
        }
    }

    fn remove(&self, client: Client, name: &str) -> Result<(), ClientError> {
        let (program, command) = match client {
            Client::Codex => ("codex", vec!["mcp", "remove", name]),
            Client::Claude => ("claude", vec!["mcp", "remove", name, "--scope", "user"]),
            Client::Cursor | Client::Vscode => {
                let mut config = JsonConfig::read(&self.file(client))?;
                config.change(name, None)?;
                return config.write();
            }
        };
        let removed = self.commands.run(program, &command)?;
        removed.map(|_| ()).ok_or(ClientError::Refused(program))
    }
}

fn server(client: Client, arguments: &[String]) -> Value {
    let mut server = json!({ "type": "stdio", "command": PROGRAM, "args": arguments });
    if client == Client::Vscode {
        server["tools"] = json!(["*"]);
    }
    server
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

/// What a synchronization did, for the user.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Changes {
    pub added: Vec<String>,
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

    /// Every server that is in some client, so that a lost one can be removed.
    #[must_use]
    pub fn known(&self) -> Vec<(Uuid, Uuid)> {
        let entries = self.state.clients.values().flat_map(|known| &known.entries);
        let known = entries
            .map(|entry| (entry.vault_id, entry.entry_id))
            .collect::<BTreeSet<_>>();
        known.into_iter().collect()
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

    /// Adds the servers the Agent may use and removes those it may not use any more.
    pub fn synchronize(
        &mut self,
        machine: &Machine,
        client: Client,
        access: &[McpServerAccess],
        on_taken: OnTaken,
    ) -> Result<Changes, ClientError> {
        let mut changes = Changes::default();
        let mut present = machine.servers(client)?;
        let profile = self.profile.clone();
        let entries = &mut self.agreement(machine, client)?.entries;
        let mut kept = Vec::new();
        let mut result = Ok(());
        for mut entry in std::mem::take(entries) {
            let own = line(&entry);
            let granted = access
                .iter()
                .find(|server| {
                    (server.vault_id, server.entry_id) == (entry.vault_id, entry.entry_id)
                })
                .and_then(|server| server.granted);
            match present.get(&entry.name) {
                Some(Some(found)) if *found == own => {
                    entry.dismissed = false;
                    // After a rename of the profile the server is added again below.
                    let renamed = granted == Some(true) && entry.profile != profile;
                    if granted == Some(false) || renamed {
                        match machine.remove(client, &entry.name) {
                            Ok(()) => {
                                present.remove(&entry.name);
                                if !renamed {
                                    changes.removed.push(entry.name);
                                }
                                continue;
                            }
                            Err(error) => result = Err(error),
                        }
                    }
                    kept.push(entry);
                }
                // The user changed it, so it is theirs now.
                Some(_) => {}
                None if granted == Some(false) => {}
                None => {
                    entry.dismissed = true;
                    kept.push(entry);
                }
            }
        }
        for server in access.iter().filter(|server| server.granted == Some(true)) {
            if result.is_err() {
                break;
            }
            let id = (server.vault_id, server.entry_id);
            if kept
                .iter()
                .any(|entry| (entry.vault_id, entry.entry_id) == id)
            {
                continue;
            }
            let mut entry = OwnEntry {
                name: String::new(),
                profile: profile.clone(),
                vault_id: server.vault_id,
                entry_id: server.entry_id,
                dismissed: false,
            };
            let own = line(&entry);
            // Written by an earlier installation whose list was lost.
            if let Some((name, _)) = present
                .iter()
                .find(|(_, found)| found.as_ref() == Some(&own))
            {
                entry.name.clone_from(name);
                kept.push(entry);
                continue;
            }
            let wanted = name_of(server);
            let other = with_suffix(&wanted, server.entry_id);
            let own_names = |name: &str| kept.iter().any(|entry: &OwnEntry| entry.name == name);
            entry.name = if !present.contains_key(&wanted) && !own_names(&wanted) {
                wanted
            } else if (on_taken == OnTaken::UseOtherName || own_names(&wanted))
                && !present.contains_key(&other)
            {
                other
            } else {
                changes.taken.push(wanted);
                continue;
            };
            match machine.add(client, &entry.name, &own[1..]) {
                Ok(()) => {
                    present.insert(entry.name.clone(), Some(own));
                    changes.added.push(entry.name.clone());
                    kept.push(entry);
                }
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
        let present = machine.servers(client)?;
        let mut removed = Vec::new();
        let mut entries = entries.into_iter();
        for entry in entries.by_ref() {
            let own = line(&entry);
            if present.get(&entry.name) != Some(&Some(own)) {
                continue;
            }
            if let Err(error) = machine.remove(client, &entry.name) {
                let mut left = vec![entry];
                left.extend(entries);
                self.agreement(machine, client)?.entries = left;
                self.save()?;
                return Err(error);
            }
            removed.push(entry.name);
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

fn line(entry: &OwnEntry) -> Vec<String> {
    let mut line = vec![PROGRAM.to_owned()];
    line.extend(arguments(&entry.profile, entry.vault_id, entry.entry_id));
    line
}

/// The label as every client accepts it: `[a-z0-9-]`, at most 32 characters.
fn name_of(server: &McpServerAccess) -> String {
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
