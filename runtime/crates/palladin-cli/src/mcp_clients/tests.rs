//! Only temporary home directories and stand-ins for the commands of the clients. They behave as
//! Codex 0.177 and Claude Code 2.1 do. `copilot` follows its documentation; what it does with a
//! name that exists is not documented, so here it does the worst and replaces the server.

use std::sync::{Arc, Mutex};

use palladin_runtime::McpServerAccess;

use super::*;

const IDENTITY: &str = "11111111111111111111111111111111";

/// `codex mcp add` replaces a server silently; `claude mcp add-json` refuses to.
#[derive(Clone, Default)]
struct FakeCommands {
    home: PathBuf,
    codex: Arc<Mutex<BTreeMap<String, Value>>>,
    calls: Arc<Mutex<Vec<String>>>,
    fails: bool,
}

impl Commands for FakeCommands {
    fn run(
        &self,
        program: &'static str,
        arguments: &[&str],
    ) -> Result<Option<String>, ClientError> {
        let call = format!("{program} {}", arguments.join(" "));
        self.calls.lock().expect("calls").push(call);
        let mut codex = self.codex.lock().expect("codex");
        let file = match program {
            "copilot" => self.home.join(".copilot/mcp-config.json"),
            _ => self.home.join(".claude.json"),
        };
        let read = || -> Value {
            let text = std::fs::read_to_string(&file).unwrap_or_else(|_| "{}".to_owned());
            serde_json::from_str(&text).expect("configuration")
        };
        let write = |config: &Value| {
            std::fs::create_dir_all(file.parent().expect("directory")).expect("directory");
            std::fs::write(&file, config.to_string()).expect("write");
        };
        Ok(match (program, arguments) {
            ("codex", ["mcp", "list", "--json"]) => {
                Some(json!(codex.values().collect::<Vec<_>>()).to_string())
            }
            ("codex", ["mcp", "get", name, "--json"]) if !self.fails => {
                codex.get(*name).map(Value::to_string)
            }
            (_, _) if self.fails => None,
            ("codex", ["mcp", "add", name, "--", command, rest @ ..]) => {
                let transport = json!({
                    "type": "stdio", "command": command, "args": rest, "env": null, "cwd": null,
                });
                let server = json!({ "name": name, "transport": transport });
                codex.insert((*name).to_owned(), server);
                Some(String::new())
            }
            ("codex", ["mcp", "remove", name]) => {
                codex.remove(*name);
                Some(String::new())
            }
            ("copilot", ["mcp", "add", name, "--", command, rest @ ..]) => {
                let mut config = read();
                config["mcpServers"][*name] = json!({
                    "type": "local", "command": command, "args": rest, "tools": ["*"],
                });
                write(&config);
                Some(String::new())
            }
            ("copilot", ["mcp", "remove", name]) => {
                let mut config = read();
                let servers = config["mcpServers"].as_object_mut().expect("servers");
                let removed = servers.remove(*name).is_some();
                write(&config);
                removed.then(String::new)
            }
            ("claude", ["mcp", "add-json", name, server, "--scope", "user"]) => {
                let mut config = read();
                if !config["mcpServers"][*name].is_null() {
                    return Ok(None);
                }
                config["mcpServers"][*name] = serde_json::from_str(server).expect("server");
                write(&config);
                Some(String::new())
            }
            ("claude", ["mcp", "remove", name, "--scope", "user"]) => {
                let mut config = read();
                let servers = config["mcpServers"].as_object_mut().expect("servers");
                let removed = servers.remove(*name).is_some();
                write(&config);
                removed.then(String::new)
            }
            unknown => panic!("unexpected command {unknown:?}"),
        })
    }
}

struct World {
    _directory: tempfile::TempDir,
    home: PathBuf,
    repository: ProfileRepository,
    commands: FakeCommands,
}

const ALL: [Client; 3] = [Client::Claude, Client::Vscode, Client::Codex];

impl World {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("directory");
        let home = directory.path().join("home");
        std::fs::create_dir(&home).expect("home");
        let repository =
            ProfileRepository::new(directory.path().join("palladin")).expect("repository");
        Self {
            commands: FakeCommands {
                home: home.clone(),
                ..FakeCommands::default()
            },
            _directory: directory,
            home,
            repository,
        }
    }

    fn machine(&self) -> Machine {
        Machine::with(&self.home, Box::new(self.commands.clone()))
    }

    fn book(&self) -> ClientBook<'_> {
        ClientBook::open(&self.repository, IDENTITY, "codex-agent").expect("book")
    }

    fn install(&self, client: Client, access: &[McpServer]) -> Changes {
        let mut book = self.book();
        book.agree(&self.machine(), client).expect("agreed");
        book.synchronize(&self.machine(), client, access, OnTaken::Skip)
            .expect("changes")
    }

    fn names(&self, client: Client) -> Vec<String> {
        let servers = self.machine().servers(client).expect("servers");
        servers.into_keys().collect()
    }

    fn raw(&self, client: Client, name: &str) -> Value {
        let entry = self.machine().entry(client, name).expect("entry");
        let mut entry = entry.expect("entry");
        match entry.get_mut("transport") {
            Some(transport) => transport.take(),
            None => entry,
        }
    }

    /// Puts a server of somebody else into the client.
    fn foreign(&self, client: Client, name: &str, server: &Value) {
        if client == Client::Codex {
            let server = json!({ "name": name, "transport": server });
            let mut codex = self.commands.codex.lock().expect("codex");
            codex.insert(name.to_owned(), server);
            return;
        }
        let file = self.machine().file(client);
        std::fs::create_dir_all(file.parent().expect("directory")).expect("directory");
        let text = std::fs::read_to_string(&file).unwrap_or_else(|_| "{}".to_owned());
        let mut config: Value = serde_json::from_str(&text).expect("JSON");
        config["mcpServers"][name] = server.clone();
        std::fs::write(&file, config.to_string()).expect("write");
    }
}

fn server_with(label: &str, entry: u128, is_granted: bool) -> McpServer {
    McpServer {
        vault_id: Uuid::from_u128(1),
        entry_id: Uuid::from_u128(0x5a00_0000_0000_4000_8000_0000_0000_0000 + entry),
        label: Some(label.to_owned()),
        host: Some("mcp.example.com".to_owned()),
        access: is_granted.then(|| McpServerAccess {
            scope_kind: "all".to_owned(),
            expires_at: None,
            connection_state: palladin_api::McpConnectionState::Connected,
        }),
    }
}

fn added(changes: &Changes) -> Vec<&str> {
    changes
        .added
        .iter()
        .map(|added| added.name.as_str())
        .collect()
}

#[test]
fn every_client_gets_the_granted_servers_and_loses_them_with_the_grant() {
    for client in ALL {
        let world = World::new();
        let access = [
            server_with("Analytics", 1, true),
            server_with("Not granted", 2, false),
        ];
        assert_eq!(added(&world.install(client, &access)), ["analytics"]);
        assert_eq!(world.names(client), ["analytics"]);
        let own = world.machine().servers(client).expect("servers")["analytics"].clone();
        let own = own.expect("command").join(" ");
        assert_eq!(
            own,
            "palladin --id codex-agent mcp serve --entry 5a000000-0000-4000-8000-000000000001 \
             --vault 00000000-0000-0000-0000-000000000001"
        );
        // A second run changes nothing.
        assert_eq!(world.install(client, &access), Changes::default());

        // It is lost when Palladin says so, and also when it is not in the list any more.
        let lost = [server_with("Analytics", 1, false)];
        for lost in [&lost[..], &[]] {
            assert_eq!(world.install(client, lost).removed, ["analytics"]);
            assert!(world.names(client).is_empty());
            world.install(client, &access);
        }
    }
}

#[test]
fn a_foreign_server_with_the_same_name_is_never_changed() {
    let foreign = json!({ "type": "stdio", "command": "theirs", "args": ["serve"] });
    for client in ALL {
        let world = World::new();
        world.foreign(client, "analytics", &foreign);
        let before = world.machine().servers(client).expect("servers");
        let access = [server_with("Analytics", 1, true)];
        let changes = world.install(client, &access);
        assert_eq!(changes.taken, ["analytics"]);
        assert_eq!(world.machine().servers(client).expect("servers"), before);

        // Only with another name, and only when somebody agreed to it.
        let mut book = world.book();
        let changes = book
            .synchronize(&world.machine(), client, &access, OnTaken::UseOtherName)
            .expect("changes");
        assert_eq!(added(&changes), ["analytics-000001"]);
        let after = world.machine().servers(client).expect("servers");
        assert_eq!(after["analytics"], before["analytics"]);
        assert_eq!(after.len(), 2);
        assert_eq!(
            book.uninstall(&world.machine(), client).expect("removed"),
            ["analytics-000001"]
        );
        assert_eq!(world.machine().servers(client).expect("servers"), before);
    }
}

#[test]
fn an_entry_that_the_user_changed_or_deleted_is_theirs() {
    let access = [server_with("Analytics", 1, true)];
    let lost = [server_with("Analytics", 1, false)];
    for client in ALL {
        // Also a limit that leaves the command as it was: it must not come back without it.
        for (member, value) in [
            ("env", json!({ "DEBUG": "1" })),
            ("command", json!("wrapper")),
            ("tools", json!(["query"])),
            ("enabled", json!(false)),
        ] {
            let world = World::new();
            world.install(client, &access);
            let mut changed = world.raw(client, "analytics");
            changed[member] = value;
            world.foreign(client, "analytics", &changed);
            // Nothing is removed, also not with uninstall or when the grant ends.
            let machine = world.machine();
            let mut book = world.book();
            assert!(
                book.uninstall(&machine, client)
                    .expect("removed")
                    .is_empty()
            );
            drop(book);
            assert_eq!(world.names(client), ["analytics"]);

            let world = World::new();
            world.install(client, &access);
            world.foreign(client, "analytics", &changed);
            let changes = world.install(client, &lost);
            assert_eq!(changes, Changes::default());
            assert_eq!(world.names(client), ["analytics"]);
        }

        // A deleted entry stays away until the user installs again.
        let world = World::new();
        world.install(client, &access);
        world
            .machine()
            .remove_unchecked(client, "analytics")
            .expect("removed");
        let mut book = world.book();
        let machine = world.machine();
        let changes = book.synchronize(&machine, client, &access, OnTaken::Skip);
        assert_eq!(changes.expect("changes"), Changes::default());
        drop(book);
        assert!(world.names(client).is_empty());
        assert_eq!(added(&world.install(client, &access)), ["analytics"]);
    }
}

#[test]
fn a_renamed_profile_is_written_again() {
    let access = [server_with("Analytics", 1, true)];
    for client in ALL {
        let world = World::new();
        world.install(client, &access);
        let mut book = ClientBook::open(&world.repository, IDENTITY, "renamed").expect("book");
        let machine = world.machine();
        book.synchronize(&machine, client, &access, OnTaken::Skip)
            .expect("changes");
        let servers = machine.servers(client).expect("servers");
        assert_eq!(servers.len(), 1);
        let own = servers["analytics"].clone().expect("command");
        assert_eq!(own[..3], ["palladin", "--id", "renamed"]);
    }
}

#[cfg(unix)]
#[test]
fn a_client_command_that_hangs_is_stopped() {
    let started = std::time::Instant::now();
    let hung = run_bounded("sleep", &["30"], Duration::from_millis(100));
    assert!(matches!(hung, Err(ClientError::Refused("sleep"))));
    assert!(started.elapsed() < Duration::from_secs(10));
    let missing = run_bounded("palladin-no-such-client", &[], COMMAND_TIMEOUT);
    assert!(matches!(missing, Err(ClientError::NotInstalled(_))));
    assert_eq!(
        run_bounded("false", &[], COMMAND_TIMEOUT).expect("ran"),
        None
    );
    let echoed = run_bounded("echo", &["x"], COMMAND_TIMEOUT).expect("ran");
    assert_eq!(echoed.as_deref(), Some("x\n"));
}

#[test]
fn another_home_or_configuration_is_never_mixed_up_with_the_agreed_one() {
    let world = World::new();
    let other = world.home.join("other");
    std::fs::create_dir(&other).expect("directory");
    assert!(Machine::of_account(&world.home, &other).is_none());
    assert!(Machine::of_account(&world.home, &world.home).is_some());

    let access = [server_with("Analytics", 1, true)];
    world.install(Client::Vscode, &access);
    let mut machine = world.machine();
    machine.variables.insert("COPILOT_HOME", other);
    let mut book = world.book();
    assert!(book.clients(&machine).is_empty());
    assert_eq!(book.clients(&world.machine()), [Client::Vscode]);
    let lost = [server_with("Analytics", 1, false)];
    let changed = book.synchronize(&machine, Client::Vscode, &lost, OnTaken::Skip);
    assert!(matches!(changed, Err(ClientError::OtherPlace(_))));
    let removed = book.uninstall(&machine, Client::Vscode);
    assert!(matches!(removed, Err(ClientError::OtherPlace(_))));
    let removed = book.uninstall(&world.machine(), Client::Vscode);
    assert_eq!(removed.expect("removed"), ["analytics"]);
}

#[test]
fn looking_for_an_agreement_creates_no_file() {
    let world = World::new();
    assert!(!ClientBook::exists(&world.repository, IDENTITY));
    assert!(
        !world
            .repository
            .root()
            .join("identities")
            .join(IDENTITY)
            .exists()
    );
    world.install(Client::Vscode, &[]);
    assert!(ClientBook::exists(&world.repository, IDENTITY));
}

#[test]
fn a_configuration_that_cannot_be_understood_is_left_alone() {
    for text in [
        "{ // comment\n \"mcpServers\": {} }",
        r#"{"mcpServers": {}, "mcpServers": {}}"#,
        r#"{"mcpServers": {"a": {}, "a": {}}}"#,
        r#"{"mcpServers": []}"#,
        "[]",
        "{",
    ] {
        let world = World::new();
        let file = world.home.join(".copilot/mcp-config.json");
        std::fs::create_dir_all(file.parent().expect("directory")).expect("directory");
        std::fs::write(&file, text).expect("write");
        let mut book = world.book();
        book.agree(&world.machine(), Client::Vscode)
            .expect("agreed");
        let access = [server_with("Analytics", 1, true)];
        let changed = book.synchronize(&world.machine(), Client::Vscode, &access, OnTaken::Skip);
        assert!(
            matches!(changed, Err(ClientError::InvalidJson(_))),
            "{text}"
        );
        assert_eq!(std::fs::read_to_string(&file).expect("read"), text);
    }
}

#[test]
fn a_command_that_fails_is_reported_and_leaves_no_wrong_record() {
    for client in ALL {
        let mut world = World::new();
        world.commands.fails = true;
        let access = [server_with("Analytics", 1, true)];
        let mut book = world.book();
        book.agree(&world.machine(), client).expect("agreed");
        let failed = book.synchronize(&world.machine(), client, &access, OnTaken::Skip);
        assert!(matches!(failed, Err(ClientError::Refused(_))));
        assert!(book.state.clients[&client].entries.is_empty());
        drop(book);
        world.commands.fails = false;
        assert_eq!(added(&world.install(client, &access)), ["analytics"]);
    }
}

#[test]
fn names_are_short_stable_and_differ_for_equal_labels() {
    let long = format!("{}-tail", "a".repeat(40));
    for (label, expected) in [
        ("PostHog EU", "posthog-eu"),
        ("  --Zażółć!! gęślą", "za-g-l"),
        (long.as_str(), &"a".repeat(32)),
        ("日本", "mcp-000009"),
        // It would look like a part of Palladin or of the client.
        ("Palladin", "palladin-000009"),
        ("CODEX!", "codex-000009"),
    ] {
        let name = name_of(&server_with(label, 9, true));
        assert_eq!(name, expected);
        assert!(name.len() <= MAX_NAME_BYTES);
    }
    let world = World::new();
    let twins = [server_with("Same", 1, true), server_with("same", 2, true)];
    let changes = world.install(Client::Vscode, &twins);
    assert_eq!(added(&changes), ["same", "same-000002"]);
    assert!(changes.taken.is_empty());
}

#[test]
fn the_configuration_holds_no_secret_and_one_process_changes_it_at_a_time() {
    let world = World::new();
    for client in ALL {
        world.install(client, &[server_with("Analytics", 1, true)]);
    }
    let calls = world.commands.calls.lock().expect("calls").join("\n");
    for word in ["token", "secret", "Bearer", "pl_"] {
        assert!(!calls.contains(word));
    }
    let _book = world.book();
    let second = ClientBook::open(&world.repository, IDENTITY, "codex-agent");
    assert!(matches!(second, Err(ClientError::Busy)));
}

#[test]
fn an_entry_that_changes_during_a_synchronization_is_not_touched() {
    let access = [server_with("Analytics", 1, true)];
    for client in ALL {
        // Somebody takes the name after the list was read.
        let world = World::new();
        let foreign = json!({ "type": "stdio", "command": "theirs", "args": [] });
        world.foreign(client, "analytics", &foreign);
        let command = line("codex-agent", Uuid::from_u128(1), Uuid::from_u128(2));
        let taken = world.machine().add(client, "analytics", &command);
        assert_eq!(taken.expect("read"), None);
        assert_eq!(world.raw(client, "analytics")["command"], "theirs");

        // Somebody replaces an entry of Palladin before it is removed.
        let world = World::new();
        world.install(client, &access);
        let entry = world.book().state.clients[&client].entries[0].clone();
        world.foreign(client, "analytics", &foreign);
        assert!(!world.machine().remove(client, &entry).expect("read"));
        assert_eq!(world.raw(client, "analytics")["command"], "theirs");
    }
}

#[test]
fn a_server_the_user_added_is_neither_doubled_nor_removed() {
    let access = [server_with("Analytics", 1, true)];
    for client in ALL {
        let world = World::new();
        world.install(client, &access);
        let own = world.raw(client, "analytics");
        world
            .machine()
            .remove_unchecked(client, "analytics")
            .expect("removed");
        let world = World::new();
        world.foreign(client, "mine", &own);
        assert_eq!(world.install(client, &access), Changes::default());
        assert_eq!(world.install(client, &[]), Changes::default());
        assert_eq!(world.names(client), ["mine"]);
    }
}

#[test]
fn an_error_of_codex_does_not_make_an_entry_the_users() {
    let access = [server_with("Analytics", 1, true)];
    let mut world = World::new();
    world.install(Client::Codex, &access);
    world.commands.fails = true;
    let mut book = world.book();
    let failed = book.synchronize(&world.machine(), Client::Codex, &[], OnTaken::Skip);
    assert!(matches!(failed, Err(ClientError::Refused("codex"))));
    drop(book);
    world.commands.fails = false;
    assert_eq!(world.install(Client::Codex, &[]).removed, ["analytics"]);
}
