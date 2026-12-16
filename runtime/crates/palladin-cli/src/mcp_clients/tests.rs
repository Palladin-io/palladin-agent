//! Only temporary home directories and stand-ins for the commands of the clients. Their behaviour
//! is that of Codex 0.177 and Claude Code 2.1.

use std::sync::{Arc, Mutex};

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
        let claude = self.home.join(".claude.json");
        let read = || -> Value {
            let text = std::fs::read_to_string(&claude).unwrap_or_else(|_| "{}".to_owned());
            serde_json::from_str(&text).expect("claude configuration")
        };
        let write = |config: &Value| std::fs::write(&claude, config.to_string()).expect("write");
        Ok(match (program, arguments) {
            ("codex", ["mcp", "list", "--json"]) => {
                Some(json!(codex.values().collect::<Vec<_>>()).to_string())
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

const ALL: [Client; 4] = [
    Client::Claude,
    Client::Cursor,
    Client::Vscode,
    Client::Codex,
];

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

    fn install(&self, client: Client, access: &[McpServerAccess]) -> Changes {
        let mut book = self.book();
        book.agree(&self.machine(), client).expect("agreed");
        book.synchronize(&self.machine(), client, access, OnTaken::Skip)
            .expect("changes")
    }

    fn names(&self, client: Client) -> Vec<String> {
        let servers = self.machine().servers(client).expect("servers");
        servers.into_keys().collect()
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

fn server_with(label: &str, entry: u128, granted: Option<bool>) -> McpServerAccess {
    McpServerAccess {
        vault_id: Uuid::from_u128(1),
        entry_id: Uuid::from_u128(0x5a00_0000_0000_4000_8000_0000_0000_0000 + entry),
        label: Some(label.to_owned()),
        granted,
    }
}

#[test]
fn every_client_gets_the_granted_servers_and_loses_them_with_the_grant() {
    for client in ALL {
        let world = World::new();
        let access = [
            server_with("Analytics", 1, Some(true)),
            server_with("Not granted", 2, Some(false)),
            server_with("Unknown", 3, None),
        ];
        assert_eq!(world.install(client, &access).added, ["analytics"]);
        assert_eq!(world.names(client), ["analytics"]);
        let own = world.machine().servers(client).expect("servers")["analytics"].clone();
        let own = own.expect("command").join(" ");
        assert_eq!(
            own,
            "palladin --id codex-agent mcp serve --entry 5a000000-0000-4000-8000-000000000001 \
             --vault 00000000-0000-0000-0000-000000000001"
        );
        // A second run changes nothing, and neither does an outage of Palladin.
        assert_eq!(world.install(client, &access), Changes::default());
        let away = [server_with("Analytics", 1, None)];
        assert_eq!(world.install(client, &away), Changes::default());

        let lost = [server_with("Analytics", 1, Some(false))];
        assert_eq!(world.install(client, &lost).removed, ["analytics"]);
        assert!(world.names(client).is_empty());
    }
}

#[test]
fn a_foreign_server_with_the_same_name_is_never_changed() {
    let foreign = json!({ "type": "stdio", "command": "theirs", "args": ["serve"] });
    for client in ALL {
        let world = World::new();
        world.foreign(client, "analytics", &foreign);
        let before = world.machine().servers(client).expect("servers");
        let access = [server_with("Analytics", 1, Some(true))];
        let changes = world.install(client, &access);
        assert_eq!(changes.taken, ["analytics"]);
        assert_eq!(world.machine().servers(client).expect("servers"), before);

        // Only with another name, and only when somebody agreed to it.
        let mut book = world.book();
        let changes = book
            .synchronize(&world.machine(), client, &access, OnTaken::UseOtherName)
            .expect("changes");
        assert_eq!(changes.added, ["analytics-000001"]);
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
    let access = [server_with("Analytics", 1, Some(true))];
    let lost = [server_with("Analytics", 1, Some(false))];
    for client in ALL {
        for (program, environment) in [("palladin", "1"), ("wrapper", "")] {
            let world = World::new();
            world.install(client, &access);
            let own = world.machine().servers(client).expect("servers")["analytics"].clone();
            let mut changed = json!({
                "type": "stdio", "command": program, "args": own.expect("command")[1..],
            });
            if !environment.is_empty() {
                changed["env"] = json!({ "DEBUG": environment });
            }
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
            .remove(client, "analytics")
            .expect("removed");
        let mut book = world.book();
        let machine = world.machine();
        let changes = book.synchronize(&machine, client, &access, OnTaken::Skip);
        assert_eq!(changes.expect("changes"), Changes::default());
        drop(book);
        assert!(world.names(client).is_empty());
        assert_eq!(world.install(client, &access).added, ["analytics"]);
    }
}

#[test]
fn a_renamed_profile_is_written_again() {
    let access = [server_with("Analytics", 1, Some(true))];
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

    let access = [server_with("Analytics", 1, Some(true))];
    world.install(Client::Vscode, &access);
    let mut machine = world.machine();
    machine.variables.insert("COPILOT_HOME", other);
    let mut book = world.book();
    assert!(book.clients(&machine).is_empty());
    assert_eq!(book.clients(&world.machine()), [Client::Vscode]);
    let lost = [server_with("Analytics", 1, Some(false))];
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
    world.install(Client::Cursor, &[]);
    assert!(ClientBook::exists(&world.repository, IDENTITY));
}

#[test]
fn every_other_byte_of_a_json_configuration_stays() {
    let world = World::new();
    let file = world.home.join(".cursor/mcp.json");
    std::fs::create_dir_all(file.parent().expect("directory")).expect("directory");
    let theirs = r#"{"zeta": 1.50, "mcpServers": {"b": {"command":"x",  "env":{"KEY":"vA"}}, "a": {"url":"https://x"}}, "alpha": [1,  2]}"#;
    std::fs::write(&file, theirs).expect("write");
    world.install(Client::Cursor, &[server_with("New", 1, Some(true))]);
    let text = std::fs::read_to_string(&file).expect("read");
    for part in [
        r#""zeta": 1.50"#,
        r#""b": {"command":"x",  "env":{"KEY":"vA"}}"#,
        r#""a": {"url":"https://x"}"#,
        r#""alpha": [1,  2]"#,
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
    let position = |part: &str| text.find(part).expect(part);
    assert!(
        position("zeta") < position("mcpServers") && position("mcpServers") < position("alpha")
    );
    assert!(position("\"b\"") < position("\"a\"") && position("\"a\"") < position("\"new\""));
    let config: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(config["mcpServers"]["new"]["type"], "stdio");

    let mut book = world.book();
    book.uninstall(&world.machine(), Client::Cursor)
        .expect("removed");
    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("read")).expect("JSON");
    assert_eq!(after, serde_json::from_str::<Value>(theirs).expect("JSON"));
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
        let access = [server_with("Analytics", 1, Some(true))];
        let changed = book.synchronize(&world.machine(), Client::Vscode, &access, OnTaken::Skip);
        assert!(
            matches!(changed, Err(ClientError::InvalidJson(_))),
            "{text}"
        );
        assert_eq!(std::fs::read_to_string(&file).expect("read"), text);
    }
}

#[cfg(unix)]
#[test]
fn links_and_permissions_survive_and_a_new_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let world = World::new();
    let mode = |file: &Path| std::fs::metadata(file).expect("file").permissions().mode() & 0o777;
    let access = [server_with("Analytics", 1, Some(true))];
    world.install(Client::Vscode, &access);
    assert_eq!(mode(&world.home.join(".copilot/mcp-config.json")), 0o600);

    let dotfiles = world.home.join("dotfiles.json");
    std::fs::write(&dotfiles, "{}").expect("write");
    std::fs::set_permissions(&dotfiles, std::fs::Permissions::from_mode(0o640)).expect("mode");
    std::fs::create_dir(world.home.join(".cursor")).expect("directory");
    let link = world.home.join(".cursor/mcp.json");
    std::os::unix::fs::symlink(&dotfiles, &link).expect("link");
    world.install(Client::Cursor, &access);
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("link")
            .file_type()
            .is_symlink()
    );
    assert_eq!(mode(&dotfiles), 0o640);
    assert!(
        std::fs::read_to_string(&dotfiles)
            .expect("read")
            .contains("analytics")
    );
    let left = std::fs::read_dir(&world.home).expect("home").count();
    assert_eq!(left, 3, "no temporary file stays");
}

#[test]
fn a_file_that_changes_during_the_write_is_not_overwritten() {
    let world = World::new();
    let file = world.home.join("mcp.json");
    std::fs::write(&file, "{}").expect("write");
    let mut config = JsonConfig::read(&file).expect("configuration");
    config.change("ours", Some(&json!({}))).expect("change");
    std::fs::write(&file, r#"{"theirs": 1}"#).expect("write");
    assert!(matches!(
        config.write(),
        Err(ClientError::ChangedMeanwhile(_))
    ));
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        r#"{"theirs": 1}"#
    );
}

#[test]
fn a_command_that_fails_is_reported_and_leaves_no_wrong_record() {
    for client in [Client::Claude, Client::Codex] {
        let mut world = World::new();
        world.commands.fails = true;
        let access = [server_with("Analytics", 1, Some(true))];
        let mut book = world.book();
        book.agree(&world.machine(), client).expect("agreed");
        let failed = book.synchronize(&world.machine(), client, &access, OnTaken::Skip);
        assert!(matches!(failed, Err(ClientError::Refused(_))));
        assert!(book.known().is_empty());
        drop(book);
        world.commands.fails = false;
        assert_eq!(world.install(client, &access).added, ["analytics"]);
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
    ] {
        let name = name_of(&server_with(label, 9, Some(true)));
        assert_eq!(name, expected);
        assert!(name.len() <= MAX_NAME_BYTES);
    }
    let world = World::new();
    let twins = [
        server_with("Same", 1, Some(true)),
        server_with("same", 2, Some(true)),
    ];
    let changes = world.install(Client::Cursor, &twins);
    assert_eq!(changes.added, ["same", "same-000002"]);
    assert!(changes.taken.is_empty());
}

#[test]
fn the_configuration_holds_no_secret_and_one_process_changes_it_at_a_time() {
    let world = World::new();
    for client in ALL {
        world.install(client, &[server_with("Analytics", 1, Some(true))]);
    }
    let calls = world.commands.calls.lock().expect("calls").join("\n");
    for word in ["token", "secret", "Bearer", "pl_"] {
        assert!(!calls.contains(word));
    }
    let _book = world.book();
    let second = ClientBook::open(&world.repository, IDENTITY, "codex-agent");
    assert!(matches!(second, Err(ClientError::Busy)));
}
