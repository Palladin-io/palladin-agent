//! Changes one server in the `mcpServers` object of a JSON file that belongs to the user. Every
//! other byte of a value stays as it was, and the order of the members too.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Value, json};

use super::ClientError;

const SERVERS: &str = "mcpServers";
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The members of an object in their order, with unparsed values. A repeated name is an error:
/// nobody can say which one the client uses.
#[derive(Default)]
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Members;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Members::default();
                while let Some((name, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    if members.get(&name).is_some() {
                        return Err(serde::de::Error::custom("repeated name"));
                    }
                    members.0.push((name, value));
                }
                Ok(members)
            }
        }
        deserializer.deserialize_map(Reader)
    }
}

impl Members {
    fn get(&self, name: &str) -> Option<&RawValue> {
        let found = self.0.iter().find(|(known, _)| known == name);
        found.map(|(_, value)| &**value)
    }

    fn set(&mut self, name: &str, value: Box<RawValue>) {
        match self.0.iter_mut().find(|(known, _)| known == name) {
            Some((_, known)) => *known = value,
            None => self.0.push((name.to_owned(), value)),
        }
    }

    fn text(&self, indent: &str) -> String {
        if self.0.is_empty() {
            return "{}".to_owned();
        }
        let members = self
            .0
            .iter()
            .map(|(name, value)| format!("{indent}  {}: {}", json!(name), value.get()))
            .collect::<Vec<_>>();
        format!("{{\n{}\n{indent}}}", members.join(",\n"))
    }
}

pub(super) struct JsonConfig {
    /// The real file: a link stays a link.
    path: PathBuf,
    before: Option<Vec<u8>>,
    members: Members,
    servers: Members,
}

impl JsonConfig {
    /// A file that does not exist yet is an empty one.
    pub(super) fn read(path: &Path) -> Result<Self, ClientError> {
        let unreadable = || ClientError::Unreadable(path.to_owned());
        let path = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A link without a target is somebody's unfinished setup.
                if fs::symlink_metadata(path).is_ok() {
                    return Err(unreadable());
                }
                return Ok(Self {
                    path: path.to_owned(),
                    before: None,
                    members: Members::default(),
                    servers: Members::default(),
                });
            }
            Err(_) => return Err(unreadable()),
        };
        let metadata = fs::metadata(&path).map_err(|_| unreadable())?;
        if !metadata.is_file() || metadata.len() > MAX_BYTES {
            return Err(unreadable());
        }
        let bytes = fs::read(&path).map_err(|_| unreadable())?;
        let invalid = |_| ClientError::InvalidJson(path.clone());
        let members = if bytes.trim_ascii().is_empty() {
            Members::default()
        } else {
            serde_json::from_slice::<Members>(&bytes).map_err(invalid)?
        };
        let servers = match members.get(SERVERS) {
            Some(servers) => serde_json::from_str(servers.get()).map_err(invalid)?,
            None => Members::default(),
        };
        Ok(Self {
            path,
            before: Some(bytes),
            members,
            servers,
        })
    }

    pub(super) fn servers(&self) -> impl Iterator<Item = (&str, Value)> {
        self.servers.0.iter().map(|(name, value)| {
            let value = serde_json::from_str(value.get()).unwrap_or_default();
            (name.as_str(), value)
        })
    }

    /// Sets a server, or removes it.
    pub(super) fn change(&mut self, name: &str, server: Option<&Value>) -> Result<(), ClientError> {
        match server {
            Some(server) => {
                let text = serde_json::to_string_pretty(server)
                    .unwrap_or_default()
                    .replace('\n', "\n    ");
                let value = RawValue::from_string(text)
                    .map_err(|_| ClientError::InvalidJson(self.path.clone()))?;
                self.servers.set(name, value);
            }
            None => self.servers.0.retain(|(known, _)| known != name),
        }
        let servers = RawValue::from_string(self.servers.text("  "))
            .or_else(|_| to_raw_value(&json!({})))
            .map_err(|_| ClientError::InvalidJson(self.path.clone()))?;
        self.members.set(SERVERS, servers);
        Ok(())
    }

    /// Replaces the file in one step, unless somebody changed it since it was read.
    pub(super) fn write(self) -> Result<(), ClientError> {
        let failed = || ClientError::NotWritten(self.path.clone());
        let directory = self.path.parent().ok_or_else(failed)?;
        fs::create_dir_all(directory).map_err(|_| failed())?;
        let mut suffix = [0_u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| failed())?;
        let temporary = directory.join(format!(".palladin-{}.tmp", hex::encode(suffix)));
        let written = self.replace(&temporary);
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written
    }

    fn replace(&self, temporary: &Path) -> Result<(), ClientError> {
        let failed = |_| ClientError::NotWritten(self.path.clone());
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Servers of other tools may carry their keys in this file.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(temporary).map_err(failed)?;
        file.write_all(self.members.text("").as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .map_err(failed)?;
        if self.before.is_some() {
            let permissions = fs::metadata(&self.path).map_err(failed)?.permissions();
            fs::set_permissions(temporary, permissions).map_err(failed)?;
        }
        file.sync_all().map_err(failed)?;
        drop(file);
        let now = match fs::read(&self.path) {
            Ok(now) => Some(now),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(failed(error)),
        };
        if now != self.before {
            return Err(ClientError::ChangedMeanwhile(self.path.clone()));
        }
        fs::rename(temporary, &self.path).map_err(failed)
    }
}
