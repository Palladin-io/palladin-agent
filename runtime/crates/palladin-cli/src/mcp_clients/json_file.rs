//! Reads the `mcpServers` object of a client's JSON file. Only the client writes it.

use std::fs;
use std::path::Path;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;

use super::ClientError;

const SERVERS: &str = "mcpServers";
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The members of an object. A repeated name is an error:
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
}

/// The servers by their names. A file that does not exist yet has none.
pub(super) fn read_servers(path: &Path) -> Result<Vec<(String, Value)>, ClientError> {
    let unreadable = |_| ClientError::Unreadable(path.to_owned());
    let bytes = match fs::metadata(path) {
        Ok(file) if file.is_file() && file.len() <= MAX_BYTES => {
            fs::read(path).map_err(unreadable)?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        _ => return Err(ClientError::Unreadable(path.to_owned())),
    };
    if bytes.trim_ascii().is_empty() {
        return Ok(Vec::new());
    }
    let invalid = |_| ClientError::InvalidJson(path.to_owned());
    let members = serde_json::from_slice::<Members>(&bytes).map_err(invalid)?;
    let Some(servers) = members.get(SERVERS) else {
        return Ok(Vec::new());
    };
    let servers = serde_json::from_str::<Members>(servers.get()).map_err(invalid)?;
    let servers = servers.0.into_iter();
    servers
        .map(|(name, server)| Ok((name, serde_json::from_str(server.get()).map_err(invalid)?)))
        .collect()
}
