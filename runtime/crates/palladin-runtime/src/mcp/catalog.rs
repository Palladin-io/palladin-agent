//! The tool list of an MCP server. The shared core decides which tools exist, so an Agent never
//! sees one that no member can see.

use std::collections::{BTreeMap, BTreeSet};

use palladin_api::McpCatalogChanges;
use palladin_crypto::CryptoError;
use palladin_crypto::mcp_objects::{McpDocument, McpReferences, reduce_catalog, tool_changed};
use palladin_crypto::mcp_tool_list::list_tools;
use palladin_mcp_upstream::UpstreamError;
use serde_json::{Value, json};

use super::McpFailure;
use super::access::ProtectedLiterals;

/// The plaintext limit of a catalog.
const MAX_CATALOG_BYTES: usize = 1_000_000;
/// The catalog members besides `tools`, with 500 removed names.
const OTHER_MEMBERS_BYTES: usize = 100_000;
/// `toolDigest` and `change` of one tool.
const PUBLISHED_TOOL_BYTES: usize = 128;

const MAX_REMOVED_TOOLS: usize = 500;
const REDUCIBLE: [&str; 4] = ["title", "description", "inputSchema", "outputSchema"];

pub(super) struct ToolList(Value);

impl ToolList {
    /// `pages` are the raw responses to `tools/list`.
    pub(super) fn read(pages: &[String]) -> Result<Self, McpFailure> {
        let listed = list_tools(pages).map_err(|error| unusable(&error))?;
        let list = Self(listed);
        // A list too long to be shown to members would hide its tools from them.
        list.reduced().map_err(|error| unusable(&error))?;
        Ok(list)
    }

    pub(super) fn shows(&self, protected: &ProtectedLiterals) -> bool {
        self.tools().any(|tool| protected.occur_in(tool))
    }

    fn reduced(&self) -> Result<Value, CryptoError> {
        let others = OTHER_MEMBERS_BYTES + PUBLISHED_TOOL_BYTES * self.tools().count();
        reduce_catalog(&self.0, MAX_CATALOG_BYTES - others)
    }

    /// The tools as a submission shows them to the members, in at most `max_bytes`, and how many
    /// the server has that nobody can use.
    pub(super) fn submitted(&self, max_bytes: usize) -> Result<(Value, Value), McpFailure> {
        let tools = reduce_catalog(&self.0, max_bytes).map_err(|error| unusable(&error))?;
        Ok((tools, self.0["skippedToolCount"].clone()))
    }

    fn tools(&self) -> impl Iterator<Item = &Value> {
        self.0["tools"].as_array().into_iter().flatten()
    }

    fn named(&self, name: &Value) -> Option<&Value> {
        self.tools().find(|tool| tool["name"] == *name)
    }

    /// Drops the tools that a caller will not use, so that a large list does not stay in memory.
    pub(super) fn keep_only(&mut self, wanted: impl Fn(&Value) -> bool) {
        if let Some(tools) = self.0["tools"].as_array_mut() {
            tools.retain(wanted);
        }
    }

    /// The tools of a server whose changes need no approval.
    pub(super) fn current(mut self) -> Vec<OfferedTool> {
        match self.0["tools"].take() {
            Value::Array(tools) => tools.into_iter().map(OfferedTool::current).collect(),
            _ => Vec::new(),
        }
    }

    /// The tools that a member approved and the server still has, as they were approved, and the
    /// names of those that wait for a member.
    pub(super) fn approved(
        &self,
        catalog: &McpDocument,
        references: &McpReferences,
    ) -> Result<(Vec<OfferedTool>, BTreeSet<String>), CryptoError> {
        let mut digests = BTreeMap::new();
        for tool in self.reduced()?.as_array().into_iter().flatten() {
            digests.insert(tool["name"].to_string(), references.tool_digest(tool)?);
        }
        let mut offered = Vec::new();
        let mut waiting = BTreeSet::new();
        let approved = catalog.as_value()["tools"].as_array();
        for listed in self.tools() {
            let stored = approved
                .into_iter()
                .flatten()
                .find(|stored| stored["name"] == listed["name"]);
            let tool = match stored {
                None => None,
                Some(stored) if !tool_changed(stored, listed)? => {
                    Some(OfferedTool::current(listed.clone()))
                }
                Some(stored) => {
                    let digest = digests.get(&listed["name"].to_string()).map(String::as_str);
                    // With the same digest only a shortened text differs, and the server never
                    // wrote it. Without its schema nobody can write arguments for a tool.
                    let false_text = stored["toolDigest"].as_str() == digest;
                    let usable = !false_text && !is_reduced(stored, "inputSchema");
                    usable.then(|| OfferedTool::approved(stored, listed))
                }
            };
            match tool {
                Some(tool) => offered.push(tool),
                None => {
                    waiting.extend(listed["name"].as_str().map(str::to_owned));
                }
            }
        }
        Ok((offered, waiting))
    }

    /// What Palladin has to learn about the tools, or `None` when `stored` already says it.
    pub(super) fn difference(
        &self,
        stored: &McpDocument,
        protocol_version: &str,
        references: &McpReferences,
        now: &str,
    ) -> Result<Option<Difference>, CryptoError> {
        let stored = stored.as_value();
        let before = stored["tools"].as_array().map_or(&[][..], Vec::as_slice);
        let mut changes = McpCatalogChanges::default();
        let (mut fuller, mut poorer) = (false, false);
        let mut reduced = self.reduced()?;
        for tool in reduced.as_array_mut().into_iter().flatten() {
            tool["toolDigest"] = json!(references.tool_digest(tool)?);
            let name = tool["name"].as_str().unwrap_or_default().to_owned();
            let listed = self
                .named(&tool["name"])
                .ok_or(CryptoError::InvalidProfile)?;
            let known = before.iter().find(|known| known["name"] == tool["name"]);
            tool["change"] = match known {
                None => {
                    changes.added.push(references.tool_ref(&name)?);
                    json!({ "kind": "added", "at": now })
                }
                Some(known) if tool_changed(known, listed)? => {
                    changes.changed.push(references.tool_ref(&name)?);
                    json!({ "kind": "changed", "at": now })
                }
                Some(known) => {
                    fuller |= REDUCIBLE
                        .iter()
                        .any(|field| is_reduced(known, field) && !is_reduced(tool, field));
                    poorer |= REDUCIBLE
                        .iter()
                        .any(|field| !is_reduced(known, field) && is_reduced(tool, field));
                    known["change"].clone()
                }
            };
        }
        let mut removed_tools = Vec::new();
        for known in before {
            if self.named(&known["name"]).is_none() {
                let name = known["name"].as_str().unwrap_or_default();
                changes.removed.push(references.tool_ref(name)?);
                removed_tools.push(json!({ "name": name, "at": now }));
            }
        }
        // The audit log finds names of earlier tools here.
        let earlier = stored["removedTools"].as_array().into_iter().flatten();
        removed_tools.extend(
            earlier
                .filter(|tool| self.named(&tool["name"]).is_none())
                .cloned(),
        );
        removed_tools.truncate(MAX_REMOVED_TOOLS);

        let same_tools = changes == McpCatalogChanges::default();
        let skipped = &self.0["skippedToolCount"];
        if same_tools && *skipped == stored["skippedToolCount"] && (!fuller || poorer) {
            return Ok(None);
        }
        let catalog_ref = references.catalog_ref(&reduced)?;
        Ok(Some(Difference {
            document: json!({
                "schema": stored["schema"],
                "catalogRef": catalog_ref,
                "protocolVersion": protocol_version,
                "tools": reduced,
                "skippedToolCount": skipped,
                "removedTools": removed_tools,
            }),
            catalog_ref,
            changes,
        }))
    }
}

pub(super) struct Difference {
    pub(super) document: Value,
    pub(super) catalog_ref: String,
    pub(super) changes: McpCatalogChanges,
}

/// A tool as the model sees it.
pub(super) struct OfferedTool {
    /// The six members of a definition.
    pub(super) definition: Value,
    /// The schema the server has now, where it differs. It says how to send the arguments.
    current_schema: Option<Value>,
}

impl OfferedTool {
    const fn current(listed: Value) -> Self {
        Self {
            definition: listed,
            current_schema: None,
        }
    }

    pub(super) fn input_schema(&self) -> &Value {
        self.current_schema
            .as_ref()
            .unwrap_or(&self.definition["inputSchema"])
    }

    fn approved(stored: &Value, listed: &Value) -> Self {
        let mut definition = listed.clone();
        for (field, value) in definition.as_object_mut().into_iter().flatten() {
            *value = stored[field].clone();
        }
        Self {
            definition,
            current_schema: Some(listed["inputSchema"].clone()),
        }
    }
}

fn is_reduced(tool: &Value, field: &str) -> bool {
    tool["reduced"][field].is_string()
}

fn unusable(error: &CryptoError) -> McpFailure {
    match error {
        CryptoError::McpCatalogTooLarge => McpFailure::new(
            UpstreamError::ResponseTooLarge.code(),
            "the tool list of this MCP server is too large; none of its tools can be used",
        ),
        _ => McpFailure::new(
            UpstreamError::InvalidResponse.code(),
            "the tool list of this MCP server is invalid; none of its tools can be used",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &str = include_str!("../../../../contracts/mcp-access/v1/tools-list.json");

    #[test]
    fn the_list_is_read_as_the_contract_says() {
        let contract: Value = serde_json::from_str(CASES).expect("cases");
        for case in contract["cases"].as_array().expect("cases") {
            let fill = &case["fill"];
            let filled = |page: &str| match fill["marker"].as_str() {
                Some(marker) => {
                    let count = usize::try_from(fill["count"].as_u64().expect("count"));
                    let text = fill["text"].as_str().expect("text");
                    page.replace(marker, &text.repeat(count.expect("count")))
                }
                None => page.to_owned(),
            };
            let pages = case["messages"]
                .as_array()
                .expect("messages")
                .iter()
                .map(|page| filled(page.as_str().expect("text")))
                .collect::<Vec<_>>();
            let actual = ToolList::read(&pages);
            let code = match case["error"].as_str() {
                None => {
                    let list = actual.map_err(|failure| failure.code).expect("list");
                    let expected = &case["expected"];
                    let names = list.tools().map(|tool| &tool["name"]).collect::<Vec<_>>();
                    let names = serde_json::json!(names);
                    let tools = &list.0["tools"];
                    assert!(
                        expected["toolNames"] == names
                            || expected["toolCount"] == list.tools().count(),
                        "{}",
                        case["name"]
                    );
                    assert_eq!(list.0["skippedToolCount"], expected["skippedToolCount"]);
                    assert!(expected["tools"].is_null() || *tools == expected["tools"]);
                    continue;
                }
                Some("mcp-catalog-too-large") => "upstream-response-too-large",
                Some(_) => "upstream-error",
            };
            let failure = actual.err().expect("refused");
            assert_eq!(failure.code, code, "{}", case["name"]);
        }
    }

    #[test]
    fn a_list_that_members_could_not_see_offers_nothing() {
        let name = |index: usize| format!("{index}-{}", "n".repeat(120));
        let title = "t".repeat(3000);
        let tools = (0..300)
            .map(|index| {
                serde_json::json!({ "name": name(index), "annotations": { "title": title } })
            })
            .collect::<Vec<_>>();
        let page =
            |tools: &[Value]| vec![serde_json::json!({ "result": { "tools": tools } }).to_string()];
        assert!(ToolList::read(&page(&tools[..100])).is_ok());
        let failure = ToolList::read(&page(&tools)).err().expect("too large");
        assert_eq!(failure.code, "upstream-response-too-large");
    }
}
