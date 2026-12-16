//! The tool list of an MCP server. The shared core decides which tools exist, so an Agent never
//! sees one that no member can see.

use palladin_crypto::CryptoError;
use palladin_crypto::mcp_objects::reduce_catalog;
use palladin_crypto::mcp_tool_list::list_tools;
use palladin_mcp_upstream::UpstreamError;
use serde_json::Value;

use super::McpFailure;

/// The plaintext limit of a catalog.
const MAX_CATALOG_BYTES: usize = 1_000_000;
/// The catalog members besides `tools`, with 500 removed names.
const OTHER_MEMBERS_BYTES: usize = 100_000;
/// `toolDigest` and `change` of one tool.
const PUBLISHED_TOOL_BYTES: usize = 128;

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

    fn reduced(&self) -> Result<Value, CryptoError> {
        let others = OTHER_MEMBERS_BYTES + PUBLISHED_TOOL_BYTES * self.tools().count();
        reduce_catalog(&self.0, MAX_CATALOG_BYTES - others)
    }

    fn tools(&self) -> impl Iterator<Item = &Value> {
        self.0["tools"].as_array().into_iter().flatten()
    }

    pub(super) fn retain(&mut self, offered: impl FnMut(&Value) -> bool) {
        if let Some(tools) = self.0["tools"].as_array_mut() {
            tools.retain(offered);
        }
    }

    pub(super) fn into_tools(mut self) -> Vec<Value> {
        match self.0["tools"].take() {
            Value::Array(tools) => tools,
            _ => Vec::new(),
        }
    }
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
