//! `x-mcp-header` of the MCP 2026-07-28 Streamable HTTP transport: tool arguments a server wants
//! repeated as `Mcp-Param-*` headers.

use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};

const ANNOTATION: &str = "x-mcp-header";
const ENCODED_PREFIX: &str = "=?base64?";
const ENCODED_SUFFIX: &str = "?=";
/// The integers JSON clients agree on.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// One annotated argument: its path below `arguments` and the header it is repeated in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParamHeader {
    path: Vec<String>,
    name: String,
}

/// The annotations of a tool, or `None` when any is invalid and the tool must not be offered.
pub(crate) fn parse(input_schema: &Value) -> Option<Vec<ParamHeader>> {
    let mut headers = Vec::new();
    if let Some(schema) = input_schema.as_object() {
        collect(schema, Some(Vec::new()), &mut headers)?;
    }
    let mut names = BTreeSet::new();
    headers
        .iter()
        .all(|header| names.insert(header.name.to_ascii_lowercase()))
        .then_some(headers)
}

/// `path` is `None` once the walk left the `properties` chain, where no annotation may appear.
fn collect(
    schema: &Map<String, Value>,
    path: Option<Vec<String>>,
    headers: &mut Vec<ParamHeader>,
) -> Option<()> {
    for (key, value) in schema {
        match key.as_str() {
            ANNOTATION => headers.push(ParamHeader {
                name: header_name(value, schema)?,
                path: path.clone().filter(|path| !path.is_empty())?,
            }),
            // Instance data, not a schema.
            "default" | "const" | "enum" | "examples" | "required" | "dependentRequired" => {}
            "properties" => {
                for (name, property) in value.as_object().into_iter().flatten() {
                    let path = path
                        .as_ref()
                        .map(|path| [path.as_slice(), std::slice::from_ref(name)].concat());
                    if let Some(property) = property.as_object() {
                        collect(property, path, headers)?;
                    }
                }
            }
            // Maps from a free name to a schema: the name itself is not a keyword.
            "$defs" | "definitions" | "dependencies" | "dependentSchemas" | "patternProperties" => {
                for schema in value.as_object().into_iter().flat_map(Map::values) {
                    collect_off_chain(schema, headers)?;
                }
            }
            _ => collect_off_chain(value, headers)?,
        }
    }
    Some(())
}

fn collect_off_chain(value: &Value, headers: &mut Vec<ParamHeader>) -> Option<()> {
    match value {
        Value::Object(schema) => collect(schema, None, headers),
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| collect_off_chain(item, headers)),
        _ => Some(()),
    }
}

fn header_name(value: &Value, schema: &Map<String, Value>) -> Option<String> {
    let name = value.as_str()?;
    let primitive = matches!(
        schema.get("type").and_then(Value::as_str),
        Some("string" | "integer" | "boolean")
    );
    (primitive && !name.is_empty() && name.bytes().all(is_token_byte)).then(|| name.to_owned())
}

/// RFC 9110 `tchar`.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Header names and values, not yet encoded, for the annotated arguments that are present. `None` when an
/// argument cannot be represented, so the request is never sent with a header that disagrees.
pub(crate) fn values(headers: &[ParamHeader], arguments: &Value) -> Option<Vec<(String, String)>> {
    headers
        .iter()
        .filter_map(|header| {
            let value = header
                .path
                .iter()
                .try_fold(arguments, |value, key| value.get(key))
                .filter(|value| !value.is_null())?;
            Some(text(value).map(|text| (format!("Mcp-Param-{}", header.name), text)))
        })
        .collect()
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(number) => number
            .as_i64()
            .filter(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
            .map(|value| value.to_string()),
        _ => None,
    }
}

/// The header form of a value: visible ASCII as it is, anything else as marked Base64. A model
/// chooses these values, so this is also what keeps them from adding a header.
pub(crate) fn encode(value: &str) -> String {
    let plain = value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && !(value.starts_with(ENCODED_PREFIX) && value.ends_with(ENCODED_SUFFIX));
    if plain {
        value.to_owned()
    } else {
        format!("{ENCODED_PREFIX}{}{ENCODED_SUFFIX}", STANDARD.encode(value))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn annotated_arguments_become_headers() {
        let headers = parse(&json!({
            "type": "object",
            "properties": {
                "region": { "type": "string", "x-mcp-header": "Region" },
                "page": { "type": "object", "properties": {
                    "size": { "type": "integer", "x-mcp-header": "Page-Size" }
                }},
                "dry": { "type": "boolean", "x-mcp-header": "Dry" },
                "absent": { "type": "string", "x-mcp-header": "Absent" },
                "empty": { "type": "string", "x-mcp-header": "Empty" }
            }
        }))
        .expect("valid annotations");
        let mut sent = values(
            &headers,
            &json!({ "region": "eu", "page": { "size": 5 }, "dry": true, "empty": null }),
        )
        .expect("values");
        sent.sort();
        assert_eq!(
            sent,
            [
                ("Mcp-Param-Dry".to_owned(), "true".to_owned()),
                ("Mcp-Param-Page-Size".to_owned(), "5".to_owned()),
                ("Mcp-Param-Region".to_owned(), "eu".to_owned()),
            ]
        );
        assert!(values(&headers, &json!({ "region": ["eu"] })).is_none());
        assert!(values(&headers, &json!({ "page": { "size": 1.5 } })).is_none());
    }

    #[test]
    fn values_that_could_break_a_header_are_encoded() {
        assert_eq!(encode("Hello, World"), "Hello, World");
        assert_eq!(encode(" padded "), "=?base64?IHBhZGRlZCA=?=");
        assert_eq!(
            encode("a\r\nAuthorization: x"),
            "=?base64?YQ0KQXV0aG9yaXphdGlvbjogeA==?="
        );
        assert_eq!(encode("=?base64?eA==?="), "=?base64?PT9iYXNlNjQ/ZUE9PT89?=");
        assert!(encode("zażółć").starts_with(ENCODED_PREFIX));
    }

    #[test]
    fn invalid_annotations_remove_the_tool() {
        let property = |property: Value| json!({ "properties": { "a": property } });
        for schema in [
            property(json!({ "type": "string", "x-mcp-header": "" })),
            property(json!({ "type": "string", "x-mcp-header": "bad name" })),
            property(json!({ "type": "string", "x-mcp-header": "bad\r\nname" })),
            property(json!({ "type": "string", "x-mcp-header": 1 })),
            property(json!({ "type": "number", "x-mcp-header": "A" })),
            property(json!({ "type": "object", "x-mcp-header": "A" })),
            property(json!({ "x-mcp-header": "A" })),
            json!({ "type": "string", "x-mcp-header": "Root" }),
            json!({ "properties": { "a": { "type": "array",
                "items": { "type": "string", "x-mcp-header": "A" } } } }),
            json!({ "anyOf": [{ "properties": {
                "a": { "type": "string", "x-mcp-header": "A" } } }] }),
            json!({ "$defs": { "a": { "type": "string", "x-mcp-header": "A" } } }),
            json!({ "properties": {
                "a": { "type": "string", "x-mcp-header": "Same" },
                "b": { "type": "string", "x-mcp-header": "same" } } }),
        ] {
            assert!(parse(&schema).is_none(), "{schema}");
        }
        // A property may be called like the annotation, and examples are data.
        assert_eq!(
            parse(
                &json!({ "properties": { "x-mcp-header": { "type": "string" } },
                "examples": [{ "x-mcp-header": "data" }] })
            ),
            Some(Vec::new())
        );
        assert_eq!(parse(&Value::Null), Some(Vec::new()));
    }
}
