//! Additive payloads v2 and v3 inside the unchanged authenticated v1 transport. v3 is v2 plus the
//! authenticated `secretSource` `command-output`, so the approver learns that an Agent-chosen
//! program issued the secret.
use super::*;

const SCHEMA: &str = "palladin.agent-submission-payload.v2";
const SCHEMA_V3: &str = "palladin.agent-submission-payload.v3";
const PROGRAM_MAX_BYTES: usize = 128;
const DESCRIPTION_MAX_BYTES: usize = 4096;

/// Values are memory-only. For TOTP, value contains a JSON object; other kinds use raw text.
pub struct SubmissionCustomFieldV2 {
    pub id: String,
    /// Omit on an update to retain the existing label. Required when creating a field.
    pub label: Option<String>,
    pub field_type: String,
    pub value: SecretString,
}

impl Drop for SubmissionCustomFieldV2 {
    fn drop(&mut self) {
        if let Some(label) = self.label.as_mut() {
            label.zeroize();
        }
    }
}

/// A sparse patch: absent fields must remain unchanged at approval.
pub struct SubmissionContentV2 {
    pub entry_type: SubmissionEntryType,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub value: Option<SecretString>,
    pub url: Option<SecretString>,
    pub notes: Option<SecretString>,
    pub custom_fields: Vec<SubmissionCustomFieldV2>,
}

impl std::fmt::Debug for SubmissionContentV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SubmissionContentV2([REDACTED])")
    }
}
impl std::fmt::Debug for SubmissionCustomFieldV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SubmissionCustomFieldV2([REDACTED])")
    }
}

pub struct OpenedSubmissionV2 {
    pub identity: SubmissionIdentity,
    pub label: Option<String>,
    pub description: Option<String>,
    pub content: SubmissionContentV2,
}

fn string(value: &Value, limit: usize) -> Result<&str, SubmissionError> {
    if value.as_str() == Some("") {
        return Ok("");
    }
    payload_string(value, limit)
}

fn validate_totp(value: &Value) -> Result<(), SubmissionError> {
    let object = value.as_object().ok_or(SubmissionError::InvalidField)?;
    check_fields(
        object,
        &["secret", "algorithm", "digits", "period"],
        &["issuer", "account"],
    )?;
    let secret = payload_string(&object["secret"], 1024)?;
    let unused_bits = match secret.len() % 8 {
        0 => 0,
        2 => 2,
        4 => 4,
        5 => 1,
        7 => 3,
        _ => return Err(SubmissionError::InvalidField),
    };
    let mut last = 0;
    for byte in secret.bytes() {
        last = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(SubmissionError::InvalidField),
        };
    }
    if last & ((1 << unused_bits) - 1) != 0
        || !matches!(
            object["algorithm"].as_str(),
            Some("SHA1" | "SHA256" | "SHA512")
        )
        || !matches!(object["digits"].as_u64(), Some(6 | 8))
        || !object["period"]
            .as_u64()
            .is_some_and(|period| (15..=120).contains(&period))
    {
        return Err(SubmissionError::InvalidField);
    }
    for key in ["issuer", "account"] {
        if let Some(value) = object.get(key)
            && !value.is_null()
        {
            string(value, 1024)?;
        }
    }
    Ok(())
}

/// The final path component of the program that issued the secret; never a path or argument.
#[must_use]
pub fn is_valid_secret_source_program(program: &str) -> bool {
    let bytes = program.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= PROGRAM_MAX_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
}

fn validate(payload: &Value, identity: &SubmissionIdentity) -> Result<(), SubmissionError> {
    validate_schema(payload, identity, SCHEMA)
}

fn validate_schema(
    payload: &Value,
    identity: &SubmissionIdentity,
    schema: &str,
) -> Result<(), SubmissionError> {
    let object = payload.as_object().ok_or(SubmissionError::InvalidField)?;
    let required: &[&str] = if schema == SCHEMA_V3 {
        &["schema", "identity", "content", "secretSource"]
    } else {
        &["schema", "identity", "content"]
    };
    check_fields(object, required, &["label", "description"])?;
    if object["schema"].as_str() != Some(schema) {
        return Err(SubmissionError::InvalidField);
    }
    if let Some(source) = object.get("secretSource") {
        let source = source.as_object().ok_or(SubmissionError::InvalidField)?;
        check_fields(source, &["kind", "program"], &[])?;
        if source["kind"].as_str() != Some("command-output")
            || !source["program"]
                .as_str()
                .is_some_and(is_valid_secret_source_program)
        {
            return Err(SubmissionError::InvalidField);
        }
    }
    if canonical_json(&object["identity"])? != identity.canonical()? {
        return Err(SubmissionError::IdentityMismatch);
    }
    if let Some(label) = object.get("label") {
        payload_string(label, LABEL_MAX_BYTES)?;
    } else if identity.kind() == SubmissionKind::New {
        return Err(SubmissionError::MissingField);
    }
    if let Some(description) = object.get("description") {
        string(description, DESCRIPTION_MAX_BYTES)?;
    }
    let content = object["content"]
        .as_object()
        .ok_or(SubmissionError::InvalidField)?;
    let fields: &[&str] = match identity.entry_type {
        SubmissionEntryType::Credential => {
            &["username", "password", "url", "notes", "customFields"]
        }
        SubmissionEntryType::Key => &["value", "url", "notes", "customFields"],
    };
    check_fields(content, &[], fields)?;
    if identity.kind() == SubmissionKind::New {
        let required: &[&str] = match identity.entry_type {
            SubmissionEntryType::Credential => &["username", "password"],
            SubmissionEntryType::Key => &["value"],
        };
        for key in required {
            payload_string(
                content.get(*key).ok_or(SubmissionError::MissingField)?,
                content_limit(key),
            )?;
        }
    }
    for (key, value) in content {
        if key != "customFields" {
            string(value, content_limit(key))?;
        }
    }
    if identity.entry_type == SubmissionEntryType::Credential
        && let Some(url) = content.get("url")
        && !is_https_url(url.as_str().ok_or(SubmissionError::InvalidField)?)
    {
        return Err(SubmissionError::InvalidField);
    }
    let mut custom_count = 0;
    if let Some(custom) = content.get("customFields") {
        let custom = custom.as_array().ok_or(SubmissionError::InvalidField)?;
        if custom.len() > 64 {
            return Err(SubmissionError::FieldTooLarge);
        }
        let mut ids = std::collections::HashSet::new();
        for field in custom {
            let field = field.as_object().ok_or(SubmissionError::InvalidField)?;
            check_fields(field, &["id", "type", "value"], &["label"])?;
            let id = text(field, "id")?;
            let suffix = id
                .strip_prefix("custom:")
                .ok_or(SubmissionError::InvalidField)?;
            let parsed = Uuid::parse_str(suffix).map_err(|_| SubmissionError::InvalidField)?;
            if parsed.to_string() != suffix
                || !(1..=8).contains(&parsed.get_version_num())
                || parsed.get_variant() != uuid::Variant::RFC4122
                || !ids.insert(id)
            {
                return Err(SubmissionError::InvalidField);
            }
            if let Some(label) = field.get("label") {
                payload_string(label, 128)?;
            } else if identity.kind() == SubmissionKind::New {
                return Err(SubmissionError::MissingField);
            }
            match text(field, "type")? {
                "text" | "multiline" | "concealed" => {
                    string(&field["value"], KEY_VALUE_MAX_BYTES)?;
                }
                "totp" => validate_totp(&field["value"])?,
                _ => return Err(SubmissionError::InvalidField),
            }
            custom_count += 1;
        }
    }
    if identity.kind() == SubmissionKind::Update
        && !object.contains_key("label")
        && !object.contains_key("description")
        && !content.keys().any(|key| key != "customFields")
        && custom_count == 0
    {
        return Err(SubmissionError::MissingField);
    }
    Ok(())
}

impl SubmissionContentV2 {
    fn to_value(&self) -> Result<Value, SubmissionError> {
        let mut content = Map::new();
        for (key, value) in [
            ("username", &self.username),
            ("password", &self.password),
            ("value", &self.value),
            ("url", &self.url),
            ("notes", &self.notes),
        ] {
            if let Some(value) = value {
                content.insert(key.into(), json!(value.expose_secret()));
            }
        }
        let mut fields = Vec::new();
        for field in &self.custom_fields {
            let value = if field.field_type == "totp" {
                match serde_json::from_str(field.value.expose_secret()) {
                    Ok(value) => value,
                    Err(_) => {
                        let mut value = Value::Object(content);
                        zeroize_json(&mut value);
                        let mut value = Value::Array(fields);
                        zeroize_json(&mut value);
                        return Err(SubmissionError::InvalidInput);
                    }
                }
            } else {
                json!(field.value.expose_secret())
            };
            let mut custom = Map::new();
            custom.insert("id".into(), Value::String(field.id.clone()));
            custom.insert("type".into(), Value::String(field.field_type.clone()));
            custom.insert("value".into(), value);
            if let Some(label) = &field.label {
                custom.insert("label".into(), Value::String(label.clone()));
            }
            fields.push(Value::Object(custom));
        }
        if !fields.is_empty() {
            content.insert("customFields".into(), Value::Array(fields));
        }
        Ok(Value::Object(content))
    }
}

/// Produces the same transport type as v1; only the encrypted payload schema is v2.
pub fn build_agent_submission_v2(
    context: &SubmissionBuildContext<'_>,
    label: Option<&str>,
    description: Option<&str>,
    content: &SubmissionContentV2,
) -> Result<AgentEntrySubmission, SubmissionError> {
    build(context, label, description, content, None)
}

/// Payload v3: v2 content whose secret values were read from the stdout or private output file
/// of `program`, which the runtime ran for the Agent without a shell.
pub fn build_agent_submission_v3(
    context: &SubmissionBuildContext<'_>,
    label: Option<&str>,
    description: Option<&str>,
    content: &SubmissionContentV2,
    program: &str,
) -> Result<AgentEntrySubmission, SubmissionError> {
    build(context, label, description, content, Some(program))
}

fn build(
    context: &SubmissionBuildContext<'_>,
    label: Option<&str>,
    description: Option<&str>,
    content: &SubmissionContentV2,
    program: Option<&str>,
) -> Result<AgentEntrySubmission, SubmissionError> {
    if context.identity.entry_type != content.entry_type {
        return Err(SubmissionError::InvalidInput);
    }
    if context.identity.organization_id != context.approver.organization_id {
        return Err(SubmissionError::ContextMismatch);
    }
    let schema = if program.is_some() { SCHEMA_V3 } else { SCHEMA };
    let mut payload = Map::new();
    payload.insert("schema".into(), Value::String(schema.into()));
    payload.insert("identity".into(), context.identity.to_value());
    if let Some(program) = program {
        payload.insert(
            "secretSource".into(),
            json!({"kind": "command-output", "program": program}),
        );
    }
    payload.insert("content".into(), content.to_value()?);
    if let Some(label) = label {
        payload.insert("label".into(), Value::String(label.to_owned()));
    }
    if let Some(description) = description {
        payload.insert("description".into(), Value::String(description.to_owned()));
    }
    let mut payload = Value::Object(payload);
    let valid = validate_schema(&payload, &context.identity, schema);
    let plaintext = canonical_json(&payload).map(Zeroizing::new);
    zeroize_json(&mut payload);
    valid.map_err(|_| SubmissionError::InvalidInput)?;
    let plaintext = plaintext?;
    if plaintext.len() > PAYLOAD_PLAINTEXT_MAX_BYTES {
        return Err(SubmissionError::InvalidInput);
    }
    let mut dek = Zeroizing::new([0_u8; 32]);
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(dek.as_mut()).map_err(|_| SubmissionError::RandomGenerationFailed)?;
    getrandom::fill(&mut nonce).map_err(|_| SubmissionError::RandomGenerationFailed)?;
    let dek = SecretBox::new(Box::new(*dek));
    let encoded_payload = encrypt_payload(&context.identity, &dek, &nonce, plaintext.as_slice())?;
    seal_revision(
        context.identity.clone(),
        encoded_payload,
        &dek,
        1,
        context.agent_access_epoch,
        context.agent_key_version,
        context.agent_encryption_public_key,
        context.agent_signing,
        context.approver,
    )
}

pub fn open_agent_submission_v2(
    submission: &AgentEntrySubmission,
    authority: &SubmissionAuthority<'_>,
) -> Result<OpenedSubmissionV2, SubmissionError> {
    let mut payload = decrypt_submission_payload(submission, authority)?;
    let result = (|| {
        validate(&payload, &submission.identity)?;
        let content = &payload["content"];
        let optional = |key: &str| {
            content
                .get(key)
                .and_then(Value::as_str)
                .map(|value| SecretString::from(value.to_owned()))
        };
        let mut custom_fields = Vec::new();
        if let Some(fields) = content.get("customFields").and_then(Value::as_array) {
            for field in fields {
                let value = if field["type"] == "totp" {
                    serde_json::to_string(&field["value"])
                        .map_err(|_| SubmissionError::InvalidField)?
                } else {
                    field["value"]
                        .as_str()
                        .ok_or(SubmissionError::InvalidField)?
                        .to_owned()
                };
                custom_fields.push(SubmissionCustomFieldV2 {
                    id: field["id"]
                        .as_str()
                        .ok_or(SubmissionError::InvalidField)?
                        .to_owned(),
                    label: field
                        .get("label")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    field_type: field["type"]
                        .as_str()
                        .ok_or(SubmissionError::InvalidField)?
                        .to_owned(),
                    value: SecretString::from(value),
                });
            }
        }
        Ok(OpenedSubmissionV2 {
            identity: submission.identity.clone(),
            label: payload
                .get("label")
                .and_then(Value::as_str)
                .map(str::to_owned),
            description: payload
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
            content: SubmissionContentV2 {
                entry_type: submission.identity.entry_type,
                username: optional("username"),
                password: optional("password"),
                value: optional("value"),
                url: optional("url"),
                notes: optional("notes"),
                custom_fields,
            },
        })
    })();
    zeroize_json(&mut payload);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> SubmissionIdentity {
        SubmissionIdentity {
            organization_id: Uuid::from_u128(1),
            submission_id: Uuid::from_u128(2),
            agent_id: Uuid::from_u128(3),
            entry_type: SubmissionEntryType::Credential,
            target: SubmissionTarget::Update {
                vault_id: Uuid::from_u128(4),
                entry_id: Uuid::from_u128(5),
                expected_entry_revision: 1,
            },
        }
    }

    #[test]
    fn v3_requires_an_exact_command_output_source() {
        let identity = identity();
        let payload = |source: Value| json!({"schema":SCHEMA_V3,"identity":identity.to_value(),"secretSource":source,"content":{"password":"issued"}});
        let valid = payload(json!({"kind":"command-output","program":"gcloud"}));
        assert!(validate_schema(&valid, &identity, SCHEMA_V3).is_ok());
        assert!(
            validate(&valid, &identity).is_err(),
            "v2 readers stay closed"
        );
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("secretSource");
        assert!(validate_schema(&missing, &identity, SCHEMA_V3).is_err());
        for source in [
            json!("command-output"),
            json!({"kind":"browser-capture","program":"gcloud"}),
            json!({"kind":"command-output"}),
            json!({"kind":"command-output","program":"gcloud","args":"x"}),
            json!({"kind":"command-output","program":"/usr/bin/gcloud"}),
            json!({"kind":"command-output","program":"-gcloud"}),
            json!({"kind":"command-output","program":"g".repeat(129)}),
        ] {
            assert!(validate_schema(&payload(source), &identity, SCHEMA_V3).is_err());
        }
        let v2_with_source = json!({"schema":SCHEMA,"identity":identity.to_value(),"secretSource":{"kind":"command-output","program":"gcloud"},"content":{"password":"issued"}});
        assert!(validate(&v2_with_source, &identity).is_err());
    }

    #[test]
    fn generated_v3_fixture_plaintext_passes_the_rust_reader_rules() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../contracts/agent-submission/v3/fixture.json"
        ))
        .unwrap();
        let payload = &fixture["expectedPlaintext"];
        let identity = AgentEntrySubmission::from_value(&fixture["submissions"][0])
            .unwrap()
            .identity;
        assert!(validate_schema(payload, &identity, SCHEMA_V3).is_ok());
        assert_eq!(
            payload["secretSource"],
            json!({"kind":"command-output","program":"synthetic-cli"})
        );
    }

    #[test]
    fn secret_source_program_is_a_bare_ascii_name() {
        for program in [
            "gcloud",
            "aws",
            "python3.12",
            "g++",
            "node_22-x",
            &"g".repeat(128),
        ] {
            assert!(is_valid_secret_source_program(program), "{program}");
        }
        for program in [
            "",
            "gcloud beta",
            "bin/gcloud",
            ".hidden",
            "gcl\u{f6}ud",
            &"g".repeat(129),
        ] {
            assert!(!is_valid_secret_source_program(program), "{program}");
        }
    }

    #[test]
    fn sparse_v2_updates_do_not_require_password() {
        let identity = identity();
        for content in [json!({"username":"alice"}), json!({})] {
            let payload = json!({"schema":"palladin.agent-submission-payload.v2", "identity":identity.to_value(), "description":"New description", "content":content});
            assert!(validate(&payload, &identity).is_ok());
            assert!(
                parse_payload(&payload, &identity).is_err(),
                "v1 must remain closed"
            );
        }
    }

    #[test]
    fn v2_rejects_noop_and_wrong_type_fields() {
        let identity = identity();
        for content in [
            json!({}),
            json!({"value":"wrong type"}),
            json!({"password":42}),
        ] {
            let payload = json!({"schema":"palladin.agent-submission-payload.v2", "identity":identity.to_value(), "content":content});
            assert!(validate(&payload, &identity).is_err());
        }
    }

    #[test]
    fn description_respects_member_secret_byte_limit_while_notes_keep_their_limit() {
        let identity = identity();
        let payload = |description: &str| json!({"schema":SCHEMA,"identity":identity.to_value(),"description":description,"content":{"notes":"x".repeat(8192)}});
        assert!(validate(&payload(&"é".repeat(2048)), &identity).is_ok());
        assert!(validate(&payload(&format!("{}x", "é".repeat(2048))), &identity).is_err());
    }

    #[test]
    fn custom_totp_requires_canonical_unpadded_base32() {
        let value =
            |secret: &str| json!({"secret":secret,"algorithm":"SHA1","digits":6,"period":30});
        for secret in ["MY", "MZXQ", "MZXW6", "MZXW6YQ", "MZXW6YTB"] {
            assert!(validate_totp(&value(secret)).is_ok());
        }
        for secret in ["A", "AAA", "AAAAAA", "MZ", "MZXR", "MZXW7", "MZXW6YR"] {
            assert!(
                validate_totp(&value(secret)).is_err(),
                "noncanonical Base32"
            );
        }
    }

    #[test]
    fn custom_fields_are_typed_unique_bounded_and_closed() {
        let identity = identity();
        let field = json!({"id":"custom:11112222-4333-8444-9555-666677778888","type":"totp","value":{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30}});
        let payload = |fields: Value| json!({"schema":"palladin.agent-submission-payload.v2","identity":identity.to_value(),"content":{"customFields":fields}});
        assert!(validate(&payload(json!([field.clone()])), &identity).is_ok());
        assert!(validate(&payload(json!([field.clone(), field.clone()])), &identity).is_err());
        for bad in [
            json!({"type":"unknown"}),
            json!({"value":"raw seed"}),
            json!({"extra":"value"}),
            json!({"id":"custom:00000000-0000-0000-0000-000000000000"}),
        ] {
            let mut changed = field.clone();
            for (key, value) in bad.as_object().unwrap() {
                changed[key] = value.clone();
            }
            assert!(validate(&payload(json!([changed])), &identity).is_err());
        }
        let mut changed = field;
        changed["value"]["digits"] = json!(7);
        assert!(validate(&payload(json!([changed])), &identity).is_err());
    }

    #[test]
    fn new_v2_credentials_require_username_and_password() {
        let mut identity = identity();
        identity.target = SubmissionTarget::New {
            suggested_vault_id: None,
        };
        for content in [json!({"username":"alice"}), json!({"password":"synthetic"})] {
            let payload = json!({"schema":"palladin.agent-submission-payload.v2", "identity":identity.to_value(), "label":"Example", "content":content});
            assert!(validate(&payload, &identity).is_err());
        }
        let payload = json!({"schema":"palladin.agent-submission-payload.v2", "identity":identity.to_value(), "label":"Example", "content":{"username":"alice","password":"synthetic"}});
        assert!(validate(&payload, &identity).is_ok());
    }
}
