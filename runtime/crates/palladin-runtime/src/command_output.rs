//! Secret source `command-output` (agent-submission payload v3): the runtime, not the model,
//! runs a provider CLI from an argv list without a shell and reads the secret it issues from
//! stdout or from a private temporary file. Neither the output nor stderr ever reaches the
//! caller except as the protected values handed to the submission envelope.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use palladin_crypto::is_valid_secret_source_program;
use secrecy::SecretString;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

/// Replaced in the argv by a path inside a fresh owner-only directory that is removed afterwards.
pub const SECRET_FILE_PLACEHOLDER: &str = "{palladin-secret-file}";
const OUTPUT_MAX_BYTES: usize = 65_536;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputTarget {
    /// The credential password or the key value.
    Secret,
    Username,
    Notes,
}

impl OutputTarget {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Username => "username",
            Self::Notes => "notes",
        }
    }
}

/// Where one protected value comes from. Without a pointer the whole output is used as text;
/// with an RFC 6901 JSON Pointer (`""` is the whole document) a string is used as-is and any
/// other JSON value as its compact serialization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputField {
    pub target: OutputTarget,
    pub pointer: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CommandOutputSpec {
    pub argv: Vec<String>,
    /// Empty means the whole output is the secret.
    pub fields: Vec<OutputField>,
}

pub struct CapturedCommandOutput {
    /// Final path component of the executed program, recorded in the payload for the approver.
    pub program: String,
    pub secret: SecretString,
    pub username: Option<SecretString>,
    pub notes: Option<SecretString>,
}

impl std::fmt::Debug for CapturedCommandOutput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapturedCommandOutput")
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

/// Value-free failures. None of them carries output, stderr or a field value.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CommandOutputError {
    #[error("the command is empty")]
    EmptyCommand,
    #[error("the program name must be a plain name such as gcloud or aws")]
    InvalidProgram,
    #[error("{SECRET_FILE_PLACEHOLDER} may appear at most once and not as the program")]
    InvalidPlaceholder,
    #[error("each output field target may be mapped once and exactly one must be the secret")]
    InvalidFieldMapping,
    #[error(
        "command output capture is not available with this platform's isolated executor; nothing was run"
    )]
    IsolationUnsupported,
    #[error("the command could not be started")]
    SpawnFailed,
    #[error("the command did not finish within {} seconds", COMMAND_TIMEOUT.as_secs())]
    TimedOut,
    #[error("the command exited with status {0}")]
    Exited(String),
    #[error("the command did not write the secret file")]
    SecretFileMissing,
    #[error("the command output exceeds {} KiB", OUTPUT_MAX_BYTES / 1024)]
    OutputTooLarge,
    #[error("the command output is not valid UTF-8")]
    NotUtf8,
    #[error("the command output is not JSON")]
    NotJson,
    #[error("the command output has no non-empty value for {0}")]
    MissingField(&'static str),
}

impl CommandOutputError {
    /// The provider command ran, so it may already have issued a secret; a nonzero exit does not
    /// roll back the provider's side effects.
    #[must_use]
    pub const fn may_have_issued_secret(&self) -> bool {
        matches!(
            self,
            Self::Exited(_)
                | Self::TimedOut
                | Self::SecretFileMissing
                | Self::OutputTooLarge
                | Self::NotUtf8
                | Self::NotJson
                | Self::MissingField(_)
        )
    }
}

pub async fn capture_command_output(
    spec: &CommandOutputSpec,
) -> Result<CapturedCommandOutput, CommandOutputError> {
    let (program_path, args) = spec
        .argv
        .split_first()
        .ok_or(CommandOutputError::EmptyCommand)?;
    let program = Path::new(program_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_valid_secret_source_program(name))
        .ok_or(CommandOutputError::InvalidProgram)?
        .to_owned();
    validate_fields(&spec.fields)?;
    // A direct child would inherit the broker identity that can read the runtime master key;
    // the isolated executor has no capture channel for issued secrets yet.
    if palladin_exec::requires_isolated_executor() {
        return Err(CommandOutputError::IsolationUnsupported);
    }
    let placeholders: usize = spec
        .argv
        .iter()
        .map(|arg| arg.matches(SECRET_FILE_PLACEHOLDER).count())
        .sum();
    if placeholders > 1 || program_path.contains(SECRET_FILE_PLACEHOLDER) {
        return Err(CommandOutputError::InvalidPlaceholder);
    }
    let output = if placeholders == 1 {
        run_with_secret_file(program_path, args).await?
    } else {
        run_with_stdout(program_path, args).await?
    };
    extract(&output, &spec.fields).map(|(secret, username, notes)| CapturedCommandOutput {
        program,
        secret,
        username,
        notes,
    })
}

fn validate_fields(fields: &[OutputField]) -> Result<(), CommandOutputError> {
    let count = |target| fields.iter().filter(|field| field.target == target).count();
    let valid = fields.is_empty()
        || (count(OutputTarget::Secret) == 1
            && count(OutputTarget::Username) <= 1
            && count(OutputTarget::Notes) <= 1);
    valid
        .then_some(())
        .ok_or(CommandOutputError::InvalidFieldMapping)
}

fn command(program: &str, args: &[String]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn run_with_stdout(
    program: &str,
    args: &[String],
) -> Result<Zeroizing<Vec<u8>>, CommandOutputError> {
    let mut child = command(program, args)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| CommandOutputError::SpawnFailed)?;
    let mut stdout = child.stdout.take().ok_or(CommandOutputError::SpawnFailed)?;
    let run = async {
        let mut buffer = Zeroizing::new(Vec::new());
        let read = (&mut stdout)
            .take(OUTPUT_MAX_BYTES as u64 + 1)
            .read_to_end(&mut buffer)
            .await
            .map_err(|_| CommandOutputError::SpawnFailed)?;
        if read > OUTPUT_MAX_BYTES {
            return Err(CommandOutputError::OutputTooLarge);
        }
        let status = child
            .wait()
            .await
            .map_err(|_| CommandOutputError::SpawnFailed)?;
        exit_ok(status)?;
        Ok(buffer)
    };
    tokio::time::timeout(COMMAND_TIMEOUT, run)
        .await
        .map_err(|_| CommandOutputError::TimedOut)?
}

async fn run_with_secret_file(
    program: &str,
    args: &[String],
) -> Result<Zeroizing<Vec<u8>>, CommandOutputError> {
    // tempfile creates the directory with owner-only permissions and removes it on drop.
    let directory = tempfile::Builder::new()
        .prefix("palladin-command-")
        .tempdir()
        .map_err(|_| CommandOutputError::SpawnFailed)?;
    let path = directory.path().join("secret");
    let path_text = path.to_str().ok_or(CommandOutputError::SpawnFailed)?;
    let args: Vec<String> = args
        .iter()
        .map(|arg| arg.replace(SECRET_FILE_PLACEHOLDER, path_text))
        .collect();
    let mut child = command(program, &args)
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| CommandOutputError::SpawnFailed)?;
    let status = tokio::time::timeout(COMMAND_TIMEOUT, child.wait())
        .await
        .map_err(|_| CommandOutputError::TimedOut)?
        .map_err(|_| CommandOutputError::SpawnFailed)?;
    let result = exit_ok(status).and_then(|()| read_secret_file(&path));
    drop(directory);
    result
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CommandOutputError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| CommandOutputError::SecretFileMissing)?;
    let mut buffer = Zeroizing::new(Vec::new());
    let read = file
        .take(OUTPUT_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| CommandOutputError::SecretFileMissing)?;
    if read > OUTPUT_MAX_BYTES {
        return Err(CommandOutputError::OutputTooLarge);
    }
    // Overwrite before the directory is removed; the value already lives in protected memory.
    let _ = std::fs::write(path, vec![0_u8; read]);
    Ok(buffer)
}

fn exit_ok(status: std::process::ExitStatus) -> Result<(), CommandOutputError> {
    if status.success() {
        return Ok(());
    }
    Err(CommandOutputError::Exited(status.code().map_or_else(
        || "terminated by a signal".to_owned(),
        |code| code.to_string(),
    )))
}

type Extracted = (SecretString, Option<SecretString>, Option<SecretString>);

fn extract(output: &[u8], fields: &[OutputField]) -> Result<Extracted, CommandOutputError> {
    let text = std::str::from_utf8(output).map_err(|_| CommandOutputError::NotUtf8)?;
    let whole = || {
        let trimmed = text.trim_end_matches(['\r', '\n']);
        (!trimmed.is_empty()).then(|| SecretString::from(trimmed.to_owned()))
    };
    if fields.iter().all(|field| field.pointer.is_none()) {
        let value = |target| {
            if fields.is_empty() && target == OutputTarget::Secret
                || fields.iter().any(|field| field.target == target)
            {
                whole()
                    .map(Some)
                    .ok_or(CommandOutputError::MissingField(target.name()))
            } else {
                Ok(None)
            }
        };
        let secret =
            value(OutputTarget::Secret)?.ok_or(CommandOutputError::MissingField("secret"))?;
        return Ok((
            secret,
            value(OutputTarget::Username)?,
            value(OutputTarget::Notes)?,
        ));
    }
    let mut document: Value =
        serde_json::from_str(text).map_err(|_| CommandOutputError::NotJson)?;
    let result = (|| {
        let value = |target: OutputTarget| -> Result<Option<SecretString>, CommandOutputError> {
            let Some(field) = fields.iter().find(|field| field.target == target) else {
                return Ok(None);
            };
            let selected = match field.pointer.as_deref() {
                Some(pointer) => document.pointer(pointer),
                None => {
                    return whole()
                        .map(Some)
                        .ok_or(CommandOutputError::MissingField(target.name()));
                }
            };
            match selected {
                Some(Value::String(value)) if !value.is_empty() => {
                    Ok(Some(SecretString::from(value.clone())))
                }
                Some(Value::Null | Value::String(_)) | None => {
                    Err(CommandOutputError::MissingField(target.name()))
                }
                Some(other) => serde_json::to_string(other)
                    .map(|value| Some(SecretString::from(value)))
                    .map_err(|_| CommandOutputError::NotJson),
            }
        };
        let secret =
            value(OutputTarget::Secret)?.ok_or(CommandOutputError::MissingField("secret"))?;
        Ok((
            secret,
            value(OutputTarget::Username)?,
            value(OutputTarget::Notes)?,
        ))
    })();
    zeroize_value(&mut document);
    result
}

fn zeroize_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_value),
        Value::Object(map) => map.values_mut().for_each(zeroize_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn spec(argv: &[&str], fields: Vec<OutputField>) -> CommandOutputSpec {
        CommandOutputSpec {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
            fields,
        }
    }

    fn field(target: OutputTarget, pointer: Option<&str>) -> OutputField {
        OutputField {
            target,
            pointer: pointer.map(str::to_owned),
        }
    }

    // Never print a captured value, even a synthetic one, in a failing assertion.
    fn assert_secret(actual: &SecretString, expected: &str) {
        assert!(
            actual.expose_secret() == expected,
            "captured value diverged"
        );
    }

    #[tokio::test]
    async fn whole_stdout_is_the_secret_without_trailing_newlines() {
        let captured = capture_command_output(&spec(&["printf", "gho_synthetic\n\n"], vec![]))
            .await
            .unwrap();
        assert_eq!(captured.program, "printf");
        assert_secret(&captured.secret, "gho_synthetic");
        assert!(captured.username.is_none());
    }

    #[tokio::test]
    async fn json_pointers_select_secret_and_username_from_one_output() {
        let output =
            r#"{"AccessKey":{"AccessKeyId":"AKIASYNTHETIC","SecretAccessKey":"synthetic/secret"}}"#;
        let captured = capture_command_output(&spec(
            &["printf", "%s", output],
            vec![
                field(OutputTarget::Secret, Some("/AccessKey/SecretAccessKey")),
                field(OutputTarget::Username, Some("/AccessKey/AccessKeyId")),
            ],
        ))
        .await
        .unwrap();
        assert_secret(&captured.secret, "synthetic/secret");
        assert_secret(&captured.username.unwrap(), "AKIASYNTHETIC");
    }

    #[tokio::test]
    async fn empty_pointer_compacts_the_whole_json_document() {
        let captured = capture_command_output(&spec(
            &[
                "printf",
                "%s",
                "{\n  \"private_key\": \"synthetic\\nkey\\n\"\n}\n",
            ],
            vec![field(OutputTarget::Secret, Some(""))],
        ))
        .await
        .unwrap();
        assert_secret(&captured.secret, r#"{"private_key":"synthetic\nkey\n"}"#);
    }

    #[tokio::test]
    async fn secret_file_placeholder_is_read_and_removed() {
        let captured = capture_command_output(&spec(
            &[
                "sh",
                "-c",
                "printf synthetic-file-secret > \"$1\"; dirname \"$1\" > /dev/stderr",
                "sh",
                SECRET_FILE_PLACEHOLDER,
            ],
            vec![],
        ))
        .await
        .unwrap();
        assert_eq!(captured.program, "sh");
        assert_secret(&captured.secret, "synthetic-file-secret");
        let leftovers = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("palladin-command-")
            })
            .filter(|entry| entry.path().join("secret").exists())
            .count();
        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn failures_are_value_free_and_save_nothing() {
        let cases = [
            (spec(&[], vec![]), CommandOutputError::EmptyCommand),
            (
                spec(&["sh", "-c", "echo leaked-secret; exit 3"], vec![]),
                CommandOutputError::Exited("3".into()),
            ),
            (
                spec(&["printf", ""], vec![]),
                CommandOutputError::MissingField("secret"),
            ),
            (
                spec(
                    &["printf", "not json"],
                    vec![field(OutputTarget::Secret, Some("/a"))],
                ),
                CommandOutputError::NotJson,
            ),
            (
                spec(
                    &["printf", "{\"a\":null}"],
                    vec![field(OutputTarget::Secret, Some("/a"))],
                ),
                CommandOutputError::MissingField("secret"),
            ),
            (
                spec(&["printf", "x"], vec![field(OutputTarget::Username, None)]),
                CommandOutputError::InvalidFieldMapping,
            ),
            (
                spec(&["sh", "-c", "true", SECRET_FILE_PLACEHOLDER], vec![]),
                CommandOutputError::SecretFileMissing,
            ),
            (
                spec(
                    &["printf", SECRET_FILE_PLACEHOLDER, SECRET_FILE_PLACEHOLDER],
                    vec![],
                ),
                CommandOutputError::InvalidPlaceholder,
            ),
            (
                spec(&["/nonexistent/palladin-no-such-program"], vec![]),
                CommandOutputError::SpawnFailed,
            ),
            (
                spec(&["head", "-c", "70000", "/dev/zero"], vec![]),
                CommandOutputError::OutputTooLarge,
            ),
        ];
        for (spec, expected) in cases {
            let error = capture_command_output(&spec).await.unwrap_err();
            assert_eq!(error, expected, "{:?}", spec.argv);
        }
    }

    #[tokio::test]
    async fn program_names_that_are_not_plain_are_refused_before_running() {
        let error = capture_command_output(&spec(&["./.hidden"], vec![]))
            .await
            .unwrap_err();
        assert_eq!(error, CommandOutputError::InvalidProgram);
    }
}
