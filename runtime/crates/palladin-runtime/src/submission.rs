//! Agent Entry Submissions: approver pinning, submission build/POST, status with re-wrap, and the
//! fresh pre-approval Inject delivery of the Agent's own submission.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_api::{AgentSubmissionSummary, AgentVisibleField, ApiError, SubmissionRejection};
use palladin_core::public_store::PublicApproverTrustAnchor;
use palladin_core::terminal::shorten_identifier;
use palladin_credential::generator::{PasswordPolicy, PasswordPolicyError, generate_password};
use palladin_crypto::{
    AgentEntrySubmission, AgentSigningAuthority, HybridSigningIdentity,
    OrganizationApproverManifest, PinnedApproverTrust, RecipientPublicKey, SignatureSuite,
    SubmissionAuthority, SubmissionBuildContext, SubmissionContent, SubmissionEntryType,
    SubmissionError, SubmissionIdentity, SubmissionKind, SubmissionRecipient, SubmissionTarget,
    approver_reintroduction_candidate, build_agent_submission, build_agent_submission_v3,
    open_agent_submission_for_inject, reintroduce_approver_manifest, rewrap_agent_submission,
    verify_approver_manifest_chain,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::is_nfc;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{DeliveredCredential, RuntimeError, RuntimeOperation, RuntimeSession};

pub(crate) const LABEL_MAX_BYTES: usize = 256;
const USERNAME_MAX_BYTES: usize = 1024;
const URL_MAX_BYTES: usize = 2048;
const DESCRIPTION_MAX_BYTES: usize = 4096;
const NOTES_MAX_BYTES: usize = 8192;
const CUSTOM_FIELDS_MAX: usize = 64;
const CUSTOM_LABEL_MAX_BYTES: usize = 128;
const PASSWORD_MAX_BYTES: usize = 4096;
const KEY_VALUE_MAX_BYTES: usize = 16_384;

/// The contract's value-free `notSavedCodes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionNotSaved {
    NoApprovers,
    ApproverKeyUnavailable,
    ApproverKeyUntrusted,
    UpdateNotGranted,
    InvalidInput,
    UnsupportedEntryType,
    PasswordPolicyUnsatisfiable,
    SubmissionConflict,
    ServiceUnavailable,
}

impl SubmissionNotSaved {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoApprovers => "no-approvers",
            Self::ApproverKeyUnavailable => "approver-key-unavailable",
            Self::ApproverKeyUntrusted => "approver-key-untrusted",
            Self::UpdateNotGranted => "update-not-granted",
            Self::InvalidInput => "invalid-input",
            Self::UnsupportedEntryType => "unsupported-entry-type",
            Self::PasswordPolicyUnsatisfiable => "password-policy-unsatisfiable",
            Self::SubmissionConflict => "submission-conflict",
            Self::ServiceUnavailable => "service-unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionRequestTarget<'a> {
    New {
        suggested_vault_id: Option<&'a str>,
    },
    /// The revision comes from the side-effect-free submission target; the type is asserted.
    Update {
        vault_id: &'a str,
        entry_id: &'a str,
    },
}

/// Non-secret fields of a submission request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmissionRequest<'a> {
    pub target: SubmissionRequestTarget<'a>,
    pub entry_type: Option<SubmissionEntryType>,
    pub label: Option<&'a str>,
    pub url: Option<&'a str>,
    pub username: Option<&'a str>,
}

impl SubmissionRequest<'_> {
    /// Value-free digest bound into the operating-system authorization for this operation.
    #[must_use]
    pub fn digest(&self, generated: bool) -> [u8; 32] {
        let mut hasher = Sha256::new();
        let mut field = |value: Option<&str>| match value {
            Some(value) => {
                hasher.update([1]);
                hasher.update((value.len() as u64).to_be_bytes());
                hasher.update(value.as_bytes());
            }
            None => hasher.update([0]),
        };
        match self.target {
            SubmissionRequestTarget::New { suggested_vault_id } => {
                field(Some("new"));
                field(suggested_vault_id);
            }
            SubmissionRequestTarget::Update { vault_id, entry_id } => {
                field(Some("update"));
                field(Some(vault_id));
                field(Some(entry_id));
            }
        }
        field(self.entry_type.map(SubmissionEntryType::name));
        field(self.label);
        field(self.url);
        field(self.username);
        field(Some(if generated { "generate" } else { "provided" }));
        hasher.finalize().into()
    }
}

/// Entry content beyond the login fields. Any of it moves the submission to payload v4.
#[derive(Default)]
pub struct SubmissionDetails<'a> {
    pub description: Option<&'a str>,
    pub notes: Option<&'a str>,
    pub custom_fields: Vec<SubmissionCustomField>,
}

pub struct SubmissionCustomField {
    pub label: String,
    pub value: SubmissionCustomValue,
}

pub enum SubmissionCustomValue {
    Text(String),
    Concealed(SecretString),
    /// The structured TOTP object of the payload as JSON.
    Totp(SecretString),
}

impl SubmissionDetails<'_> {
    fn is_empty(&self) -> bool {
        self.description.is_none() && self.notes.is_none() && self.custom_fields.is_empty()
    }

    fn into_custom_fields(
        self,
    ) -> Result<Vec<palladin_crypto::SubmissionCustomFieldV2>, RuntimeError> {
        self.custom_fields
            .into_iter()
            .map(|field| {
                let (field_type, value) = match field.value {
                    SubmissionCustomValue::Text(value) if value.contains('\n') => {
                        ("multiline", SecretString::from(value))
                    }
                    SubmissionCustomValue::Text(value) => ("text", SecretString::from(value)),
                    SubmissionCustomValue::Concealed(value) => ("concealed", value),
                    SubmissionCustomValue::Totp(value) => ("totp", value),
                };
                Ok(palladin_crypto::SubmissionCustomFieldV2 {
                    id: format!("custom:{}", random_uuid()?),
                    label: Some(normalize_label(&field.label)),
                    field_type: field_type.to_owned(),
                    value,
                })
            })
            .collect()
    }
}

/// Where the secret comes from. A provided secret was read from protected human input.
pub enum SubmissionSecret {
    Generate(PasswordPolicy),
    Provided(SecretString),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionResult {
    pub kind: SubmissionKind,
    pub outcome: Result<SubmissionSaved, SubmissionNotSaved>,
    /// Present whenever an ID was chosen, including an unconfirmed attempt the operator can check.
    pub submission_id: Option<String>,
    /// Value-free operator guidance; never part of the contract `agentResult`.
    pub hints: Vec<SubmissionHint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubmissionHint {
    /// The approver key was re-created without continuity; only the operator can re-trust it.
    ApproverReintroduction { signing_key_fingerprint: String },
    /// A saved credential update has no username, which login autofill may need.
    UsernameNeededForAutofill,
    /// A field broke a contract rule; detected before any request or encryption.
    InvalidInput {
        field: &'static str,
        rule: &'static str,
    },
}

struct InputProblem {
    field: &'static str,
    rule: &'static str,
}

/// The approver key pinned by an explicit operator re-trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReTrustedApproverKey {
    pub key_version: u32,
    pub manifest_revision: u64,
    pub signing_key_fingerprint: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionSaved {
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RewrapOutcome {
    NotRequired,
    Rewrapped { submission_revision: u64 },
    Failed(&'static str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionStatusItem {
    pub summary: AgentSubmissionSummary,
    pub rewrap: RewrapOutcome,
}

/// A document with secrets. It is wiped when it is dropped.
pub(crate) struct SensitiveJson(pub(crate) Value);

impl Drop for SensitiveJson {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(wipe),
                Value::Object(members) => members.values_mut().for_each(wipe),
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
        }
        wipe(&mut self.0);
    }
}

pub(crate) struct TrustedApprover {
    pin: PinnedApproverTrust,
    agent_key_version: u32,
    agent_access_epoch: u64,
}

pub(crate) enum Failure {
    NotSaved(SubmissionNotSaved),
    Reintroduction([u8; 32]),
    Runtime(RuntimeError),
}

impl Failure {
    pub(crate) fn into_result(
        self,
        kind: SubmissionKind,
    ) -> Result<SubmissionResult, RuntimeError> {
        let (code, hints) = match self {
            Self::NotSaved(code) => (code, Vec::new()),
            Self::Reintroduction(fingerprint) => (
                SubmissionNotSaved::ApproverKeyUntrusted,
                vec![SubmissionHint::ApproverReintroduction {
                    signing_key_fingerprint: shorten_identifier(
                        &URL_SAFE_NO_PAD.encode(fingerprint),
                    ),
                }],
            ),
            Self::Runtime(error) => return Err(error),
        };
        Ok(SubmissionResult {
            kind,
            outcome: Err(code),
            submission_id: None,
            hints,
        })
    }
}

impl From<RuntimeError> for Failure {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl RuntimeSession<'_> {
    /// Builds and saves one submission. Approver-key trust is established before any secret is
    /// generated or encrypted; nothing secret is persisted or returned.
    pub async fn submit_entry(
        &self,
        request: SubmissionRequest<'_>,
        secret: SubmissionSecret,
    ) -> Result<SubmissionResult, RuntimeError> {
        self.submit_detailed_entry(request, secret, SubmissionDetails::default())
            .await
    }

    /// [`Self::submit_entry`] with a description, notes and custom fields.
    pub async fn submit_detailed_entry(
        &self,
        request: SubmissionRequest<'_>,
        secret: SubmissionSecret,
        details: SubmissionDetails<'_>,
    ) -> Result<SubmissionResult, RuntimeError> {
        self.begin_operation(RuntimeOperation::SubmitEntry)?;
        let kind = match request.target {
            SubmissionRequestTarget::New { .. } => SubmissionKind::New,
            SubmissionRequestTarget::Update { .. } => SubmissionKind::Update,
        };
        let not_saved = |code, submission_id: Option<&Uuid>| SubmissionResult {
            kind,
            outcome: Err(code),
            submission_id: submission_id.map(Uuid::to_string),
            hints: Vec::new(),
        };
        if let SubmissionSecret::Generate(policy) = &secret
            && policy.validate().is_err()
        {
            return Ok(not_saved(
                SubmissionNotSaved::PasswordPolicyUnsatisfiable,
                None,
            ));
        }
        if let Err(problem) =
            validate_request(&request, &secret).and_then(|()| validate_details(&details))
        {
            return Ok(SubmissionResult {
                hints: vec![SubmissionHint::InvalidInput {
                    field: problem.field,
                    rule: problem.rule,
                }],
                ..not_saved(SubmissionNotSaved::InvalidInput, None)
            });
        }
        let submission_id = random_uuid()?;
        let approver = match self.trusted_approver().await {
            Ok(approver) => approver,
            Err(failure) => return failure.into_result(kind),
        };
        self.ensure_authorized()?;
        // The Agent asserts the type for both kinds; for an update the approver client rejects
        // it when it differs from the decrypted target Entry.
        let entry_type = request
            .entry_type
            .ok_or(RuntimeError::Submission(SubmissionError::InvalidInput))?;
        let target = match request.target {
            SubmissionRequestTarget::New { suggested_vault_id } => SubmissionTarget::New {
                suggested_vault_id: suggested_vault_id.map(parse_uuid).transpose()?,
            },
            SubmissionRequestTarget::Update { vault_id, entry_id } => {
                match self.update_target(vault_id, entry_id).await? {
                    Ok(target) => target,
                    Err(code) => return Ok(not_saved(code, None)),
                }
            }
        };
        let secret = match secret {
            SubmissionSecret::Generate(policy) => match generate_password(&policy) {
                Ok(secret) => secret,
                Err(PasswordPolicyError::Unsatisfiable) => {
                    return Ok(not_saved(
                        SubmissionNotSaved::PasswordPolicyUnsatisfiable,
                        None,
                    ));
                }
                Err(PasswordPolicyError::RandomGenerationFailed) => {
                    return Err(RuntimeError::RandomGenerationFailed);
                }
            },
            SubmissionSecret::Provided(secret) => secret,
        };
        let label = request.label.map(normalize_label);
        let username = request
            .username
            .map(|value| SecretString::from(value.to_owned()));
        let url = request.url.map(str::to_owned);
        if entry_type == SubmissionEntryType::Key && username.is_some() {
            return Ok(not_saved(SubmissionNotSaved::InvalidInput, None));
        }
        let username_missing = entry_type == SubmissionEntryType::Credential && username.is_none();
        let identity = SubmissionIdentity {
            organization_id: approver.pin.organization_id,
            submission_id,
            agent_id: self.agent_uuid()?,
            entry_type,
            target,
        };
        // Payload v1 allows only https addresses; anything else needs v4.
        let plain = details.is_empty() && url.as_deref().is_none_or(is_https_url);
        let mut result = if plain {
            let content = plain_content(entry_type, username, secret, url)?;
            self.upload(&identity, approver, |approver| {
                self.build(&identity, approver, label.as_deref(), &content)
            })
            .await?
        } else {
            let description = details.description;
            let notes = details
                .notes
                .map(|notes| SecretString::from(notes.to_owned()));
            let (password, value) = match entry_type {
                SubmissionEntryType::Credential => (Some(secret), None),
                _ => (None, Some(secret)),
            };
            let content = palladin_crypto::SubmissionContentV2 {
                entry_type,
                username,
                password,
                value,
                url: url.map(SecretString::from),
                notes,
                custom_fields: details.into_custom_fields()?,
            };
            self.upload(&identity, approver, |approver| {
                self.build_extended(
                    &identity,
                    approver,
                    label.as_deref(),
                    description,
                    &content,
                    palladin_crypto::build_agent_submission_v4,
                )
            })
            .await?
        };
        if result.outcome.is_ok() && username_missing {
            result.hints.push(SubmissionHint::UsernameNeededForAutofill);
        }
        Ok(result)
    }

    /// Encrypts locally captured values; no values are returned or persisted.
    pub async fn submit_captured_entry(
        &self,
        request: SubmissionRequest<'_>,
        description: Option<&str>,
        content: palladin_crypto::SubmissionContentV2,
    ) -> Result<SubmissionResult, RuntimeError> {
        self.begin_operation(RuntimeOperation::SubmitEntry)?;
        let kind = match request.target {
            SubmissionRequestTarget::New { .. } => SubmissionKind::New,
            SubmissionRequestTarget::Update { .. } => SubmissionKind::Update,
        };
        let not_saved = |code, submission_id: Option<&Uuid>| SubmissionResult {
            kind,
            outcome: Err(code),
            submission_id: submission_id.map(Uuid::to_string),
            hints: Vec::new(),
        };
        if request.url.is_some()
            || request.username.is_some()
            || request.entry_type != Some(content.entry_type)
        {
            return Ok(not_saved(SubmissionNotSaved::InvalidInput, None));
        }
        let submission_id = random_uuid()?;
        let approver = match self.trusted_approver().await {
            Ok(approver) => approver,
            Err(failure) => return failure.into_result(kind),
        };
        self.ensure_authorized()?;
        // The Agent asserts the type for both kinds; for an update the approver client rejects
        // it when it differs from the decrypted target Entry.
        let entry_type = request
            .entry_type
            .ok_or(RuntimeError::Submission(SubmissionError::InvalidInput))?;
        let target = match request.target {
            SubmissionRequestTarget::New { suggested_vault_id } => SubmissionTarget::New {
                suggested_vault_id: suggested_vault_id.map(parse_uuid).transpose()?,
            },
            SubmissionRequestTarget::Update { vault_id, entry_id } => {
                match self.update_target(vault_id, entry_id).await? {
                    Ok(target) => target,
                    Err(code) => return Ok(not_saved(code, None)),
                }
            }
        };
        let label = request.label.map(normalize_label);
        let identity = SubmissionIdentity {
            organization_id: approver.pin.organization_id,
            submission_id,
            agent_id: self.agent_uuid()?,
            entry_type,
            target,
        };
        let mut result = self
            .upload(&identity, approver, |approver| {
                self.build_extended(
                    &identity,
                    approver,
                    label.as_deref(),
                    description,
                    &content,
                    palladin_crypto::build_agent_submission_v2,
                )
            })
            .await?;
        if result.outcome.is_ok()
            && content.entry_type == SubmissionEntryType::Credential
            && kind == SubmissionKind::New
            && content.username.is_none()
        {
            result.hints.push(SubmissionHint::UsernameNeededForAutofill);
        }
        Ok(result)
    }

    /// Sends one submission. After a rotation of the approver key it is built once more; after a
    /// lost answer it is looked up, never sent again.
    async fn upload(
        &self,
        identity: &SubmissionIdentity,
        mut approver: TrustedApprover,
        build: impl Fn(&TrustedApprover) -> Result<AgentEntrySubmission, RuntimeError>,
    ) -> Result<SubmissionResult, RuntimeError> {
        let kind = identity.kind();
        let not_saved = |code, submission_id: Option<&Uuid>| SubmissionResult {
            kind,
            outcome: Err(code),
            submission_id: submission_id.map(Uuid::to_string),
            hints: Vec::new(),
        };
        let submission_id = identity.submission_id;
        let mut rotated = false;
        loop {
            let submission = match build(&approver) {
                Ok(submission) => submission,
                Err(RuntimeError::Submission(SubmissionError::InvalidInput)) => {
                    return Ok(not_saved(SubmissionNotSaved::InvalidInput, None));
                }
                Err(error) => return Err(error),
            };
            self.ensure_authorized()?;
            let result = self.api.create_submission(&submission.to_value()).await;
            self.ensure_authorized()?;
            let outcome = match result {
                Ok(accepted) if accepted.submission_id == submission_id.to_string() => {
                    Ok(SubmissionSaved {
                        state: accepted.state,
                    })
                }
                Ok(_) => Err(RuntimeError::Api(ApiError::InvalidResponse)),
                Err(ApiError::SubmissionRejected(SubmissionRejection::ApproverKeyRotated))
                    if !rotated =>
                {
                    rotated = true;
                    approver = match self.trusted_approver().await {
                        Ok(next) if next.pin.key_version > approver.pin.key_version => next,
                        Ok(_) => {
                            return Ok(not_saved(SubmissionNotSaved::ApproverKeyUnavailable, None));
                        }
                        Err(failure) => return failure.into_result(kind),
                    };
                    continue;
                }
                Err(ApiError::SubmissionRejected(rejection)) => {
                    return Ok(not_saved(rejection_code(rejection), None));
                }
                Err(ApiError::Http(400)) => {
                    return Ok(not_saved(SubmissionNotSaved::InvalidInput, None));
                }
                Err(_) => self.reconcile(&submission_id).await,
            };
            return Ok(match outcome {
                Ok(saved) => SubmissionResult {
                    kind,
                    outcome: Ok(saved),
                    submission_id: Some(submission_id.to_string()),
                    hints: Vec::new(),
                },
                Err(_) => not_saved(SubmissionNotSaved::ServiceUnavailable, Some(&submission_id)),
            });
        }
    }

    /// Proposes a new MCP server. `content` is wiped here; the caller holds no other copy.
    pub(crate) async fn submit_mcp_server(
        &self,
        approver: TrustedApprover,
        label: &str,
        suggested_vault_id: Option<Uuid>,
        content: SensitiveJson,
    ) -> Result<SubmissionResult, RuntimeError> {
        let identity = SubmissionIdentity {
            organization_id: approver.pin.organization_id,
            submission_id: random_uuid()?,
            agent_id: self.agent_uuid()?,
            entry_type: SubmissionEntryType::Mcp,
            target: SubmissionTarget::New { suggested_vault_id },
        };
        self.upload(&identity, approver, |approver| {
            let signing = self
                .profile_signing
                .as_ref()
                .ok_or(RuntimeError::IntegrityViolation)?;
            let built = build_agent_submission_v3(
                &SubmissionBuildContext {
                    identity: identity.clone(),
                    agent_access_epoch: approver.agent_access_epoch,
                    agent_key_version: approver.agent_key_version,
                    agent_encryption_key: &self.encryption.current().recipient_public_key(),
                    agent_signing: signing,
                    approver: &approver.pin,
                },
                label,
                None,
                // The core wipes what it gets.
                content.0.clone(),
            );
            built.map_err(|error| {
                RuntimeError::Submission(match error {
                    SubmissionError::InvalidField | SubmissionError::FieldTooLarge => {
                        SubmissionError::InvalidInput
                    }
                    error => error,
                })
            })
        })
        .await
    }

    /// Lists the Agent's own submissions and re-wraps pending ones whose approver key rotated.
    pub async fn submission_status(
        &self,
        submission_id: Option<&str>,
    ) -> Result<Vec<SubmissionStatusItem>, RuntimeError> {
        self.begin_operation(RuntimeOperation::SubmissionStatus)?;
        let list = self.api.list_submissions().await?;
        self.ensure_authorized()?;
        let mut approver: Option<Result<TrustedApprover, &'static str>> = None;
        let mut items = Vec::new();
        for summary in list.items {
            if submission_id.is_some_and(|id| id != summary.submission_id) {
                continue;
            }
            // Suspension stops use, not decidability: a restored submission is re-wrapped too.
            let rewrap_required = summary.state == "pending"
                && summary
                    .current_approver_key_version
                    .is_some_and(|current| current > summary.approver_key_version);
            let rewrap = if rewrap_required {
                if approver.is_none() {
                    approver = Some(self.trusted_approver().await.map_err(
                        |failure| match failure {
                            Failure::NotSaved(code) => code.code(),
                            Failure::Reintroduction(_) | Failure::Runtime(_) => {
                                "approver-key-untrusted"
                            }
                        },
                    ));
                }
                match approver.as_ref() {
                    Some(Ok(approver)) => self.rewrap(&summary, approver).await,
                    Some(Err(code)) => RewrapOutcome::Failed(code),
                    None => RewrapOutcome::Failed("approver-key-unavailable"),
                }
            } else {
                RewrapOutcome::NotRequired
            };
            items.push(SubmissionStatusItem { summary, rewrap });
        }
        self.ensure_authorized()?;
        Ok(items)
    }

    /// Fetches the Agent's own submission fresh, verifies its signature and bindings, and opens it
    /// for the trusted Inject provider only. There is no local cache.
    pub async fn deliver_submission_for_inject(
        &self,
        submission_id: &str,
    ) -> Result<DeliveredCredential, RuntimeError> {
        self.begin_operation(RuntimeOperation::InjectCredential)?;
        let requested = parse_uuid(submission_id)?;
        // The current access epoch and Agent key version come from a fresh authenticated read
        // that also re-verifies the approver chain, never from the submission being used.
        let current = match self.trusted_approver().await {
            Ok(current) => current,
            Err(Failure::Runtime(error)) => return Err(error),
            Err(Failure::NotSaved(_) | Failure::Reintroduction(_)) => {
                return Err(RuntimeError::SubmissionAccessUnverified);
            }
        };
        let value = match self.api.get_submission(submission_id).await {
            Ok(value) => value,
            Err(ApiError::SubmissionRejected(SubmissionRejection::SubmissionNotUsable)) => {
                return Err(RuntimeError::SubmissionNotUsable);
            }
            Err(error) => return Err(RuntimeError::Api(error)),
        };
        self.ensure_authorized()?;
        let submission = AgentEntrySubmission::from_value(&value)?;
        if submission.identity.submission_id != requested {
            return Err(RuntimeError::Submission(SubmissionError::ContextMismatch));
        }
        let signing = self
            .profile_signing
            .as_ref()
            .ok_or(RuntimeError::IntegrityViolation)?;
        let hybrid = signing.hybrid().map(HybridSigningIdentity::publication);
        let opened = open_agent_submission_for_inject(
            &submission,
            &SubmissionAuthority {
                organization_id: current.pin.organization_id,
                agent_id: self.agent_uuid()?,
                agent_signing: AgentSigningAuthority {
                    ed25519: signing.public_key(),
                    hybrid: hybrid.as_ref(),
                },
                recipient: SubmissionRecipient::Agent {
                    key_version: current.agent_key_version,
                    keys: &self.encryption,
                    access_epoch: current.agent_access_epoch,
                },
            },
        )?;
        let authenticated_domain = opened
            .content
            .url()
            .and_then(|value| url::Url::parse(value).ok())
            .filter(|url| url.scheme() == "https")
            .and_then(|url| url.host_str().map(str::to_owned));
        let authenticated_fields = opened
            .content
            .username()
            .map(|username| AgentVisibleField {
                label: "credential.username".to_owned(),
                value: username.to_owned(),
            })
            .into_iter()
            .collect();
        let (entry_id, entry_revision) = match &submission.identity.target {
            SubmissionTarget::Update {
                entry_id,
                expected_entry_revision,
                ..
            } => (entry_id.to_string(), *expected_entry_revision),
            SubmissionTarget::New { .. } => (submission_id.to_owned(), 0),
        };
        let credential = opened.into_inject_credential()?;
        self.ensure_authorized()?;
        Ok(DeliveredCredential {
            grant_id: submission_id.to_owned(),
            label: shorten_identifier(&entry_id),
            entry_id,
            entry_revision,
            inject_discovery_binding: None,
            authenticated_domain,
            authenticated_fields,
            credential,
        })
    }

    pub(crate) async fn trusted_approver(&self) -> Result<TrustedApprover, Failure> {
        let stored = self.current_approver_anchor();
        let pinned = stored.as_ref().map(pinned_approver).transpose()?;
        let response = match self
            .api
            .list_approver_manifests(pinned.as_ref().map(|pin| pin.manifest_revision))
            .await
        {
            Ok(response) => response,
            Err(ApiError::SubmissionRejected(SubmissionRejection::NoApprovers)) => {
                return Err(Failure::NotSaved(SubmissionNotSaved::NoApprovers));
            }
            Err(_) => return Err(Failure::NotSaved(SubmissionNotSaved::ServiceUnavailable)),
        };
        self.ensure_authorized()?;
        let untrusted = Failure::NotSaved(SubmissionNotSaved::ApproverKeyUntrusted);
        let organization_id = Uuid::parse_str(&response.organization_id)
            .ok()
            .filter(|parsed| parsed.to_string() == response.organization_id)
            .ok_or(Failure::Runtime(RuntimeError::Api(
                ApiError::InvalidResponse,
            )))?;
        // Paired Vault anchors are an independent record of this Agent's organization.
        if self
            .config
            .vault_trust_anchors
            .iter()
            .any(|anchor| anchor.organization_id != response.organization_id)
        {
            return Err(untrusted);
        }
        let agent_access_epoch = response
            .agent_access_epoch
            .parse::<u64>()
            .ok()
            .filter(|epoch| *epoch > 0 && epoch.to_string() == response.agent_access_epoch)
            .ok_or(Failure::Runtime(RuntimeError::Api(
                ApiError::InvalidResponse,
            )))?;
        let manifests = response
            .manifests
            .iter()
            .map(OrganizationApproverManifest::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Failure::NotSaved(SubmissionNotSaved::ApproverKeyUntrusted))?;
        let pin = verify_approver_manifest_chain(&manifests, organization_id, pinned.as_ref())
            .map_err(|error| {
                match (
                    error,
                    approver_reintroduction_candidate(&manifests, pinned.as_ref()),
                ) {
                    (SubmissionError::ManifestReintroductionRequired, Some(fingerprint)) => {
                        Failure::Reintroduction(fingerprint)
                    }
                    _ => Failure::NotSaved(SubmissionNotSaved::ApproverKeyUntrusted),
                }
            })?
            .ok_or(Failure::NotSaved(
                SubmissionNotSaved::ApproverKeyUnavailable,
            ))?;
        if pinned.as_ref() != Some(&pin) {
            self.persist_approver_pin(stored.as_ref(), &pin)?;
        }
        Ok(TrustedApprover {
            pin,
            agent_key_version: response.agent_key_version,
            agent_access_epoch,
        })
    }

    /// Explicit, CLI-only operator re-trust of a re-created approver key. It re-pins only the
    /// manifest whose signing key fingerprint the operator confirmed, and only when ordinary
    /// verification refused it as a re-bootstrap; it never runs implicitly.
    pub async fn trust_approvers(
        &self,
        confirmed_fingerprint: &str,
    ) -> Result<ReTrustedApproverKey, RuntimeError> {
        self.begin_operation(RuntimeOperation::TrustApprovers)?;
        let stored = self
            .current_approver_anchor()
            .ok_or(RuntimeError::ApproverReintroductionNotPending)?;
        let pinned = pinned_approver(&stored)?;
        let response = self
            .api
            .list_approver_manifests(Some(pinned.manifest_revision))
            .await?;
        self.ensure_authorized()?;
        if response.organization_id != pinned.organization_id.to_string()
            || self
                .config
                .vault_trust_anchors
                .iter()
                .any(|anchor| anchor.organization_id != response.organization_id)
        {
            return Err(RuntimeError::UntrustedApproverManifest);
        }
        let manifests = response
            .manifests
            .iter()
            .map(OrganizationApproverManifest::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let fingerprint = manifests
            .iter()
            .map(OrganizationApproverManifest::signing_key_fingerprint)
            .find(|fingerprint| {
                let encoded = URL_SAFE_NO_PAD.encode(fingerprint);
                confirmed_fingerprint == encoded
                    || confirmed_fingerprint == shorten_identifier(&encoded)
            })
            .ok_or(RuntimeError::ApproverReintroductionNotPending)?;
        let pin = reintroduce_approver_manifest(
            &manifests,
            pinned.organization_id,
            &pinned,
            &fingerprint,
        )
        .map_err(|_| RuntimeError::ApproverReintroductionNotPending)?;
        self.persist_approver_pin(Some(&stored), &pin)?;
        Ok(ReTrustedApproverKey {
            key_version: pin.key_version,
            manifest_revision: pin.manifest_revision,
            signing_key_fingerprint: shorten_identifier(
                &URL_SAFE_NO_PAD.encode(pin.signing_key_fingerprint()),
            ),
        })
    }

    fn current_approver_anchor(&self) -> Option<PublicApproverTrustAnchor> {
        self.approver_anchor
            .lock()
            .ok()
            .and_then(|current| current.clone())
            .or_else(|| self.config.approver_trust_anchor.clone())
    }

    fn persist_approver_pin(
        &self,
        expected: Option<&PublicApproverTrustAnchor>,
        pin: &PinnedApproverTrust,
    ) -> Result<(), RuntimeError> {
        let persistence = self
            .manifest_persistence
            .ok_or(RuntimeError::IntegrityViolation)?;
        let signing = self
            .profile_signing
            .as_ref()
            .ok_or(RuntimeError::IntegrityViolation)?;
        let next = public_approver_anchor(pin);
        self.ensure_authorized()?;
        persistence.persist_approver_anchor(
            &self.profile.identity_id,
            expected,
            &next,
            signing,
            &self.lease,
        )?;
        if let Ok(mut current) = self.approver_anchor.lock() {
            *current = Some(next);
        }
        self.ensure_authorized()
    }

    /// Reads the granted Entry's current revision from the side-effect-free submission-target
    /// endpoint; never from a credential delivery.
    async fn update_target(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<Result<SubmissionTarget, SubmissionNotSaved>, RuntimeError> {
        let target = match self.api.get_submission_target(vault_id, entry_id).await {
            Ok(target) => target,
            Err(ApiError::SubmissionRejected(SubmissionRejection::UpdateNotGranted)) => {
                return Ok(Err(SubmissionNotSaved::UpdateNotGranted));
            }
            Err(_) => return Ok(Err(SubmissionNotSaved::ServiceUnavailable)),
        };
        self.ensure_authorized()?;
        // Bind the answer to the Entry the operator named, not to the response itself.
        if target.vault_id != vault_id || target.entry_id != entry_id {
            return Err(RuntimeError::Api(ApiError::InvalidResponse));
        }
        let expected_entry_revision = target
            .entry_revision
            .parse::<u64>()
            .ok()
            .filter(|revision| *revision > 0 && revision.to_string() == target.entry_revision)
            .ok_or(RuntimeError::Api(ApiError::InvalidResponse))?;
        Ok(Ok(SubmissionTarget::Update {
            vault_id: parse_uuid(vault_id)?,
            entry_id: parse_uuid(entry_id)?,
            expected_entry_revision,
        }))
    }

    async fn rewrap(
        &self,
        summary: &AgentSubmissionSummary,
        approver: &TrustedApprover,
    ) -> RewrapOutcome {
        if summary.current_approver_key_version != Some(approver.pin.key_version) {
            return RewrapOutcome::Failed("approver-key-unavailable");
        }
        let result = async {
            let signing = self
                .profile_signing
                .as_ref()
                .ok_or(RuntimeError::IntegrityViolation)?;
            let value = self
                .api
                .get_submission_rewrap_source(&summary.submission_id)
                .await?;
            let stored = AgentEntrySubmission::from_value(&value)?;
            if stored.identity.submission_id.to_string() != summary.submission_id {
                return Err(RuntimeError::Submission(SubmissionError::ContextMismatch));
            }
            let candidate = rewrap_agent_submission(
                &stored,
                self.agent_uuid()?,
                approver.agent_access_epoch,
                approver.agent_key_version,
                &self.encryption,
                signing,
                &approver.pin,
            )?;
            self.ensure_authorized()?;
            self.api
                .rewrap_submission(&summary.submission_id, &candidate.to_value())
                .await?;
            Ok(candidate.submission_revision)
        }
        .await;
        match result {
            Ok(submission_revision) => RewrapOutcome::Rewrapped {
                submission_revision,
            },
            Err(RuntimeError::Api(ApiError::SubmissionRejected(rejection))) => {
                RewrapOutcome::Failed(match rejection {
                    SubmissionRejection::RevisionReplay => "revision-replay",
                    SubmissionRejection::RewrapChangedPayload => "rewrap-changed-payload",
                    SubmissionRejection::ApproverKeyRotated => "approver-key-rotated",
                    SubmissionRejection::AgentKeyMismatch => "agent-key-mismatch",
                    SubmissionRejection::SubmissionNotPending => "submission-not-pending",
                    SubmissionRejection::SubmissionNotUsable => "submission-not-usable",
                    _ => "service-unavailable",
                })
            }
            Err(RuntimeError::Submission(error)) => RewrapOutcome::Failed(error.code()),
            Err(_) => RewrapOutcome::Failed("service-unavailable"),
        }
    }

    fn build(
        &self,
        identity: &SubmissionIdentity,
        approver: &TrustedApprover,
        label: Option<&str>,
        content: &SubmissionContent,
    ) -> Result<AgentEntrySubmission, RuntimeError> {
        let signing = self
            .profile_signing
            .as_ref()
            .ok_or(RuntimeError::IntegrityViolation)?;
        Ok(build_agent_submission(
            &SubmissionBuildContext {
                identity: identity.clone(),
                agent_access_epoch: approver.agent_access_epoch,
                agent_key_version: approver.agent_key_version,
                agent_encryption_key: &self.encryption.current().recipient_public_key(),
                agent_signing: signing,
                approver: &approver.pin,
            },
            label,
            content,
        )?)
    }

    fn build_extended(
        &self,
        identity: &SubmissionIdentity,
        approver: &TrustedApprover,
        label: Option<&str>,
        description: Option<&str>,
        content: &palladin_crypto::SubmissionContentV2,
        build: ExtendedBuilder,
    ) -> Result<AgentEntrySubmission, RuntimeError> {
        let signing = self
            .profile_signing
            .as_ref()
            .ok_or(RuntimeError::IntegrityViolation)?;
        Ok(build(
            &SubmissionBuildContext {
                identity: identity.clone(),
                agent_access_epoch: approver.agent_access_epoch,
                agent_key_version: approver.agent_key_version,
                agent_encryption_key: &self.encryption.current().recipient_public_key(),
                agent_signing: signing,
                approver: &approver.pin,
            },
            label,
            description,
            content,
        )?)
    }

    /// Resolves an ambiguous POST by looking for the Agent-chosen ID; never resends the secret.
    async fn reconcile(&self, submission_id: &Uuid) -> Result<SubmissionSaved, RuntimeError> {
        let list = self.api.list_submissions().await?;
        self.ensure_authorized()?;
        list.items
            .into_iter()
            .find(|item| item.submission_id == submission_id.to_string())
            .map(|item| SubmissionSaved { state: item.state })
            .ok_or(RuntimeError::Api(ApiError::Transport))
    }

    fn agent_uuid(&self) -> Result<Uuid, RuntimeError> {
        self.config
            .agent_id
            .as_deref()
            .ok_or(RuntimeError::MissingAgentId)
            .and_then(parse_uuid)
    }
}

/// Contract field rules checked before any request, so a rejection names the offending field.
fn validate_request(
    request: &SubmissionRequest<'_>,
    secret: &SubmissionSecret,
) -> Result<(), InputProblem> {
    let problem = |field, rule| Err(InputProblem { field, rule });
    let Some(entry_type) = request.entry_type else {
        return problem("type", "is required");
    };
    let kind = match request.target {
        SubmissionRequestTarget::New { suggested_vault_id } => {
            if suggested_vault_id.is_some_and(|id| parse_uuid(id).is_err()) {
                return problem("suggested-vault", "must be a lowercase UUID");
            }
            SubmissionKind::New
        }
        SubmissionRequestTarget::Update { vault_id, entry_id } => {
            if parse_uuid(vault_id).is_err() || parse_uuid(entry_id).is_err() {
                return problem("vault/entry", "must be lowercase UUIDs");
            }
            SubmissionKind::Update
        }
    };
    match request.label.map(normalize_label) {
        None if kind == SubmissionKind::New => return problem("label", "is required"),
        Some(label)
            if label.is_empty()
                || label.len() > LABEL_MAX_BYTES
                || label.chars().any(char::is_control) =>
        {
            return problem("label", "must be 1 to 256 bytes without control characters");
        }
        Some(label) if !is_nfc(&label) => {
            return problem("label", "must be NFC-normalized Unicode");
        }
        _ => {}
    }
    // Any address an Entry can hold is accepted, as in the Entry form; only autofill needs https.
    if request
        .url
        .is_some_and(|url| url.trim().is_empty() || url.len() > URL_MAX_BYTES)
    {
        return problem("url", "must be 1 to 2048 bytes");
    }
    if request.url.is_some_and(|url| !is_nfc(url)) {
        return problem("url", "must be NFC-normalized Unicode");
    }
    if request.username.is_some_and(|username| !is_nfc(username)) {
        return problem("username", "must be NFC-normalized Unicode");
    }
    match (entry_type, request.username) {
        (SubmissionEntryType::Key, Some(_)) => {
            return problem("username", "is not part of a key entry");
        }
        (SubmissionEntryType::Credential, None) if kind == SubmissionKind::New => {
            return problem("username", "is required for a new credential");
        }
        (_, Some(username))
            if username.trim().is_empty() || username.len() > USERNAME_MAX_BYTES =>
        {
            return problem("username", "must be 1 to 1024 bytes");
        }
        _ => {}
    }
    if let SubmissionSecret::Provided(secret) = secret {
        let (field, limit, rule) = match entry_type {
            SubmissionEntryType::Credential => {
                ("password", PASSWORD_MAX_BYTES, "must be 1 to 4096 bytes")
            }
            SubmissionEntryType::Key => ("value", KEY_VALUE_MAX_BYTES, "must be 1 to 16384 bytes"),
            SubmissionEntryType::Mcp => return problem("type", "must be credential or key"),
        };
        let length = secret.expose_secret().len();
        if length == 0 || length > limit {
            return problem(field, rule);
        }
        if !is_nfc(secret.expose_secret()) {
            return problem(field, "must be NFC-normalized Unicode");
        }
    }
    Ok(())
}

type ExtendedBuilder = fn(
    &SubmissionBuildContext<'_>,
    Option<&str>,
    Option<&str>,
    &palladin_crypto::SubmissionContentV2,
) -> Result<AgentEntrySubmission, SubmissionError>;

fn is_https_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some())
}

fn validate_details(details: &SubmissionDetails<'_>) -> Result<(), InputProblem> {
    let problem = |field, rule| Err(InputProblem { field, rule });
    if details
        .description
        .is_some_and(|text| text.trim().is_empty() || text.len() > DESCRIPTION_MAX_BYTES)
    {
        return problem("description", "must be 1 to 4096 bytes");
    }
    if details
        .notes
        .is_some_and(|text| text.trim().is_empty() || text.len() > NOTES_MAX_BYTES)
    {
        return problem("notes", "must be 1 to 8192 bytes");
    }
    if details.custom_fields.len() > CUSTOM_FIELDS_MAX {
        return problem("custom fields", "must be at most 64");
    }
    for field in &details.custom_fields {
        let label = normalize_label(&field.label);
        if label.is_empty()
            || label.len() > CUSTOM_LABEL_MAX_BYTES
            || label.chars().any(char::is_control)
        {
            return problem(
                "custom field name",
                "must be 1 to 128 bytes without control characters",
            );
        }
        let value = match &field.value {
            SubmissionCustomValue::Text(value) => value.as_str(),
            SubmissionCustomValue::Concealed(value) | SubmissionCustomValue::Totp(value) => {
                value.expose_secret()
            }
        };
        if value.is_empty() || value.len() > KEY_VALUE_MAX_BYTES {
            return problem("custom field value", "must be 1 to 16384 bytes");
        }
        if !is_nfc(&label) || !is_nfc(value) {
            return problem("custom field", "must be NFC-normalized Unicode");
        }
    }
    if [details.description, details.notes]
        .into_iter()
        .flatten()
        .any(|text| !is_nfc(text))
    {
        return problem("description and notes", "must be NFC-normalized Unicode");
    }
    Ok(())
}

fn plain_content(
    entry_type: SubmissionEntryType,
    username: Option<SecretString>,
    secret: SecretString,
    url: Option<String>,
) -> Result<SubmissionContent, RuntimeError> {
    match entry_type {
        SubmissionEntryType::Credential => Ok(SubmissionContent::Credential {
            username,
            password: secret,
            url,
            notes: None,
        }),
        SubmissionEntryType::Key => Ok(SubmissionContent::Key {
            value: secret,
            url,
            notes: None,
        }),
        SubmissionEntryType::Mcp => Err(SubmissionError::InvalidInput.into()),
    }
}

/// Trims surrounding whitespace only; Unicode normalization is never applied silently.
pub(crate) fn normalize_label(value: &str) -> String {
    value.trim().to_owned()
}

fn rejection_code(rejection: SubmissionRejection) -> SubmissionNotSaved {
    match rejection {
        SubmissionRejection::NoApprovers => SubmissionNotSaved::NoApprovers,
        SubmissionRejection::UpdateNotGranted => SubmissionNotSaved::UpdateNotGranted,
        SubmissionRejection::SubmissionConflict => SubmissionNotSaved::SubmissionConflict,
        SubmissionRejection::ApproverKeyRotated => SubmissionNotSaved::ApproverKeyUnavailable,
        SubmissionRejection::InvalidInput => SubmissionNotSaved::InvalidInput,
        SubmissionRejection::UnsupportedEntryType => SubmissionNotSaved::UnsupportedEntryType,
        // A pending approver rotation, stale Agent key state or an inactive Agent are transient
        // from the operator's view; the rest indicate a defect, never a reason to retry with
        // another secret.
        SubmissionRejection::ApproverKeyUnavailable
        | SubmissionRejection::AgentKeyMismatch
        | SubmissionRejection::AgentNotActive
        | SubmissionRejection::InvalidAgentSignature
        | SubmissionRejection::ContextMismatch
        | SubmissionRejection::RevisionReplay
        | SubmissionRejection::RewrapChangedPayload
        | SubmissionRejection::SubmissionNotUsable
        | SubmissionRejection::SubmissionNotPending
        | SubmissionRejection::SubmissionNotFound => SubmissionNotSaved::ServiceUnavailable,
    }
}

fn public_approver_anchor(pin: &PinnedApproverTrust) -> PublicApproverTrustAnchor {
    PublicApproverTrustAnchor {
        organization_id: pin.organization_id.to_string(),
        key_version: pin.key_version,
        manifest_revision: pin.manifest_revision.to_string(),
        // An Ed25519 pin omits the suite so its commitment is unchanged.
        signing_key_suite_id: (pin.signing_key_suite != SignatureSuite::Ed25519V1)
            .then(|| pin.signing_key_suite.id().to_owned()),
        signing_public_key: URL_SAFE_NO_PAD.encode(&pin.signing_public_key),
        message_public_key: URL_SAFE_NO_PAD.encode(pin.message_public_key.as_bytes()),
        // v1 pins keep their original commitment; only a published current suite is recorded.
        message_key_suite_id: pin
            .message_public_key
            .can_seal()
            .then(|| pin.message_public_key.suite_id().to_owned()),
    }
}

fn pinned_approver(
    anchor: &PublicApproverTrustAnchor,
) -> Result<PinnedApproverTrust, RuntimeError> {
    let signing_key_suite = match &anchor.signing_key_suite_id {
        Some(suite) => {
            SignatureSuite::from_id(suite).map_err(|_| RuntimeError::InvalidPublicConfig)?
        }
        None => SignatureSuite::Ed25519V1,
    };
    let signing_public_key = URL_SAFE_NO_PAD
        .decode(&anchor.signing_public_key)
        .ok()
        .filter(|key| key.len() == signing_key_suite.public_key_bytes())
        .ok_or(RuntimeError::InvalidPublicConfig)?;
    Ok(PinnedApproverTrust {
        organization_id: parse_uuid(&anchor.organization_id)?,
        key_version: anchor.key_version,
        manifest_revision: anchor
            .manifest_revision
            .parse()
            .map_err(|_| RuntimeError::InvalidPublicConfig)?,
        signing_key_suite,
        signing_public_key,
        message_public_key: RecipientPublicKey::from_publication(
            anchor.message_key_suite_id.as_deref(),
            URL_SAFE_NO_PAD
                .decode(&anchor.message_public_key)
                .map_err(|_| RuntimeError::InvalidPublicConfig)?,
        )
        .map_err(|_| RuntimeError::InvalidPublicConfig)?,
    })
}

pub(crate) fn parse_uuid(value: &str) -> Result<Uuid, RuntimeError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .ok_or(RuntimeError::Submission(SubmissionError::InvalidInput))
}

fn random_uuid() -> Result<Uuid, RuntimeError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| RuntimeError::RandomGenerationFailed)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

#[cfg(test)]
mod tests;
