use palladin_api::CredentialAccess;
use palladin_browser_bridge::{InjectionError, validate_https_page_url};
use palladin_credential::secret::{ParsedSecret, parse_secret};
use palladin_credential::totp::TotpCode;
use palladin_credential::wait::{HeartbeatInfo, WaitOptions};
use palladin_runtime::{
    CredentialDelivery, CredentialDeliveryRequest, CredentialOutputPolicy, FillChannel,
    InvocationSurface, OperationConnection, OperationDescriptor, RuntimeError, RuntimeService,
    SecretStore,
};
use secrecy::ExposeSecret;
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{InjectServiceError, login_totp, resolve_authenticated_injection_target};

pub struct FillOperation<'a> {
    pub profile: Option<&'a str>,
    pub hostname: &'a str,
    pub connection: &'a OperationConnection,
    pub vault_id: &'a str,
    pub entry_id: &'a str,
    pub reason: Option<&'a str>,
    pub wait: WaitOptions,
    pub channel: FillChannel,
    pub origin: &'a str,
}

#[derive(Debug)]
pub enum FillExecution {
    Filled(FilledCredential),
    NotGranted(CredentialAccess),
}

/// The Inject field set for one verified origin: never notes and never a TOTP seed.
pub struct FilledCredential {
    pub entry_id: String,
    pub origin: String,
    pub username: Option<Zeroizing<String>>,
    pub password: Zeroizing<String>,
    pub totp: Option<TotpCode>,
}

impl std::fmt::Debug for FilledCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilledCredential")
            .field("entry_id", &self.entry_id)
            .field("origin", &self.origin)
            .field("values", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum FillError {
    #[error("{0}; no credential was released")]
    Origin(InjectionError),
    #[error("the Entry has no URL domain; Hermes and Playwright fill only an Entry with a URL")]
    MissingDomain,
    #[error("the grant and Discovery domains do not match; no credential was released")]
    DomainMismatch,
    #[error("the delivered credential has no password")]
    MissingPassword,
    #[error("the delivered credential is invalid")]
    InvalidCredentialPayload,
    #[error(
        "the delivered credential contains multiple TOTP sources; select a primary login TOTP field"
    )]
    AmbiguousTotp,
    #[error(
        "the approved TOTP grant contains a saved code without verifiable freshness; refresh its encrypted grant material with a current Palladin client"
    )]
    TotpRefreshRequired,
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
}

impl From<InjectServiceError> for FillError {
    fn from(error: InjectServiceError) -> Self {
        match error {
            InjectServiceError::Injection(error) => Self::Origin(error),
            InjectServiceError::MissingDomain => Self::MissingDomain,
            InjectServiceError::DomainMismatch => Self::DomainMismatch,
            InjectServiceError::AmbiguousTotp => Self::AmbiguousTotp,
            InjectServiceError::TotpRefreshRequired => Self::TotpRefreshRequired,
            InjectServiceError::Runtime(error) => Self::Runtime(error),
            _ => Self::InvalidCredentialPayload,
        }
    }
}

/// One Hermes or Playwright delivery. The origin rule is Inject's: HTTPS and a host equal to the
/// authenticated Entry domain or its subdomain. The origin never reaches the server.
pub async fn fill<S, H>(
    service: &RuntimeService<S>,
    operation: FillOperation<'_>,
    cancellation: &CancellationToken,
    heartbeat: H,
) -> Result<FillExecution, FillError>
where
    S: SecretStore + Sync,
    H: FnMut(HeartbeatInfo),
{
    let origin = page_origin(operation.origin)?;
    let session = service
        .open_session(
            operation.profile,
            operation.hostname,
            operation.connection,
            OperationDescriptor::FillCredential {
                surface: InvocationSurface::Cli,
                vault_id: operation.vault_id.to_owned(),
                entry_id: operation.entry_id.to_owned(),
                reason: operation.reason.map(str::to_owned),
                wait: operation.wait,
                channel: operation.channel,
                origin: origin.clone(),
                output: CredentialOutputPolicy::CliSecretStdout,
            },
        )
        .await?;
    let delivered = match session
        .deliver_for_fill(
            CredentialDeliveryRequest {
                vault_id: operation.vault_id,
                entry_id: operation.entry_id,
                reason: operation.reason,
                wait: operation.wait,
            },
            operation.channel,
            cancellation,
            heartbeat,
        )
        .await?
    {
        CredentialDelivery::Granted(delivered) => delivered,
        CredentialDelivery::NotGranted(access) => return Ok(FillExecution::NotGranted(access)),
    };
    let parsed = parse_secret(delivered.expose_for_authorized_operation())
        .map_err(|_| FillError::InvalidCredentialPayload)?;
    verify_origin(&parsed, delivered.authenticated_domain(), &origin)?;
    let discovery_username = if payload_username(&parsed).is_none() {
        session
            .authenticated_inject_username(
                operation.vault_id,
                operation.entry_id,
                delivered.inject_discovery_revision()?,
            )
            .await?
    } else {
        None
    };
    let filled = filled_credential(
        &delivered.entry_id,
        origin,
        &parsed,
        discovery_username.as_deref().map(String::as_str),
    )?;
    Ok(FillExecution::Filled(filled))
}

fn page_origin(value: &str) -> Result<String, FillError> {
    validate_https_page_url(value).map_err(FillError::Origin)?;
    let url =
        url::Url::parse(value).map_err(|_| FillError::Origin(InjectionError::InvalidOrigin))?;
    Ok(url.origin().ascii_serialization())
}

fn verify_origin(
    parsed: &ParsedSecret,
    authenticated_domain: Option<&str>,
    origin: &str,
) -> Result<(), FillError> {
    resolve_authenticated_injection_target(
        parsed
            .fields
            .get("urlDomain")
            .map(|domain| domain.expose_secret()),
        authenticated_domain,
    )?
    .verify_url(origin)
    .map_err(FillError::Origin)
}

fn payload_username(parsed: &ParsedSecret) -> Option<&str> {
    parsed
        .username
        .as_ref()
        .map(|value| value.expose_secret())
        .filter(|value| !value.is_empty())
}

fn filled_credential(
    entry_id: &str,
    origin: String,
    parsed: &ParsedSecret,
    discovery_username: Option<&str>,
) -> Result<FilledCredential, FillError> {
    let password = parsed.password.expose_secret();
    if password.is_empty() {
        return Err(FillError::MissingPassword);
    }
    let totp = match login_totp(parsed) {
        Ok(code) => Some(code),
        Err(InjectServiceError::TotpNotDelivered) => None,
        Err(error) => return Err(error.into()),
    };
    Ok(FilledCredential {
        entry_id: entry_id.to_owned(),
        origin,
        username: payload_username(parsed)
            .or(discovery_username)
            .map(|value| Zeroizing::new(value.to_owned())),
        password: Zeroizing::new(password.to_owned()),
        totp,
    })
}

#[cfg(test)]
mod tests {
    use palladin_browser_bridge::InjectionError;
    use palladin_credential::secret::parse_secret;
    use secrecy::ExposeSecret;

    use super::{FillError, filled_credential, page_origin, verify_origin};

    const CREDENTIAL: &[u8] = br#"{"username":"synthetic-user","password":"synthetic-password","url":"https://example.com/login","urlDomain":"example.com","notes":"synthetic-note","totp":"otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}"#;

    #[test]
    fn origin_must_be_https_and_is_reduced_to_scheme_and_host() {
        assert_eq!(
            page_origin("https://Accounts.Example.com/login?next=1").expect("origin"),
            "https://accounts.example.com"
        );
        assert!(matches!(
            page_origin("http://example.com"),
            Err(FillError::Origin(InjectionError::InsecureOrigin))
        ));
        assert!(matches!(
            page_origin("https://user:secret@example.com"),
            Err(FillError::Origin(InjectionError::InvalidOrigin))
        ));
        assert!(page_origin("example.com").is_err());
    }

    #[test]
    fn origin_matches_the_entry_domain_or_a_subdomain_only() {
        let parsed = parse_secret(CREDENTIAL).expect("credential");
        for origin in ["https://example.com", "https://login.example.com"] {
            verify_origin(&parsed, Some("example.com"), origin).expect(origin);
        }
        for origin in [
            "https://example.org",
            "https://notexample.com",
            "https://example.com.attacker.test",
        ] {
            assert!(
                matches!(
                    verify_origin(&parsed, Some("example.com"), origin),
                    Err(FillError::Origin(InjectionError::OriginMismatch))
                ),
                "{origin}"
            );
        }
        assert!(matches!(
            verify_origin(&parsed, Some("example.com"), "http://example.com"),
            Err(FillError::Origin(InjectionError::InsecureOrigin))
        ));
    }

    #[test]
    fn an_entry_without_a_url_never_fills() {
        let parsed =
            parse_secret(br#"{"username":"synthetic-user","password":"synthetic-password"}"#)
                .expect("credential");
        assert!(matches!(
            verify_origin(&parsed, None, "https://example.com"),
            Err(FillError::MissingDomain)
        ));
    }

    #[test]
    fn output_has_only_the_inject_fields_and_a_current_totp_code() {
        let parsed = parse_secret(CREDENTIAL).expect("credential");
        let filled = filled_credential("entry", "https://example.com".to_owned(), &parsed, None)
            .expect("filled");
        let username_matches =
            filled.username.as_deref().map(String::as_str) == Some("synthetic-user");
        assert!(username_matches, "payload username was not used");
        let password_matches = filled.password.as_str() == "synthetic-password";
        assert!(password_matches, "password was not delivered");
        let totp = filled.totp.as_ref().expect("totp");
        let code = totp.code.expose_secret();
        let is_current_code = code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit());
        assert!(is_current_code, "only a current code may leave the runtime");
        assert!(totp.expires_in <= 30);
        let debug = format!("{filled:?}");
        for value in ["synthetic", "GEZDGNBV"] {
            assert!(!debug.contains(value));
        }
    }

    #[test]
    fn discovery_username_is_used_only_without_a_payload_username() {
        let parsed = parse_secret(
            br#"{"password":"synthetic-password","url":"https://example.com","urlDomain":"example.com"}"#,
        )
        .expect("credential");
        let filled = filled_credential(
            "entry",
            "https://example.com".to_owned(),
            &parsed,
            Some("discovered-user"),
        )
        .expect("filled");
        let username_matches =
            filled.username.as_deref().map(String::as_str) == Some("discovered-user");
        assert!(username_matches, "Discovery username was not used");
        assert!(filled.totp.is_none());
    }
}
