//! One WebAuthn assertion for a page, signed in this process with a Grant's passkey.
//!
//! The browser extension reports the page origin from browser-authored sender data and the
//! client data it built itself. This module accepts them only for an HTTPS origin whose host is the
//! Grant's rpId or a subdomain of it, and signs over the hash of exactly that client data. The
//! private key never leaves palladin-crypto; only the assertion is returned.

use palladin_crypto::passkey::{AgentPasskey, PasskeyError};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_CLIENT_DATA_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PasskeySignError {
    #[error("the page origin is not an HTTPS origin of the passkey's site")]
    Origin,
    #[error("the page asked for another site's passkey")]
    RpIdMismatch,
    #[error("the browser sent invalid client data")]
    ClientData,
    #[error("the passkey could not sign")]
    Signing,
}

/// The assertion for the page; every value is canonical unpadded base64url.
#[derive(Debug, Eq, PartialEq)]
pub struct PasskeyAssertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

/// `client_data_json` is the canonical unpadded base64url the extension sent.
pub fn sign_for_page(
    passkey: &AgentPasskey,
    origin: &str,
    rp_id: &str,
    client_data_json: &str,
) -> Result<PasskeyAssertion, PasskeySignError> {
    use base64::Engine as _;
    let client_data_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(client_data_json)
        .map_err(|_| PasskeySignError::ClientData)?;
    let client_data_json = client_data_json.as_slice();
    if rp_id != passkey.rp_id() {
        return Err(PasskeySignError::RpIdMismatch);
    }
    if !origin_within_rp_id(origin, rp_id) {
        return Err(PasskeySignError::Origin);
    }
    validate_client_data(client_data_json, origin)?;
    let hash = Sha256::digest(client_data_json);
    let assertion = passkey
        .sign_assertion(rp_id, &hash)
        .map_err(|error| match error {
            PasskeyError::RpIdMismatch => PasskeySignError::RpIdMismatch,
            _ => PasskeySignError::Signing,
        })?;
    let text = |key: &str| assertion[key].as_str().map(str::to_owned);
    Ok(PasskeyAssertion {
        credential_id: text("credentialId").ok_or(PasskeySignError::Signing)?,
        authenticator_data: text("authenticatorData").ok_or(PasskeySignError::Signing)?,
        signature: text("signature").ok_or(PasskeySignError::Signing)?,
        user_handle: text("userHandle"),
    })
}

/// Whether an HTTPS page URL belongs to the rpId's site, before the Agent arms its tab.
#[must_use]
pub fn page_within_rp_id(page_url: &str, rp_id: &str) -> bool {
    url::Url::parse(page_url)
        .is_ok_and(|url| origin_within_rp_id(&url.origin().ascii_serialization(), rp_id))
}

/// A serialized HTTPS origin (no path, credentials or IP address) on the rpId or a subdomain.
fn origin_within_rp_id(origin: &str, rp_id: &str) -> bool {
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    let Some(url::Host::Domain(host)) = url.host() else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.origin().ascii_serialization() == origin
        && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

/// `CollectedClientData` of an assertion for exactly this origin, never a cross-origin frame.
fn validate_client_data(bytes: &[u8], origin: &str) -> Result<(), PasskeySignError> {
    if bytes.len() > MAX_CLIENT_DATA_BYTES {
        return Err(PasskeySignError::ClientData);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| PasskeySignError::ClientData)?;
    let valid = value["type"] == "webauthn.get"
        && value["origin"] == origin
        && value["challenge"]
            .as_str()
            .is_some_and(|challenge| !challenge.is_empty())
        && matches!(value.get("crossOrigin"), None | Some(Value::Bool(false)))
        && value.get("topOrigin").is_none();
    if valid {
        Ok(())
    } else {
        Err(PasskeySignError::ClientData)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_https_origins_on_the_rp_id() {
        for origin in [
            "https://example.com",
            "https://login.example.com",
            "https://a.b.example.com:8443",
        ] {
            assert!(origin_within_rp_id(origin, "example.com"), "{origin}");
        }
        for origin in [
            "http://example.com",
            "https://evil.com",
            "https://notexample.com",
            "https://example.com.evil.com",
            "https://example.com/path",
            "https://user@example.com",
            "https://93.184.216.34",
            "chrome-extension://abc",
            "example.com",
        ] {
            assert!(!origin_within_rp_id(origin, "example.com"), "{origin}");
        }
    }

    #[test]
    fn accepts_only_get_client_data_for_the_same_origin() {
        let origin = "https://login.example.com";
        let data = |json: &str| validate_client_data(json.as_bytes(), origin);
        assert!(data(r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://login.example.com","crossOrigin":false}"#).is_ok());
        for json in [
            r#"{"type":"webauthn.create","challenge":"AQID","origin":"https://login.example.com"}"#,
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://evil.com"}"#,
            r#"{"type":"webauthn.get","challenge":"","origin":"https://login.example.com"}"#,
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://login.example.com","crossOrigin":true}"#,
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://login.example.com","topOrigin":"https://x.com"}"#,
            "not json",
        ] {
            assert_eq!(data(json), Err(PasskeySignError::ClientData), "{json}");
        }
    }
}
