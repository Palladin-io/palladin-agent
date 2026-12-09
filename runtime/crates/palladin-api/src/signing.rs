use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use sha2::{Digest, Sha256};

use palladin_crypto::{
    CryptoError, Ed25519Identity, HybridSigningIdentity, SIGNATURE_SUITE_ED25519_MLDSA65_V1,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureHeaders {
    pub agent_id: String,
    pub timestamp: u64,
    pub nonce_base64: String,
    pub signature_base64: String,
}

#[must_use]
pub fn body_sha256_base64(body: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(body))
}

pub fn canonical_request(
    method: &str,
    path_with_query: &str,
    timestamp: u64,
    nonce_base64: &str,
    body: &[u8],
) -> Result<String, CryptoError> {
    if method.is_empty()
        || !method.bytes().all(|byte| byte.is_ascii_alphabetic())
        || !path_with_query.starts_with('/')
        || path_with_query.starts_with("//")
        || path_with_query.contains(['\r', '\n'])
        || nonce_base64.contains(['\r', '\n'])
    {
        return Err(CryptoError::InvalidSigningInput);
    }

    let nonce = STANDARD
        .decode(nonce_base64)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if nonce.len() != 16 {
        return Err(CryptoError::InvalidLength);
    }

    Ok(format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_with_query,
        timestamp,
        nonce_base64,
        body_sha256_base64(body)
    ))
}

pub fn generate_nonce_base64() -> Result<String, CryptoError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::RandomGenerationFailed)?;
    Ok(STANDARD.encode(nonce))
}

pub fn sign_request(
    agent_id: &str,
    identity: &Ed25519Identity,
    method: &str,
    path_with_query: &str,
    timestamp: u64,
    nonce_base64: &str,
    body: &[u8],
) -> Result<SignatureHeaders, CryptoError> {
    if agent_id.is_empty() || agent_id.contains(['\r', '\n']) {
        return Err(CryptoError::InvalidSigningInput);
    }
    let canonical = canonical_request(method, path_with_query, timestamp, nonce_base64, body)?;
    let signature = temporary_ed25519_sign(identity, canonical.as_bytes());
    Ok(SignatureHeaders {
        agent_id: agent_id.to_owned(),
        timestamp,
        nonce_base64: nonce_base64.to_owned(),
        signature_base64: STANDARD.encode(signature),
    })
}

pub const REQUEST_SIGNATURE_VERSION: &str = "2";
const REQUEST_CONTEXT: &str = "PLDNV2SIG:AGENT-REQUEST:";

/// X-Agent-Signature v2. Unlike the unversioned format it binds the domain, format version,
/// signature suite and subject (Agent or pairing id) into the signed transcript.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionedSignatureHeaders {
    pub timestamp: u64,
    pub nonce_base64: String,
    pub signature_suite_id: &'static str,
    pub signature_base64url: String,
}

/// `PLDNV2SIG:AGENT-REQUEST:2\n{suite}\n{subject}\n{METHOD}\n{path}\n{timestamp}\n{nonce}\n{bodyHash}`
pub fn canonical_request_v2(
    signature_suite_id: &str,
    subject_id: &uuid::Uuid,
    method: &str,
    path_with_query: &str,
    timestamp: u64,
    nonce_base64: &str,
    body: &[u8],
) -> Result<String, CryptoError> {
    let unversioned = canonical_request(method, path_with_query, timestamp, nonce_base64, body)?;
    Ok(format!(
        "{REQUEST_CONTEXT}{REQUEST_SIGNATURE_VERSION}\n{signature_suite_id}\n{}\n{unversioned}",
        subject_id.as_hyphenated()
    ))
}

pub fn sign_request_v2(
    subject_id: &uuid::Uuid,
    identity: &HybridSigningIdentity,
    method: &str,
    path_with_query: &str,
    timestamp: u64,
    nonce_base64: &str,
    body: &[u8],
) -> Result<VersionedSignatureHeaders, CryptoError> {
    let transcript = canonical_request_v2(
        SIGNATURE_SUITE_ED25519_MLDSA65_V1,
        subject_id,
        method,
        path_with_query,
        timestamp,
        nonce_base64,
        body,
    )?;
    let private_key = secrecy::SecretSlice::from(identity.secure_storage_bytes().to_vec());
    let signature = palladin_crypto::sign_with_suite(
        SIGNATURE_SUITE_ED25519_MLDSA65_V1,
        &private_key,
        REQUEST_CONTEXT,
        transcript.as_bytes(),
    )
    .map_err(|_| CryptoError::InvalidSigningInput)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(VersionedSignatureHeaders {
        timestamp,
        nonce_base64: nonce_base64.to_owned(),
        signature_suite_id: SIGNATURE_SUITE_ED25519_MLDSA65_V1,
        signature_base64url: URL_SAFE_NO_PAD.encode(signature),
    })
}

// TEMPORARY until the core exposes request signing.
fn temporary_ed25519_sign(identity: &Ed25519Identity, message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    use secrecy::ExposeSecret;
    let secret = identity.libsodium_secret_for_secure_storage();
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&secret.expose_secret()[..32]);
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .sign(message)
        .to_bytes()
}
