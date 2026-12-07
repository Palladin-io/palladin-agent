//! Browser pairing credential envelope (`palladin-protocol` contracts/agent-pairing/v2): X-Wing to the
//! Agent's own encryption key, no negotiation and no X25519 fallback.

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{CryptoError, EncryptionIdentity, RecipientKeyKind, xwing};

const SUITE: &str = "palladin-agent-pairing-xwing-xchacha20poly1305-v2";
const HKDF_INFO: &[u8] = b"palladin/agent-pairing/v2/credential";
const CREDENTIAL_PREFIX: &str = "pl_";
const MAX_CREDENTIAL_BYTES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserPairingEnvelope {
    pub suite: String,
    pub kem_ciphertext: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// The transcript authorities: the Agent's own signed pending pairing record and keys, plus the
/// identifiers of the authenticated status response. Nothing here is read from the envelope.
pub struct BrowserPairingContext<'a> {
    pub pairing_id: &'a str,
    pub organization_id: &'a str,
    pub agent_id: &'a str,
    pub api_key_id: &'a str,
    pub signing_public_key: &'a [u8; 32],
    pub encryption_public_key: &'a [u8],
}

/// The `X-Agent-Key` identifier of a browser-paired Agent: the key-wrapper v1 `agent-encryption`
/// fingerprint of its complete X-Wing key.
pub fn browser_pairing_agent_key_identifier(
    recipient: &EncryptionIdentity,
) -> Result<[u8; 32], CryptoError> {
    if !recipient.is_current_suite() {
        return Err(CryptoError::UnsupportedSuite);
    }
    Ok(recipient.fingerprint(RecipientKeyKind::AgentEncryption))
}

pub fn open_browser_pairing_credential(
    context: &BrowserPairingContext<'_>,
    recipient: &EncryptionIdentity,
    envelope: &BrowserPairingEnvelope,
) -> Result<SecretString, CryptoError> {
    if envelope.suite != SUITE {
        return Err(CryptoError::UnsupportedSuite);
    }
    if recipient.public_key() != context.encryption_public_key {
        return Err(CryptoError::InvalidProfile);
    }
    let kem_ciphertext = decode_exact::<{ xwing::CIPHERTEXT_BYTES }>(&envelope.kem_ciphertext)?;
    let nonce = decode_exact::<24>(&envelope.nonce)?;
    let mut buffer = Zeroizing::new(decode_canonical(&envelope.ciphertext)?);
    let shared = recipient.xwing_decapsulate(&kem_ciphertext)?;
    let transcript = transcript(context, &envelope.kem_ciphertext);
    let mut key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(&Sha256::digest(&transcript)), shared.as_ref())
        .expand(HKDF_INFO, key.as_mut())
        .map_err(|_| CryptoError::InvalidLength)?;
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| CryptoError::InvalidLength)?
        .decrypt_in_place(XNonce::from_slice(&nonce), &transcript, &mut *buffer)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    if buffer.len() > MAX_CREDENTIAL_BYTES {
        return Err(CryptoError::InvalidEncoding);
    }
    let credential = std::str::from_utf8(&buffer).map_err(|_| CryptoError::InvalidEncoding)?;
    if !credential.starts_with(CREDENTIAL_PREFIX) {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(SecretString::from(credential.to_owned()))
}

fn transcript(context: &BrowserPairingContext<'_>, kem_ciphertext: &str) -> Vec<u8> {
    let signing_public_key = STANDARD.encode(context.signing_public_key);
    let encryption_public_key = STANDARD.encode(context.encryption_public_key);
    let fields = [
        SUITE,
        context.pairing_id,
        context.organization_id,
        context.agent_id,
        context.api_key_id,
        &signing_public_key,
        &encryption_public_key,
        kem_ciphertext,
    ];
    let mut encoded = Vec::with_capacity(fields.iter().map(|field| 4 + field.len()).sum());
    for field in fields {
        encoded.extend_from_slice(&(field.len() as u32).to_be_bytes());
        encoded.extend_from_slice(field.as_bytes());
    }
    encoded
}

fn decode_canonical(value: &str) -> Result<Vec<u8>, CryptoError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if STANDARD.encode(&decoded) != value {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(decoded)
}

fn decode_exact<const N: usize>(value: &str) -> Result<[u8; N], CryptoError> {
    decode_canonical(value)?
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)
}
