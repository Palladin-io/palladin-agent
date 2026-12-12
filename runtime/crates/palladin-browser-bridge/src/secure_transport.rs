//! Authenticated, encrypted session between the native host and the installed browser extension
//! (palladin-protocol `contracts/inject-provider/v2`).
//!
//! Chrome Native Messaging authenticates the exact allowlisted extension to the host. The host
//! announces its hybrid Ed25519 + ML-DSA-65 key in a value-free per-port offer; the extension sends
//! a fresh X-Wing key, the host encapsulates once and signs the transcript. The unchanged
//! `palladin.inject-provider.v1` application messages then travel inside directional,
//! replay-protected XChaCha20-Poly1305 frames. There is no negotiation and no classic fallback.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use palladin_crypto::{
    CryptoError, PinnedSigningKey, SIGNATURE_SUITE_ED25519_MLDSA65_V1, SignatureSuite,
    SigningKeyPublication, XWING_CIPHERTEXT_BYTES, XWING_PUBLIC_KEY_BYTES, XWingKeyPair,
    sign_with_suite, signing_public_key, verify_with_suite, xwing_encapsulate,
};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Identifier of the application messages carried inside secure frames. It is unchanged from v1;
/// those messages are only ever exchanged inside an authenticated v2 session.
pub const INJECT_PROVIDER_PROTOCOL: &str = "palladin.inject-provider.v1";
/// Session layer: handshake messages and secure frames.
pub const INJECT_PROVIDER_SESSION_PROTOCOL: &str = "palladin.inject-provider.v2";

pub(crate) const SESSION_SUITE: &str = "XWING-HKDF-SHA256-XCHACHA20POLY1305";
pub(crate) const HOST_SIGNATURE_SUITE: &str = SIGNATURE_SUITE_ED25519_MLDSA65_V1;
const HOST_SIGNING_KEY_KIND: u16 = 8;
const HOST_SIGNING_KEY_VERSION: u32 = 1;
const HOST_SEED_BYTES: usize = SignatureSuite::Ed25519MlDsa65V1.private_key_bytes();
pub(crate) const HOST_PUBLIC_KEY_BYTES: usize = SignatureSuite::Ed25519MlDsa65V1.public_key_bytes();
pub(crate) const HOST_SIGNATURE_BYTES: usize = SignatureSuite::Ed25519MlDsa65V1.signature_bytes();
const SIGNATURE_CONTEXT: &str = "PLDNV2SIG:INJECT-PROVIDER-SESSION:";
const SESSION_ID_DOMAIN: &[u8] = b"palladin.inject-provider.v2\0session-id\0";
const KEY_DERIVATION_INFO: &[u8] = b"palladin.inject-provider.v2\0session-keys\0";
const FRAME_AAD_DOMAIN: &[u8] = b"palladin.inject-provider.v2\0secure-frame\0";
pub(crate) const NONCE_BYTES: usize = 32;
pub(crate) const SESSION_ID_BYTES: usize = 32;
pub(crate) const SESSION_MATERIAL_BYTES: usize = 112;
const MAX_EXTENSION_ORIGIN_BYTES: usize = 128;
/// Largest extension-channel plaintext whose worst-case secure frame (base64url ciphertext with
/// tag, 20-digit sequence) still fits Chrome Native Messaging's 1 MB host message limit.
pub(crate) const MAX_SECURE_PLAINTEXT_BYTES: usize = 786_291;

pub(crate) type KemPublicKey = [u8; XWING_PUBLIC_KEY_BYTES];
pub(crate) type KemCiphertext = [u8; XWING_CIPHERTEXT_BYTES];
pub(crate) type Encapsulation = (KemCiphertext, Zeroizing<[u8; 32]>);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionSessionOffer {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub signature_suite_id: String,
    pub host_signing_public_key: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionSessionOpen {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub extension_nonce: String,
    pub extension_kem_public_key: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostSessionReady {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub extension_nonce: String,
    pub host_nonce: String,
    pub kem_ciphertext: String,
    pub signature: String,
    pub session_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecureFrame {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub session_id: String,
    /// Canonical base-10 u64. A string avoids JavaScript's 53-bit integer boundary.
    pub sequence: String,
    pub ciphertext: String,
}

/// Durable hybrid signing identity (signing key kind 8, `browser-host-signing`) owned by the
/// native host and stored only in OS secure storage as its 64-byte seed.
pub struct BrowserHostIdentity {
    seed: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl BrowserHostIdentity {
    pub fn generate() -> Result<Self, SecureTransportError> {
        let mut seed = Zeroizing::new([0_u8; HOST_SEED_BYTES]);
        getrandom::fill(seed.as_mut()).map_err(|_| SecureTransportError::Randomness)?;
        Self::from_secret_slice(seed.as_ref())
    }

    pub fn from_secret_slice(bytes: &[u8]) -> Result<Self, SecureTransportError> {
        if bytes.len() != HOST_SEED_BYTES {
            return Err(SecureTransportError::InvalidHostIdentity);
        }
        let seed = SecretSlice::from(bytes.to_vec());
        let public_key = signing_public_key(HOST_SIGNATURE_SUITE, &seed)
            .map_err(|_| SecureTransportError::InvalidHostIdentity)?;
        Ok(Self { seed, public_key })
    }

    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.expose_secret().to_vec())
    }

    #[must_use]
    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public_key)
    }

    /// Value-free per-port key announcement. The extension keeps this key only for the port.
    #[must_use]
    pub fn offer(&self) -> ExtensionSessionOffer {
        ExtensionSessionOffer {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "session.offer".to_owned(),
            signature_suite_id: HOST_SIGNATURE_SUITE.to_owned(),
            host_signing_public_key: self.public_key(),
        }
    }

    pub(crate) fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// Hedged hybrid signature over a transcript that starts with ASCII(`context`).
    pub(crate) fn sign(
        &self,
        context: &str,
        transcript: &[u8],
    ) -> Result<String, SecureTransportError> {
        sign_with_suite(HOST_SIGNATURE_SUITE, &self.seed, context, transcript)
            .map_err(|_| SecureTransportError::InvalidHostIdentity)
    }

    /// Accept one extension `session.open` and create a fresh encrypted session. A message of
    /// any other protocol, including v1, fails with `UnsupportedProtocol`.
    pub fn accept(
        &self,
        extension_origin: &str,
        open: &Value,
    ) -> Result<(HostSessionReady, HostSecureSession), SecureTransportError> {
        let mut host_nonce = [0_u8; NONCE_BYTES];
        getrandom::fill(&mut host_nonce).map_err(|_| SecureTransportError::Randomness)?;
        self.accept_with(extension_origin, open, host_nonce, xwing_encapsulate)
    }

    pub(crate) fn accept_with(
        &self,
        extension_origin: &str,
        open: &Value,
        host_nonce: [u8; NONCE_BYTES],
        encapsulate: impl FnOnce(&KemPublicKey) -> Result<Encapsulation, CryptoError>,
    ) -> Result<(HostSessionReady, HostSecureSession), SecureTransportError> {
        validate_extension_origin(extension_origin)?;
        let open: ExtensionSessionOpen =
            decode_message(open, INJECT_PROVIDER_SESSION_PROTOCOL, "session.open")?;
        let extension_nonce = decode_array::<NONCE_BYTES>(
            &open.extension_nonce,
            SecureTransportError::InvalidHandshake,
        )?;
        let extension_kem_public_key = decode_array::<XWING_PUBLIC_KEY_BYTES>(
            &open.extension_kem_public_key,
            SecureTransportError::InvalidKemPublicKey,
        )?;
        let (kem_ciphertext, shared) = encapsulate(&extension_kem_public_key)
            .map_err(|_| SecureTransportError::InvalidKemPublicKey)?;
        let transcript = handshake_transcript(
            extension_origin,
            &extension_nonce,
            &extension_kem_public_key,
            &host_nonce,
            &kem_ciphertext,
            &self.public_key,
        )?;
        let signature = self.sign(SIGNATURE_CONTEXT, &transcript)?;
        let session_id = session_id(SESSION_ID_DOMAIN, &transcript, &signature)?;
        let material = derive_session_material(&shared, &transcript, KEY_DERIVATION_INFO)?;
        let session = HostSecureSession::from_material(session_id.clone(), &material, Role::Host);
        let ready = HostSessionReady {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "session.ready".to_owned(),
            extension_nonce: open.extension_nonce,
            host_nonce: URL_SAFE_NO_PAD.encode(host_nonce),
            kem_ciphertext: URL_SAFE_NO_PAD.encode(kem_ciphertext),
            signature,
            session_id,
        };
        Ok((ready, session))
    }
}

impl std::fmt::Debug for BrowserHostIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrowserHostIdentity")
            .field("public_key", &"[PUBLIC KEY]")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Verifies a hybrid host signature with a key the verifier holds independently: the offer key
/// pinned for the current port, or the key loaded from OS secure storage.
pub(crate) fn verify_host_signature(
    host_public_key: &[u8],
    context: &str,
    transcript: &[u8],
    signature: &str,
    error: SecureTransportError,
) -> Result<(), SecureTransportError> {
    let publication = SigningKeyPublication {
        signature_suite_id: HOST_SIGNATURE_SUITE.to_owned(),
        key_kind: HOST_SIGNING_KEY_KIND,
        key_version: HOST_SIGNING_KEY_VERSION,
        public_key: URL_SAFE_NO_PAD.encode(host_public_key),
    };
    let pinned = PinnedSigningKey {
        signature_suite_id: HOST_SIGNATURE_SUITE.to_owned(),
        key_kind: HOST_SIGNING_KEY_KIND,
        key_version: HOST_SIGNING_KEY_VERSION,
        fingerprint: URL_SAFE_NO_PAD.encode(publication.fingerprint().map_err(|_| error)?),
    };
    verify_with_suite(
        &pinned,
        &publication,
        HOST_SIGNATURE_SUITE,
        signature,
        context,
        transcript,
    )
    .map_err(|_| error)
}

/// One duplex session. Each side sends on its own directional key and receives on the peer's;
/// exact monotonically increasing counters reject replay and reordering.
pub struct HostSecureSession {
    session_id: String,
    send_key: Zeroizing<[u8; 32]>,
    receive_key: Zeroizing<[u8; 32]>,
    send_nonce_base: [u8; 24],
    receive_nonce_base: [u8; 24],
    send_direction: FrameDirection,
    receive_direction: FrameDirection,
    send_sequence: u64,
    receive_sequence: u64,
}

#[derive(Clone, Copy)]
enum Role {
    Host,
    Extension,
}

impl HostSecureSession {
    fn from_material(
        session_id: String,
        material: &[u8; SESSION_MATERIAL_BYTES],
        role: Role,
    ) -> Self {
        let (send, receive) = match role {
            Role::Host => (
                FrameDirection::HostToExtension,
                FrameDirection::ExtensionToHost,
            ),
            Role::Extension => (
                FrameDirection::ExtensionToHost,
                FrameDirection::HostToExtension,
            ),
        };
        let (send_key, send_nonce_base) = directional_keys(material, send.material_offset());
        let (receive_key, receive_nonce_base) =
            directional_keys(material, receive.material_offset());
        Self {
            session_id,
            send_key,
            receive_key,
            send_nonce_base,
            receive_nonce_base,
            send_direction: send,
            receive_direction: receive,
            send_sequence: 0,
            receive_sequence: 0,
        }
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn seal<T: Serialize>(&mut self, message: &T) -> Result<SecureFrame, SecureTransportError> {
        let mut plaintext = Zeroizing::new(
            serde_json::to_vec(message).map_err(|_| SecureTransportError::InvalidMessage)?,
        );
        if plaintext.is_empty() || plaintext.len() > MAX_SECURE_PLAINTEXT_BYTES {
            return Err(SecureTransportError::InvalidMessage);
        }
        let sequence = self.send_sequence;
        let nonce = frame_nonce(self.send_nonce_base, sequence);
        let aad = frame_aad(
            FRAME_AAD_DOMAIN,
            &self.session_id,
            self.send_direction.label(),
            sequence,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.send_key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| SecureTransportError::Encryption)?;
        plaintext.zeroize();
        self.send_sequence = self
            .send_sequence
            .checked_add(1)
            .ok_or(SecureTransportError::SequenceExhausted)?;
        Ok(SecureFrame {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "secure".to_owned(),
            session_id: self.session_id.clone(),
            sequence: sequence.to_string(),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    pub fn open<T: DeserializeOwned>(
        &mut self,
        frame: &SecureFrame,
    ) -> Result<T, SecureTransportError> {
        if frame.protocol != INJECT_PROVIDER_SESSION_PROTOCOL {
            return Err(SecureTransportError::UnsupportedProtocol);
        }
        if frame.message_type != "secure"
            || frame.session_id != self.session_id
            || parse_sequence(&frame.sequence)? != self.receive_sequence
        {
            return Err(SecureTransportError::InvalidFrame);
        }
        let ciphertext = decode_frame_ciphertext(&frame.ciphertext, MAX_SECURE_PLAINTEXT_BYTES)?;
        let sequence = self.receive_sequence;
        let nonce = frame_nonce(self.receive_nonce_base, sequence);
        let aad = frame_aad(
            FRAME_AAD_DOMAIN,
            &self.session_id,
            self.receive_direction.label(),
            sequence,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.receive_key.as_ref()));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecureTransportError::Authentication)?;
        let plaintext = Zeroizing::new(plaintext);
        let value = serde_json::from_slice(plaintext.as_ref())
            .map_err(|_| SecureTransportError::InvalidMessage)?;
        self.receive_sequence = self
            .receive_sequence
            .checked_add(1)
            .ok_or(SecureTransportError::SequenceExhausted)?;
        Ok(value)
    }
}

impl std::fmt::Debug for HostSecureSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostSecureSession")
            .field("session_id", &"[SESSION ID]")
            .field("keys", &"[REDACTED]")
            .field("send_sequence", &self.send_sequence)
            .field("receive_sequence", &self.receive_sequence)
            .finish()
    }
}

impl Drop for HostSecureSession {
    fn drop(&mut self) {
        self.send_nonce_base.zeroize();
        self.receive_nonce_base.zeroize();
        self.send_sequence.zeroize();
        self.receive_sequence.zeroize();
    }
}

#[derive(Clone, Copy)]
enum FrameDirection {
    HostToExtension,
    ExtensionToHost,
}

impl FrameDirection {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::HostToExtension => b"host-to-extension",
            Self::ExtensionToHost => b"extension-to-host",
        }
    }

    const fn material_offset(self) -> MaterialOffset {
        match self {
            Self::HostToExtension => MaterialOffset::First,
            Self::ExtensionToHost => MaterialOffset::Second,
        }
    }
}

/// Contract key layout: `[0..32)` and `[64..88)` belong to the direction named first,
/// `[32..64)` and `[88..112)` to the other one.
#[derive(Clone, Copy)]
pub(crate) enum MaterialOffset {
    First,
    Second,
}

pub(crate) fn directional_keys(
    material: &[u8; SESSION_MATERIAL_BYTES],
    offset: MaterialOffset,
) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
    let (key_range, nonce_range) = match offset {
        MaterialOffset::First => (0..32, 64..88),
        MaterialOffset::Second => (32..64, 88..112),
    };
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&material[key_range]);
    let mut nonce_base = [0_u8; 24];
    nonce_base.copy_from_slice(&material[nonce_range]);
    (key, nonce_base)
}

fn validate_extension_origin(origin: &str) -> Result<(), SecureTransportError> {
    let Some(id) = origin
        .strip_prefix("chrome-extension://")
        .and_then(|value| value.strip_suffix('/'))
    else {
        return Err(SecureTransportError::InvalidExtensionOrigin);
    };
    if origin.len() > MAX_EXTENSION_ORIGIN_BYTES
        || id.len() != 32
        || !id.bytes().all(|byte| matches!(byte, b'a'..=b'p'))
    {
        return Err(SecureTransportError::InvalidExtensionOrigin);
    }
    Ok(())
}

pub(crate) fn handshake_transcript(
    origin: &str,
    extension_nonce: &[u8; NONCE_BYTES],
    extension_kem_public_key: &KemPublicKey,
    host_nonce: &[u8; NONCE_BYTES],
    kem_ciphertext: &KemCiphertext,
    host_signing_public_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecureTransportError> {
    validate_extension_origin(origin)?;
    let mut transcript = Zeroizing::new(Vec::with_capacity(4_600));
    transcript.extend_from_slice(SIGNATURE_CONTEXT.as_bytes());
    for item in [
        INJECT_PROVIDER_SESSION_PROTOCOL.as_bytes(),
        SESSION_SUITE.as_bytes(),
        HOST_SIGNATURE_SUITE.as_bytes(),
        origin.as_bytes(),
        extension_nonce,
        extension_kem_public_key,
        host_nonce,
        kem_ciphertext,
        host_signing_public_key,
    ] {
        append_item(&mut transcript, item)?;
    }
    Ok(transcript)
}

pub(crate) fn append_item(target: &mut Vec<u8>, value: &[u8]) -> Result<(), SecureTransportError> {
    let length = u32::try_from(value.len()).map_err(|_| SecureTransportError::InvalidHandshake)?;
    target.extend_from_slice(&length.to_be_bytes());
    target.extend_from_slice(value);
    Ok(())
}

/// `base64url(SHA-256(domain || transcript || signature))`.
pub(crate) fn session_id(
    domain: &[u8],
    transcript: &[u8],
    signature: &str,
) -> Result<String, SecureTransportError> {
    let signature = decode_vec(
        signature,
        HOST_SIGNATURE_BYTES,
        SecureTransportError::InvalidHandshake,
    )?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(transcript);
    digest.update(&signature);
    Ok(URL_SAFE_NO_PAD.encode(digest.finalize()))
}

pub(crate) fn derive_session_material(
    shared: &[u8; 32],
    transcript: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; SESSION_MATERIAL_BYTES]>, SecureTransportError> {
    let salt = Sha256::digest(transcript);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut material = Zeroizing::new([0_u8; SESSION_MATERIAL_BYTES]);
    hkdf.expand(info, material.as_mut())
        .map_err(|_| SecureTransportError::KeyDerivation)?;
    Ok(material)
}

pub(crate) fn frame_nonce(mut base: [u8; 24], sequence: u64) -> [u8; 24] {
    for (target, sequence_byte) in base[16..].iter_mut().zip(sequence.to_be_bytes()) {
        *target ^= sequence_byte;
    }
    base
}

pub(crate) fn frame_aad(domain: &[u8], session_id: &str, label: &[u8], sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(160);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(session_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(label);
    aad.push(0);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

pub(crate) fn decode_frame_ciphertext(
    value: &str,
    max_plaintext_bytes: usize,
) -> Result<Vec<u8>, SecureTransportError> {
    let ciphertext = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| SecureTransportError::InvalidFrame)?;
    if ciphertext.len() <= 16 || ciphertext.len() > max_plaintext_bytes + 16 {
        return Err(SecureTransportError::InvalidFrame);
    }
    Ok(ciphertext)
}

/// Decodes one handshake message: another protocol (including v1) is `UnsupportedProtocol`,
/// anything that is not exactly the listed fields is `InvalidHandshake`.
pub(crate) fn decode_message<T: DeserializeOwned>(
    value: &Value,
    protocol: &str,
    message_type: &str,
) -> Result<T, SecureTransportError> {
    let object = value
        .as_object()
        .ok_or(SecureTransportError::InvalidHandshake)?;
    if object.get("protocol").and_then(Value::as_str) != Some(protocol) {
        return Err(SecureTransportError::UnsupportedProtocol);
    }
    if object.get("type").and_then(Value::as_str) != Some(message_type) {
        return Err(SecureTransportError::InvalidHandshake);
    }
    T::deserialize(value).map_err(|_| SecureTransportError::InvalidHandshake)
}

/// Canonical unpadded base64url of an exact length.
pub(crate) fn decode_vec(
    value: &str,
    length: usize,
    error: SecureTransportError,
) -> Result<Vec<u8>, SecureTransportError> {
    let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|_| error)?;
    if decoded.len() != length || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(error);
    }
    Ok(decoded)
}

pub(crate) fn decode_array<const N: usize>(
    value: &str,
    error: SecureTransportError,
) -> Result<[u8; N], SecureTransportError> {
    decode_vec(value, N, error)?.try_into().map_err(|_| error)
}

pub(crate) fn parse_sequence(value: &str) -> Result<u64, SecureTransportError> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SecureTransportError::InvalidFrame);
    }
    value
        .parse()
        .map_err(|_| SecureTransportError::InvalidFrame)
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SecureTransportError {
    #[error("browser host secure randomness is unavailable")]
    Randomness,
    #[error("browser host identity is invalid")]
    InvalidHostIdentity,
    #[error(
        "the Palladin browser connection uses an outdated protocol; update Palladin and reload the Palladin browser extension"
    )]
    UnsupportedProtocol,
    #[error("browser extension origin is invalid")]
    InvalidExtensionOrigin,
    #[error("browser extension session handshake is invalid")]
    InvalidHandshake,
    #[error("browser extension session key-encapsulation key is invalid")]
    InvalidKemPublicKey,
    #[error("browser extension session key-encapsulation ciphertext is invalid")]
    InvalidKemCiphertext,
    #[error("browser extension session signature is invalid")]
    InvalidSignature,
    #[error("browser extension session key derivation failed")]
    KeyDerivation,
    #[error("browser extension secure frame is invalid")]
    InvalidFrame,
    #[error("browser extension secure frame encryption failed")]
    Encryption,
    #[error("browser extension secure frame authentication failed")]
    Authentication,
    #[error("browser extension secure message is invalid")]
    InvalidMessage,
    #[error("browser extension secure session sequence was exhausted")]
    SequenceExhausted,
}

/// Extension side of the handshake: verifies `session.ready` with the key of the port's offer,
/// then decapsulates. The Rust form is the executable definition for fixtures and test peers.
pub fn verify_host_ready(
    extension_origin: &str,
    offer: &Value,
    open: &ExtensionSessionOpen,
    extension_kem: &XWingKeyPair,
    ready: &Value,
) -> Result<HostSecureSession, SecureTransportError> {
    validate_extension_origin(extension_origin)?;
    let offer: ExtensionSessionOffer =
        decode_message(offer, INJECT_PROVIDER_SESSION_PROTOCOL, "session.offer")?;
    if offer.signature_suite_id != HOST_SIGNATURE_SUITE {
        return Err(SecureTransportError::InvalidHandshake);
    }
    let host_signing_public_key = decode_vec(
        &offer.host_signing_public_key,
        HOST_PUBLIC_KEY_BYTES,
        SecureTransportError::InvalidHandshake,
    )?;
    let ready: HostSessionReady =
        decode_message(ready, INJECT_PROVIDER_SESSION_PROTOCOL, "session.ready")?;
    if ready.extension_nonce != open.extension_nonce {
        return Err(SecureTransportError::InvalidHandshake);
    }
    let host_nonce =
        decode_array::<NONCE_BYTES>(&ready.host_nonce, SecureTransportError::InvalidHandshake)?;
    let kem_ciphertext = decode_array::<XWING_CIPHERTEXT_BYTES>(
        &ready.kem_ciphertext,
        SecureTransportError::InvalidKemCiphertext,
    )?;
    decode_vec(
        &ready.signature,
        HOST_SIGNATURE_BYTES,
        SecureTransportError::InvalidHandshake,
    )?;
    decode_vec(
        &ready.session_id,
        SESSION_ID_BYTES,
        SecureTransportError::InvalidHandshake,
    )?;
    let extension_nonce = decode_array::<NONCE_BYTES>(
        &open.extension_nonce,
        SecureTransportError::InvalidHandshake,
    )?;
    let transcript = handshake_transcript(
        extension_origin,
        &extension_nonce,
        extension_kem.public_key(),
        &host_nonce,
        &kem_ciphertext,
        &host_signing_public_key,
    )?;
    verify_host_signature(
        &host_signing_public_key,
        SIGNATURE_CONTEXT,
        &transcript,
        &ready.signature,
        SecureTransportError::InvalidSignature,
    )?;
    if ready.session_id != session_id(SESSION_ID_DOMAIN, &transcript, &ready.signature)? {
        return Err(SecureTransportError::InvalidHandshake);
    }
    let shared = extension_kem
        .decapsulate(&kem_ciphertext)
        .map_err(|_| SecureTransportError::InvalidKemCiphertext)?;
    let material = derive_session_material(&shared, &transcript, KEY_DERIVATION_INFO)?;
    Ok(HostSecureSession::from_material(
        ready.session_id,
        &material,
        Role::Extension,
    ))
}

#[cfg(test)]
impl HostSecureSession {
    pub(crate) fn set_send_sequence_for_test(&mut self, sequence: u64) {
        self.send_sequence = sequence;
    }
}

#[cfg(test)]
pub(crate) fn session_from_vector(
    session_id: &str,
    shared: &[u8; 32],
    transcript: &[u8],
    extension: bool,
) -> HostSecureSession {
    let material =
        derive_session_material(shared, transcript, KEY_DERIVATION_INFO).expect("material");
    HostSecureSession::from_material(
        session_id.to_owned(),
        &material,
        if extension {
            Role::Extension
        } else {
            Role::Host
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

    fn host_identity(byte: u8) -> BrowserHostIdentity {
        BrowserHostIdentity::from_secret_slice(&[byte; HOST_SEED_BYTES]).expect("identity")
    }

    fn open(kem: &XWingKeyPair, nonce: [u8; NONCE_BYTES]) -> ExtensionSessionOpen {
        ExtensionSessionOpen {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "session.open".to_owned(),
            extension_nonce: URL_SAFE_NO_PAD.encode(nonce),
            extension_kem_public_key: URL_SAFE_NO_PAD.encode(kem.public_key()),
        }
    }

    fn value<T: Serialize>(message: &T) -> Value {
        serde_json::to_value(message).expect("message value")
    }

    #[test]
    fn signed_handshake_is_origin_bound_and_frames_round_trip_once() {
        let identity = host_identity(7);
        let kem = XWingKeyPair::generate().expect("kem");
        let open = open(&kem, [13; NONCE_BYTES]);
        let (ready, mut host) = identity.accept(ORIGIN, &value(&open)).expect("handshake");
        let offer = value(&identity.offer());
        assert_eq!(
            verify_host_ready(
                "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/",
                &offer,
                &open,
                &kem,
                &value(&ready),
            )
            .err(),
            Some(SecureTransportError::InvalidSignature)
        );
        let mut extension =
            verify_host_ready(ORIGIN, &offer, &open, &kem, &value(&ready)).expect("pinned ready");

        let frame = extension
            .seal(&json!({"type":"prepare.result","outcome":"ready"}))
            .expect("seal");
        let opened: Value = host.open(&frame).expect("authenticated frame");
        assert_eq!(opened["outcome"], "ready");
        assert_eq!(
            host.open::<Value>(&frame),
            Err(SecureTransportError::InvalidFrame)
        );
        let reply = host.seal(&json!({"type":"prepare"})).expect("host seal");
        assert_eq!(
            extension.open::<Value>(&reply).expect("host frame")["type"],
            "prepare"
        );
        let mut tampered = extension
            .seal(&json!({"type":"inject.result","outcome":"injected"}))
            .expect("seal");
        // Always a different first character, so the frame is really tampered.
        let first = if tampered.ciphertext.starts_with('A') {
            "B"
        } else {
            "A"
        };
        tampered.ciphertext.replace_range(..1, first);
        assert_eq!(
            host.open::<Value>(&tampered),
            Err(SecureTransportError::Authentication)
        );

        let debug = format!("{identity:?} {host:?}");
        assert!(!debug.contains(&identity.public_key()));
        assert!(!debug.contains(host.session_id()));
    }

    #[test]
    fn malformed_origins_fail_closed_and_v1_is_reported_as_unsupported() {
        let identity = host_identity(47);
        let kem = XWingKeyPair::generate().expect("kem");
        let open = value(&open(&kem, [59; NONCE_BYTES]));
        assert_eq!(
            identity.accept("moz-extension://fixture/", &open).err(),
            Some(SecureTransportError::InvalidExtensionOrigin)
        );
        let mut v1 = open.clone();
        v1["protocol"] = json!("palladin.inject-provider.v1");
        assert_eq!(
            identity.accept(ORIGIN, &v1).err(),
            Some(SecureTransportError::UnsupportedProtocol)
        );
        assert!(
            SecureTransportError::UnsupportedProtocol
                .to_string()
                .contains("update Palladin and reload the Palladin browser extension")
        );
    }
}
