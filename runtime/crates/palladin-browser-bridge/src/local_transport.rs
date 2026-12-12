//! Mutually authenticated local transport between the CLI and the Native Messaging host
//! (palladin-protocol `contracts/inject-provider/v2/browser-host-ipc.json`).
//!
//! The Unix socket is only a rendezvous point. Both peers load the durable hybrid browser-host
//! key from OS secure storage and prove possession before any Inject message is accepted. A fresh
//! X-Wing key pair of the client derives independent directional XChaCha20-Poly1305 keys for
//! every connection. There is no negotiation and no classic fallback.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use palladin_crypto::{
    CryptoError, XWING_CIPHERTEXT_BYTES, XWING_PUBLIC_KEY_BYTES, XWingKeyPair, xwing_encapsulate,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::secure_transport::{
    BrowserHostIdentity, Encapsulation, HOST_SIGNATURE_BYTES, HOST_SIGNATURE_SUITE, KemCiphertext,
    KemPublicKey, MaterialOffset, NONCE_BYTES, SESSION_ID_BYTES, SESSION_MATERIAL_BYTES,
    SESSION_SUITE, SecureTransportError, append_item, decode_array, decode_frame_ciphertext,
    decode_message, decode_vec, derive_session_material, directional_keys, frame_aad, frame_nonce,
    parse_sequence, session_id, verify_host_signature,
};

pub const LOCAL_TRANSPORT_PROTOCOL: &str = "palladin.browser-host-ipc.v2";
/// Largest IPC plaintext whose worst-case secure frame (base64url ciphertext with tag, 20-digit
/// sequence) fits the 1 MiB outer frame.
pub(crate) const MAX_LOCAL_PLAINTEXT_BYTES: usize = 786_290;

const OPEN_CONTEXT: &str = "PLDNV2SIG:BROWSER-HOST-IPC-OPEN:";
const SESSION_CONTEXT: &str = "PLDNV2SIG:BROWSER-HOST-IPC-SESSION:";
const SESSION_ID_DOMAIN: &[u8] = b"palladin.browser-host-ipc.v2\0session-id\0";
const KEY_DERIVATION_INFO: &[u8] = b"palladin.browser-host-ipc.v2\0session-keys\0";
const FRAME_AAD_DOMAIN: &[u8] = b"palladin.browser-host-ipc.v2\0secure-frame\0";
const UNSUPPORTED_PROTOCOL_CODE: &str = "unsupported-protocol";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSessionOpen {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub client_nonce: String,
    pub client_kem_public_key: String,
    pub client_signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSessionReady {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub client_nonce: String,
    pub host_nonce: String,
    pub kem_ciphertext: String,
    pub host_signature: String,
    pub session_id: String,
}

/// The host's only answer to a `session.open` of another protocol, sent before any session
/// exists and followed by closing the connection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSessionError {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub code: String,
}

impl LocalSessionError {
    #[must_use]
    pub fn unsupported_protocol() -> Self {
        Self {
            protocol: LOCAL_TRANSPORT_PROTOCOL.to_owned(),
            message_type: "session.error".to_owned(),
            code: UNSUPPORTED_PROTOCOL_CODE.to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSecureFrame {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub session_id: String,
    pub sequence: String,
    pub ciphertext: String,
}

pub struct LocalClientHandshake {
    client_nonce: [u8; NONCE_BYTES],
    client_kem: XWingKeyPair,
    host_signing_public_key: Vec<u8>,
}

impl LocalClientHandshake {
    pub fn start(
        identity: &BrowserHostIdentity,
    ) -> Result<(LocalSessionOpen, Self), SecureTransportError> {
        let mut client_nonce = [0_u8; NONCE_BYTES];
        getrandom::fill(&mut client_nonce).map_err(|_| SecureTransportError::Randomness)?;
        let client_kem = XWingKeyPair::generate().map_err(|_| SecureTransportError::Randomness)?;
        Self::start_with(identity, client_nonce, client_kem)
    }

    pub(crate) fn start_with(
        identity: &BrowserHostIdentity,
        client_nonce: [u8; NONCE_BYTES],
        client_kem: XWingKeyPair,
    ) -> Result<(LocalSessionOpen, Self), SecureTransportError> {
        let host_signing_public_key = identity.public_key_bytes().to_vec();
        let transcript = open_transcript(
            &client_nonce,
            client_kem.public_key(),
            &host_signing_public_key,
        )?;
        let open = LocalSessionOpen {
            protocol: LOCAL_TRANSPORT_PROTOCOL.to_owned(),
            message_type: "session.open".to_owned(),
            client_nonce: URL_SAFE_NO_PAD.encode(client_nonce),
            client_kem_public_key: URL_SAFE_NO_PAD.encode(client_kem.public_key()),
            client_signature: identity.sign(OPEN_CONTEXT, &transcript)?,
        };
        Ok((
            open,
            Self {
                client_nonce,
                client_kem,
                host_signing_public_key,
            },
        ))
    }

    /// Verify the host with the key this client loaded from OS secure storage, then decapsulate.
    /// A `session.error` or a message of another protocol fails with `UnsupportedProtocol`.
    pub fn finish(self, ready: &Value) -> Result<LocalSecureSession, SecureTransportError> {
        if ready.get("protocol").and_then(Value::as_str) == Some(LOCAL_TRANSPORT_PROTOCOL)
            && ready.get("type").and_then(Value::as_str) == Some("session.error")
        {
            return Err(SecureTransportError::UnsupportedProtocol);
        }
        let ready: LocalSessionReady =
            decode_message(ready, LOCAL_TRANSPORT_PROTOCOL, "session.ready")?;
        if ready.client_nonce != URL_SAFE_NO_PAD.encode(self.client_nonce) {
            return Err(SecureTransportError::InvalidHandshake);
        }
        let host_nonce =
            decode_array::<NONCE_BYTES>(&ready.host_nonce, SecureTransportError::InvalidHandshake)?;
        let kem_ciphertext = decode_array::<XWING_CIPHERTEXT_BYTES>(
            &ready.kem_ciphertext,
            SecureTransportError::InvalidKemCiphertext,
        )?;
        decode_vec(
            &ready.host_signature,
            HOST_SIGNATURE_BYTES,
            SecureTransportError::InvalidHandshake,
        )?;
        decode_vec(
            &ready.session_id,
            SESSION_ID_BYTES,
            SecureTransportError::InvalidHandshake,
        )?;
        let transcript = session_transcript(
            &self.client_nonce,
            self.client_kem.public_key(),
            &host_nonce,
            &kem_ciphertext,
            &self.host_signing_public_key,
        )?;
        verify_host_signature(
            &self.host_signing_public_key,
            SESSION_CONTEXT,
            &transcript,
            &ready.host_signature,
            SecureTransportError::InvalidSignature,
        )?;
        if ready.session_id != session_id(SESSION_ID_DOMAIN, &transcript, &ready.host_signature)? {
            return Err(SecureTransportError::InvalidHandshake);
        }
        let shared = self
            .client_kem
            .decapsulate(&kem_ciphertext)
            .map_err(|_| SecureTransportError::InvalidKemCiphertext)?;
        let material = derive_session_material(&shared, &transcript, KEY_DERIVATION_INFO)?;
        Ok(LocalSecureSession::from_material(
            ready.session_id,
            &material,
            LocalRole::Client,
        ))
    }
}

/// Host side: verify that the client holds the same durable key, encapsulate once and sign the
/// session. `UnsupportedProtocol` must be answered with [`LocalSessionError`] and a close.
pub fn accept_local_client(
    identity: &BrowserHostIdentity,
    open: &Value,
) -> Result<(LocalSessionReady, LocalSecureSession), SecureTransportError> {
    let mut host_nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut host_nonce).map_err(|_| SecureTransportError::Randomness)?;
    accept_local_client_with(identity, open, host_nonce, xwing_encapsulate)
}

pub(crate) fn accept_local_client_with(
    identity: &BrowserHostIdentity,
    open: &Value,
    host_nonce: [u8; NONCE_BYTES],
    encapsulate: impl FnOnce(&KemPublicKey) -> Result<Encapsulation, CryptoError>,
) -> Result<(LocalSessionReady, LocalSecureSession), SecureTransportError> {
    let open: LocalSessionOpen = decode_message(open, LOCAL_TRANSPORT_PROTOCOL, "session.open")?;
    let client_nonce =
        decode_array::<NONCE_BYTES>(&open.client_nonce, SecureTransportError::InvalidHandshake)?;
    let client_kem_public_key = decode_array::<XWING_PUBLIC_KEY_BYTES>(
        &open.client_kem_public_key,
        SecureTransportError::InvalidKemPublicKey,
    )?;
    decode_vec(
        &open.client_signature,
        HOST_SIGNATURE_BYTES,
        SecureTransportError::InvalidHandshake,
    )?;
    let host_signing_public_key = identity.public_key_bytes();
    verify_host_signature(
        host_signing_public_key,
        OPEN_CONTEXT,
        &open_transcript(
            &client_nonce,
            &client_kem_public_key,
            host_signing_public_key,
        )?,
        &open.client_signature,
        SecureTransportError::InvalidSignature,
    )?;
    let (kem_ciphertext, shared) = encapsulate(&client_kem_public_key)
        .map_err(|_| SecureTransportError::InvalidKemPublicKey)?;
    let transcript = session_transcript(
        &client_nonce,
        &client_kem_public_key,
        &host_nonce,
        &kem_ciphertext,
        host_signing_public_key,
    )?;
    let host_signature = identity.sign(SESSION_CONTEXT, &transcript)?;
    let session_id = session_id(SESSION_ID_DOMAIN, &transcript, &host_signature)?;
    let material = derive_session_material(&shared, &transcript, KEY_DERIVATION_INFO)?;
    let ready = LocalSessionReady {
        protocol: LOCAL_TRANSPORT_PROTOCOL.to_owned(),
        message_type: "session.ready".to_owned(),
        client_nonce: open.client_nonce,
        host_nonce: URL_SAFE_NO_PAD.encode(host_nonce),
        kem_ciphertext: URL_SAFE_NO_PAD.encode(kem_ciphertext),
        host_signature,
        session_id: session_id.clone(),
    };
    Ok((
        ready,
        LocalSecureSession::from_material(session_id, &material, LocalRole::Host),
    ))
}

pub struct LocalSecureSession {
    session_id: String,
    send_key: Zeroizing<[u8; 32]>,
    receive_key: Zeroizing<[u8; 32]>,
    send_nonce_base: [u8; 24],
    receive_nonce_base: [u8; 24],
    send_direction: Direction,
    receive_direction: Direction,
    send_sequence: u64,
    receive_sequence: u64,
}

impl LocalSecureSession {
    fn from_material(
        session_id: String,
        material: &[u8; SESSION_MATERIAL_BYTES],
        role: LocalRole,
    ) -> Self {
        let (send_direction, receive_direction) = match role {
            LocalRole::Host => (Direction::HostToClient, Direction::ClientToHost),
            LocalRole::Client => (Direction::ClientToHost, Direction::HostToClient),
        };
        let (send_key, send_nonce_base) =
            directional_keys(material, send_direction.material_offset());
        let (receive_key, receive_nonce_base) =
            directional_keys(material, receive_direction.material_offset());
        Self {
            session_id,
            send_key,
            receive_key,
            send_nonce_base,
            receive_nonce_base,
            send_direction,
            receive_direction,
            send_sequence: 0,
            receive_sequence: 0,
        }
    }

    pub fn seal<T: Serialize>(
        &mut self,
        message: &T,
    ) -> Result<LocalSecureFrame, SecureTransportError> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(message).map_err(|_| SecureTransportError::InvalidMessage)?,
        );
        if plaintext.is_empty() || plaintext.len() > MAX_LOCAL_PLAINTEXT_BYTES {
            return Err(SecureTransportError::InvalidMessage);
        }
        let sequence = self.send_sequence;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.send_key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&frame_nonce(self.send_nonce_base, sequence)),
                Payload {
                    msg: plaintext.as_ref(),
                    aad: &frame_aad(
                        FRAME_AAD_DOMAIN,
                        &self.session_id,
                        self.send_direction.label(),
                        sequence,
                    ),
                },
            )
            .map_err(|_| SecureTransportError::Encryption)?;
        self.send_sequence = self
            .send_sequence
            .checked_add(1)
            .ok_or(SecureTransportError::SequenceExhausted)?;
        Ok(LocalSecureFrame {
            protocol: LOCAL_TRANSPORT_PROTOCOL.to_owned(),
            message_type: "secure".to_owned(),
            session_id: self.session_id.clone(),
            sequence: sequence.to_string(),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    pub fn open<T: DeserializeOwned>(
        &mut self,
        frame: &LocalSecureFrame,
    ) -> Result<T, SecureTransportError> {
        if frame.protocol != LOCAL_TRANSPORT_PROTOCOL {
            return Err(SecureTransportError::UnsupportedProtocol);
        }
        if frame.message_type != "secure"
            || frame.session_id != self.session_id
            || parse_sequence(&frame.sequence)? != self.receive_sequence
        {
            return Err(SecureTransportError::InvalidFrame);
        }
        let ciphertext = decode_frame_ciphertext(&frame.ciphertext, MAX_LOCAL_PLAINTEXT_BYTES)?;
        let sequence = self.receive_sequence;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.receive_key.as_ref()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&frame_nonce(self.receive_nonce_base, sequence)),
                    Payload {
                        msg: &ciphertext,
                        aad: &frame_aad(
                            FRAME_AAD_DOMAIN,
                            &self.session_id,
                            self.receive_direction.label(),
                            sequence,
                        ),
                    },
                )
                .map_err(|_| SecureTransportError::Authentication)?,
        );
        let value = serde_json::from_slice(plaintext.as_ref())
            .map_err(|_| SecureTransportError::InvalidMessage)?;
        self.receive_sequence = self
            .receive_sequence
            .checked_add(1)
            .ok_or(SecureTransportError::SequenceExhausted)?;
        Ok(value)
    }
}

impl std::fmt::Debug for LocalSecureSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalSecureSession")
            .field("session_id", &"[SESSION ID]")
            .field("keys", &"[REDACTED]")
            .field("send_sequence", &self.send_sequence)
            .field("receive_sequence", &self.receive_sequence)
            .finish()
    }
}

impl Drop for LocalSecureSession {
    fn drop(&mut self) {
        self.send_nonce_base.zeroize();
        self.receive_nonce_base.zeroize();
        self.send_sequence.zeroize();
        self.receive_sequence.zeroize();
    }
}

#[derive(Clone, Copy)]
enum LocalRole {
    Host,
    Client,
}

#[derive(Clone, Copy)]
enum Direction {
    HostToClient,
    ClientToHost,
}

impl Direction {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::HostToClient => b"host-to-client",
            Self::ClientToHost => b"client-to-host",
        }
    }

    const fn material_offset(self) -> MaterialOffset {
        match self {
            Self::HostToClient => MaterialOffset::First,
            Self::ClientToHost => MaterialOffset::Second,
        }
    }
}

pub(crate) fn open_transcript(
    client_nonce: &[u8; NONCE_BYTES],
    client_kem_public_key: &KemPublicKey,
    host_signing_public_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecureTransportError> {
    let mut transcript = Zeroizing::new(Vec::with_capacity(3_300));
    transcript.extend_from_slice(OPEN_CONTEXT.as_bytes());
    for item in [
        LOCAL_TRANSPORT_PROTOCOL.as_bytes(),
        HOST_SIGNATURE_SUITE.as_bytes(),
        client_nonce,
        client_kem_public_key,
        host_signing_public_key,
    ] {
        append_item(&mut transcript, item)?;
    }
    Ok(transcript)
}

pub(crate) fn session_transcript(
    client_nonce: &[u8; NONCE_BYTES],
    client_kem_public_key: &KemPublicKey,
    host_nonce: &[u8; NONCE_BYTES],
    kem_ciphertext: &KemCiphertext,
    host_signing_public_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecureTransportError> {
    let mut transcript = Zeroizing::new(Vec::with_capacity(4_500));
    transcript.extend_from_slice(SESSION_CONTEXT.as_bytes());
    for item in [
        LOCAL_TRANSPORT_PROTOCOL.as_bytes(),
        SESSION_SUITE.as_bytes(),
        HOST_SIGNATURE_SUITE.as_bytes(),
        client_nonce,
        client_kem_public_key,
        host_nonce,
        kem_ciphertext,
        host_signing_public_key,
    ] {
        append_item(&mut transcript, item)?;
    }
    Ok(transcript)
}

#[cfg(test)]
impl LocalSecureSession {
    pub(crate) fn set_send_sequence_for_test(&mut self, sequence: u64) {
        self.send_sequence = sequence;
    }
}

#[cfg(test)]
pub(crate) fn session_from_vector(
    session_id: &str,
    shared: &[u8; 32],
    transcript: &[u8],
    client: bool,
) -> LocalSecureSession {
    let material =
        derive_session_material(shared, transcript, KEY_DERIVATION_INFO).expect("material");
    LocalSecureSession::from_material(
        session_id.to_owned(),
        &material,
        if client {
            LocalRole::Client
        } else {
            LocalRole::Host
        },
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn host_identity(byte: u8) -> BrowserHostIdentity {
        BrowserHostIdentity::from_secret_slice(&[byte; 64]).expect("identity")
    }

    fn value<T: Serialize>(message: &T) -> Value {
        serde_json::to_value(message).expect("message value")
    }

    #[test]
    fn mutually_authenticated_channel_round_trips_and_rejects_replay() {
        let identity = host_identity(7);
        let (open, pending) = LocalClientHandshake::start(&identity).expect("client open");
        let (ready, mut host) = accept_local_client(&identity, &value(&open)).expect("host accept");
        let mut client = pending.finish(&value(&ready)).expect("client finish");

        let frame = client.seal(&json!({"type":"prepare"})).expect("seal");
        let value: Value = host.open(&frame).expect("open");
        assert_eq!(value, json!({"type":"prepare"}));
        assert_eq!(
            host.open::<Value>(&frame),
            Err(SecureTransportError::InvalidFrame)
        );

        let response = host
            .seal(&json!({"type":"prepare.result","outcome":"ready"}))
            .expect("seal response");
        let value: Value = client.open(&response).expect("open response");
        assert_eq!(value["outcome"], "ready");
    }

    #[test]
    fn wrong_identity_and_tampering_fail_closed() {
        let identity = host_identity(11);
        let attacker = host_identity(13);
        let (open, _) = LocalClientHandshake::start(&attacker).expect("attacker open");
        assert_eq!(
            accept_local_client(&identity, &value(&open)).unwrap_err(),
            SecureTransportError::InvalidSignature
        );

        let (open, pending) = LocalClientHandshake::start(&identity).expect("client open");
        let (ready, _) = accept_local_client(&identity, &value(&open)).expect("host accept");
        let mut ready = value(&ready);
        let mut tampered = URL_SAFE_NO_PAD
            .decode(ready["hostSignature"].as_str().expect("signature"))
            .expect("canonical host signature");
        tampered[0] ^= 1;
        ready["hostSignature"] = json!(URL_SAFE_NO_PAD.encode(tampered));
        assert_eq!(
            pending.finish(&ready).err(),
            Some(SecureTransportError::InvalidSignature)
        );
    }
}
