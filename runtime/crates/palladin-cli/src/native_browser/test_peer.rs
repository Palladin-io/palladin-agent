//! Synthetic extension peer exercises the actual host forwarding slice. It uses
//! the published secure-session wire algorithm and never opens OS credentials.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use palladin_crypto::XWingKeyPair;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;
use palladin_browser_bridge::secure_transport::{
    ExtensionSessionOpen, HostSecureSession, INJECT_PROVIDER_SESSION_PROTOCOL,
};

const FIXTURE_EXTENSION_ORIGIN: &str = "chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/";
const SESSION_SUITE: &str = "XWING-HKDF-SHA256-XCHACHA20POLY1305";
const HOST_SIGNATURE_SUITE: &str = "palladin-ed25519-mldsa65-v1";

pub(super) struct ExtensionPeer {
    material: [u8; 112],
    session_id: String,
}

impl ExtensionPeer {
    fn open_message(kem: &XWingKeyPair) -> ExtensionSessionOpen {
        ExtensionSessionOpen {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "session.open".to_owned(),
            extension_nonce: URL_SAFE_NO_PAD.encode([24; 32]),
            extension_kem_public_key: URL_SAFE_NO_PAD.encode(kem.public_key()),
        }
    }

    pub(super) fn start(identity: &BrowserHostIdentity) -> (HostSecureSession, Self) {
        let kem = XWingKeyPair::from_seed_for_vectors([23; 32]);
        let open = Self::open_message(&kem);
        let (ready, session) = identity
            .accept(
                FIXTURE_EXTENSION_ORIGIN,
                &serde_json::to_value(&open).expect("open"),
            )
            .expect("test handshake");
        let peer = Self::from_ready(&kem, &open, &ready, &identity.public_key());
        (session, peer)
    }

    pub(super) async fn connect<S>(stream: &mut S) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let offer: Value = read_message(stream).await.expect("session offer");
        let kem = XWingKeyPair::from_seed_for_vectors([23; 32]);
        let open = Self::open_message(&kem);
        write_message(stream, &open).await.expect("session open");
        let ready: Value = read_message(stream).await.expect("session ready");
        palladin_browser_bridge::secure_transport::verify_host_ready(
            FIXTURE_EXTENSION_ORIGIN,
            &offer,
            &open,
            &kem,
            &ready,
        )
        .expect("authenticated host");
        let ready: HostSessionReady = serde_json::from_value(ready).expect("session ready");
        let peer = Self::from_ready(
            &kem,
            &open,
            &ready,
            offer["hostSigningPublicKey"].as_str().unwrap(),
        );
        let hello: SecureFrame = read_message(stream).await.expect("operation negotiation");
        assert_eq!(
            peer.open(&hello, 0),
            serde_json::json!({"protocol":INJECT_PROVIDER_PROTOCOL,"type":"operation.hello","version":1})
        );
        write_message(stream, &peer.seal(serde_json::json!({"protocol":INJECT_PROVIDER_PROTOCOL,"type":"operation.ready","version":1}), 0)).await.expect("operation readiness");
        peer
    }

    /// Independent derivation of the contract key schedule, so the host is not tested against
    /// its own session code.
    fn from_ready(
        kem: &XWingKeyPair,
        open: &ExtensionSessionOpen,
        ready: &HostSessionReady,
        host_signing_public_key: &str,
    ) -> Self {
        let mut transcript = b"PLDNV2SIG:INJECT-PROVIDER-SESSION:".to_vec();
        let mut append = |bytes: &[u8]| {
            transcript.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            transcript.extend_from_slice(bytes);
        };
        for text in [
            INJECT_PROVIDER_SESSION_PROTOCOL,
            SESSION_SUITE,
            HOST_SIGNATURE_SUITE,
            FIXTURE_EXTENSION_ORIGIN,
        ] {
            append(text.as_bytes());
        }
        for encoded in [
            &open.extension_nonce,
            &open.extension_kem_public_key,
            &ready.host_nonce,
            &ready.kem_ciphertext,
            &host_signing_public_key.to_owned(),
        ] {
            append(&URL_SAFE_NO_PAD.decode(encoded).expect("wire value"));
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&ready.kem_ciphertext)
            .expect("ciphertext")
            .try_into()
            .expect("1120 bytes");
        let shared = kem.decapsulate(&ciphertext).expect("decapsulate");
        let mut material = [0; 112];
        Hkdf::<Sha256>::new(Some(&Sha256::digest(&transcript)), shared.as_ref())
            .expand(
                b"palladin.inject-provider.v2\0session-keys\0",
                &mut material,
            )
            .expect("derive");
        Self {
            material,
            session_id: ready.session_id.clone(),
        }
    }

    fn aad_nonce(&self, incoming: bool, sequence: u64) -> (Vec<u8>, [u8; 24]) {
        let mut aad = b"palladin.inject-provider.v2\0secure-frame\0".to_vec();
        aad.extend_from_slice(self.session_id.as_bytes());
        aad.push(0);
        aad.extend_from_slice(if incoming {
            b"host-to-extension"
        } else {
            b"extension-to-host"
        });
        aad.push(0);
        aad.extend_from_slice(&sequence.to_be_bytes());
        let mut nonce: [u8; 24] = self.material[if incoming { 64..88 } else { 88..112 }]
            .try_into()
            .expect("nonce");
        for (byte, seq) in nonce[16..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        (aad, nonce)
    }

    pub(super) fn open(&self, frame: &SecureFrame, sequence: u64) -> Value {
        assert_eq!(frame.session_id, self.session_id);
        assert_eq!(frame.sequence, sequence.to_string());
        let (aad, nonce) = self.aad_nonce(true, sequence);
        let bytes = URL_SAFE_NO_PAD.decode(&frame.ciphertext).expect("frame");
        let plaintext = XChaCha20Poly1305::new_from_slice(&self.material[..32])
            .expect("key")
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &bytes,
                    aad: &aad,
                },
            )
            .expect("decrypt host frame");
        serde_json::from_slice(&plaintext).expect("synthetic message")
    }

    pub(super) fn seal(&self, value: Value, sequence: u64) -> SecureFrame {
        let (aad, nonce) = self.aad_nonce(false, sequence);
        let plaintext = serde_json::to_vec(&value).expect("synthetic message");
        let ciphertext = XChaCha20Poly1305::new_from_slice(&self.material[32..64])
            .expect("key")
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .expect("encrypt response");
        SecureFrame {
            protocol: INJECT_PROVIDER_SESSION_PROTOCOL.to_owned(),
            message_type: "secure".to_owned(),
            session_id: self.session_id.clone(),
            sequence: sequence.to_string(),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        }
    }
}
