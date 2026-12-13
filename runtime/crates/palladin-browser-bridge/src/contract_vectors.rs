//! palladin-protocol `contracts/inject-provider/v2` vectors for both local channels.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_crypto::{XWingKeyPair, xwing_encapsulate_deterministic};
use serde::Serialize;
use serde_json::Value;

use crate::framing::MAX_FRAME_BYTES;
use crate::local_transport::{
    self, LOCAL_TRANSPORT_PROTOCOL, LocalClientHandshake, LocalSecureFrame, LocalSessionError,
    accept_local_client_with,
};
use crate::secure_transport::{
    self, BrowserHostIdentity, ExtensionSessionOpen, HOST_PUBLIC_KEY_BYTES, HOST_SIGNATURE_BYTES,
    HOST_SIGNATURE_SUITE, INJECT_PROVIDER_PROTOCOL, INJECT_PROVIDER_SESSION_PROTOCOL,
    MAX_SECURE_PLAINTEXT_BYTES, SESSION_SUITE, SecureFrame, SecureTransportError,
    handshake_transcript, verify_host_ready,
};

const VECTORS: &str = include_str!("../../../contracts/inject-provider/v2/vectors.json");
const CONTRACT: &str = include_str!("../../../contracts/inject-provider/v2/contract.json");
const IPC_CONTRACT: &str =
    include_str!("../../../contracts/inject-provider/v2/browser-host-ipc.json");

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("vendored JSON")
}

fn value<T: Serialize>(message: &T) -> Value {
    serde_json::to_value(message).expect("message value")
}

fn hex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("hex")
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().expect("fixed-length hex")
}

fn raw(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(value.as_str().expect("base64url"))
        .expect("base64url")
}

fn list<'a>(value: &'a Value, path: &[&str]) -> &'a Vec<Value> {
    path.iter()
        .fold(value, |value, key| &value[*key])
        .as_array()
        .expect("vector list")
}

/// Contract error codes and the runtime error each one maps to.
fn expected_error(code: &Value) -> SecureTransportError {
    match code.as_str().expect("error code") {
        "unsupported-protocol" => SecureTransportError::UnsupportedProtocol,
        "shape" | "suite" | "encoding" | "binding" | "session-id" => {
            SecureTransportError::InvalidHandshake
        }
        "public-key" => SecureTransportError::InvalidKemPublicKey,
        "kem-ciphertext" => SecureTransportError::InvalidKemCiphertext,
        "signature" | "client-signature" => SecureTransportError::InvalidSignature,
        "frame" => SecureTransportError::InvalidFrame,
        "authentication" => SecureTransportError::Authentication,
        other => panic!("unmapped contract error {other}"),
    }
}

fn host_identity(synthetic: &Value) -> BrowserHostIdentity {
    BrowserHostIdentity::from_secret_slice(&hex(&synthetic["hostSigningPrivateKeyHex"]))
        .expect("host identity")
}

fn kem(seed: &Value) -> XWingKeyPair {
    XWingKeyPair::from_seed_for_vectors(array(seed))
}

fn extension_open(vector: &Value) -> ExtensionSessionOpen {
    serde_json::from_value(vector["open"].clone()).expect("session.open")
}

#[test]
fn implementation_matches_both_contracts() {
    let extension = json(CONTRACT);
    let ipc = json(IPC_CONTRACT);
    assert_eq!(extension["protocol"], INJECT_PROVIDER_SESSION_PROTOCOL);
    assert_eq!(ipc["protocol"], LOCAL_TRANSPORT_PROTOCOL);
    for contract in [&extension, &ipc] {
        assert_eq!(contract["sessionSuite"], SESSION_SUITE);
        assert_eq!(contract["kemPublicKeyBytes"], 1216);
        assert_eq!(contract["kemCiphertextBytes"], 1120);
    }
    assert_eq!(
        extension["secureFrames"]["maximumPlaintextBytes"],
        MAX_SECURE_PLAINTEXT_BYTES
    );
    assert_eq!(
        extension["secureFrames"]["maximumFrameBytes"],
        MAX_FRAME_BYTES
    );
    assert_eq!(
        ipc["secureFrames"]["maximumPlaintextBytes"],
        local_transport::MAX_LOCAL_PLAINTEXT_BYTES
    );
    assert_eq!(ipc["maximumFrameBytes"], MAX_FRAME_BYTES);
    let host_key = &extension["hostSigningKey"];
    assert_eq!(host_key["signatureSuiteId"], HOST_SIGNATURE_SUITE);
    assert_eq!(host_key["keyKind"], 8);
    assert_eq!(host_key["keyVersion"], 1);
    assert_eq!(host_key["publicKeyBytes"], HOST_PUBLIC_KEY_BYTES);
    assert_eq!(host_key["signatureBytes"], HOST_SIGNATURE_BYTES);
    assert_ne!(INJECT_PROVIDER_PROTOCOL, INJECT_PROVIDER_SESSION_PROTOCOL);
}

#[test]
fn extension_session_positive_vectors_verify_and_the_host_reproduces_them() {
    let vectors = json(VECTORS);
    for vector in list(&vectors, &["extensionSession", "positive"]) {
        let synthetic = &vector["synthetic"];
        let origin = vector["extensionOrigin"].as_str().expect("origin");
        let open = extension_open(vector);
        let extension_kem = kem(&synthetic["extensionKemSeedHex"]);
        assert_eq!(
            open.extension_kem_public_key,
            URL_SAFE_NO_PAD.encode(extension_kem.public_key())
        );

        let mut extension = verify_host_ready(
            origin,
            &vector["offer"],
            &open,
            &extension_kem,
            &vector["ready"],
        )
        .expect("vector ready verifies");
        assert_eq!(
            extension
                .open::<Value>(&serde_json::from_value(vector["firstHostFrame"].clone()).unwrap())
                .expect("first host frame"),
            vector["firstHostPlaintext"]
        );

        let identity = host_identity(synthetic);
        assert_eq!(value(&identity.offer()), vector["offer"]);
        let randomness = array::<64>(&synthetic["encapsulationRandomnessHex"]);
        let (ready, mut host) = identity
            .accept_with(
                origin,
                &vector["open"],
                array(&synthetic["hostNonceHex"]),
                |public_key| xwing_encapsulate_deterministic(public_key, &randomness),
            )
            .expect("host accepts");
        assert_eq!(ready.kem_ciphertext, vector["ready"]["kemCiphertext"]);
        assert_eq!(ready.host_nonce, vector["ready"]["hostNonce"]);
        assert_eq!(ready.extension_nonce, vector["ready"]["extensionNonce"]);
        // Production ML-DSA signing is hedged, so only the vector's deterministic signature differs.
        assert_ne!(ready.signature, vector["ready"]["signature"]);
        let transcript = handshake_transcript(
            origin,
            &array(&synthetic["extensionNonceHex"]),
            extension_kem.public_key(),
            &array(&synthetic["hostNonceHex"]),
            &raw(&vector["ready"]["kemCiphertext"])
                .try_into()
                .expect("ciphertext"),
            &raw(&vector["offer"]["hostSigningPublicKey"]),
        )
        .expect("transcript");
        assert_eq!(transcript.as_slice(), hex(&vector["transcriptHex"]));
        let shared = extension_kem
            .decapsulate(
                &raw(&vector["ready"]["kemCiphertext"])
                    .try_into()
                    .expect("ciphertext"),
            )
            .expect("decapsulate");
        assert_eq!(shared.to_vec(), hex(&vector["sharedSecretHex"]));

        let mut hedged_extension = verify_host_ready(
            origin,
            &vector["offer"],
            &open,
            &extension_kem,
            &value(&ready),
        )
        .expect("hedged host signature verifies");
        let frame = host.seal(&vector["firstHostPlaintext"]).expect("seal");
        assert_eq!(
            hedged_extension.open::<Value>(&frame).expect("open"),
            vector["firstHostPlaintext"]
        );
        let frame = hedged_extension
            .seal(&vector["firstExtensionPlaintext"])
            .expect("seal");
        assert_eq!(
            host.open::<Value>(&frame).expect("open"),
            vector["firstExtensionPlaintext"]
        );

        let mut vector_host = secure_transport::session_from_vector(
            vector["ready"]["sessionId"].as_str().expect("session id"),
            &shared,
            &transcript,
            false,
        );
        assert_eq!(
            vector_host
                .open::<Value>(
                    &serde_json::from_value(vector["firstExtensionFrame"].clone()).unwrap()
                )
                .expect("first extension frame"),
            vector["firstExtensionPlaintext"]
        );
    }
}

#[test]
fn extension_session_negative_vectors_fail_closed() {
    let vectors = json(VECTORS);
    let base = &list(&vectors, &["extensionSession", "positive"])[0];
    let synthetic = &base["synthetic"];
    let extension_kem = kem(&synthetic["extensionKemSeedHex"]);
    let extension_negative = list(&vectors, &["extensionSession", "extensionNegative"]);
    assert_eq!(extension_negative.len(), 20);
    for item in extension_negative {
        assert_eq!(
            verify_host_ready(
                item["extensionOrigin"].as_str().expect("origin"),
                &item["offer"],
                &extension_open(item),
                &extension_kem,
                &item["ready"],
            )
            .err(),
            Some(expected_error(&item["expectedError"])),
            "{}",
            item["name"]
        );
    }

    let identity = host_identity(synthetic);
    let randomness = array::<64>(&synthetic["encapsulationRandomnessHex"]);
    let host_negative = list(&vectors, &["extensionSession", "hostNegative"]);
    assert_eq!(host_negative.len(), 6);
    for item in host_negative {
        assert_eq!(
            identity
                .accept_with(
                    base["extensionOrigin"].as_str().expect("origin"),
                    &item["open"],
                    array(&synthetic["hostNonceHex"]),
                    |public_key| xwing_encapsulate_deterministic(public_key, &randomness),
                )
                .err(),
            Some(expected_error(&item["expectedError"])),
            "{}",
            item["name"]
        );
    }
}

fn client_handshake(identity: &BrowserHostIdentity, synthetic: &Value) -> LocalClientHandshake {
    LocalClientHandshake::start_with(
        identity,
        array(&synthetic["clientNonceHex"]),
        kem(&synthetic["clientKemSeedHex"]),
    )
    .expect("client open")
    .1
}

#[test]
fn browser_host_ipc_positive_vectors_verify_and_the_host_reproduces_them() {
    let vectors = json(VECTORS);
    for vector in list(&vectors, &["browserHostIpc", "positive"]) {
        let synthetic = &vector["synthetic"];
        let identity = host_identity(synthetic);
        assert_eq!(identity.public_key(), vector["hostSigningPublicKey"]);
        let client_kem = kem(&synthetic["clientKemSeedHex"]);
        let client_nonce = array(&synthetic["clientNonceHex"]);

        let (open, _) = LocalClientHandshake::start_with(
            &identity,
            client_nonce,
            kem(&synthetic["clientKemSeedHex"]),
        )
        .expect("client open");
        assert_eq!(open.client_nonce, vector["open"]["clientNonce"]);
        assert_eq!(
            open.client_kem_public_key,
            vector["open"]["clientKemPublicKey"]
        );
        assert_ne!(open.client_signature, vector["open"]["clientSignature"]);
        let open_transcript = local_transport::open_transcript(
            &client_nonce,
            client_kem.public_key(),
            &raw(&vector["hostSigningPublicKey"]),
        )
        .expect("open transcript");
        assert_eq!(
            open_transcript.as_slice(),
            hex(&vector["openTranscriptHex"])
        );

        let mut client = client_handshake(&identity, synthetic)
            .finish(&vector["ready"])
            .expect("vector ready verifies");
        assert_eq!(
            client
                .open::<Value>(&serde_json::from_value(vector["firstHostFrame"].clone()).unwrap())
                .expect("first host frame"),
            vector["firstHostPlaintext"]
        );

        let randomness = array::<64>(&synthetic["encapsulationRandomnessHex"]);
        let host_nonce = array(&synthetic["hostNonceHex"]);
        for client_open in [vector["open"].clone(), value(&open)] {
            let (ready, mut host) =
                accept_local_client_with(&identity, &client_open, host_nonce, |public_key| {
                    xwing_encapsulate_deterministic(public_key, &randomness)
                })
                .expect("host verifies the client and accepts");
            assert_eq!(ready.kem_ciphertext, vector["ready"]["kemCiphertext"]);
            assert_ne!(ready.host_signature, vector["ready"]["hostSignature"]);
            let mut client = client_handshake(&identity, synthetic)
                .finish(&value(&ready))
                .expect("hedged host signature verifies");
            let frame = client.seal(&vector["firstClientPlaintext"]).expect("seal");
            assert_eq!(
                host.open::<Value>(&frame).expect("open"),
                vector["firstClientPlaintext"]
            );
            let frame = host.seal(&vector["firstHostPlaintext"]).expect("seal");
            assert_eq!(
                client.open::<Value>(&frame).expect("open"),
                vector["firstHostPlaintext"]
            );
        }

        let kem_ciphertext = raw(&vector["ready"]["kemCiphertext"])
            .try_into()
            .expect("ciphertext");
        let transcript = local_transport::session_transcript(
            &client_nonce,
            client_kem.public_key(),
            &host_nonce,
            &kem_ciphertext,
            &raw(&vector["hostSigningPublicKey"]),
        )
        .expect("session transcript");
        assert_eq!(transcript.as_slice(), hex(&vector["sessionTranscriptHex"]));
        let shared = client_kem
            .decapsulate(&kem_ciphertext)
            .expect("decapsulate");
        assert_eq!(shared.to_vec(), hex(&vector["sharedSecretHex"]));
        let mut vector_host = local_transport::session_from_vector(
            vector["ready"]["sessionId"].as_str().expect("session id"),
            &shared,
            &transcript,
            false,
        );
        assert_eq!(
            vector_host
                .open::<Value>(&serde_json::from_value(vector["firstClientFrame"].clone()).unwrap())
                .expect("first client frame"),
            vector["firstClientPlaintext"]
        );
    }
    assert_eq!(
        value(&LocalSessionError::unsupported_protocol()),
        vectors["browserHostIpc"]["sessionError"]
    );
}

#[test]
fn browser_host_ipc_negative_vectors_fail_closed() {
    let vectors = json(VECTORS);
    let base = &list(&vectors, &["browserHostIpc", "positive"])[0];
    let synthetic = &base["synthetic"];
    let identity = host_identity(synthetic);
    let client_negative = list(&vectors, &["browserHostIpc", "clientNegative"]);
    assert_eq!(client_negative.len(), 9);
    for item in client_negative {
        assert_eq!(item["open"], base["open"]);
        assert_eq!(
            client_handshake(&identity, synthetic)
                .finish(&item["ready"])
                .err(),
            Some(expected_error(&item["expectedError"])),
            "{}",
            item["name"]
        );
    }

    let randomness = array::<64>(&synthetic["encapsulationRandomnessHex"]);
    let host_negative = list(&vectors, &["browserHostIpc", "hostNegative"]);
    assert_eq!(host_negative.len(), 7);
    for item in host_negative {
        assert_eq!(
            accept_local_client_with(
                &identity,
                &item["open"],
                array(&synthetic["hostNonceHex"]),
                |public_key| xwing_encapsulate_deterministic(public_key, &randomness),
            )
            .err(),
            Some(expected_error(&item["expectedError"])),
            "{}",
            item["name"]
        );
    }
}

#[test]
fn frame_negative_vectors_fail_closed_on_a_fresh_vector_session() {
    let vectors = json(VECTORS);
    let extension = &list(&vectors, &["extensionSession", "positive"])[0];
    let ipc = &list(&vectors, &["browserHostIpc", "positive"])[0];
    let frames = list(&vectors, &["frameNegative"]);
    assert_eq!(frames.len(), 12);
    for item in frames {
        let result = match item["channel"].as_str() {
            Some("extension") => {
                let mut receiver = verify_host_ready(
                    extension["extensionOrigin"].as_str().expect("origin"),
                    &extension["offer"],
                    &extension_open(extension),
                    &kem(&extension["synthetic"]["extensionKemSeedHex"]),
                    &extension["ready"],
                )
                .expect("vector session");
                let frame: SecureFrame = serde_json::from_value(item["frame"].clone()).unwrap();
                receiver.open::<Value>(&frame).map(drop)
            }
            Some("ipc") => {
                let synthetic = &ipc["synthetic"];
                let mut receiver = local_transport::session_from_vector(
                    ipc["ready"]["sessionId"].as_str().expect("session id"),
                    &array(&ipc["sharedSecretHex"]),
                    &hex(&ipc["sessionTranscriptHex"]),
                    false,
                );
                assert_eq!(
                    kem(&synthetic["clientKemSeedHex"])
                        .decapsulate(&raw(&ipc["ready"]["kemCiphertext"]).try_into().unwrap())
                        .expect("decapsulate")
                        .to_vec(),
                    hex(&ipc["sharedSecretHex"])
                );
                let frame: LocalSecureFrame =
                    serde_json::from_value(item["frame"].clone()).unwrap();
                receiver.open::<Value>(&frame).map(drop)
            }
            other => panic!("unknown channel {other:?}"),
        };
        assert_eq!(
            result.err(),
            Some(expected_error(&item["expectedError"])),
            "{}:{}",
            item["channel"],
            item["name"]
        );
    }
}

// A JSON string of `bytes` serialized bytes: the quotes plus `bytes - 2` ASCII characters.
fn plaintext_of(bytes: usize) -> Value {
    Value::String("a".repeat(bytes - 2))
}

#[test]
fn largest_secure_frames_fit_the_outer_frame_with_a_20_digit_sequence() {
    let shared = [7_u8; 32];
    let mut host = secure_transport::session_from_vector("session", &shared, b"transcript", false);
    host.set_send_sequence_for_test(10_u64.pow(19));
    let frame = host
        .seal(&plaintext_of(MAX_SECURE_PLAINTEXT_BYTES))
        .expect("maximum extension plaintext");
    assert_eq!(frame.sequence.len(), 20);
    assert!(serde_json::to_vec(&frame).expect("frame").len() <= MAX_FRAME_BYTES);
    assert_eq!(
        host.seal(&plaintext_of(MAX_SECURE_PLAINTEXT_BYTES + 1))
            .err(),
        Some(SecureTransportError::InvalidMessage)
    );

    let mut client = local_transport::session_from_vector("session", &shared, b"transcript", true);
    client.set_send_sequence_for_test(10_u64.pow(19));
    let frame = client
        .seal(&plaintext_of(local_transport::MAX_LOCAL_PLAINTEXT_BYTES))
        .expect("maximum IPC plaintext");
    assert_eq!(frame.sequence.len(), 20);
    assert!(serde_json::to_vec(&frame).expect("frame").len() <= MAX_FRAME_BYTES);
    assert_eq!(
        client
            .seal(&plaintext_of(
                local_transport::MAX_LOCAL_PLAINTEXT_BYTES + 1
            ))
            .err(),
        Some(SecureTransportError::InvalidMessage)
    );
}

#[test]
fn readers_reject_ciphertext_above_the_channel_bound() {
    let oversized = |max: usize| URL_SAFE_NO_PAD.encode(vec![0_u8; max + 17]);
    assert_eq!(
        secure_transport::decode_frame_ciphertext(
            &oversized(MAX_SECURE_PLAINTEXT_BYTES),
            MAX_SECURE_PLAINTEXT_BYTES
        )
        .err(),
        Some(SecureTransportError::InvalidFrame)
    );
    assert_eq!(
        secure_transport::decode_frame_ciphertext(
            &oversized(local_transport::MAX_LOCAL_PLAINTEXT_BYTES),
            local_transport::MAX_LOCAL_PLAINTEXT_BYTES
        )
        .err(),
        Some(SecureTransportError::InvalidFrame)
    );
}
