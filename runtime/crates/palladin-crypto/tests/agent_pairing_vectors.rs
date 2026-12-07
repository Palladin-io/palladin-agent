use base64::{Engine, engine::general_purpose::STANDARD};
use palladin_crypto::{
    BrowserPairingContext, BrowserPairingEnvelope, CryptoError, EncryptionIdentity,
    browser_pairing_agent_key_identifier, open_browser_pairing_credential,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURES: &str = include_str!("../../../contracts/agent-pairing/v2/fixtures.json");
const SUITE: &str = "palladin-agent-pairing-xwing-xchacha20poly1305-v2";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEnvelope {
    suite: String,
    kem_ciphertext: String,
    nonce: String,
    ciphertext: String,
}

fn fixtures() -> Value {
    serde_json::from_str(FIXTURES).expect("fixtures")
}

fn identity(seed: &Value) -> EncryptionIdentity {
    let suite = b"palladin-xwing-v1";
    let mut stored = b"PLDNEK01".to_vec();
    stored.push(suite.len() as u8);
    stored.extend_from_slice(suite);
    stored.extend_from_slice(&STANDARD.decode(seed.as_str().expect("seed")).expect("seed"));
    EncryptionIdentity::from_secure_storage(&stored).expect("X-Wing identity")
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().expect(field)
}

fn open(item: &Value) -> Result<String, &'static str> {
    let envelope =
        serde_json::from_value::<WireEnvelope>(item["envelope"].clone()).map_err(|_| {
            if item["envelope"]["suite"] == SUITE {
                "shape"
            } else {
                "protocol"
            }
        })?;
    let context = &item["context"];
    let signing: [u8; 32] = STANDARD
        .decode(text(context, "signingPublicKey"))
        .expect("signing key")
        .try_into()
        .expect("32-byte signing key");
    let encryption_public_key = STANDARD
        .decode(text(context, "encryptionPublicKey"))
        .expect("encryption key");
    let recipient = identity(&item["recipientSeed"]);
    open_browser_pairing_credential(
        &BrowserPairingContext {
            pairing_id: text(context, "pairingId"),
            organization_id: text(context, "organizationId"),
            agent_id: text(context, "agentId"),
            api_key_id: text(context, "apiKeyId"),
            signing_public_key: &signing,
            encryption_public_key: &encryption_public_key,
        },
        &recipient,
        &BrowserPairingEnvelope {
            suite: envelope.suite,
            kem_ciphertext: envelope.kem_ciphertext,
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
        },
    )
    .map(|credential| credential.expose_secret().to_owned())
    .map_err(|error| match error {
        CryptoError::UnsupportedSuite => "protocol",
        CryptoError::InvalidProfile => "public-key",
        CryptoError::AuthenticationFailed => "authentication",
        CryptoError::InvalidLength | CryptoError::InvalidEncoding => "encoding",
        _ => "unexpected",
    })
}

#[test]
fn vendored_fixture_matches_pinned_digest() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURES.as_bytes())),
        "5043e7ac0c624a264e7e4651ad4087f5e453ce41f0463b0303be12b307bfb734"
    );
}

#[test]
fn positive_vectors_open_and_derive_the_agent_key_identifier() {
    for vector in fixtures()["positive"].as_array().expect("positive") {
        let item = serde_json::json!({
            "context": vector["context"],
            "recipientSeed": vector["synthetic"]["recipientSeed"],
            "envelope": vector["envelope"],
        });
        assert_eq!(
            open(&item).as_deref(),
            Ok(text(&vector["synthetic"], "credential"))
        );
        let recipient = identity(&vector["synthetic"]["recipientSeed"]);
        assert_eq!(
            STANDARD.encode(recipient.public_key()),
            text(&vector["context"], "encryptionPublicKey")
        );
        assert_eq!(
            STANDARD.encode(browser_pairing_agent_key_identifier(&recipient).expect("X-Wing")),
            text(vector, "agentKeyIdentifier")
        );
    }
}

#[test]
fn every_open_negative_fails_closed_with_its_contract_error() {
    for item in fixtures()["openNegative"].as_array().expect("negative") {
        let expected = match text(&item["expected"], "error") {
            "kem-ciphertext" | "credential" => "encoding",
            other => other,
        };
        assert_eq!(open(item), Err(expected), "{}", text(item, "name"));
    }
}

#[test]
fn an_x25519_identity_never_opens_or_identifies_a_pairing() {
    let vector = &fixtures()["positive"][0];
    let legacy = EncryptionIdentity::from_legacy_storage(vec![7; 32]).expect("X25519");
    assert!(matches!(
        browser_pairing_agent_key_identifier(&legacy),
        Err(CryptoError::UnsupportedSuite)
    ));
    let signing = [0_u8; 32];
    let result = open_browser_pairing_credential(
        &BrowserPairingContext {
            pairing_id: text(&vector["context"], "pairingId"),
            organization_id: text(&vector["context"], "organizationId"),
            agent_id: text(&vector["context"], "agentId"),
            api_key_id: text(&vector["context"], "apiKeyId"),
            signing_public_key: &signing,
            encryption_public_key: legacy.public_key(),
        },
        &legacy,
        &BrowserPairingEnvelope {
            suite: SUITE.to_owned(),
            kem_ciphertext: text(&vector["envelope"], "kemCiphertext").to_owned(),
            nonce: text(&vector["envelope"], "nonce").to_owned(),
            ciphertext: text(&vector["envelope"], "ciphertext").to_owned(),
        },
    );
    assert!(matches!(result, Err(CryptoError::UnsupportedSuite)));
}
