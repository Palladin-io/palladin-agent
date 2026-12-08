//! palladin-protocol `contracts/signature-suite/v1`: classic Ed25519 and the RFC 10073
//! hybrid Ed25519 + ML-DSA-65 suite. The verifier always takes the suite from a pinned or
//! authoritative publication, never from the signed object.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey, VerifyingKey};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const SIGNATURE_SUITE_ED25519_V1: &str = "palladin-ed25519-v1";
pub const SIGNATURE_SUITE_ED25519_MLDSA65_V1: &str = "palladin-ed25519-mldsa65-v1";

const PROTOCOL_VERSION: u16 = 2;
const FINGERPRINT_DOMAIN: &[u8] = b"PLDNV2FP";
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const MLDSA_PUBLIC_KEY_BYTES: usize = palladin_mldsa::PUBLIC_KEY_BYTES;
const MLDSA_SIGNATURE_BYTES: usize = palladin_mldsa::SIGNATURE_BYTES;
const ED25519_KEY_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;
const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SignatureSuiteError {
    #[error("unsupported-suite")]
    UnsupportedSuite,
    #[error("suite-not-writable")]
    SuiteNotWritable,
    #[error("malformed-publication")]
    MalformedPublication,
    #[error("signer-mismatch")]
    SignerMismatch,
    #[error("suite-mismatch")]
    SuiteMismatch,
    #[error("invalid-context")]
    InvalidContext,
    #[error("malformed-signature")]
    MalformedSignature,
    #[error("verification-failed")]
    VerificationFailed,
}

impl SignatureSuiteError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnsupportedSuite => "unsupported-suite",
            Self::SuiteNotWritable => "suite-not-writable",
            Self::MalformedPublication => "malformed-publication",
            Self::SignerMismatch => "signer-mismatch",
            Self::SuiteMismatch => "suite-mismatch",
            Self::InvalidContext => "invalid-context",
            Self::MalformedSignature => "malformed-signature",
            Self::VerificationFailed => "verification-failed",
        }
    }
}

/// Registered suites. Both are `active`; there is no runtime registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureSuite {
    Ed25519V1,
    Ed25519MlDsa65V1,
}

impl SignatureSuite {
    /// Exact, case-sensitive registry lookup.
    pub fn from_id(id: &str) -> Result<Self, SignatureSuiteError> {
        match id {
            SIGNATURE_SUITE_ED25519_V1 => Ok(Self::Ed25519V1),
            SIGNATURE_SUITE_ED25519_MLDSA65_V1 => Ok(Self::Ed25519MlDsa65V1),
            _ => Err(SignatureSuiteError::UnsupportedSuite),
        }
    }

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Ed25519V1 => SIGNATURE_SUITE_ED25519_V1,
            Self::Ed25519MlDsa65V1 => SIGNATURE_SUITE_ED25519_MLDSA65_V1,
        }
    }

    #[must_use]
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::Ed25519V1 => ED25519_KEY_BYTES,
            Self::Ed25519MlDsa65V1 => MLDSA_PUBLIC_KEY_BYTES + ED25519_KEY_BYTES,
        }
    }

    #[must_use]
    pub const fn private_key_bytes(self) -> usize {
        match self {
            Self::Ed25519V1 => ED25519_KEY_BYTES,
            Self::Ed25519MlDsa65V1 => 32 + ED25519_KEY_BYTES,
        }
    }

    #[must_use]
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::Ed25519V1 => ED25519_SIGNATURE_BYTES,
            Self::Ed25519MlDsa65V1 => MLDSA_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES,
        }
    }

    pub(crate) fn fingerprint(self, public_key: &[u8], key_kind: u16) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update(PROTOCOL_VERSION.to_be_bytes());
        hasher.update(key_kind.to_be_bytes());
        // The frozen Ed25519 fingerprint omits the suite so already pinned keys stay valid.
        if self != Self::Ed25519V1 {
            let id = self.id().as_bytes();
            hasher.update(u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes());
            hasher.update(id);
        }
        hasher.update(public_key);
        hasher.finalize().into()
    }

    fn verify(self, public_key: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519V1 => ed25519_verify(public_key, message, signature),
            Self::Ed25519MlDsa65V1 => composite_verify(public_key, message, context, signature),
        }
    }
}

/// Signing key kinds of `signingKeyKinds` (never key-wrapper recipients).
pub const SIGNING_KEY_KINDS: [u16; 5] = [2, 3, 7, 8, 9];

/// A signing public key as published by its owner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningKeyPublication {
    pub signature_suite_id: String,
    pub key_kind: u16,
    pub key_version: u32,
    /// Canonical unpadded base64url of the exact suite public key.
    pub public_key: String,
}

/// Trust anchor held independently of the signed object (pinned Vault or approver trust, a
/// local Agent profile anchor, or a continuity-signed predecessor).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedSigningKey {
    pub signature_suite_id: String,
    pub key_kind: u16,
    pub key_version: u32,
    /// Canonical unpadded base64url of the 32-byte suite fingerprint.
    pub fingerprint: String,
}

impl SigningKeyPublication {
    fn decode(&self) -> Result<(SignatureSuite, Vec<u8>), SignatureSuiteError> {
        let suite = SignatureSuite::from_id(&self.signature_suite_id)?;
        if !SIGNING_KEY_KINDS.contains(&self.key_kind) || self.key_version == 0 {
            return Err(SignatureSuiteError::MalformedPublication);
        }
        let public_key = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|_| SignatureSuiteError::MalformedPublication)?;
        if public_key.len() != suite.public_key_bytes() {
            return Err(SignatureSuiteError::MalformedPublication);
        }
        Ok((suite, public_key))
    }

    /// Suite fingerprint: the value a trust anchor pins.
    pub fn fingerprint(&self) -> Result<[u8; 32], SignatureSuiteError> {
        let (suite, public_key) = self.decode()?;
        Ok(suite.fingerprint(&public_key, self.key_kind))
    }
}

fn context_bytes<'a>(context: &'a str, message: &[u8]) -> Result<&'a [u8], SignatureSuiteError> {
    let bytes = context.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_CONTEXT_BYTES
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
        || !message.starts_with(bytes)
    {
        return Err(SignatureSuiteError::InvalidContext);
    }
    Ok(bytes)
}

/// Verifies in the signature-suite v1 order. The algorithm comes from the publication matched
/// against the pinned anchor, never from `envelope_suite_id`.
pub fn verify_with_suite(
    pinned: &PinnedSigningKey,
    publication: &SigningKeyPublication,
    envelope_suite_id: &str,
    signature: &str,
    context: &str,
    message: &[u8],
) -> Result<(), SignatureSuiteError> {
    SignatureSuite::from_id(envelope_suite_id)?;
    SignatureSuite::from_id(&pinned.signature_suite_id)?;
    let (suite, public_key) = publication.decode()?;
    let pinned_fingerprint = URL_SAFE_NO_PAD
        .decode(&pinned.fingerprint)
        .unwrap_or_default();
    let fingerprint = suite.fingerprint(&public_key, publication.key_kind);
    if pinned.signature_suite_id != publication.signature_suite_id
        || pinned.key_kind != publication.key_kind
        || pinned.key_version != publication.key_version
        || pinned_fingerprint.len() != fingerprint.len()
        || !bool::from(pinned_fingerprint.ct_eq(&fingerprint))
    {
        return Err(SignatureSuiteError::SignerMismatch);
    }
    if envelope_suite_id != publication.signature_suite_id {
        return Err(SignatureSuiteError::SuiteMismatch);
    }
    let context = context_bytes(context, message)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| SignatureSuiteError::MalformedSignature)?;
    if signature.len() != suite.signature_bytes() {
        return Err(SignatureSuiteError::MalformedSignature);
    }
    if !suite.verify(&public_key, context, message, &signature) {
        return Err(SignatureSuiteError::VerificationFailed);
    }
    Ok(())
}

/// Signs a transcript that begins with ASCII(`context`) and already contains the suite id.
/// ML-DSA signing is hedged with AWS-LC's system randomness.
pub fn sign_with_suite(
    suite_id: &str,
    private_key: &SecretSlice<u8>,
    context: &str,
    message: &[u8],
) -> Result<String, SignatureSuiteError> {
    let suite = SignatureSuite::from_id(suite_id)?;
    let private_key = private_key.expose_secret();
    if private_key.len() != suite.private_key_bytes() {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    let context = context_bytes(context, message)?;
    let signature = match suite {
        SignatureSuite::Ed25519V1 => ed25519_sign(private_key, message).to_vec(),
        SignatureSuite::Ed25519MlDsa65V1 => composite_sign(private_key, message, context)?,
    };
    Ok(URL_SAFE_NO_PAD.encode(signature))
}

/// Public key of a seed-form private key, to compare with the published key.
pub fn signing_public_key(
    suite_id: &str,
    private_key: &SecretSlice<u8>,
) -> Result<Vec<u8>, SignatureSuiteError> {
    let suite = SignatureSuite::from_id(suite_id)?;
    let private_key = private_key.expose_secret();
    if private_key.len() != suite.private_key_bytes() {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    Ok(match suite {
        SignatureSuite::Ed25519V1 => ed25519_signing_key(private_key)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        SignatureSuite::Ed25519MlDsa65V1 => composite_public_key(private_key)?,
    })
}

fn ed25519_signing_key(seed: &[u8]) -> Ed25519SigningKey {
    let mut bytes = Zeroizing::new([0u8; ED25519_KEY_BYTES]);
    bytes.copy_from_slice(seed);
    Ed25519SigningKey::from_bytes(&bytes)
}

fn ed25519_sign(seed: &[u8], message: &[u8]) -> [u8; ED25519_SIGNATURE_BYTES] {
    ed25519_signing_key(seed).sign(message).to_bytes()
}

fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        <[u8; ED25519_KEY_BYTES]>::try_from(public_key),
        <[u8; ED25519_SIGNATURE_BYTES]>::try_from(signature),
    ) else {
        return false;
    };
    VerifyingKey::from_bytes(&public_key).is_ok_and(|key| {
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
            .is_ok()
    })
}

fn mldsa_signing_key(
    private_key: &[u8],
) -> Result<palladin_mldsa::SigningKey, SignatureSuiteError> {
    palladin_mldsa::SigningKey::from_seed(&private_key[..palladin_mldsa::SEED_BYTES])
        .map_err(|_| SignatureSuiteError::MalformedPublication)
}

pub(crate) fn composite_message_representative(message: &[u8], context: &[u8]) -> Vec<u8> {
    let mut representative =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + context.len() + 64);
    representative.extend_from_slice(COMPOSITE_PREFIX);
    representative.extend_from_slice(COMPOSITE_LABEL);
    representative.push(u8::try_from(context.len()).unwrap_or(u8::MAX));
    representative.extend_from_slice(context);
    representative.extend_from_slice(&Sha512::digest(message));
    representative
}

pub(crate) fn composite_public_key(private_key: &[u8]) -> Result<Vec<u8>, SignatureSuiteError> {
    let mut public_key = mldsa_signing_key(private_key)?
        .public_key()
        .map_err(|_| SignatureSuiteError::MalformedPublication)?
        .to_vec();
    public_key.extend_from_slice(
        &ed25519_signing_key(&private_key[32..])
            .verifying_key()
            .to_bytes(),
    );
    Ok(public_key)
}

pub(crate) fn composite_sign(
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, SignatureSuiteError> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(SignatureSuiteError::InvalidContext);
    }
    let representative = composite_message_representative(message, context);
    let mut signature = mldsa_signing_key(private_key)?
        .sign(&representative, COMPOSITE_LABEL)
        .map_err(|_| SignatureSuiteError::VerificationFailed)?;
    signature.extend_from_slice(&ed25519_sign(&private_key[32..], &representative));
    Ok(signature)
}

/// RFC 10073 Composite-ML-DSA.Verify: both components must verify.
pub(crate) fn composite_verify(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    if context.len() > MAX_CONTEXT_BYTES
        || public_key.len() != MLDSA_PUBLIC_KEY_BYTES + ED25519_KEY_BYTES
        || signature.len() != MLDSA_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES
    {
        return false;
    }
    let (mldsa_public_key, ed25519_public_key) = public_key.split_at(MLDSA_PUBLIC_KEY_BYTES);
    let (mldsa_signature, ed25519_signature) = signature.split_at(MLDSA_SIGNATURE_BYTES);
    let representative = composite_message_representative(message, context);
    let mldsa_valid = palladin_mldsa::verify(
        mldsa_public_key,
        &representative,
        COMPOSITE_LABEL,
        mldsa_signature,
    );
    let ed25519_valid = ed25519_verify(ed25519_public_key, &representative, ed25519_signature);
    mldsa_valid && ed25519_valid
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../../../contracts/signature-suite/v1/vectors.json");

    fn hex(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap_or_default()).unwrap_or_default()
    }

    fn reference_signing_key(private_key: &[u8]) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        let mut seed = ml_dsa::B32::default();
        seed.copy_from_slice(&private_key[..32]);
        ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed)
    }

    fn reference_verify(public_key: &[u8], representative: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public_key),
            ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(signature),
        ) else {
            return false;
        };
        ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&signature).is_some_and(|signature| {
            ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&key).verify_with_context(
                representative,
                COMPOSITE_LABEL,
                &signature,
            )
        })
    }

    fn hybrid_vectors(vectors: &Value) -> Vec<&Value> {
        vectors["positive"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter(|item| item.get("mldsaRandomnessHex").is_some())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn rfc10073_known_answer_verifies_with_the_raw_composite() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap_or_default();
        let kat = &vectors["compositeKnownAnswer"];
        let public_key = hex(&kat["publicKeyHex"]);
        let message = hex(&kat["messageHex"]);
        assert_eq!(
            composite_public_key(&hex(&kat["privateKeyHex"])),
            Ok(public_key.clone())
        );
        assert!(composite_verify(
            &public_key,
            &message,
            &[],
            &hex(&kat["signatureHex"])
        ));
        assert!(composite_verify(
            &public_key,
            &message,
            &hex(&kat["contextHex"]),
            &hex(&kat["signatureWithContextHex"])
        ));
        assert!(!composite_verify(
            &public_key,
            &message,
            &hex(&kat["contextHex"]),
            &hex(&kat["signatureHex"])
        ));
    }

    /// AWS-LC signs only with fresh randomness, so the independent RustCrypto implementation
    /// reproduces the zero-randomness vectors byte for byte and AWS-LC verifies them.
    #[test]
    fn deterministic_hybrid_signatures_reproduce_the_vectors_byte_for_byte() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap_or_default();
        let hybrid = hybrid_vectors(&vectors);
        assert_eq!(hybrid.len(), 5);
        for vector in hybrid {
            assert_eq!(hex(&vector["mldsaRandomnessHex"]), vec![0u8; 32]);
            let private_key = hex(&vector["privateKeyHex"]);
            let message = hex(&vector["messageHex"]);
            let context = vector["context"].as_str().unwrap_or_default().as_bytes();
            let representative = composite_message_representative(&message, context);
            assert_eq!(representative, hex(&vector["messageRepresentativeHex"]));
            let mut signature = reference_signing_key(&private_key)
                .expanded_key()
                .sign_deterministic(&representative, COMPOSITE_LABEL)
                .map(|signature| signature.encode().to_vec())
                .unwrap_or_default();
            signature.extend_from_slice(&ed25519_sign(&private_key[32..], &representative));
            let expected = vector["envelope"]["signature"].as_str().unwrap_or_default();
            assert_eq!(URL_SAFE_NO_PAD.encode(&signature), expected);
            let public_key = composite_public_key(&private_key).unwrap_or_default();
            assert!(composite_verify(&public_key, &message, context, &signature));
        }
    }

    #[test]
    fn aws_lc_and_rustcrypto_ml_dsa_agree() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap_or_default();
        for vector in hybrid_vectors(&vectors) {
            let private_key = hex(&vector["privateKeyHex"]);
            let message = hex(&vector["messageHex"]);
            let context = vector["context"].as_str().unwrap_or_default().as_bytes();
            let representative = composite_message_representative(&message, context);
            let public_key = composite_public_key(&private_key).unwrap_or_default();
            let (mldsa_public_key, _) = public_key.split_at(MLDSA_PUBLIC_KEY_BYTES);
            assert_eq!(
                reference_signing_key(&private_key)
                    .expanded_key()
                    .verifying_key()
                    .encode()
                    .as_slice(),
                mldsa_public_key
            );

            let signature = composite_sign(&private_key, &message, context).unwrap_or_default();
            assert!(composite_verify(&public_key, &message, context, &signature));
            assert!(reference_verify(
                mldsa_public_key,
                &representative,
                &signature[..MLDSA_SIGNATURE_BYTES]
            ));
            assert!(!composite_verify(
                &public_key,
                &message[1..],
                context,
                &signature
            ));

            let reference = reference_signing_key(&private_key)
                .expanded_key()
                .sign_randomized(
                    &representative,
                    COMPOSITE_LABEL,
                    &mut ml_dsa::common::getrandom::SysRng,
                )
                .map(|signature| signature.encode().to_vec())
                .unwrap_or_default();
            assert!(palladin_mldsa::verify(
                mldsa_public_key,
                &representative,
                COMPOSITE_LABEL,
                &reference
            ));
        }
    }
}
