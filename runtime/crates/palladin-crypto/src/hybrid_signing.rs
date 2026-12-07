//! The hybrid Agent signing key (signature-suite v1 key kind 2, keyVersion 2) and the statements
//! it and the frozen Ed25519 key sign. Once registered, the hybrid key signs requests, the local
//! profile and every Agent structure (palladin-protocol agent-structure-signatures/v1); the
//! Ed25519 key then signs nothing new and only verifies objects accepted before the rotation.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroize;

use crate::{
    CryptoError, Ed25519Identity, EncryptionIdentity, PinnedSigningKey, RecipientKeyKind,
    SIGNATURE_SUITE_ED25519_MLDSA65_V1, SIGNATURE_SUITE_ED25519_V1, SigningKeyPublication,
    encryption_key_rotation_statement, sign_with_suite, signing_public_key, verify_with_suite,
};

pub const AGENT_SIGNING_KEY_KIND: u16 = 2;
pub const AGENT_ED25519_SIGNING_KEY_VERSION: u32 = 1;
pub const AGENT_HYBRID_SIGNING_KEY_VERSION: u32 = 2;

const PRIVATE_KEY_BYTES: usize = 64;
const CONTINUITY_DOMAIN: &[u8] = b"palladin.agent-signing-key-continuity.v1\0";
const PROTOCOL_VERSION: u16 = 2;
pub(crate) const PROFILE_CONTEXT: &str = "PLDNV2SIG:AGENT-PROFILE:";
const BROWSER_PAIRING_STATE_CONTEXT: &str = "PLDNV2SIG:BROWSER-PAIRING-STATE:";

/// Seed-form `palladin-ed25519-mldsa65-v1` private key: ML-DSA-65 seed ‖ Ed25519 seed.
pub struct HybridSigningIdentity {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl HybridSigningIdentity {
    /// Both component seeds are fresh; the existing Ed25519 key is never reused (RFC 10073 §9.3).
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = vec![0u8; PRIVATE_KEY_BYTES];
        getrandom::fill(&mut seed).map_err(|_| CryptoError::RandomGenerationFailed)?;
        Self::from_secure_storage(seed)
    }

    pub fn from_secure_storage(mut private_key: Vec<u8>) -> Result<Self, CryptoError> {
        if private_key.len() != PRIVATE_KEY_BYTES {
            private_key.zeroize();
            return Err(CryptoError::InvalidLength);
        }
        let private_key = SecretSlice::from(private_key);
        let public_key = signing_public_key(SIGNATURE_SUITE_ED25519_MLDSA65_V1, &private_key)
            .map_err(|_| CryptoError::InvalidLength)?;
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Self::from_secure_storage(self.private_key.expose_secret().to_vec())
    }

    #[must_use]
    pub fn secure_storage_bytes(&self) -> &[u8] {
        self.private_key.expose_secret()
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    #[must_use]
    pub fn publication(&self) -> SigningKeyPublication {
        SigningKeyPublication {
            signature_suite_id: SIGNATURE_SUITE_ED25519_MLDSA65_V1.to_owned(),
            key_kind: AGENT_SIGNING_KEY_KIND,
            key_version: AGENT_HYBRID_SIGNING_KEY_VERSION,
            public_key: URL_SAFE_NO_PAD.encode(&self.public_key),
        }
    }

    /// Signs a transcript that begins with `context`. Returns the raw 3373-byte signature.
    pub(crate) fn sign(&self, context: &str, transcript: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let signature = sign_with_suite(
            SIGNATURE_SUITE_ED25519_MLDSA65_V1,
            &self.private_key,
            context,
            transcript,
        )
        .map_err(|_| CryptoError::InvalidSigningInput)?;
        URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| CryptoError::InvalidEncoding)
    }

    /// Signs the local profile binding (profile schema 4).
    pub fn sign_profile_binding(&self, canonical_binding: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign(PROFILE_CONTEXT, &profile_transcript(canonical_binding))
    }

    /// Signs the value-free browser pairing recovery record. Its own domain keeps a pairing record
    /// from being replayed as any other signed runtime artifact.
    pub fn sign_browser_pairing_state(
        &self,
        canonical_state: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.sign(
            BROWSER_PAIRING_STATE_CONTEXT,
            &prefixed(BROWSER_PAIRING_STATE_CONTEXT, canonical_state),
        )
    }
}

impl std::fmt::Debug for HybridSigningIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HybridSigningIdentity")
            .field("private_key", &"[REDACTED]")
            .field("public_key", &"[PUBLIC KEY]")
            .finish()
    }
}

/// The Agent's signing keys. The Ed25519 key (generation 1) keeps signing every structure that has
/// not migrated to a hybrid schema; once the profile names a hybrid key (schema 4), that key signs
/// the profile and every request. Dereferences to the Ed25519 key for the frozen structures.
pub struct AgentSigningIdentity {
    ed25519: Ed25519Identity,
    hybrid: Option<HybridSigningIdentity>,
}

impl AgentSigningIdentity {
    #[must_use]
    pub fn new(ed25519: Ed25519Identity, hybrid: Option<HybridSigningIdentity>) -> Self {
        Self { ed25519, hybrid }
    }

    #[must_use]
    pub fn ed25519(&self) -> &Ed25519Identity {
        &self.ed25519
    }

    #[must_use]
    pub fn hybrid(&self) -> Option<&HybridSigningIdentity> {
        self.hybrid.as_ref()
    }

    /// An independent copy for a component that outlives the loaded identity.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            ed25519: Ed25519Identity::from_libsodium_secret(
                self.ed25519
                    .libsodium_secret_for_secure_storage()
                    .expose_secret()
                    .to_vec(),
            )?,
            hybrid: self
                .hybrid
                .as_ref()
                .map(HybridSigningIdentity::try_clone)
                .transpose()?,
        })
    }

    pub fn set_hybrid(&mut self, hybrid: HybridSigningIdentity) {
        self.hybrid = Some(hybrid);
    }

    /// The suite and key version a new Agent structure names inside its signed bytes: the hybrid
    /// key once registered, `None` for the frozen Ed25519 formats of an Agent that has not rotated.
    #[must_use]
    pub fn structure_signing_key(&self) -> Option<(&'static str, u32)> {
        self.hybrid.as_ref().map(|_| {
            (
                SIGNATURE_SUITE_ED25519_MLDSA65_V1,
                AGENT_HYBRID_SIGNING_KEY_VERSION,
            )
        })
    }

    /// Signs an Agent structure whose transcript begins with `context` and already names
    /// [`Self::structure_signing_key`]. Raw signature bytes of the key's suite.
    pub(crate) fn sign_structure(
        &self,
        context: &str,
        transcript: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match &self.hybrid {
            Some(hybrid) => hybrid.sign(context, transcript),
            None => Ok(self.ed25519.sign(transcript).to_vec()),
        }
    }
}

const ENCRYPTION_KEY_ROTATION_CONTEXT: &str = "PLDNV2SIG:AGENT-ENCRYPTION-KEY-ROTATION:";

/// The hybrid successor of the frozen encryption key rotation statement:
///
/// `context || u16be(2) || u16be(len) || signatureSuiteId || u32be(signingKeyVersion) ||
/// agentId[16] || previousFingerprint[32] || u16be(len) || nextWrapperSuiteId ||
/// nextFingerprint[32]` with fingerprints of key kind `agent-encryption`.
pub fn encryption_key_rotation_statement_v2(
    signature_suite_id: &str,
    signing_key_version: u32,
    agent_id: &[u8; 16],
    previous_fingerprint: &[u8; 32],
    next_wrapper_suite_id: &str,
    next_fingerprint: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let signature_suite = signature_suite_id.as_bytes();
    let next_suite = next_wrapper_suite_id.as_bytes();
    let length = |bytes: &[u8]| u16::try_from(bytes.len()).map_err(|_| CryptoError::InvalidLength);
    let mut statement = Vec::with_capacity(
        ENCRYPTION_KEY_ROTATION_CONTEXT.len() + 96 + signature_suite.len() + next_suite.len(),
    );
    statement.extend_from_slice(ENCRYPTION_KEY_ROTATION_CONTEXT.as_bytes());
    statement.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    statement.extend_from_slice(&length(signature_suite)?.to_be_bytes());
    statement.extend_from_slice(signature_suite);
    statement.extend_from_slice(&signing_key_version.to_be_bytes());
    statement.extend_from_slice(agent_id);
    statement.extend_from_slice(previous_fingerprint);
    statement.extend_from_slice(&length(next_suite)?.to_be_bytes());
    statement.extend_from_slice(next_suite);
    statement.extend_from_slice(next_fingerprint);
    Ok(statement)
}

/// The key binding of an encryption key rotation request. `signature_suite_id` is absent in the
/// frozen Ed25519 format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptionKeyBinding {
    pub signature_suite_id: Option<&'static str>,
    pub signature: Vec<u8>,
}

impl AgentSigningIdentity {
    /// Signs the replacement of the Agent's encryption key with its current structure key.
    pub fn sign_encryption_key_rotation(
        &self,
        agent_id: &[u8; 16],
        previous: &EncryptionIdentity,
        next: &EncryptionIdentity,
    ) -> Result<EncryptionKeyBinding, CryptoError> {
        let (previous, next) = (previous.recipient_public_key(), next.recipient_public_key());
        match self.structure_signing_key() {
            Some((suite, key_version)) => Ok(EncryptionKeyBinding {
                signature_suite_id: Some(suite),
                signature: self.sign_structure(
                    ENCRYPTION_KEY_ROTATION_CONTEXT,
                    &encryption_key_rotation_statement_v2(
                        suite,
                        key_version,
                        agent_id,
                        &previous.fingerprint(RecipientKeyKind::AgentEncryption),
                        next.suite_id(),
                        &next.fingerprint(RecipientKeyKind::AgentEncryption),
                    )?,
                )?,
            }),
            None => Ok(EncryptionKeyBinding {
                signature_suite_id: None,
                signature: self
                    .ed25519
                    .sign(&encryption_key_rotation_statement(
                        agent_id, &previous, &next,
                    ))
                    .to_vec(),
            }),
        }
    }
}

/// The authoring Agent's signing keys from an authority other than the structure being verified.
#[derive(Clone, Copy, Debug)]
pub struct AgentSigningAuthority<'a> {
    /// The Ed25519 key (keyVersion 1); verifies only the frozen formats.
    pub ed25519: &'a [u8; 32],
    /// The Agent's registered hybrid key; the only key a versioned structure verifies against.
    pub hybrid: Option<&'a SigningKeyPublication>,
}

/// Verifies an Agent structure. `versioned` is the suite and key version the structure names,
/// `None` for a frozen Ed25519 format. The key always comes from `authority`, never from the
/// structure: a versioned structure must name exactly the registered hybrid key.
pub(crate) fn verify_agent_structure(
    authority: AgentSigningAuthority<'_>,
    versioned: Option<(&str, u32)>,
    signature: &[u8],
    context: &str,
    transcript: &[u8],
) -> Result<(), CryptoError> {
    let Some((suite, key_version)) = versioned else {
        let signature: &[u8; 64] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidLength)?;
        return VerifyingKey::from_bytes(authority.ed25519)
            .map_err(|_| CryptoError::InvalidEncoding)?
            .verify_strict(transcript, &Signature::from_bytes(signature))
            .map_err(|_| CryptoError::AuthenticationFailed);
    };
    let publication = authority.hybrid.ok_or(CryptoError::UnsupportedSuite)?;
    if suite == SIGNATURE_SUITE_ED25519_V1
        || suite != publication.signature_suite_id
        || key_version != publication.key_version
        || publication.key_kind != AGENT_SIGNING_KEY_KIND
    {
        return Err(CryptoError::UnsupportedSuite);
    }
    let pinned = PinnedSigningKey {
        signature_suite_id: publication.signature_suite_id.clone(),
        key_kind: publication.key_kind,
        key_version: publication.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(
            publication
                .fingerprint()
                .map_err(|_| CryptoError::InvalidEncoding)?,
        ),
    };
    verify_with_suite(
        &pinned,
        publication,
        suite,
        &URL_SAFE_NO_PAD.encode(signature),
        context,
        transcript,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)
}

impl std::ops::Deref for AgentSigningIdentity {
    type Target = Ed25519Identity;

    fn deref(&self) -> &Ed25519Identity {
        &self.ed25519
    }
}

impl std::fmt::Debug for AgentSigningIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentSigningIdentity")
            .field("ed25519", &self.ed25519)
            .field("hybrid", &self.hybrid)
            .finish()
    }
}

fn profile_transcript(canonical_binding: &[u8]) -> Vec<u8> {
    prefixed(PROFILE_CONTEXT, canonical_binding)
}

fn prefixed(context: &str, body: &[u8]) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(context.len() + body.len());
    transcript.extend_from_slice(context.as_bytes());
    transcript.extend_from_slice(body);
    transcript
}

/// Verifies a profile schema 4 binding signature by the hybrid key the profile names.
pub fn verify_hybrid_profile_binding(
    publication: &SigningKeyPublication,
    canonical_binding: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify_own_hybrid(
        publication,
        PROFILE_CONTEXT,
        &profile_transcript(canonical_binding),
        signature,
    )
}

/// Verifies a browser pairing recovery record by the Agent's own hybrid key.
pub fn verify_hybrid_browser_pairing_state(
    publication: &SigningKeyPublication,
    canonical_state: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify_own_hybrid(
        publication,
        BROWSER_PAIRING_STATE_CONTEXT,
        &prefixed(BROWSER_PAIRING_STATE_CONTEXT, canonical_state),
        signature,
    )
}

fn verify_own_hybrid(
    publication: &SigningKeyPublication,
    context: &str,
    transcript: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let pinned = PinnedSigningKey {
        signature_suite_id: publication.signature_suite_id.clone(),
        key_kind: publication.key_kind,
        key_version: publication.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(
            publication
                .fingerprint()
                .map_err(|_| CryptoError::InvalidEncoding)?,
        ),
    };
    if publication.signature_suite_id != SIGNATURE_SUITE_ED25519_MLDSA65_V1
        || publication.key_kind != AGENT_SIGNING_KEY_KIND
        || publication.key_version != AGENT_HYBRID_SIGNING_KEY_VERSION
    {
        return Err(CryptoError::UnsupportedSuite);
    }
    verify_with_suite(
        &pinned,
        publication,
        SIGNATURE_SUITE_ED25519_MLDSA65_V1,
        &URL_SAFE_NO_PAD.encode(signature),
        context,
        transcript,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)
}

/// The statement the Ed25519 key (keyVersion 1) signs for its hybrid successor:
///
/// `ASCII("palladin.agent-signing-key-continuity.v1") || 0x00 || u16be(2) || subjectId[16] ||
/// previousFingerprint[32] || u16be(len) || ASCII(nextSuiteId) || u32be(nextKeyVersion) ||
/// nextFingerprint[32]`
///
/// Fingerprints are signature-suite v1 fingerprints of key kind 2. The subject is the Agent id for
/// a rotation and the pairing id for browser pairing.
pub fn signing_key_continuity_statement(
    subject_id: &[u8; 16],
    previous_ed25519_public_key: &[u8; 32],
    next: &SigningKeyPublication,
) -> Result<Vec<u8>, CryptoError> {
    let previous = SigningKeyPublication {
        signature_suite_id: SIGNATURE_SUITE_ED25519_V1.to_owned(),
        key_kind: AGENT_SIGNING_KEY_KIND,
        key_version: AGENT_ED25519_SIGNING_KEY_VERSION,
        public_key: URL_SAFE_NO_PAD.encode(previous_ed25519_public_key),
    }
    .fingerprint()
    .map_err(|_| CryptoError::InvalidEncoding)?;
    let next_fingerprint = next
        .fingerprint()
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let suite = next.signature_suite_id.as_bytes();
    let suite_length = u16::try_from(suite.len()).map_err(|_| CryptoError::InvalidLength)?;
    let mut statement =
        Vec::with_capacity(CONTINUITY_DOMAIN.len() + 2 + 16 + 32 + 2 + suite.len() + 4 + 32);
    statement.extend_from_slice(CONTINUITY_DOMAIN);
    statement.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    statement.extend_from_slice(subject_id);
    statement.extend_from_slice(&previous);
    statement.extend_from_slice(&suite_length.to_be_bytes());
    statement.extend_from_slice(suite);
    statement.extend_from_slice(&next.key_version.to_be_bytes());
    statement.extend_from_slice(&next_fingerprint);
    Ok(statement)
}

impl Ed25519Identity {
    pub fn sign_signing_key_continuity(
        &self,
        subject_id: &[u8; 16],
        next: &HybridSigningIdentity,
    ) -> Result<[u8; 64], CryptoError> {
        Ok(self.sign(&signing_key_continuity_statement(
            subject_id,
            self.public_key(),
            &next.publication(),
        )?))
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    use super::{
        HybridSigningIdentity, signing_key_continuity_statement, verify_hybrid_profile_binding,
    };
    use crate::Ed25519Identity;

    #[test]
    fn hybrid_identity_round_trips_and_redacts() {
        let identity = HybridSigningIdentity::generate().expect("hybrid");
        let restored =
            HybridSigningIdentity::from_secure_storage(identity.secure_storage_bytes().to_vec())
                .expect("restore");
        assert_eq!(restored.public_key(), identity.public_key());
        assert_eq!(identity.public_key().len(), 1984);
        assert!(format!("{identity:?}").contains("[REDACTED]"));
        assert!(HybridSigningIdentity::from_secure_storage(vec![1; 32]).is_err());
    }

    #[test]
    fn continuity_statement_matches_the_backend_layout_and_is_signed_by_ed25519() {
        let ed25519 = Ed25519Identity::from_seed(vec![9; 32]).expect("Ed25519");
        let hybrid = HybridSigningIdentity::from_secure_storage(vec![3; 64]).expect("hybrid");
        let subject = [0x11; 16];
        let statement =
            signing_key_continuity_statement(&subject, ed25519.public_key(), &hybrid.publication())
                .expect("statement");
        assert!(statement.starts_with(b"palladin.agent-signing-key-continuity.v1\0\0\x02"));
        assert_eq!(statement.len(), 41 + 2 + 16 + 32 + 2 + 27 + 4 + 32);
        assert_eq!(
            &statement[statement.len() - 36..statement.len() - 32],
            &[0, 0, 0, 2]
        );
        let signature = ed25519
            .sign_signing_key_continuity(&subject, &hybrid)
            .expect("sign");
        VerifyingKey::from_bytes(ed25519.public_key())
            .expect("key")
            .verify(&statement, &Signature::from_bytes(&signature))
            .expect("continuity");
        let other = signing_key_continuity_statement(
            &[0x12; 16],
            ed25519.public_key(),
            &hybrid.publication(),
        )
        .expect("statement");
        assert!(
            VerifyingKey::from_bytes(ed25519.public_key())
                .expect("key")
                .verify(&other, &Signature::from_bytes(&signature))
                .is_err()
        );
    }

    #[test]
    fn key_roles_never_substitute_for_each_other() {
        let signing = super::AgentSigningIdentity::new(
            Ed25519Identity::from_seed(vec![9; 32]).expect("Ed25519"),
            Some(HybridSigningIdentity::generate().expect("hybrid")),
        );
        let hybrid = signing.hybrid().expect("hybrid");
        let hybrid_ed25519: [u8; 32] = hybrid.public_key()[1952..].try_into().expect("component");
        assert_ne!(&hybrid_ed25519, signing.public_key());
        // Frozen structures are signed by the Ed25519 key, never by the hybrid key's component.
        let frozen = signing.sign_profile_binding(b"frozen");
        assert!(crate::verify_profile_binding(signing.public_key(), b"frozen", &frozen).is_ok());
        assert!(crate::verify_profile_binding(&hybrid_ed25519, b"frozen", &frozen).is_err());
        // A hybrid profile signature never verifies as an Ed25519 binding and vice versa.
        let hybrid_signature = hybrid.sign_profile_binding(b"frozen").expect("hybrid");
        assert!(verify_hybrid_profile_binding(&hybrid.publication(), b"frozen", &frozen).is_err());
        let stripped: [u8; 64] = hybrid_signature[3309..].try_into().expect("component");
        assert!(crate::verify_profile_binding(&hybrid_ed25519, b"frozen", &stripped).is_err());
    }

    #[test]
    fn browser_pairing_state_has_its_own_hybrid_domain() {
        let hybrid = HybridSigningIdentity::generate().expect("hybrid");
        let signature = hybrid
            .sign_browser_pairing_state(b"pairing state")
            .expect("sign");
        super::verify_hybrid_browser_pairing_state(
            &hybrid.publication(),
            b"pairing state",
            &signature,
        )
        .expect("pairing state");
        assert!(
            super::verify_hybrid_browser_pairing_state(&hybrid.publication(), b"other", &signature)
                .is_err()
        );
        assert!(
            verify_hybrid_profile_binding(&hybrid.publication(), b"pairing state", &signature)
                .is_err()
        );
    }

    #[test]
    fn profile_binding_is_hybrid_signed_and_detects_tampering() {
        let hybrid = HybridSigningIdentity::generate().expect("hybrid");
        let signature = hybrid.sign_profile_binding(b"binding").expect("sign");
        assert_eq!(signature.len(), 3373);
        verify_hybrid_profile_binding(&hybrid.publication(), b"binding", &signature)
            .expect("valid");
        assert!(
            verify_hybrid_profile_binding(&hybrid.publication(), b"tampered", &signature).is_err()
        );
        let other = HybridSigningIdentity::generate().expect("other");
        assert!(
            verify_hybrid_profile_binding(&other.publication(), b"binding", &signature).is_err()
        );
    }
}
