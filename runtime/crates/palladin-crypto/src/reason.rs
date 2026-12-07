use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretBox};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AgentSigningIdentity, CryptoError, EnvelopeBinding, EnvelopeDescriptor, EnvelopePurpose,
    EnvelopeScope, PROTOCOL_VERSION, RecipientKeyKind, RecipientPublicKey, VAULT_XCHACHA_V1,
    WrapperContext, WrapperPurpose, XChaChaVaultSuite,
};

const ENCRYPTED_REASON_CONTEXT: &str = "PLDNV2SIG:ENCRYPTED-REASON:";
const MAXIMUM_REASON_PAYLOAD_BYTES: usize = 4_096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedReasonEnvelope {
    pub descriptor: EncryptedReasonDescriptor,
    pub encoded_suite_payload: String,
    pub wrapped_reason_dek: WrappedReasonDek,
    /// The hybrid signing key that signed the reason; both absent in the frozen Ed25519 format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_suite_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_signing_key_version: Option<u32>,
    pub agent_signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedReasonDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    pub purpose: String,
    pub scope: EncryptedReasonScope,
    pub resource_revision: String,
    pub key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_key_generation: Option<u32>,
    pub binding: EncryptedReasonBinding,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedReasonScope {
    pub organization_id: String,
    pub vault_id: String,
    pub entry_id: String,
    pub grant_or_request_id: String,
    pub agent_id: String,
    // palladin-protocol 942f3bb: an absent descriptor field is omitted, never sent as null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedReasonBinding {
    pub wrapper_suite_id: String,
    pub recipient_key_version: u32,
    pub recipient_key_fingerprint: String,
    pub requested_methods: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedReasonDek {
    pub descriptor: ReasonWrapperDescriptor,
    pub encoded_sealed_key_package: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReasonWrapperDescriptor {
    pub protocol_version: u16,
    pub wrapper_suite_id: String,
    pub purpose: String,
    pub scope: EncryptedReasonScope,
    pub resource_revision: String,
    pub wrapped_key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_key_generation: Option<u32>,
    pub recipient_key_kind: String,
    pub recipient_key_version: u32,
    pub recipient_fingerprint: String,
    pub parent_descriptor_hash: String,
}

#[derive(Clone, Debug)]
pub struct EncryptedReasonContext {
    pub organization_id: Uuid,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub grant_request_id: Uuid,
    pub agent_id: Uuid,
    pub request_revision: u64,
    pub reason_key_version: u32,
    pub agent_message_key_version: u32,
    pub member_key_generation: u32,
    pub requested_methods: u16,
    /// The Vault message key and the suite its signed Vault manifest publishes for it.
    pub recipient_agent_message_public_key: RecipientPublicKey,
    pub recipient_agent_message_key_fingerprint: [u8; 32],
}

#[derive(Serialize)]
struct ReasonPlaintext<'a> {
    reason: &'a str,
}

pub fn encrypt_reason(
    reason: &str,
    context: EncryptedReasonContext,
    signer: &AgentSigningIdentity,
) -> Result<EncryptedReasonEnvelope, CryptoError> {
    let reason = reason.trim();
    if reason.is_empty()
        || context.request_revision == 0
        || context.reason_key_version == 0
        || context.agent_message_key_version == 0
        || context.member_key_generation == 0
        || context.requested_methods == 0
    {
        return Err(CryptoError::InvalidProfile);
    }
    let recipient = &context.recipient_agent_message_public_key;
    if !recipient.can_seal() {
        return Err(CryptoError::KeyMigrationPending);
    }
    let wrapper_suite_id = recipient.suite_id();
    if recipient.fingerprint(RecipientKeyKind::VaultAgentMessage)
        != context.recipient_agent_message_key_fingerprint
    {
        return Err(CryptoError::AuthenticationFailed);
    }

    let scope = EnvelopeScope {
        organization_id: *context.organization_id.as_bytes(),
        vault_id: *context.vault_id.as_bytes(),
        entry_id: Some(*context.entry_id.as_bytes()),
        grant_or_request_id: Some(*context.grant_request_id.as_bytes()),
        agent_id: Some(*context.agent_id.as_bytes()),
        member_id: None,
    };
    let descriptor = EnvelopeDescriptor {
        protocol_version: PROTOCOL_VERSION,
        crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
        purpose: EnvelopePurpose::EncryptedReason,
        scope: scope.clone(),
        resource_revision: context.request_revision,
        key_version: context.reason_key_version,
        member_key_generation: Some(context.member_key_generation),
        binding: EnvelopeBinding::Reason {
            wrapper_suite_id: wrapper_suite_id.to_owned(),
            agent_message_key_version: context.agent_message_key_version,
            recipient_vault_message_key_fingerprint: context
                .recipient_agent_message_key_fingerprint,
            requested_methods: context.requested_methods,
        },
    };
    let descriptor_bytes = descriptor.canonical_aad()?;
    let parent_descriptor_hash: [u8; 32] = Sha256::digest(&descriptor_bytes).into();
    let wrapper_context = WrapperContext {
        protocol_version: PROTOCOL_VERSION,
        wrapper_suite_id: wrapper_suite_id.to_owned(),
        purpose: WrapperPurpose::ReasonDek,
        scope,
        resource_revision: context.request_revision,
        wrapped_key_version: context.reason_key_version,
        member_key_generation: Some(context.member_key_generation),
        recipient_key_kind: RecipientKeyKind::VaultAgentMessage,
        recipient_key_version: context.agent_message_key_version,
        recipient_fingerprint: context.recipient_agent_message_key_fingerprint,
        parent_descriptor_hash: Some(parent_descriptor_hash),
    };

    let mut dek_bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(dek_bytes.as_mut()).map_err(|_| CryptoError::RandomGenerationFailed)?;
    let dek = SecretBox::new(Box::new(*dek_bytes));
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&ReasonPlaintext { reason })
            .map_err(|_| CryptoError::InvalidEncoding)?,
    );
    if plaintext.len().saturating_add(16) > MAXIMUM_REASON_PAYLOAD_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let payload_key = XChaChaVaultSuite::derive_key(dek.expose_secret(), &descriptor)?;
    let payload = XChaChaVaultSuite::seal(&payload_key, &plaintext, &descriptor_bytes)?;
    let wrapped = wrapper_context.seal(&dek, recipient)?;
    let signing_key = signer.structure_signing_key();
    let transcript = encrypted_reason_signature_transcript(
        signing_key,
        &descriptor_bytes,
        payload.as_bytes(),
        wrapper_suite_id,
        wrapped.as_bytes(),
    )?;
    let agent_signature = signer.sign_structure(ENCRYPTED_REASON_CONTEXT, &transcript)?;

    let serialized_scope = EncryptedReasonScope {
        organization_id: context.organization_id.to_string(),
        vault_id: context.vault_id.to_string(),
        entry_id: context.entry_id.to_string(),
        grant_or_request_id: context.grant_request_id.to_string(),
        agent_id: context.agent_id.to_string(),
        member_id: None,
    };
    let recipient_fingerprint =
        URL_SAFE_NO_PAD.encode(context.recipient_agent_message_key_fingerprint);
    let revision = context.request_revision.to_string();
    Ok(EncryptedReasonEnvelope {
        descriptor: EncryptedReasonDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: "encryptedReason".to_owned(),
            scope: serialized_scope.clone(),
            resource_revision: revision.clone(),
            key_version: context.reason_key_version,
            member_key_generation: Some(context.member_key_generation),
            binding: EncryptedReasonBinding {
                wrapper_suite_id: wrapper_suite_id.to_owned(),
                recipient_key_version: context.agent_message_key_version,
                recipient_key_fingerprint: recipient_fingerprint.clone(),
                requested_methods: context.requested_methods,
            },
        },
        encoded_suite_payload: URL_SAFE_NO_PAD.encode(payload.as_bytes()),
        wrapped_reason_dek: WrappedReasonDek {
            descriptor: ReasonWrapperDescriptor {
                protocol_version: PROTOCOL_VERSION,
                wrapper_suite_id: wrapper_suite_id.to_owned(),
                purpose: "reasonDek".to_owned(),
                scope: serialized_scope,
                resource_revision: revision,
                wrapped_key_version: context.reason_key_version,
                member_key_generation: Some(context.member_key_generation),
                recipient_key_kind: "vaultAgentMessage".to_owned(),
                recipient_key_version: context.agent_message_key_version,
                recipient_fingerprint,
                parent_descriptor_hash: URL_SAFE_NO_PAD.encode(parent_descriptor_hash),
            },
            encoded_sealed_key_package: URL_SAFE_NO_PAD.encode(wrapped.as_bytes()),
        },
        signature_suite_id: signing_key.map(|(suite, _)| suite.to_owned()),
        agent_signing_key_version: signing_key.map(|(_, key_version)| key_version),
        agent_signature: URL_SAFE_NO_PAD.encode(agent_signature),
    })
}

/// `context || u16be(2) || [u16be(len) || suite || u32be(keyVersion)] || descriptorAad ||
/// payload || u16be(len) || wrapperSuiteId || wrapper`; the bracketed signing key is present only
/// in the hybrid format (agent-structure-signatures v1).
pub fn encrypted_reason_signature_transcript(
    signing_key: Option<(&str, u32)>,
    descriptor: &[u8],
    payload: &[u8],
    wrapper_suite_id: &str,
    wrapper: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let suite = wrapper_suite_id.as_bytes();
    let suite_length = u16::try_from(suite.len()).map_err(|_| CryptoError::InvalidLength)?;
    let mut transcript = Vec::with_capacity(
        ENCRYPTED_REASON_CONTEXT.len()
            + 2
            + 64
            + descriptor.len()
            + payload.len()
            + 2
            + suite.len()
            + wrapper.len(),
    );
    transcript.extend_from_slice(ENCRYPTED_REASON_CONTEXT.as_bytes());
    transcript.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    if let Some((signature_suite_id, key_version)) = signing_key {
        let signature_suite = signature_suite_id.as_bytes();
        let length =
            u16::try_from(signature_suite.len()).map_err(|_| CryptoError::InvalidLength)?;
        transcript.extend_from_slice(&length.to_be_bytes());
        transcript.extend_from_slice(signature_suite);
        transcript.extend_from_slice(&key_version.to_be_bytes());
    }
    transcript.extend_from_slice(descriptor);
    transcript.extend_from_slice(payload);
    transcript.extend_from_slice(&suite_length.to_be_bytes());
    transcript.extend_from_slice(suite);
    transcript.extend_from_slice(wrapper);
    Ok(transcript)
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    use super::*;
    use crate::{
        AgentSigningAuthority, Ed25519Identity, EncodedSuitePayload, EncryptionIdentity,
        HybridSigningIdentity, hybrid_signing::verify_agent_structure,
    };

    fn frozen_signer() -> AgentSigningIdentity {
        AgentSigningIdentity::new(Ed25519Identity::from_seed(vec![9; 32]).unwrap(), None)
    }

    fn context(recipient: &EncryptionIdentity) -> EncryptedReasonContext {
        EncryptedReasonContext {
            organization_id: Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            vault_id: Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            entry_id: Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
            grant_request_id: Uuid::parse_str("77777777-7777-4777-8777-777777777777").unwrap(),
            agent_id: Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap(),
            request_revision: 1,
            reason_key_version: 1,
            agent_message_key_version: 4,
            member_key_generation: 4,
            requested_methods: 1,
            recipient_agent_message_public_key: recipient.recipient_public_key(),
            recipient_agent_message_key_fingerprint: recipient
                .fingerprint(RecipientKeyKind::VaultAgentMessage),
        }
    }

    #[test]
    fn wire_envelope_omits_absent_scope_fields_instead_of_sending_null() {
        let signer = frozen_signer();
        let recipient = EncryptionIdentity::generate().unwrap();
        let envelope = encrypt_reason("reason", context(&recipient), &signer).unwrap();
        let json = serde_json::to_value(&envelope).unwrap();
        for descriptor in [&json["descriptor"], &json["wrappedReasonDek"]["descriptor"]] {
            assert!(descriptor["scope"].get("memberId").is_none());
        }
        assert!(!serde_json::to_string(&envelope).unwrap().contains("null"));
    }

    #[test]
    fn reason_seals_to_the_published_suite_and_never_to_a_legacy_key() {
        assert_reason_round_trips(&EncryptionIdentity::generate().unwrap());
        let legacy = EncryptionIdentity::from_legacy_storage(vec![7; 32]).unwrap();
        let signer = frozen_signer();
        assert_eq!(
            encrypt_reason("reason", context(&legacy), &signer),
            Err(CryptoError::KeyMigrationPending)
        );
    }

    fn assert_reason_round_trips(recipient: &EncryptionIdentity) {
        let signer = frozen_signer();
        let context = context(recipient);
        let canary = "Need access to the synthetic credential";
        let envelope = encrypt_reason(canary, context.clone(), &signer).unwrap();
        let json = serde_json::to_string(&envelope).unwrap();
        assert!(!json.contains(canary));
        assert!(json.contains("\"purpose\":\"encryptedReason\""));
        assert!(json.contains("\"recipientKeyKind\":\"vaultAgentMessage\""));
        assert_eq!(
            envelope.wrapped_reason_dek.descriptor.wrapper_suite_id,
            recipient.suite_id()
        );

        let descriptor = EnvelopeDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: EnvelopePurpose::EncryptedReason,
            scope: EnvelopeScope {
                organization_id: *context.organization_id.as_bytes(),
                vault_id: *context.vault_id.as_bytes(),
                entry_id: Some(*context.entry_id.as_bytes()),
                grant_or_request_id: Some(*context.grant_request_id.as_bytes()),
                agent_id: Some(*context.agent_id.as_bytes()),
                member_id: None,
            },
            resource_revision: 1,
            key_version: 1,
            member_key_generation: Some(4),
            binding: EnvelopeBinding::Reason {
                wrapper_suite_id: recipient.suite_id().to_owned(),
                agent_message_key_version: 4,
                recipient_vault_message_key_fingerprint: context
                    .recipient_agent_message_key_fingerprint,
                requested_methods: 1,
            },
        };
        let descriptor_bytes = descriptor.canonical_aad().unwrap();
        let parent_hash: [u8; 32] = Sha256::digest(&descriptor_bytes).into();
        let wrapper_context = WrapperContext {
            protocol_version: 2,
            wrapper_suite_id: recipient.suite_id().to_owned(),
            purpose: WrapperPurpose::ReasonDek,
            scope: descriptor.scope.clone(),
            resource_revision: 1,
            wrapped_key_version: 1,
            member_key_generation: Some(4),
            recipient_key_kind: RecipientKeyKind::VaultAgentMessage,
            recipient_key_version: 4,
            recipient_fingerprint: context.recipient_agent_message_key_fingerprint,
            parent_descriptor_hash: Some(parent_hash),
        };
        let wrapped = URL_SAFE_NO_PAD
            .decode(&envelope.wrapped_reason_dek.encoded_sealed_key_package)
            .unwrap();
        let dek = wrapper_context.open(&wrapped, recipient).unwrap();
        let payload = EncodedSuitePayload::from_bytes(
            URL_SAFE_NO_PAD
                .decode(&envelope.encoded_suite_payload)
                .unwrap(),
        )
        .unwrap();
        let payload_key = XChaChaVaultSuite::derive_key(dek.expose_secret(), &descriptor).unwrap();
        let plaintext = XChaChaVaultSuite::open(&payload_key, &payload, &descriptor_bytes).unwrap();
        let expected = Zeroizing::new(format!(r#"{{"reason":"{canary}"}}"#).into_bytes());
        let expected_bytes: &[u8] = expected.as_ref();
        let plaintext_matches = plaintext.expose_secret() == expected_bytes;
        assert!(plaintext_matches, "decrypted reason fixture diverged");

        assert_eq!(envelope.signature_suite_id, None);
        assert_eq!(envelope.agent_signing_key_version, None);
        let mut transcript = ENCRYPTED_REASON_CONTEXT.as_bytes().to_vec();
        transcript.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        transcript.extend_from_slice(&descriptor_bytes);
        transcript.extend_from_slice(payload.as_bytes());
        transcript.extend_from_slice(&(recipient.suite_id().len() as u16).to_be_bytes());
        transcript.extend_from_slice(recipient.suite_id().as_bytes());
        transcript.extend_from_slice(&wrapped);
        let signature =
            Signature::from_slice(&URL_SAFE_NO_PAD.decode(envelope.agent_signature).unwrap())
                .unwrap();
        VerifyingKey::from_bytes(signer.public_key())
            .unwrap()
            .verify(&transcript, &signature)
            .unwrap();
    }

    #[test]
    fn current_reason_contract_rejects_wrong_recipient_and_oversize_reason() {
        let recipient = EncryptionIdentity::generate().unwrap();
        let signer = frozen_signer();
        let mut invalid = context(&recipient);
        invalid.recipient_agent_message_key_fingerprint = [1; 32];
        assert_eq!(
            encrypt_reason("reason", invalid, &signer),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            encrypt_reason(&"x".repeat(4_096), context(&recipient), &signer),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn hybrid_agent_signs_the_reason_with_its_registered_hybrid_key() {
        let recipient = EncryptionIdentity::generate().unwrap();
        let ed25519 = Ed25519Identity::from_seed(vec![9; 32]).unwrap();
        let ed25519_public_key = *ed25519.public_key();
        let signer =
            AgentSigningIdentity::new(ed25519, Some(HybridSigningIdentity::generate().unwrap()));
        let envelope = encrypt_reason("reason", context(&recipient), &signer).unwrap();
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["signatureSuiteId"], "palladin-ed25519-mldsa65-v1");
        assert_eq!(json["agentSigningKeyVersion"], 2);
        let signature = URL_SAFE_NO_PAD.decode(&envelope.agent_signature).unwrap();
        assert_eq!(signature.len(), 3373);

        let descriptor_bytes = reason_descriptor_bytes(&envelope);
        let payload = URL_SAFE_NO_PAD
            .decode(&envelope.encoded_suite_payload)
            .unwrap();
        let wrapper = URL_SAFE_NO_PAD
            .decode(&envelope.wrapped_reason_dek.encoded_sealed_key_package)
            .unwrap();
        let transcript = |signing_key| {
            encrypted_reason_signature_transcript(
                signing_key,
                &descriptor_bytes,
                &payload,
                recipient.suite_id(),
                &wrapper,
            )
            .unwrap()
        };
        let publication = signer.hybrid().unwrap().publication();
        let authority = AgentSigningAuthority {
            ed25519: &ed25519_public_key,
            hybrid: Some(&publication),
        };
        let versioned = Some(("palladin-ed25519-mldsa65-v1", 2));
        verify_agent_structure(
            authority,
            versioned,
            &signature,
            ENCRYPTED_REASON_CONTEXT,
            &transcript(versioned),
        )
        .expect("hybrid reason");
        // The signing key is bound: the frozen layout, another version or no hybrid key fail.
        for (authority, versioned, transcript) in [
            (authority, None, transcript(None)),
            (
                authority,
                Some(("palladin-ed25519-mldsa65-v1", 1)),
                transcript(Some(("palladin-ed25519-mldsa65-v1", 1))),
            ),
            (
                authority,
                Some(("palladin-ed25519-v1", 2)),
                transcript(Some(("palladin-ed25519-v1", 2))),
            ),
            (
                AgentSigningAuthority {
                    ed25519: &ed25519_public_key,
                    hybrid: None,
                },
                versioned,
                transcript(versioned),
            ),
        ] {
            assert!(
                verify_agent_structure(
                    authority,
                    versioned,
                    &signature,
                    ENCRYPTED_REASON_CONTEXT,
                    &transcript
                )
                .is_err()
            );
        }
    }

    fn reason_descriptor_bytes(envelope: &EncryptedReasonEnvelope) -> Vec<u8> {
        let fingerprint: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&envelope.descriptor.binding.recipient_key_fingerprint)
            .unwrap()
            .try_into()
            .unwrap();
        let context = context(&EncryptionIdentity::generate().unwrap());
        EnvelopeDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: EnvelopePurpose::EncryptedReason,
            scope: EnvelopeScope {
                organization_id: *context.organization_id.as_bytes(),
                vault_id: *context.vault_id.as_bytes(),
                entry_id: Some(*context.entry_id.as_bytes()),
                grant_or_request_id: Some(*context.grant_request_id.as_bytes()),
                agent_id: Some(*context.agent_id.as_bytes()),
                member_id: None,
            },
            resource_revision: 1,
            key_version: 1,
            member_key_generation: Some(4),
            binding: EnvelopeBinding::Reason {
                wrapper_suite_id: envelope.descriptor.binding.wrapper_suite_id.clone(),
                agent_message_key_version: 4,
                recipient_vault_message_key_fingerprint: fingerprint,
                requested_methods: 1,
            },
        }
        .canonical_aad()
        .unwrap()
    }
}
