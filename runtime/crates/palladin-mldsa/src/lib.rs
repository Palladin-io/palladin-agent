//! ML-DSA-65 (FIPS 204) with a caller-supplied context string, backed by AWS-LC.
//!
//! RFC 10073 composite signatures sign with the composite label as the ML-DSA context, but
//! aws-lc-rs 1.19 signs and verifies only with the empty context. This crate is the workspace's
//! only `unsafe` code and calls the same AWS-LC build that aws-lc-rs links. Replace it with the
//! safe aws-lc-rs API once that API accepts a context string.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::ptr::{self, NonNull};
use std::sync::Once;

use aws_lc_sys::{
    CRYPTO_library_init, EVP_DigestSign, EVP_DigestSignInit, EVP_DigestVerify,
    EVP_DigestVerifyInit, EVP_MD_CTX, EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_PKEY,
    EVP_PKEY_CTX_set_signature_context, EVP_PKEY_free, EVP_PKEY_get_raw_public_key,
    EVP_PKEY_pqdsa_new_raw_private_key, EVP_PKEY_pqdsa_new_raw_public_key, NID_MLDSA65,
};

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MlDsaError {
    #[error("invalid ML-DSA-65 seed length")]
    InvalidSeed,
    #[error("ML-DSA context exceeds 255 bytes")]
    InvalidContext,
    #[error("ML-DSA-65 operation failed")]
    OperationFailed,
}

/// An ML-DSA-65 key pair expanded inside AWS-LC from its 32-byte FIPS 204 seed. AWS-LC
/// cleanses the expanded key when it frees the allocation; it is never copied into Rust memory.
pub struct SigningKey {
    pkey: Pkey,
}

impl SigningKey {
    /// FIPS 204 `ML-DSA.KeyGen_internal(ξ)`: the same seed always yields the same key pair.
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsaError> {
        if seed.len() != SEED_BYTES {
            return Err(MlDsaError::InvalidSeed);
        }
        init();
        // SAFETY: `seed` is a live slice of exactly `seed.len()` readable bytes; AWS-LC copies
        // it and returns an owned EVP_PKEY or null, which `Pkey::new` rejects.
        let pkey = Pkey::new(unsafe {
            EVP_PKEY_pqdsa_new_raw_private_key(NID_MLDSA65, seed.as_ptr(), seed.len())
        })?;
        Ok(Self { pkey })
    }

    /// The raw FIPS 204 public key encoding.
    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_BYTES], MlDsaError> {
        let mut public_key = [0u8; PUBLIC_KEY_BYTES];
        let mut length = public_key.len();
        // SAFETY: `pkey` is a valid owned EVP_PKEY; `public_key` is writable for `length` bytes
        // and AWS-LC writes at most `length` bytes, updating `length` with the written size.
        let status = unsafe {
            EVP_PKEY_get_raw_public_key(self.pkey.as_ptr(), public_key.as_mut_ptr(), &mut length)
        };
        if status != 1 || length != PUBLIC_KEY_BYTES {
            return Err(MlDsaError::OperationFailed);
        }
        Ok(public_key)
    }

    /// Pure ML-DSA-65 `Sign(sk, message, context)`, hedged with AWS-LC's system randomness.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, MlDsaError> {
        check_context(context)?;
        let digest = DigestContext::new()?;
        let mut pkey_context = ptr::null_mut();
        // SAFETY: `digest` and `pkey` are valid owned objects. AWS-LC takes its own reference to
        // `pkey`; `pkey_context` is owned by `digest` and is not freed separately.
        let status = unsafe {
            EVP_DigestSignInit(
                digest.as_ptr(),
                &mut pkey_context,
                ptr::null(),
                ptr::null_mut(),
                self.pkey.as_ptr(),
            )
        };
        if status != 1 {
            return Err(MlDsaError::OperationFailed);
        }
        set_context(pkey_context, context)?;
        let mut signature = vec![0u8; SIGNATURE_BYTES];
        let mut length = signature.len();
        // SAFETY: `digest` was initialised for signing; `signature` is writable for `length`
        // bytes and `message` is readable for `message.len()` bytes.
        let status = unsafe {
            EVP_DigestSign(
                digest.as_ptr(),
                signature.as_mut_ptr(),
                &mut length,
                message.as_ptr(),
                message.len(),
            )
        };
        if status != 1 || length != SIGNATURE_BYTES {
            return Err(MlDsaError::OperationFailed);
        }
        Ok(signature)
    }
}

/// Pure ML-DSA-65 `Verify(pk, message, signature, context)`. Any malformed input fails closed.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_BYTES
        || signature.len() != SIGNATURE_BYTES
        || check_context(context).is_err()
    {
        return false;
    }
    init();
    // SAFETY: `public_key` is a live slice of exactly `public_key.len()` readable bytes; AWS-LC
    // copies it and returns an owned EVP_PKEY or null, which `Pkey::new` rejects.
    let Ok(pkey) = Pkey::new(unsafe {
        EVP_PKEY_pqdsa_new_raw_public_key(NID_MLDSA65, public_key.as_ptr(), public_key.len())
    }) else {
        return false;
    };
    let Ok(digest) = DigestContext::new() else {
        return false;
    };
    let mut pkey_context = ptr::null_mut();
    // SAFETY: as in `SigningKey::sign`; `pkey_context` is owned by `digest`.
    let status = unsafe {
        EVP_DigestVerifyInit(
            digest.as_ptr(),
            &mut pkey_context,
            ptr::null(),
            ptr::null_mut(),
            pkey.as_ptr(),
        )
    };
    if status != 1 || set_context(pkey_context, context).is_err() {
        return false;
    }
    // SAFETY: `digest` was initialised for verification; both slices are readable for their
    // lengths and AWS-LC does not retain them.
    let status = unsafe {
        EVP_DigestVerify(
            digest.as_ptr(),
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
        )
    };
    status == 1
}

fn init() {
    static INIT: Once = Once::new();
    // SAFETY: library initialisation takes no arguments and is idempotent; `Once` runs it once.
    INIT.call_once(|| unsafe { CRYPTO_library_init() });
}

fn check_context(context: &[u8]) -> Result<(), MlDsaError> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(MlDsaError::InvalidContext);
    }
    Ok(())
}

fn set_context(
    pkey_context: *mut aws_lc_sys::EVP_PKEY_CTX,
    context: &[u8],
) -> Result<(), MlDsaError> {
    if pkey_context.is_null() {
        return Err(MlDsaError::OperationFailed);
    }
    // SAFETY: `pkey_context` is the non-null context just returned by a successful
    // EVP_Digest{Sign,Verify}Init; `context` is readable for its length (≤ 255, checked by the
    // caller) and AWS-LC copies it.
    let status = unsafe {
        EVP_PKEY_CTX_set_signature_context(pkey_context, context.as_ptr(), context.len())
    };
    if status != 1 {
        return Err(MlDsaError::OperationFailed);
    }
    Ok(())
}

struct Pkey(NonNull<EVP_PKEY>);

impl Pkey {
    fn new(pointer: *mut EVP_PKEY) -> Result<Self, MlDsaError> {
        NonNull::new(pointer)
            .map(Self)
            .ok_or(MlDsaError::OperationFailed)
    }

    fn as_ptr(&self) -> *mut EVP_PKEY {
        self.0.as_ptr()
    }
}

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an AWS-LC constructor, is non-null and is freed only here.
        unsafe { EVP_PKEY_free(self.0.as_ptr()) }
    }
}

struct DigestContext(NonNull<EVP_MD_CTX>);

impl DigestContext {
    fn new() -> Result<Self, MlDsaError> {
        // SAFETY: allocation takes no arguments; null is rejected below.
        NonNull::new(unsafe { EVP_MD_CTX_new() })
            .map(Self)
            .ok_or(MlDsaError::OperationFailed)
    }

    fn as_ptr(&self) -> *mut EVP_MD_CTX {
        self.0.as_ptr()
    }
}

impl Drop for DigestContext {
    fn drop(&mut self) {
        // SAFETY: the pointer came from EVP_MD_CTX_new, is non-null and is freed only here; this
        // also frees the EVP_PKEY_CTX it owns and releases its EVP_PKEY reference.
        unsafe { EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    const MESSAGE: &[u8] = b"palladin";

    fn signed() -> ([u8; PUBLIC_KEY_BYTES], Vec<u8>) {
        let key = SigningKey::from_seed(&[7u8; SEED_BYTES]).expect("seed");
        let signature = key.sign(MESSAGE, CONTEXT).expect("sign");
        (key.public_key().expect("public key"), signature)
    }

    #[test]
    fn signs_and_verifies_with_the_context() {
        let (public_key, signature) = signed();
        assert!(verify(&public_key, MESSAGE, CONTEXT, &signature));
    }

    #[test]
    fn rejects_a_different_or_empty_context() {
        let (public_key, signature) = signed();
        assert!(!verify(&public_key, MESSAGE, b"COMPSIG-OTHER", &signature));
        assert!(!verify(&public_key, MESSAGE, b"", &signature));
    }

    #[test]
    fn rejects_a_modified_message_or_signature() {
        let (public_key, mut signature) = signed();
        assert!(!verify(&public_key, b"palladio", CONTEXT, &signature));
        signature[100] ^= 1;
        assert!(!verify(&public_key, MESSAGE, CONTEXT, &signature));
    }

    #[test]
    fn rejects_wrong_lengths() {
        let (public_key, signature) = signed();
        assert!(!verify(&public_key[1..], MESSAGE, CONTEXT, &signature));
        assert!(!verify(&public_key, MESSAGE, CONTEXT, &signature[1..]));
        let mut long = signature.clone();
        long.push(0);
        assert!(!verify(&public_key, MESSAGE, CONTEXT, &long));
        assert!(!verify(&public_key, MESSAGE, &[b'a'; 256], &signature));
        assert_eq!(
            SigningKey::from_seed(&[7u8; 31]).err(),
            Some(MlDsaError::InvalidSeed)
        );
        assert_eq!(
            SigningKey::from_seed(&[7u8; 33]).err(),
            Some(MlDsaError::InvalidSeed)
        );
    }

    #[test]
    fn rejects_an_oversized_signing_context() {
        let key = SigningKey::from_seed(&[7u8; SEED_BYTES]).expect("seed");
        assert_eq!(
            key.sign(MESSAGE, &[b'a'; 256]).err(),
            Some(MlDsaError::InvalidContext)
        );
        assert!(key.sign(MESSAGE, &[b'a'; 255]).is_ok());
    }

    #[test]
    fn the_seed_determines_the_public_key() {
        let first = SigningKey::from_seed(&[1u8; SEED_BYTES]).expect("seed");
        let again = SigningKey::from_seed(&[1u8; SEED_BYTES]).expect("seed");
        let other = SigningKey::from_seed(&[2u8; SEED_BYTES]).expect("seed");
        assert_eq!(first.public_key(), again.public_key());
        assert_ne!(first.public_key(), other.public_key());
    }
}
