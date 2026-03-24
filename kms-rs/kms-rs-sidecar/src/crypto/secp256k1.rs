//! secp256k1 DER encoding/decoding and software-path signature verification.
//!
//! The `Verify` RPC uses this module to verify ECDSA signatures in software
//! using the public key returned by `GenerateKey`, avoiding an HSM round-trip
//! for verification-only operations.

use k256::ecdsa::{Signature, VerifyingKey};
use k256::pkcs8::DecodePublicKey;

use crate::backends::KmsError;

/// Verify a secp256k1 ECDSA signature against a DER-encoded SubjectPublicKeyInfo.
///
/// `public_key_der` must be a DER SubjectPublicKeyInfo with OID 1.3.132.0.10.
/// `message_hash` must be exactly 32 bytes (pre-hashed with SHA-256).
/// `signature_der` must be a DER-encoded ECDSA (r, s) signature.
///
/// Returns `Ok(true)` on valid signature, `Ok(false)` on invalid, `Err` on malformed input.
///
/// Exposed for the CloudHSM backend's software-path verify fallback and for
/// integration tests. Not called from the SoftHSM2 backend because SoftHSM2
/// supports CKM_ECDSA directly.
// Dead code allowed: this is a public API function used by integration tests and
// by the CloudHSM verify fallback path in production; removing it would break
// callers outside this crate.
#[allow(dead_code)]
pub fn verify_ecdsa(
    public_key_der: &[u8],
    message_hash: &[u8],
    signature_der: &[u8],
) -> Result<bool, KmsError> {
    if message_hash.len() != 32 {
        return Err(KmsError::InvalidMessageHash(message_hash.len()));
    }

    let verifying_key = VerifyingKey::from_public_key_der(public_key_der).map_err(|e| {
        KmsError::Pkcs11Internal { rv: 0, msg: format!("invalid DER public key: {e}") }
    })?;

    let signature = Signature::from_der(signature_der).map_err(|e| {
        KmsError::Pkcs11Internal { rv: 0, msg: format!("invalid DER signature: {e}") }
    })?;

    // The k256 VerifyingKey::verify method takes the raw message bytes and hashes
    // internally. Since the caller passes a pre-computed SHA-256 hash, we wrap it
    // in a prehash verifier.
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    match verifying_key.verify_prehash(message_hash, &signature) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_rejects_malformed_pubkey() {
        let result = verify_ecdsa(b"not-der", &[0u8; 32], b"not-sig");
        assert!(result.is_err(), "malformed DER public key must return Err");
    }

    #[test]
    fn test_verify_rejects_wrong_hash_length() {
        let result = verify_ecdsa(&[0u8; 64], &[0u8; 16], &[0u8; 64]);
        assert!(
            matches!(result, Err(KmsError::InvalidMessageHash(16))),
            "wrong hash length must return InvalidMessageHash"
        );
    }
}
