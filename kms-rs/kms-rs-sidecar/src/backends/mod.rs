//! HSM backend abstraction.
//!
//! Each backend implements the `HsmBackend` trait. The trait is object-safe
//! so the server can hold `Arc<dyn HsmBackend + Send + Sync>` and dispatch
//! to whichever backend is configured at startup.

use std::future::Future;
use std::pin::Pin;

use thiserror::Error;

pub mod aws_cloudhsm;
// MockBackend is only used in unit tests and integration tests; the module is
// compiled for tests only so the binary does not carry unused test infrastructure.
#[cfg(test)]
pub mod mock;
pub mod securosys;
pub mod soft_hsm;
pub mod thales_luna;

/// KmsError is the structured error type returned by all backend operations.
/// It maps to the proto KmsError message attached to gRPC status details.
/// Some variants are constructed only by specific backends (e.g. CloudHSM, Luna)
/// or by the ceremony coordinator; they are part of the public API contract and
/// must not be removed to satisfy dead_code lint.
#[allow(dead_code)]
#[derive(Debug, Error, Clone)]
pub enum KmsError {
    #[error("key not found: {0}")]
    KeyNotFound(String),
    #[error("HSM unavailable: {0}")]
    HsmUnavailable(String),
    #[error("algorithm unsupported by this backend: {0}")]
    AlgorithmUnsupported(String),
    #[error("derivation path denied by allowlist: {0}")]
    DerivationPathDenied(String),
    #[error("invalid message hash: expected 32 bytes, got {0}")]
    InvalidMessageHash(usize),
    #[error("refresh ceremony in progress for vault {0}")]
    CeremonyInProgress(String),
    #[error("HSM token storage capacity exceeded")]
    SlotFull,
    #[error("PKCS#11 internal error: CKR={rv:#x} {msg}")]
    Pkcs11Internal { rv: u32, msg: String },
}

/// CurveType identifies the elliptic curve for a key operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurveType {
    Secp256k1,
    Ed25519,
}

/// HsmBackend is the trait that all HSM vendor backends implement.
/// Methods are async and return `Result<_, KmsError>`.
///
/// The `dyn HsmBackend` pattern is used so the server can be generic over
/// backend type at compile time via `Arc<dyn HsmBackend + Send + Sync>`.
pub trait HsmBackend: Send + Sync {
    fn generate_key<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        curve: CurveType,
        label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>>;

    fn get_public_key<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>>;

    fn sign<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
        curve: CurveType,
        message_hash: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>>;

    // Verify takes more arguments than the default clippy limit because the gRPC
    // contract requires vault_id, key_id, handle bytes (2), curve, hash, and sig
    // to be passed together — grouping them into a struct would hide the protocol
    // contract at every call site.
    #[allow(clippy::too_many_arguments)]
    fn verify<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
        curve: CurveType,
        message_hash: &'a [u8],
        signature: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, KmsError>> + Send + 'a>>;

    fn derive_child_key<'a>(
        &'a self,
        vault_id: &'a str,
        master_handle_encrypted: &'a [u8],
        master_handle_nonce: &'a [u8],
        curve: CurveType,
        path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>>;

    fn destroy_key<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>>;

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>>;

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>>;
}

/// One level of a BIP32 derivation path.
#[derive(Debug, Clone, Copy)]
pub struct Bip32Level {
    pub index: u32,
    pub hardened: bool,
}

/// Output of a GenerateKey operation.
#[derive(Debug, Clone)]
pub struct GenerateKeyOutput {
    /// AES-256-GCM encrypted PKCS#11 key handle (slot_id || object_handle || label).
    pub key_handle_encrypted: Vec<u8>,
    /// AES-256-GCM nonce for key_handle_encrypted.
    pub key_handle_nonce: Vec<u8>,
    /// DER-encoded SubjectPublicKeyInfo.
    pub public_key_der: Vec<u8>,
}

/// Output of a DeriveChildKey operation.
#[derive(Debug, Clone)]
pub struct DeriveChildKeyOutput {
    /// DER-encoded SubjectPublicKeyInfo of the derived child key.
    pub child_public_key_der: Vec<u8>,
    /// BIP32 chain code for this derived level.
    pub chain_code: Vec<u8>,
}

/// Metadata about the HSM backend.
#[derive(Debug, Clone)]
pub struct HsmInfo {
    pub backend_name: String,
    pub firmware_version: String,
    pub manufacturer: String,
    pub model: String,
    pub fips_level: u32,
    pub supported_curves: Vec<CurveType>,
    pub slot_id: u64,
    pub token_label: String,
}

/// Liveness and readiness status of the sidecar.
#[derive(Debug, Clone)]
pub struct HealthStatus {
    pub healthy: bool,
    pub hsm_reachable: bool,
    pub slot_logged_in: bool,
    pub status_message: String,
}
