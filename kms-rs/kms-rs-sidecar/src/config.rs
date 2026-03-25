//! Configuration loader for the kms-rs sidecar.
//!
//! All configuration is read from environment variables at startup. Sensitive
//! values (PINs, credentials) are never logged or included in error messages
//! returned to callers (FR-004).

use std::env;
use hex;
use thiserror::Error;

/// The HSM backend type to use, selected at deployment time via KMS_HSM_TYPE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HsmType {
    SoftHsm2,
    CloudHsm,
    Luna,
    BlockSafe,
}

impl HsmType {
    /// Parse the KMS_HSM_TYPE environment variable.
    pub fn from_env_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "softhsm" | "softhsm2" => Some(Self::SoftHsm2),
            "cloudhsm" | "aws_cloudhsm" => Some(Self::CloudHsm),
            "luna" | "thales_luna" => Some(Self::Luna),
            "blocksafe" | "securosys" => Some(Self::BlockSafe),
            _ => None,
        }
    }
}

/// SidecarConfig holds all configuration for the kms-rs sidecar.
/// Sensitive values are held in-memory only; they are never written to logs
/// or returned in gRPC error details.
#[derive(Debug, Clone)]
pub struct SidecarConfig {
    /// Which HSM backend to use.
    pub hsm_type: HsmType,

    /// Address on which the gRPC server binds.
    /// MUST be a loopback address (127.0.0.1:50051) — no external exposure (FR-003).
    pub sidecar_addr: String,

    // SoftHSM2-specific configuration (only populated when hsm_type == SoftHsm2)
    pub softhsm2_lib_path: Option<String>,
    pub softhsm2_slot_id: Option<u64>,
    /// WARNING: PIN is sensitive — never log or include in error responses.
    pub softhsm2_pin: Option<String>,

    /// AES-256-GCM key used to encrypt key handles stored outside the HSM.
    /// Loaded from KMS_HANDLE_ENCRYPTION_KEY (64 lowercase hex chars = 32 bytes).
    /// WARNING: key material — never log or include in error responses.
    ///
    /// This field uses a fixed-size array so the key bytes live in the struct
    /// directly (no heap allocation). Zeroize on drop is handled by callers that
    /// hold the config transiently; the sidecar reloads config only at startup.
    pub handle_encryption_key: [u8; 32],

    // AWS CloudHSM-specific configuration
    pub cloudhsm_cluster_id: Option<String>,

    // Thales Luna-specific configuration
    pub luna_server_addr: Option<String>,
    // Stored for future use when the LunaBackend stub is promoted to a full
    // PKCS#11 implementation. The full backend will load the certificate from
    // secrets manager using this reference. Suppressing dead_code here is
    // preferable to removing the field which would break the config contract.
    #[allow(dead_code)]
    pub luna_client_cert_ref: Option<String>,

    // Securosys BlockSafe-specific configuration
    pub blocksafe_host: Option<String>,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("KMS_HSM_TYPE is required (valid values: softhsm, cloudhsm, luna, blocksafe)")]
    MissingHsmType,
    #[error("KMS_HSM_TYPE {0:?} is not a valid backend")]
    InvalidHsmType(String),
    #[error("KMS_SIDECAR_ADDR must be a loopback address, got {0:?}")]
    NonLoopbackAddr(String),
    #[error("SoftHSM2 backend requires KMS_SOFTHSM2_LIB")]
    MissingSoftHsmLib,
    #[error("SoftHSM2 backend requires KMS_SOFTHSM2_SLOT_ID (a valid u64)")]
    MissingSoftHsmSlot,
    #[error("SoftHSM2 backend requires KMS_SOFTHSM2_PIN")]
    MissingSoftHsmPin,
    #[error("KMS_HANDLE_ENCRYPTION_KEY is required: must be exactly 64 lowercase hex characters (32 bytes)")]
    MissingHandleKey,
    #[error("KMS_HANDLE_ENCRYPTION_KEY is invalid: must be exactly 64 lowercase hex characters (32 bytes)")]
    InvalidHandleKey,
}

impl SidecarConfig {
    /// Load configuration from environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let hsm_type_str = env::var("KMS_HSM_TYPE").unwrap_or_default();
        if hsm_type_str.is_empty() {
            return Err(ConfigError::MissingHsmType);
        }
        let hsm_type = HsmType::from_env_str(&hsm_type_str)
            .ok_or_else(|| ConfigError::InvalidHsmType(hsm_type_str.clone()))?;

        let sidecar_addr = env::var("KMS_SIDECAR_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:50051".to_string());

        // Enforce loopback-only binding.
        if !sidecar_addr.starts_with("127.") && !sidecar_addr.starts_with("[::1]") {
            return Err(ConfigError::NonLoopbackAddr(sidecar_addr));
        }

        // Load the handle encryption key from KMS_HANDLE_ENCRYPTION_KEY (64 hex chars = 32 bytes).
        // This key protects key handles stored outside the HSM; a hardcoded or zero key
        // provides no protection. A missing key is a hard startup failure (fail-closed).
        let handle_encryption_key = {
            let hex_str = env::var("KMS_HANDLE_ENCRYPTION_KEY").unwrap_or_default();
            if hex_str.is_empty() {
                return Err(ConfigError::MissingHandleKey);
            }
            let decoded = hex::decode(&hex_str).map_err(|_| ConfigError::InvalidHandleKey)?;
            if decoded.len() != 32 {
                return Err(ConfigError::InvalidHandleKey);
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            key
        };

        let softhsm2_lib_path = env::var("KMS_SOFTHSM2_LIB").ok();
        let softhsm2_slot_id = env::var("KMS_SOFTHSM2_SLOT_ID")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        let softhsm2_pin = env::var("KMS_SOFTHSM2_PIN").ok();

        // Validate required SoftHSM2 fields when that backend is selected.
        if hsm_type == HsmType::SoftHsm2 {
            // Production guard: SoftHSM2 stores key material in a local file
            // and provides no hardware security boundary. This warning fires at
            // every startup so operators cannot silently deploy it to production.
            tracing::warn!(
                "SECURITY WARNING: SoftHSM2 backend selected. SoftHSM2 stores key material \
                 in a local file. This backend MUST NOT be used in production."
            );
            if softhsm2_lib_path.is_none() {
                return Err(ConfigError::MissingSoftHsmLib);
            }
            if softhsm2_slot_id.is_none() {
                return Err(ConfigError::MissingSoftHsmSlot);
            }
            if softhsm2_pin.is_none() {
                return Err(ConfigError::MissingSoftHsmPin);
            }
        }

        Ok(Self {
            hsm_type,
            sidecar_addr,
            handle_encryption_key,
            softhsm2_lib_path,
            softhsm2_slot_id,
            softhsm2_pin,
            cloudhsm_cluster_id: env::var("KMS_CLOUDHSM_CLUSTER_ID").ok(),
            luna_server_addr: env::var("KMS_LUNA_SERVER_ADDR").ok(),
            luna_client_cert_ref: env::var("KMS_LUNA_CLIENT_CERT_REF").ok(),
            blocksafe_host: env::var("KMS_BLOCKSAFE_HOST").ok(),
        })
    }
}
