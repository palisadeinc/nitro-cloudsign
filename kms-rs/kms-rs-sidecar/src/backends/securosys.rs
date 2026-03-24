//! Securosys Primus HSM / BlockSafe PKCS#11 backend stub.
//!
//! Supports secp256k1 and Ed25519. Configuration:
//!   KMS_BLOCKSAFE_HOST — Securosys appliance hostname or IP

use std::future::Future;
use std::pin::Pin;

use super::{
    Bip32Level, CurveType, DeriveChildKeyOutput, GenerateKeyOutput, HealthStatus, HsmBackend,
    HsmInfo, KmsError,
};

/// SecuroysBackend wraps the Securosys Primus HSM / BlockSafe PKCS#11 library.
pub struct SecuroysBackend {
    host: String,
}

impl SecuroysBackend {
    pub fn new(host: String) -> Self {
        Self { host }
    }
}

impl HsmBackend for SecuroysBackend {
    fn generate_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _curve: CurveType,
        _label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>> {
        Box::pin(async {
            Err(KmsError::HsmUnavailable(
                "Securosys BlockSafe stub: deploy with Securosys client package".into(),
            ))
        })
    }

    fn get_public_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Securosys BlockSafe stub".into())) })
    }

    fn sign<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
        _curve: CurveType,
        _message_hash: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Securosys BlockSafe stub".into())) })
    }

    fn verify<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
        _curve: CurveType,
        _message_hash: &'a [u8],
        _signature: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Securosys BlockSafe stub".into())) })
    }

    fn derive_child_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _master_handle_encrypted: &'a [u8],
        _master_handle_nonce: &'a [u8],
        _curve: CurveType,
        _path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Securosys BlockSafe stub".into())) })
    }

    fn destroy_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Securosys BlockSafe stub".into())) })
    }

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>> {
        let host = self.host.clone();
        Box::pin(async move {
            Ok(HsmInfo {
                backend_name: "securosys_blocksafe".to_string(),
                firmware_version: "unknown-stub".to_string(),
                manufacturer: "Securosys SA".to_string(),
                model: format!("Primus HSM / BlockSafe @ {host}"),
                fips_level: 3,
                supported_curves: vec![CurveType::Secp256k1, CurveType::Ed25519],
                slot_id: 0,
                token_label: "securosys-token".to_string(),
            })
        })
    }

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>> {
        let host = self.host.clone();
        Box::pin(async move {
            Ok(HealthStatus {
                healthy: false,
                hsm_reachable: false,
                slot_logged_in: false,
                status_message: format!("Securosys stub: not connected to {host}"),
            })
        })
    }
}
