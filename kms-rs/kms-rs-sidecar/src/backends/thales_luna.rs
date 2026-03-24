//! Thales Luna Network HSM 7 PKCS#11 backend stub.
//!
//! Loads the Luna PKCS#11 library. Both secp256k1 and Ed25519 are supported
//! natively on Luna HSMs — no algorithm restriction applies here (unlike CloudHSM).
//!
//! Configuration:
//!   KMS_LUNA_SERVER_ADDR      — Luna appliance hostname or IP
//!   KMS_LUNA_CLIENT_CERT_REF  — secrets-manager reference to the Luna client certificate

use std::future::Future;
use std::pin::Pin;

use super::{
    Bip32Level, CurveType, DeriveChildKeyOutput, GenerateKeyOutput, HealthStatus, HsmBackend,
    HsmInfo, KmsError,
};

/// LunaBackend wraps the Thales Luna Network HSM PKCS#11 library.
/// Production deployment requires the Luna client package to be installed in
/// the sidecar container image at the standard path.
pub struct LunaBackend {
    server_addr: String,
}

impl LunaBackend {
    pub fn new(server_addr: String) -> Self {
        Self { server_addr }
    }
}

impl HsmBackend for LunaBackend {
    fn generate_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _curve: CurveType,
        _label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>> {
        Box::pin(async {
            Err(KmsError::HsmUnavailable(
                "Thales Luna stub: deploy with Luna client package installed".into(),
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
        Box::pin(async { Err(KmsError::HsmUnavailable("Thales Luna stub".into())) })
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
        Box::pin(async { Err(KmsError::HsmUnavailable("Thales Luna stub".into())) })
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
        Box::pin(async { Err(KmsError::HsmUnavailable("Thales Luna stub".into())) })
    }

    fn derive_child_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _master_handle_encrypted: &'a [u8],
        _master_handle_nonce: &'a [u8],
        _curve: CurveType,
        _path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Thales Luna stub".into())) })
    }

    fn destroy_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("Thales Luna stub".into())) })
    }

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>> {
        let addr = self.server_addr.clone();
        Box::pin(async move {
            Ok(HsmInfo {
                backend_name: "thales_luna".to_string(),
                firmware_version: "unknown-stub".to_string(),
                manufacturer: "Thales Group".to_string(),
                model: format!("Luna Network HSM 7 @ {addr}"),
                fips_level: 3,
                // Luna natively supports secp256k1 and Ed25519 — no restriction.
                supported_curves: vec![CurveType::Secp256k1, CurveType::Ed25519],
                slot_id: 0,
                token_label: "luna-token".to_string(),
            })
        })
    }

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>> {
        let addr = self.server_addr.clone();
        Box::pin(async move {
            Ok(HealthStatus {
                healthy: false,
                hsm_reachable: false,
                slot_logged_in: false,
                status_message: format!("Luna stub: not connected to {addr}"),
            })
        })
    }
}
