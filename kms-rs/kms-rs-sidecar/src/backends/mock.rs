//! In-memory mock HSM backend for unit tests.
//!
//! Stores generated keys in a HashMap keyed by (vault_id, key_id).
//! Returns deterministic fake signatures. Does NOT touch any PKCS#11 library.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use super::{
    Bip32Level, CurveType, DeriveChildKeyOutput, GenerateKeyOutput, HealthStatus, HsmBackend,
    HsmInfo, KmsError,
};

/// MockBackend implements HsmBackend with in-memory storage.
/// All operations succeed unless `force_unavailable` is set to true.
pub struct MockBackend {
    keys: Mutex<HashMap<String, Vec<u8>>>, // key_id -> fake public key DER
    force_unavailable: bool,
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            force_unavailable: false,
        }
    }

    /// Create a mock backend that always returns HsmUnavailable.
    pub fn unavailable() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            force_unavailable: true,
        }
    }

    fn check_available(&self) -> Result<(), KmsError> {
        if self.force_unavailable {
            Err(KmsError::HsmUnavailable("mock: forced unavailable".into()))
        } else {
            Ok(())
        }
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HsmBackend for MockBackend {
    fn generate_key<'a>(
        &'a self,
        _vault_id: &'a str,
        key_id: &'a str,
        _curve: CurveType,
        _label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>> {
        let result = self.check_available().map(|_| {
            let fake_pub = vec![0x02u8; 33]; // compressed secp256k1 placeholder
            self.keys
                .lock()
                .unwrap()
                .insert(key_id.to_string(), fake_pub.clone());
            GenerateKeyOutput {
                key_handle_encrypted: b"mock-handle-enc".to_vec(),
                key_handle_nonce: b"mock-nonce-12345".to_vec(),
                public_key_der: fake_pub,
            }
        });
        Box::pin(async move { result })
    }

    fn get_public_key<'a>(
        &'a self,
        _vault_id: &'a str,
        key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        let result = self.check_available().and_then(|_| {
            self.keys
                .lock()
                .unwrap()
                .get(key_id)
                .cloned()
                .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))
        });
        Box::pin(async move { result })
    }

    fn sign<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
        _curve: CurveType,
        message_hash: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        let result = self.check_available().and_then(|_| {
            if message_hash.len() != 32 {
                return Err(KmsError::InvalidMessageHash(message_hash.len()));
            }
            // Deterministic fake DER signature (71 bytes: valid DER envelope).
            let mut sig = vec![0x30, 0x45, 0x02, 0x21];
            sig.extend_from_slice(&[0u8; 33]);
            sig.extend_from_slice(&[0x02, 0x20]);
            sig.extend_from_slice(&[0u8; 32]);
            Ok(sig)
        });
        Box::pin(async move { result })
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
        let result = self.check_available().map(|_| true);
        Box::pin(async move { result })
    }

    fn derive_child_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _master_handle_encrypted: &'a [u8],
        _master_handle_nonce: &'a [u8],
        _curve: CurveType,
        _path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>> {
        let result = self.check_available().map(|_| DeriveChildKeyOutput {
            child_public_key_der: vec![0x02u8; 33],
            chain_code: vec![0u8; 32],
        });
        Box::pin(async move { result })
    }

    fn destroy_key<'a>(
        &'a self,
        _vault_id: &'a str,
        key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>> {
        let result = self.check_available().map(|_| {
            self.keys.lock().unwrap().remove(key_id);
        });
        Box::pin(async move { result })
    }

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>> {
        let result = self.check_available().map(|_| HsmInfo {
            backend_name: "mock".to_string(),
            firmware_version: "0.0.0-mock".to_string(),
            manufacturer: "Palisade Test".to_string(),
            model: "MockHSM".to_string(),
            fips_level: 0,
            supported_curves: vec![CurveType::Secp256k1, CurveType::Ed25519],
            slot_id: 0,
            token_label: "mock-token".to_string(),
        });
        Box::pin(async move { result })
    }

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>> {
        let healthy = !self.force_unavailable;
        Box::pin(async move {
            Ok(HealthStatus {
                healthy,
                hsm_reachable: healthy,
                slot_logged_in: healthy,
                status_message: if healthy {
                    "mock backend healthy".to_string()
                } else {
                    "mock backend forced unavailable".to_string()
                },
            })
        })
    }
}
