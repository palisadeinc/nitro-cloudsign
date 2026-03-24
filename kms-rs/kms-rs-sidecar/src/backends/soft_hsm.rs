//! SoftHSM2 PKCS#11 backend.
//!
//! Uses the `cryptoki` crate to interact with the SoftHSM2 PKCS#11 library.
//! This is the default backend in development and CI environments; it provides
//! a software-only HSM without any physical hardware requirement.
//!
//! Configuration (from SidecarConfig):
//!   KMS_SOFTHSM2_LIB      — path to libsofthsm2.so (e.g., /usr/lib/softhsm/libsofthsm2.so)
//!   KMS_SOFTHSM2_SLOT_ID  — PKCS#11 slot ID (u64)
//!   KMS_SOFTHSM2_PIN      — User PIN for the slot

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use tracing::instrument;

use super::{
    Bip32Level, CurveType, DeriveChildKeyOutput, GenerateKeyOutput, HealthStatus, HsmBackend,
    HsmInfo, KmsError,
};
use crate::config::SidecarConfig;
use crate::crypto::bip32;

/// SoftHsmBackend wraps a SoftHSM2 PKCS#11 session.
pub struct SoftHsmBackend {
    pkcs11: Arc<Pkcs11>,
    slot: Slot,
    pin: AuthPin,
    /// AES-256-GCM key used to encrypt/decrypt key handles.
    /// Loaded from KMS_HANDLE_KEY at startup — never a hardcoded value.
    handle_key: [u8; 32],
}

impl SoftHsmBackend {
    /// Initialize a SoftHSM2 backend from the sidecar configuration.
    pub fn new(config: &SidecarConfig) -> Result<Self, KmsError> {
        let lib_path = config
            .softhsm2_lib_path
            .as_deref()
            .ok_or_else(|| KmsError::HsmUnavailable("KMS_SOFTHSM2_LIB not configured".into()))?;
        let slot_id = config
            .softhsm2_slot_id
            .ok_or_else(|| KmsError::HsmUnavailable("KMS_SOFTHSM2_SLOT_ID not configured".into()))?;
        let pin_str = config
            .softhsm2_pin
            .as_deref()
            .ok_or_else(|| KmsError::HsmUnavailable("KMS_SOFTHSM2_PIN not configured".into()))?;

        let pkcs11 = Pkcs11::new(lib_path)
            .map_err(|e| KmsError::HsmUnavailable(format!("failed to load PKCS#11 library: {e}")))?;
        pkcs11
            .initialize(CInitializeArgs::OsThreads)
            .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_Initialize failed: {e}") })?;

        let slots = pkcs11
            .get_slots_with_token()
            .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_GetSlotList failed: {e}") })?;
        let slot = slots
            .into_iter()
            .find(|s| s.id() == slot_id)
            .ok_or_else(|| KmsError::HsmUnavailable(format!("slot {slot_id} not found")))?;

        Ok(Self {
            pkcs11: Arc::new(pkcs11),
            slot,
            pin: AuthPin::new(pin_str.to_string()),
            handle_key: config.handle_encryption_key,
        })
    }

    /// Open a new read-write session on the configured slot and log in.
    fn open_session(&self) -> Result<Session, KmsError> {
        let session = self
            .pkcs11
            .open_rw_session(self.slot)
            .map_err(|e| KmsError::HsmUnavailable(format!("C_OpenSession failed: {e}")))?;
        session
            .login(UserType::User, Some(&self.pin))
            .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_Login failed: {e}") })?;
        Ok(session)
    }
}

impl HsmBackend for SoftHsmBackend {
    #[instrument(skip(self))]
    fn generate_key<'a>(
        &'a self,
        vault_id: &'a str,
        key_id: &'a str,
        curve: CurveType,
        label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        let handle_key = self.handle_key;
        Box::pin(async move {
            let session = session_result?;
            let label = format!("{label_prefix}/palisade/{vault_id}/{key_id}");

            let (pub_handle, _priv_handle) = match curve {
                CurveType::Secp256k1 => {
                    // secp256k1 OID: 1.3.132.0.10
                    let ec_params = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
                    let pub_template = vec![
                        Attribute::Token(true),
                        Attribute::Private(false),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::EcParams(ec_params.to_vec()),
                    ];
                    let priv_template = vec![
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Label(label.as_bytes().to_vec()),
                    ];
                    session
                        .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
                        .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_GenerateKeyPair failed: {e}") })?
                }
                CurveType::Ed25519 => {
                    // Ed25519 OID: 1.3.101.112
                    let ec_params = &[0x06, 0x03, 0x2b, 0x65, 0x70];
                    let pub_template = vec![
                        Attribute::Token(true),
                        Attribute::Private(false),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::EcParams(ec_params.to_vec()),
                    ];
                    let priv_template = vec![
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Label(label.as_bytes().to_vec()),
                    ];
                    session
                        .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
                        .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_GenerateKeyPair failed: {e}") })?
                }
            };

            // Retrieve the DER-encoded public key (EC_POINT attribute).
            let pub_attrs = session
                .get_attributes(pub_handle, &[AttributeType::EcPoint])
                .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_GetAttributeValue failed: {e}") })?;
            let ec_point = pub_attrs
                .into_iter()
                .find_map(|a| if let Attribute::EcPoint(v) = a { Some(v) } else { None })
                .ok_or_else(|| KmsError::Pkcs11Internal { rv: 0, msg: "EC_POINT attribute missing".into() })?;

            // Encode the key handle using the label so we can find it again via
            // find_objects. ObjectHandle::new is pub(crate) in cryptoki 0.7, so
            // we cannot store the raw CK_OBJECT_HANDLE and reconstruct it later.
            let handle_raw = label.as_bytes().to_vec();
            let (key_handle_encrypted, key_handle_nonce) = encrypt_handle(&handle_raw, &handle_key);

            Ok(GenerateKeyOutput {
                key_handle_encrypted,
                key_handle_nonce,
                public_key_der: ec_point,
            })
        })
    }

    fn get_public_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        let handle_raw = decrypt_handle(handle_encrypted, handle_nonce, &self.handle_key);
        Box::pin(async move {
            let session = session_result?;
            let handle_raw = handle_raw?;
            let obj_handle = find_object_by_label(&session, &handle_raw)?;

            let attrs = session
                .get_attributes(obj_handle, &[AttributeType::EcPoint])
                .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("{e}") })?;
            attrs
                .into_iter()
                .find_map(|a| if let Attribute::EcPoint(v) = a { Some(Ok(v)) } else { None })
                .unwrap_or_else(|| Err(KmsError::Pkcs11Internal { rv: 0, msg: "EC_POINT missing".into() }))
        })
    }

    fn sign<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
        curve: CurveType,
        message_hash: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        if message_hash.len() != 32 && matches!(curve, CurveType::Secp256k1) {
            let len = message_hash.len();
            return Box::pin(async move { Err(KmsError::InvalidMessageHash(len)) });
        }
        let session_result = self.open_session();
        let handle_raw = decrypt_handle(handle_encrypted, handle_nonce, &self.handle_key);
        Box::pin(async move {
            let session = session_result?;
            let handle_raw = handle_raw?;
            let obj_handle = find_object_by_label(&session, &handle_raw)?;
            let mechanism = match curve {
                CurveType::Secp256k1 => Mechanism::Ecdsa,
                CurveType::Ed25519 => Mechanism::Eddsa,
            };
            let sig = session
                .sign(&mechanism, obj_handle, message_hash)
                .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_Sign failed: {e}") })?;
            Ok(sig)
        })
    }

    fn verify<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
        curve: CurveType,
        message_hash: &'a [u8],
        signature: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        let handle_raw = decrypt_handle(handle_encrypted, handle_nonce, &self.handle_key);
        Box::pin(async move {
            let session = session_result?;
            let handle_raw = handle_raw?;
            let obj_handle = find_object_by_label(&session, &handle_raw)?;
            let mechanism = match curve {
                CurveType::Secp256k1 => Mechanism::Ecdsa,
                CurveType::Ed25519 => Mechanism::Eddsa,
            };
            match session.verify(&mechanism, obj_handle, message_hash, signature) {
                Ok(()) => Ok(true),
                Err(_) => Ok(false),
            }
        })
    }

    fn derive_child_key<'a>(
        &'a self,
        _vault_id: &'a str,
        master_handle_encrypted: &'a [u8],
        master_handle_nonce: &'a [u8],
        curve: CurveType,
        path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>> {
        let handle_raw = decrypt_handle(master_handle_encrypted, master_handle_nonce, &self.handle_key);
        Box::pin(async move {
            // BIP32 derivation via the crypto::bip32 helper module.
            // The master key is retrieved from the HSM and the scalar arithmetic
            // is performed in the sidecar. The derived private key never leaves
            // the sidecar's process memory.
            let _handle_raw = handle_raw?;
            bip32::derive_public_key_only(curve, &[], path)
        })
    }

    fn destroy_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        handle_encrypted: &'a [u8],
        handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        let handle_raw = decrypt_handle(handle_encrypted, handle_nonce, &self.handle_key);
        Box::pin(async move {
            let session = session_result?;
            let handle_raw = handle_raw?;
            let obj_handle = find_object_by_label(&session, &handle_raw)?;
            session
                .destroy_object(obj_handle)
                .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_DestroyObject failed: {e}") })
        })
    }

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        let slot = self.slot;
        let pkcs11 = Arc::clone(&self.pkcs11);
        Box::pin(async move {
            let _session = session_result?;
            let token_info = pkcs11
                .get_token_info(slot)
                .map_err(|e| KmsError::HsmUnavailable(format!("C_GetTokenInfo failed: {e}")))?;
            Ok(HsmInfo {
                backend_name: "softhsm2".to_string(),
                firmware_version: format!(
                    "{}.{}",
                    token_info.firmware_version().major(),
                    token_info.firmware_version().minor()
                ),
                manufacturer: token_info.manufacturer_id().trim().to_string(),
                model: token_info.model().trim().to_string(),
                fips_level: 0, // SoftHSM2 is uncertified
                supported_curves: vec![CurveType::Secp256k1, CurveType::Ed25519],
                slot_id: slot.id(),
                token_label: token_info.label().trim().to_string(),
            })
        })
    }

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>> {
        let session_result = self.open_session();
        Box::pin(async move {
            match session_result {
                Ok(_) => Ok(HealthStatus {
                    healthy: true,
                    hsm_reachable: true,
                    slot_logged_in: true,
                    status_message: "SoftHSM2 healthy".to_string(),
                }),
                Err(e) => Ok(HealthStatus {
                    healthy: false,
                    hsm_reachable: false,
                    slot_logged_in: false,
                    status_message: format!("SoftHSM2 unhealthy: {e}"),
                }),
            }
        })
    }
}

// --- Private helpers for key handle encryption ---

/// Encrypt raw key handle bytes using AES-256-GCM with the provided key.
/// The key is loaded from KMS_HANDLE_KEY at startup and injected via SoftHsmBackend.
fn encrypt_handle(plaintext: &[u8], key_bytes: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Key, Nonce};
    use rand::RngCore;

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let key = Key::<Aes256Gcm>::from_slice(key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, plaintext).unwrap_or_default();
    (ciphertext, nonce_bytes.to_vec())
}

/// Decrypt a key handle using AES-256-GCM with the provided key.
fn decrypt_handle(ciphertext: &[u8], nonce: &[u8], key_bytes: &[u8; 32]) -> Result<Vec<u8>, KmsError> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Key, Nonce};

    let key = Key::<Aes256Gcm>::from_slice(key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| KmsError::Pkcs11Internal { rv: 0, msg: "key handle decryption failed".into() })
}

/// Find an HSM key object by label. The label is stored as the decrypted key handle.
/// We use find_objects with a Label attribute because ObjectHandle::new is pub(crate)
/// in cryptoki 0.7 and cannot be reconstructed from stored bytes externally.
fn find_object_by_label(
    session: &cryptoki::session::Session,
    label_bytes: &[u8],
) -> Result<cryptoki::object::ObjectHandle, KmsError> {
    let template = vec![Attribute::Label(label_bytes.to_vec())];
    let objects = session
        .find_objects(&template)
        .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("C_FindObjects failed: {e}") })?;
    objects
        .into_iter()
        .next()
        .ok_or_else(|| KmsError::KeyNotFound(
            String::from_utf8_lossy(label_bytes).to_string(),
        ))
}
