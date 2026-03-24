//! AWS CloudHSM v3 PKCS#11 backend.
//!
//! The CloudHSM PKCS#11 library is loaded from the standard path
//! `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so`. The cluster ID is read from
//! `KMS_CLOUDHSM_CLUSTER_ID` at startup.
//!
//! Security note: AWS CloudHSM has had limited or regional secp256k1 support
//! historically. This backend returns `KMS_ERROR_ALGORITHM_UNSUPPORTED` for
//! secp256k1 unless the capability manifest confirms support, directing operators
//! to an alternative backend (FR-009).

use std::future::Future;
use std::pin::Pin;

use super::{
    Bip32Level, CurveType, DeriveChildKeyOutput, GenerateKeyOutput, HealthStatus, HsmBackend,
    HsmInfo, KmsError,
};

const CLOUDHSM_LIB_PATH: &str = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so";

/// CloudHsmBackend wraps the AWS CloudHSM v3 PKCS#11 library.
/// This is a stub implementation — production use requires the CloudHSM client
/// package to be installed in the sidecar container image.
pub struct CloudHsmBackend {
    cluster_id: String,
}

impl CloudHsmBackend {
    pub fn new(cluster_id: String) -> Self {
        Self { cluster_id }
    }
}

impl HsmBackend for CloudHsmBackend {
    fn generate_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        curve: CurveType,
        _label_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GenerateKeyOutput, KmsError>> + Send + 'a>> {
        let err = check_secp256k1_support(curve);
        Box::pin(async move {
            err?;
            Err(KmsError::HsmUnavailable(format!(
                "AWS CloudHSM stub: cluster {} not connected — deploy with CloudHSM client package",
                self.cluster_id
            )))
        })
    }

    fn get_public_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("AWS CloudHSM stub".into())) })
    }

    fn sign<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
        curve: CurveType,
        _message_hash: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, KmsError>> + Send + 'a>> {
        let err = check_secp256k1_support(curve);
        Box::pin(async move {
            err?;
            Err(KmsError::HsmUnavailable("AWS CloudHSM stub".into()))
        })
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
        Box::pin(async { Err(KmsError::HsmUnavailable("AWS CloudHSM stub".into())) })
    }

    fn derive_child_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _master_handle_encrypted: &'a [u8],
        _master_handle_nonce: &'a [u8],
        _curve: CurveType,
        _path: &'a [Bip32Level],
    ) -> Pin<Box<dyn Future<Output = Result<DeriveChildKeyOutput, KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("AWS CloudHSM stub".into())) })
    }

    fn destroy_key<'a>(
        &'a self,
        _vault_id: &'a str,
        _key_id: &'a str,
        _handle_encrypted: &'a [u8],
        _handle_nonce: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), KmsError>> + Send + 'a>> {
        Box::pin(async { Err(KmsError::HsmUnavailable("AWS CloudHSM stub".into())) })
    }

    fn get_hsm_info<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HsmInfo, KmsError>> + Send + 'a>> {
        let cluster_id = self.cluster_id.clone();
        Box::pin(async move {
            Ok(HsmInfo {
                backend_name: "aws_cloudhsm".to_string(),
                firmware_version: "unknown-stub".to_string(),
                manufacturer: "Amazon Web Services".to_string(),
                model: format!("CloudHSM cluster {cluster_id}"),
                fips_level: 3,
                // secp256k1 is conditionally supported — operators must verify
                // their region/firmware. Only Ed25519 is guaranteed supported.
                supported_curves: vec![CurveType::Ed25519],
                slot_id: 0,
                token_label: format!("cloudhsm-{cluster_id}"),
            })
        })
    }

    fn health_check<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<HealthStatus, KmsError>> + Send + 'a>> {
        let lib_exists = std::path::Path::new(CLOUDHSM_LIB_PATH).exists();
        Box::pin(async move {
            Ok(HealthStatus {
                healthy: lib_exists,
                hsm_reachable: lib_exists,
                slot_logged_in: false,
                status_message: if lib_exists {
                    "CloudHSM client library present but not connected (stub)".to_string()
                } else {
                    format!("CloudHSM client library not found at {CLOUDHSM_LIB_PATH}")
                },
            })
        })
    }
}

/// Validate secp256k1 support for CloudHSM: returns Err(AlgorithmUnsupported)
/// because CloudHSM secp256k1 support is conditional. The vault creation path
/// calls GetHsmInfo.supported_curves instead; this is a defence-in-depth check.
fn check_secp256k1_support(curve: CurveType) -> Result<(), KmsError> {
    if curve == CurveType::Secp256k1 {
        Err(KmsError::AlgorithmUnsupported(
            "AWS CloudHSM has conditional secp256k1 support — verify capability manifest \
             for your region and firmware version before configuring a secp256k1 vault. \
             Use Thales Luna or SoftHSM2 for guaranteed secp256k1 support."
                .into(),
        ))
    } else {
        Ok(())
    }
}
