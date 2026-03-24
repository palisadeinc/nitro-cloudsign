//! tonic gRPC server implementing KmsService.
//!
//! Each RPC method:
//!   1. Converts the proto request into backend trait arguments.
//!   2. Calls the injected HsmBackend.
//!   3. Emits a structured audit event (FR-006).
//!   4. Returns the proto response or a gRPC Status with KmsError details.

use std::sync::Arc;

use tonic::{Request, Response, Status};
use tonic::Code;

use crate::audit;
use crate::backends::{Bip32Level, CurveType, HsmBackend, KmsError};

// The proto-generated module is included from the tonic build output.
pub mod proto {
    tonic::include_proto!("palisade.kms.v1");
}

use proto::{
    kms_service_server::KmsService,
    DestroyKeyRequest, DestroyKeyResponse,
    DeriveChildKeyRequest, DeriveChildKeyResponse,
    GenerateKeyRequest, GenerateKeyResponse,
    GetHsmInfoRequest, GetHsmInfoResponse,
    GetPublicKeyRequest, GetPublicKeyResponse,
    HealthCheckRequest, HealthCheckResponse,
    RefreshKeySharesRequest, RefreshKeySharesResponse,
    SignRequest, SignResponse,
    VerifyRequest, VerifyResponse,
    HsmBackend as ProtoHsmBackend,
    KmsErrorCode,
};

/// KmsServer wraps an HsmBackend and implements the tonic KmsService trait.
pub struct KmsServer {
    backend: Arc<dyn HsmBackend + Send + Sync>,
}

impl KmsServer {
    pub fn new(backend: Arc<dyn HsmBackend + Send + Sync>) -> Self {
        Self { backend }
    }
}

#[tonic::async_trait]
impl KmsService for KmsServer {
    async fn generate_key(
        &self,
        request: Request<GenerateKeyRequest>,
    ) -> Result<Response<GenerateKeyResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let curve = proto_curve_to_backend(req.curve_type)?;
        let start = std::time::Instant::now();

        match self.backend.generate_key(&req.vault_id, &req.key_id, curve, &req.label_prefix).await {
            Ok(out) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                // audit_id is emitted to stdout for log scraping; GenerateKeyResponse
                // does not carry it in the proto contract (callers use SignResponse/DestroyKeyResponse
                // for audit correlation, not GenerateKeyResponse).
                let _audit_id = audit::emit_success("GenerateKey", &req.vault_id, &req.key_id, &caller, duration_ms);
                Ok(Response::new(GenerateKeyResponse {
                    key_handle_encrypted: out.key_handle_encrypted,
                    key_handle_nonce: out.key_handle_nonce,
                    public_key_der: out.public_key_der,
                }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("GenerateKey", &req.vault_id, &req.key_id, &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn get_public_key(
        &self,
        request: Request<GetPublicKeyRequest>,
    ) -> Result<Response<GetPublicKeyResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let start = std::time::Instant::now();

        match self
            .backend
            .get_public_key(&req.vault_id, &req.key_id, &req.key_handle_encrypted, &req.key_handle_nonce)
            .await
        {
            Ok(der) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_success("GetPublicKey", &req.vault_id, &req.key_id, &caller, duration_ms);
                Ok(Response::new(GetPublicKeyResponse { public_key_der: der }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("GetPublicKey", &req.vault_id, &req.key_id, &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn sign(
        &self,
        request: Request<SignRequest>,
    ) -> Result<Response<SignResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let curve = proto_curve_to_backend(req.curve_type)?;
        let start = std::time::Instant::now();

        match self
            .backend
            .sign(
                &req.vault_id,
                &req.key_id,
                &req.key_handle_encrypted,
                &req.key_handle_nonce,
                curve,
                &req.message_hash,
            )
            .await
        {
            Ok(sig) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let audit_id = audit::emit_success("Sign", &req.vault_id, &req.key_id, &caller, duration_ms);
                Ok(Response::new(SignResponse { signature: sig, audit_id }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("Sign", &req.vault_id, &req.key_id, &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn verify(
        &self,
        request: Request<VerifyRequest>,
    ) -> Result<Response<VerifyResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let curve = proto_curve_to_backend(req.curve_type)?;
        let start = std::time::Instant::now();

        match self
            .backend
            .verify(
                &req.vault_id,
                &req.key_id,
                &req.key_handle_encrypted,
                &req.key_handle_nonce,
                curve,
                &req.message_hash,
                &req.signature,
            )
            .await
        {
            Ok(valid) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_success("Verify", &req.vault_id, &req.key_id, &caller, duration_ms);
                Ok(Response::new(VerifyResponse { valid }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("Verify", &req.vault_id, &req.key_id, &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn derive_child_key(
        &self,
        request: Request<DeriveChildKeyRequest>,
    ) -> Result<Response<DeriveChildKeyResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let curve = proto_curve_to_backend(req.curve_type)?;
        let path: Vec<Bip32Level> = req
            .path
            .iter()
            .map(|l| Bip32Level { index: l.index, hardened: l.hardened })
            .collect();
        let start = std::time::Instant::now();

        match self
            .backend
            .derive_child_key(
                &req.vault_id,
                &req.master_key_handle_encrypted,
                &req.master_key_handle_nonce,
                curve,
                &path,
            )
            .await
        {
            Ok(out) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_success("DeriveChildKey", &req.vault_id, "", &caller, duration_ms);
                Ok(Response::new(DeriveChildKeyResponse {
                    child_public_key_der: out.child_public_key_der,
                    chain_code: out.chain_code,
                }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("DeriveChildKey", &req.vault_id, "", &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn refresh_key_shares(
        &self,
        request: Request<RefreshKeySharesRequest>,
    ) -> Result<Response<RefreshKeySharesResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        // The sidecar participates in refresh ceremonies for HSM+MPC hybrid vaults.
        // Full implementation requires the MPC ceremony coordinator to provide the
        // encrypted delta; the sidecar re-randomizes the HSM-resident share and
        // returns the new encrypted handle.
        // This stub returns Unimplemented — wired in a later ceremony integration PR.
        audit::emit_failure("RefreshKeyShares", &req.vault_id, "", "UNIMPLEMENTED", &caller, 0);
        Err(Status::unimplemented(
            "RefreshKeyShares: HSM+MPC hybrid ceremony not yet implemented in this sidecar version",
        ))
    }

    async fn destroy_key(
        &self,
        request: Request<DestroyKeyRequest>,
    ) -> Result<Response<DestroyKeyResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let req = request.into_inner();
        let start = std::time::Instant::now();

        match self
            .backend
            .destroy_key(&req.vault_id, &req.key_id, &req.key_handle_encrypted, &req.key_handle_nonce)
            .await
        {
            Ok(()) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let audit_id = audit::emit_success("DestroyKey", &req.vault_id, &req.key_id, &caller, duration_ms);
                Ok(Response::new(DestroyKeyResponse { destroyed: true, audit_id }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("DestroyKey", &req.vault_id, &req.key_id, &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn get_hsm_info(
        &self,
        request: Request<GetHsmInfoRequest>,
    ) -> Result<Response<GetHsmInfoResponse>, Status> {
        let caller = request.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let start = std::time::Instant::now();

        match self.backend.get_hsm_info().await {
            Ok(info) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_success("GetHsmInfo", "", "", &caller, duration_ms);
                let supported_algorithms: Vec<i32> = info
                    .supported_curves
                    .iter()
                    .map(|c| match c {
                        CurveType::Secp256k1 => proto::CurveType::Secp256k1 as i32,
                        CurveType::Ed25519 => proto::CurveType::Ed25519 as i32,
                    })
                    .collect();
                Ok(Response::new(GetHsmInfoResponse {
                    backend: backend_name_to_proto(&info.backend_name) as i32,
                    firmware_version: info.firmware_version,
                    manufacturer: info.manufacturer,
                    model: info.model,
                    fips_level: info.fips_level,
                    supported_algorithms,
                    slot_id: info.slot_id,
                    token_label: info.token_label,
                }))
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                audit::emit_failure("GetHsmInfo", "", "", &kms_error_code_str(&e), &caller, duration_ms);
                Err(kms_error_to_status(e))
            }
        }
    }

    async fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        match self.backend.health_check().await {
            Ok(status) => Ok(Response::new(HealthCheckResponse {
                healthy: status.healthy,
                hsm_reachable: status.hsm_reachable,
                slot_logged_in: status.slot_logged_in,
                status_message: status.status_message,
            })),
            Err(e) => Err(kms_error_to_status(e)),
        }
    }
}

// --- Conversion helpers ---

// tonic::Status is large (>176 bytes) — clippy result_large_err is suppressed here
// because proto_curve_to_backend is a local conversion helper and not a public API;
// boxing Status would add unnecessary allocation in a hot path without benefit.
#[allow(clippy::result_large_err)]
fn proto_curve_to_backend(curve_type_i32: i32) -> Result<CurveType, Status> {
    match proto::CurveType::try_from(curve_type_i32) {
        Ok(proto::CurveType::Secp256k1) => Ok(CurveType::Secp256k1),
        Ok(proto::CurveType::Ed25519) => Ok(CurveType::Ed25519),
        _ => Err(Status::invalid_argument(format!(
            "unknown CurveType value: {curve_type_i32}"
        ))),
    }
}

/// Map a KmsError to a tonic Status with a KmsError details attachment.
fn kms_error_to_status(e: KmsError) -> Status {
    let (code, error_code) = match &e {
        KmsError::KeyNotFound(_) => (Code::NotFound, KmsErrorCode::KmsErrorKeyNotFound),
        KmsError::HsmUnavailable(_) => (Code::Unavailable, KmsErrorCode::KmsErrorHsmUnavailable),
        KmsError::AlgorithmUnsupported(_) => {
            (Code::InvalidArgument, KmsErrorCode::KmsErrorAlgorithmUnsupported)
        }
        KmsError::DerivationPathDenied(_) => {
            (Code::PermissionDenied, KmsErrorCode::KmsErrorDerivationPathDenied)
        }
        KmsError::InvalidMessageHash(_) => {
            (Code::InvalidArgument, KmsErrorCode::KmsErrorInvalidMessageHash)
        }
        KmsError::CeremonyInProgress(_) => {
            (Code::FailedPrecondition, KmsErrorCode::KmsErrorCeremonyInProgress)
        }
        KmsError::SlotFull => (Code::ResourceExhausted, KmsErrorCode::KmsErrorSlotFull),
        KmsError::Pkcs11Internal { .. } => {
            (Code::Internal, KmsErrorCode::KmsErrorPkcs11Internal)
        }
    };

    let pkcs11_rv = if let KmsError::Pkcs11Internal { rv, .. } = &e { *rv } else { 0 };

    let detail = proto::KmsError {
        error_code: error_code as i32,
        message: e.to_string(),
        pkcs11_rv,
        vault_id: String::new(),
        key_id: String::new(),
        operation: String::new(),
    };

    // Build status with details — attach the structured KmsError as binary metadata
    // so the Go caller can unwrap it via status.Details().
    let mut status = tonic::Status::new(code, e.to_string());
    let encoded: Vec<u8> = prost::Message::encode_to_vec(&detail);
    let _ = status.metadata_mut().insert_bin(
        "grpc-status-details-bin",
        tonic::metadata::BinaryMetadataValue::from_bytes(&encoded),
    );
    status
}

fn kms_error_code_str(e: &KmsError) -> String {
    match e {
        KmsError::KeyNotFound(_) => "KEY_NOT_FOUND",
        KmsError::HsmUnavailable(_) => "HSM_UNAVAILABLE",
        KmsError::AlgorithmUnsupported(_) => "ALGORITHM_UNSUPPORTED",
        KmsError::DerivationPathDenied(_) => "DERIVATION_PATH_DENIED",
        KmsError::InvalidMessageHash(_) => "INVALID_MESSAGE_HASH",
        KmsError::CeremonyInProgress(_) => "CEREMONY_IN_PROGRESS",
        KmsError::SlotFull => "SLOT_FULL",
        KmsError::Pkcs11Internal { .. } => "PKCS11_INTERNAL",
    }
    .to_string()
}

fn backend_name_to_proto(name: &str) -> ProtoHsmBackend {
    match name {
        "softhsm2" => ProtoHsmBackend::Softhsm2,
        "aws_cloudhsm" => ProtoHsmBackend::AwsCloudhsm,
        "thales_luna" => ProtoHsmBackend::ThalesLuna,
        "securosys_blocksafe" => ProtoHsmBackend::Securosys,
        _ => ProtoHsmBackend::Unspecified,
    }
}
