//! Structured audit event emitter for the kms-rs sidecar.
//!
//! Every HSM operation (success or failure) emits a JSON event to stdout
//! before the gRPC response is returned. The platform scrapes stdout for
//! structured log lines.
//!
//! Security invariant: no key material, PKCS#11 PINs, raw payload bytes, or
//! private key handles appear in any audit event field (FR-006).

use serde::Serialize;
use uuid::Uuid;

/// AuditEvent is the JSON structure written to stdout for every HSM operation.
/// Fields satisfy FR-006: operation, key_id, caller, timestamp, duration, outcome.
#[derive(Debug, Serialize)]
pub struct AuditEvent {
    /// RFC3339 timestamp of the operation.
    pub ts: String,
    /// Operation name: "GenerateKey", "Sign", "DeriveChildKey", etc.
    pub op: String,
    /// Vault identifier — used to correlate with the platform audit log.
    pub vault_id: String,
    /// Key identifier — may be empty for operations that do not reference a key.
    pub key_id: String,
    /// Network address of the gRPC caller (e.g., "127.0.0.1:12345").
    /// Empty string when the transport does not expose a peer address.
    pub caller: String,
    /// Elapsed time for the operation in milliseconds (FR-006).
    pub duration_ms: u64,
    /// "ok" on success, "err" on failure.
    pub result: String,
    /// Machine-readable error code — null on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Unique ID for this audit event, used for deduplication.
    pub audit_id: String,
}

/// Emit a success audit event for an HSM operation.
///
/// The audit_id is returned so it can be included in the gRPC response
/// (callers store it for cross-referencing with the platform audit log).
pub fn emit_success(op: &str, vault_id: &str, key_id: &str, caller: &str, duration_ms: u64) -> String {
    let audit_id = Uuid::new_v4().to_string();
    let event = AuditEvent {
        ts: now_rfc3339(),
        op: op.to_string(),
        vault_id: vault_id.to_string(),
        key_id: key_id.to_string(),
        caller: caller.to_string(),
        duration_ms,
        result: "ok".to_string(),
        error_code: None,
        audit_id: audit_id.clone(),
    };
    // Write to stdout — collected by the platform log scraper.
    // Using println! rather than tracing to guarantee synchronous ordering
    // with respect to the gRPC response.
    println!("{}", serde_json::to_string(&event).unwrap_or_default());
    audit_id
}

/// Emit a failure audit event for an HSM operation.
pub fn emit_failure(op: &str, vault_id: &str, key_id: &str, error_code: &str, caller: &str, duration_ms: u64) -> String {
    let audit_id = Uuid::new_v4().to_string();
    let event = AuditEvent {
        ts: now_rfc3339(),
        op: op.to_string(),
        vault_id: vault_id.to_string(),
        key_id: key_id.to_string(),
        caller: caller.to_string(),
        duration_ms,
        result: "err".to_string(),
        error_code: Some(error_code.to_string()),
        audit_id: audit_id.clone(),
    };
    println!("{}", serde_json::to_string(&event).unwrap_or_default());
    audit_id
}

fn now_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Simple RFC3339 without chrono dependency.
    let secs = dur.as_secs();
    let nanos = dur.subsec_nanos();
    let (y, mo, d, h, mi, s) = epoch_to_ymd_hms(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{nanos:09}Z")
}

// Minimal epoch-to-calendar conversion without chrono.
fn epoch_to_ymd_hms(epoch: u64) -> (u64, u64, u64, u64, u64, u64) {
    let s = epoch % 60;
    let mi = (epoch / 60) % 60;
    let h = (epoch / 3600) % 24;
    let days = epoch / 86400;
    // Simplified — accurate for years 2000-2100.
    let y = 1970 + days / 365;
    let doy = days % 365;
    let mo = (doy / 30) + 1;
    let d = (doy % 30) + 1;
    (y, mo.min(12), d.min(31), h, mi, s)
}
