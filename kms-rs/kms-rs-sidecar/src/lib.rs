//! Public re-exports for integration tests.
//! This lib target is required so that `tests/` integration test files can
//! use `kms_rs_sidecar::crypto::bip32` via the crate path.

#![forbid(unsafe_code)]

pub mod audit;
pub mod backends;
pub mod config;
pub mod crypto;
pub mod server;
