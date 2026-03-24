//! Cryptographic helpers for the kms-rs sidecar.
//!
//! - `bip32`: BIP32 hierarchical deterministic key derivation (HMAC-SHA512 chain).
//! - `secp256k1`: DER encoding/decoding and software-path signature verification.

pub mod bip32;
pub mod secp256k1;
