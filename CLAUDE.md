# CLAUDE.md — nitro-cloudsign

This file provides guidance for working in the `nitro-cloudsign` repository.

## kms-rs-sidecar Build Commands

All commands run from `kms-rs/` (the Cargo workspace root):

```bash
# Set up Rust env (required on this server)
source /build/cargo/env
export RUSTC_WRAPPER=sccache

cd kms-rs/

# Build
cargo build -p kms-rs-sidecar

# Test (unit + BIP32 vectors)
cargo test -p kms-rs-sidecar

# Clippy zero-warnings check
cargo clippy -p kms-rs-sidecar -- -D warnings

# Zero-warnings build (matches CI gate)
RUSTFLAGS="-D warnings" cargo build -p kms-rs-sidecar

# Format check
cargo fmt --all -- --check
```

## Quality Gates (every commit)

1. `cargo fmt --all -- --check`
2. `cargo clippy -p kms-rs-sidecar -- -D warnings`
3. `RUSTFLAGS="-D warnings" cargo build -p kms-rs-sidecar`
4. `cargo test -p kms-rs-sidecar`

## SoftHSM2 One-Time Setup (local dev / CI)

```bash
# Install SoftHSM2 (Debian/Ubuntu)
apt-get install softhsm2

# Initialise the CI token and export env vars
source .ci/softhsm2-init.sh

# The script exports:
#   KMS_HSM_TYPE=softhsm2
#   KMS_SOFTHSM2_LIB=/usr/lib/softhsm/libsofthsm2.so
#   KMS_SOFTHSM2_SLOT_ID=<slot>
#   KMS_SOFTHSM2_PIN=user-pin-ci
#   KMS_SIDECAR_ADDR=127.0.0.1:50051
#   SOFTHSM2_CONF=<temp dir>/softhsm2.conf

# Run integration tests (requires feature flag)
cargo test -p kms-rs-sidecar --features integration
```

## Environment Variable Reference

| Variable | Required | Description |
|---|---|---|
| `KMS_HSM_TYPE` | yes | Backend: `softhsm2`, `cloudhsm`, `luna`, `blocksafe` |
| `KMS_SIDECAR_ADDR` | no | gRPC bind address; default `127.0.0.1:50051`; must be loopback |
| `KMS_SOFTHSM2_LIB` | if softhsm2 | Path to `libsofthsm2.so` |
| `KMS_SOFTHSM2_SLOT_ID` | if softhsm2 | PKCS#11 slot ID (u64) |
| `KMS_SOFTHSM2_PIN` | if softhsm2 | User PIN for the SoftHSM2 slot |
| `KMS_CLOUDHSM_CLUSTER_ID` | if cloudhsm | CloudHSM cluster ID |
| `KMS_LUNA_SERVER_ADDR` | if luna | Luna appliance hostname/IP |
| `KMS_LUNA_CLIENT_CERT_REF` | if luna | Secrets-manager ref to Luna client cert |
| `KMS_BLOCKSAFE_HOST` | if blocksafe | Securosys appliance hostname/IP |
| `KMS_PROTO_ROOT` | no (CI override) | Absolute path to `proto/src` directory |
| `RUST_LOG` | no | Tracing level: `error`, `warn`, `info`, `debug`, `trace` |

## Project Structure

```
kms-rs/
├── Cargo.toml                    # workspace (members: [kms-rs-sidecar])
├── rust-toolchain.toml           # pinned Rust 1.85.0
└── kms-rs-sidecar/
    ├── Cargo.toml
    ├── build.rs                  # tonic proto compilation
    └── src/
        ├── lib.rs                # crate root; #![forbid(unsafe_code)]
        ├── main.rs               # binary; KMS_HSM_TYPE dispatch
        ├── server.rs             # KmsServer tonic impl (9 RPCs)
        ├── config.rs             # SidecarConfig + loopback enforcement
        ├── audit.rs              # JSON audit event emitter
        ├── backends/
        │   ├── mod.rs            # HsmBackend trait, KmsError, output types
        │   ├── soft_hsm.rs       # SoftHSM2 PKCS#11 backend
        │   ├── aws_cloudhsm.rs   # AWS CloudHSM stub
        │   ├── thales_luna.rs    # Thales Luna stub
        │   ├── securosys.rs      # Securosys BlockSafe stub
        │   └── mock.rs           # In-process mock (#[cfg(test)] only)
        └── crypto/
            ├── mod.rs
            ├── bip32.rs          # BIP-0032 HMAC-SHA512 derivation + KAT tests
            └── secp256k1.rs      # DER verify helper
```

## Security Notes

- Private key material and PKCS#11 PINs never appear in logs, gRPC responses, or audit events (FR-004).
- Loopback-only binding: `KMS_SIDECAR_ADDR` must start with `127.` or `[::1]` — enforced at startup.
- SoftHSM2 is dev/CI only. A `tracing::warn!` fires at every startup when `KMS_HSM_TYPE=softhsm2`.
- All PKCS#11 key handles are AES-256-GCM encrypted before being returned to callers.
