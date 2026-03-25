//! SoftHSM2 end-to-end integration tests.
//!
//! These tests require:
//!   - SoftHSM2 installed (`apt-get install softhsm2`)
//!   - `SOFTHSM2_CONF` pointing at a writable softhsm2.conf
//!   - `KMS_SOFTHSM2_LIB` pointing at the PKCS#11 library (.so)
//!   - `KMS_SOFTHSM2_SLOT_ID` set to the initialised slot number
//!   - `KMS_SOFTHSM2_PIN` set to the slot user PIN
//!   - The `integration` feature flag:
//!       cargo test --features integration --test integration_softhsm
//!
//! In CI the `integration` feature is enabled and the environment is set up by
//! the workflow step that installs SoftHSM2 and initialises a token slot.
//!
//! Without `--features integration` every test in this file is skipped with
//! a clear message so that `cargo test` on developer workstations without
//! SoftHSM2 does not fail.

#[cfg(feature = "integration")]
mod softhsm {
    use std::sync::Arc;

    use kms_rs_sidecar::backends::{Bip32Level, CurveType, HsmBackend};
    use kms_rs_sidecar::backends::soft_hsm::SoftHsmBackend;
    use kms_rs_sidecar::config::{HsmType, SidecarConfig};
    use hex;

    /// Build a SidecarConfig suitable for the SoftHSM2 integration test slot.
    /// All values are read from environment variables so the CI workflow can
    /// configure them without modifying source code.
    fn test_config() -> SidecarConfig {
        // Use KMS_HANDLE_ENCRYPTION_KEY from env, or a well-known test-only key (32 zero bytes).
        // NEVER use a zero key outside of tests.
        let handle_encryption_key = std::env::var("KMS_HANDLE_ENCRYPTION_KEY")
            .ok()
            .and_then(|hex| {
                let b = hex::decode(&hex).ok()?;
                if b.len() == 32 { let mut k = [0u8; 32]; k.copy_from_slice(&b); Some(k) } else { None }
            })
            .unwrap_or([0u8; 32]);

        SidecarConfig {
            hsm_type: HsmType::SoftHsm2,
            sidecar_addr: "127.0.0.1:50099".to_string(),
            handle_encryption_key,
            softhsm2_lib_path: Some(
                std::env::var("KMS_SOFTHSM2_LIB")
                    .unwrap_or_else(|_| "/usr/lib/softhsm/libsofthsm2.so".to_string()),
            ),
            softhsm2_slot_id: Some(
                std::env::var("KMS_SOFTHSM2_SLOT_ID")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            ),
            softhsm2_pin: Some(
                std::env::var("KMS_SOFTHSM2_PIN")
                    .unwrap_or_else(|_| "1234".to_string()),
            ),
            cloudhsm_cluster_id: None,
            luna_server_addr: None,
            luna_client_cert_ref: None,
            blocksafe_host: None,
        }
    }

    fn backend() -> Arc<dyn HsmBackend + Send + Sync> {
        let cfg = test_config();
        let b = SoftHsmBackend::new(&cfg).expect("SoftHsmBackend::new failed — check KMS_SOFTHSM2_* env vars");
        Arc::new(b)
    }

    // -----------------------------------------------------------------------
    // generate_key → get_public_key
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_generate_and_get_public_key_secp256k1() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-001", "key-secp-001", CurveType::Secp256k1, "integ")
            .await
            .expect("generate_key secp256k1");

        assert!(
            !out.key_handle_encrypted.is_empty(),
            "key_handle_encrypted must be non-empty"
        );
        assert!(
            !out.public_key_der.is_empty(),
            "public_key_der must be non-empty"
        );

        // Public key must be retrievable from the encrypted handle.
        let pk = b
            .get_public_key(
                "vault-integ-001",
                "key-secp-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
            )
            .await
            .expect("get_public_key secp256k1");

        assert_eq!(
            pk, out.public_key_der,
            "get_public_key must return the same DER bytes as generate_key"
        );
    }

    #[tokio::test]
    async fn test_generate_and_get_public_key_ed25519() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-001", "key-ed-001", CurveType::Ed25519, "integ")
            .await
            .expect("generate_key ed25519");

        assert!(!out.key_handle_encrypted.is_empty());
        assert!(!out.public_key_der.is_empty());

        let pk = b
            .get_public_key(
                "vault-integ-001",
                "key-ed-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
            )
            .await
            .expect("get_public_key ed25519");

        assert_eq!(pk, out.public_key_der);
    }

    // -----------------------------------------------------------------------
    // sign → verify (secp256k1)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_sign_and_verify_secp256k1() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-002", "key-sign-001", CurveType::Secp256k1, "integ")
            .await
            .expect("generate_key for sign test");

        // Use a fixed 32-byte message hash (SHA-256 of "palisade-test-message").
        let message_hash: [u8; 32] = [
            0x7f, 0x83, 0xb1, 0x65, 0x7f, 0xf1, 0xfc, 0x53,
            0xb9, 0x2d, 0xc1, 0x81, 0x48, 0xa1, 0xd6, 0x5d,
            0xfc, 0x2d, 0x4b, 0x1f, 0xa3, 0xd6, 0x77, 0x28,
            0x4a, 0xdd, 0xd2, 0x00, 0x12, 0x6d, 0x90, 0x69,
        ];

        let sig = b
            .sign(
                "vault-integ-002",
                "key-sign-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
                CurveType::Secp256k1,
                &message_hash,
            )
            .await
            .expect("sign secp256k1");

        assert!(!sig.is_empty(), "signature must be non-empty");

        let valid = b
            .verify(
                "vault-integ-002",
                "key-sign-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
                CurveType::Secp256k1,
                &message_hash,
                &sig,
            )
            .await
            .expect("verify secp256k1");

        assert!(valid, "signature must verify against the public key that produced it");
    }

    #[tokio::test]
    async fn test_verify_rejects_tampered_signature() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-003", "key-tamper-001", CurveType::Secp256k1, "integ")
            .await
            .expect("generate_key for tamper test");

        let mut message_hash = [0u8; 32];
        message_hash[0] = 0xde;
        message_hash[1] = 0xad;
        message_hash[2] = 0xbe;
        message_hash[3] = 0xef;

        let mut sig = b
            .sign(
                "vault-integ-003",
                "key-tamper-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
                CurveType::Secp256k1,
                &message_hash,
            )
            .await
            .expect("sign for tamper test");

        // Flip a byte in the middle of the DER signature.
        if !sig.is_empty() {
            sig[sig.len() / 2] ^= 0xff;
        }

        let valid = b
            .verify(
                "vault-integ-003",
                "key-tamper-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
                CurveType::Secp256k1,
                &message_hash,
                &sig,
            )
            .await
            // Tampered sig is malformed DER so this may return Err or Ok(false).
            .unwrap_or(false);

        assert!(!valid, "tampered signature must not verify");
    }

    // -----------------------------------------------------------------------
    // destroy_key
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_destroy_key() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-004", "key-destroy-001", CurveType::Secp256k1, "integ")
            .await
            .expect("generate_key for destroy test");

        b.destroy_key(
            "vault-integ-004",
            "key-destroy-001",
            &out.key_handle_encrypted,
            &out.key_handle_nonce,
        )
        .await
        .expect("destroy_key must succeed");

        // After destroy the handle must no longer resolve to a valid key.
        let result = b
            .get_public_key(
                "vault-integ-004",
                "key-destroy-001",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
            )
            .await;

        assert!(
            result.is_err(),
            "get_public_key after destroy must return an error"
        );
        match result.unwrap_err() {
            kms_rs_sidecar::backends::KmsError::KeyNotFound(_) => {}
            other => panic!("expected KeyNotFound after destroy, got: {other}"),
        }
    }

    // -----------------------------------------------------------------------
    // health_check and get_hsm_info
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_health_check_returns_healthy() {
        let b = backend();
        let status = b.health_check().await.expect("health_check");
        assert!(status.healthy, "SoftHSM2 backend must report healthy");
        assert!(status.hsm_reachable, "HSM must be reachable");
        assert!(status.slot_logged_in, "slot must be logged in after init");
    }

    #[tokio::test]
    async fn test_get_hsm_info() {
        let b = backend();
        let info = b.get_hsm_info().await.expect("get_hsm_info");
        assert_eq!(info.backend_name, "softhsm2");
        assert!(
            info.supported_curves.contains(&CurveType::Secp256k1),
            "softhsm2 must support secp256k1"
        );
        assert!(!info.token_label.is_empty(), "token label must be set");
    }

    // -----------------------------------------------------------------------
    // derive_child_key (BIP44 path via PKCS#11 seed export + BIP32 derivation)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_derive_child_key_bip44_returns_compressed_pubkey() {
        let b = backend();
        let out = b
            .generate_key("vault-integ-005", "key-hd-001", CurveType::Secp256k1, "integ")
            .await
            .expect("generate_key for HD derivation test");

        // BIP44 path: m/44'/0'/0'/0/0 (Ethereum-style — purpose/coin/account/change/index)
        let path = vec![
            Bip32Level { index: 44, hardened: true },
            Bip32Level { index: 0, hardened: true },
            Bip32Level { index: 0, hardened: true },
            Bip32Level { index: 0, hardened: false },
            Bip32Level { index: 0, hardened: false },
        ];

        let derived = b
            .derive_child_key(
                "vault-integ-005",
                &out.key_handle_encrypted,
                &out.key_handle_nonce,
                CurveType::Secp256k1,
                &path,
            )
            .await
            .expect("derive_child_key BIP44 m/44H/0H/0H/0/0");

        // The compressed public key is always 33 bytes for secp256k1.
        assert_eq!(
            derived.child_public_key_der.len(),
            33,
            "derived child public key must be 33-byte compressed secp256k1 point"
        );
        assert_eq!(derived.chain_code.len(), 32, "BIP32 chain code must be 32 bytes");

        // The derived public key must not be all zeros (sanity check).
        assert!(
            derived.child_public_key_der.iter().any(|&b| b != 0),
            "derived public key must not be the zero point"
        );
    }
}

// When the `integration` feature is not enabled, provide a single dummy test
// so that `cargo test --test integration_softhsm` does not fail with
// "no tests to run" on developer workstations.
#[cfg(not(feature = "integration"))]
#[test]
fn integration_tests_require_softhsm2_feature_flag() {
    // Rerun with: cargo test --features integration --test integration_softhsm
    // Requires: SoftHSM2 installed and KMS_SOFTHSM2_* env vars set.
    println!(
        "SoftHSM2 integration tests are skipped. \
         Compile with --features integration to enable them."
    );
}
