fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile the KmsService proto from the proto/ sub-repo alongside this crate.
    //
    // Proto root resolution order:
    //   1. KMS_PROTO_ROOT env var (set by CI or developer override)
    //   2. The palisade proto worktree used during feat/004 development
    //   3. The canonical palisade/proto/src path (after feat/004 is merged to main)
    //
    // Set KMS_PROTO_ROOT=/path/to/proto/src to override.
    let proto_root = std::env::var("KMS_PROTO_ROOT").unwrap_or_else(|_| {
        // Try the feat/004 worktree path first (development environment).
        // Path is relative to the crate manifest directory (kms-rs-sidecar/), so
        // 3 levels up reaches /build/ and the proto worktree sibling.
        let worktree_path = "../../../proto-wt-004-hsm/src";
        if std::path::Path::new(&format!("{worktree_path}/kms/v1/kms.proto")).exists() {
            worktree_path.to_string()
        } else {
            // Fall back to the canonical path once kms protos are merged to main.
            "../../../palisade/proto/src".to_string()
        }
    });

    tonic_build::configure()
        .build_server(true)
        .build_client(false) // sidecar is server-only
        .compile_protos(
            &[
                format!("{proto_root}/kms/v1/kms.proto"),
                format!("{proto_root}/kms/v1/models.proto"),
            ],
            &[proto_root],
        )?;
    Ok(())
}
