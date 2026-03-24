//! kms-rs-sidecar binary entry point.
//!
//! Reads KMS_HSM_TYPE and KMS_SIDECAR_ADDR from the environment, selects
//! the appropriate HsmBackend, and starts the tonic gRPC server.
//! Handles SIGTERM/SIGINT for graceful shutdown.

use std::sync::Arc;

use tracing::info;

mod audit;
mod backends;
mod config;
mod crypto;
mod server;

use config::{HsmType, SidecarConfig};
use server::proto::kms_service_server::KmsServiceServer;
use server::KmsServer;

#[tokio::main]
async fn main() {
    // Initialise structured JSON tracing — level from RUST_LOG env var.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let config = match SidecarConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("kms-rs-sidecar: configuration error: {e}");
            std::process::exit(1);
        }
    };

    info!(
        hsm_type = ?config.hsm_type,
        addr = %config.sidecar_addr,
        "kms-rs-sidecar starting"
    );

    let backend: Arc<dyn backends::HsmBackend + Send + Sync> = match config.hsm_type {
        HsmType::SoftHsm2 => match backends::soft_hsm::SoftHsmBackend::new(&config) {
            Ok(b) => Arc::new(b),
            Err(e) => {
                tracing::error!("SoftHSM2 backend init failed: {e}");
                std::process::exit(1);
            }
        },
        HsmType::CloudHsm => {
            let cluster_id =
                config.cloudhsm_cluster_id.clone().unwrap_or_else(|| "unknown".to_string());
            Arc::new(backends::aws_cloudhsm::CloudHsmBackend::new(cluster_id))
        }
        HsmType::Luna => {
            let addr =
                config.luna_server_addr.clone().unwrap_or_else(|| "unknown".to_string());
            Arc::new(backends::thales_luna::LunaBackend::new(addr))
        }
        HsmType::BlockSafe => {
            let host =
                config.blocksafe_host.clone().unwrap_or_else(|| "unknown".to_string());
            Arc::new(backends::securosys::SecuroysBackend::new(host))
        }
    };

    let kms_server = KmsServer::new(backend);
    let svc = KmsServiceServer::new(kms_server);

    let addr: std::net::SocketAddr = match config.sidecar_addr.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("invalid KMS_SIDECAR_ADDR {:?}: {e}", config.sidecar_addr);
            std::process::exit(1);
        }
    };

    info!(%addr, "kms-rs-sidecar gRPC server listening");

    tonic::transport::Server::builder()
        .add_service(svc)
        .serve_with_shutdown(addr, shutdown_signal())
        .await
        .unwrap_or_else(|e| {
            tracing::error!("kms-rs-sidecar server error: {e}");
            std::process::exit(1);
        });

    info!("kms-rs-sidecar shut down cleanly");
}

/// Resolves on SIGTERM or SIGINT — allows Kubernetes to drain the pod gracefully.
async fn shutdown_signal() {
    use tokio::signal;

    let ctrl_c = async { signal::ctrl_c().await.expect("failed to listen for ctrl_c") };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { info!("received SIGINT, shutting down") },
        _ = terminate => { info!("received SIGTERM, shutting down") },
    }
}
