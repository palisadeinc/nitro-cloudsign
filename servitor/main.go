package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/palisadeinc/nitro-cloudsign/pkg/coldcluster"
	"github.com/palisadeinc/nitro-cloudsign/servitor/api"
	"github.com/palisadeinc/nitro-cloudsign/servitor/api/handlers"
	log "github.com/sirupsen/logrus"
)

const apiPort = uint32(3000)
const shutdownTimeout = 5 * time.Second

// main is the entrypoint for the servitor binary
func main() {
	ctx := context.Background()

	config, err := buildConfig()
	if err != nil {
		log.WithError(err).Fatal("Error building configuration")
	}

	if err := run(ctx, config, net.Listen); err != nil {
		log.WithError(err).Fatal("Application run failed")
	}
	log.Info("Application terminated successfully")
}

// listenFunc is a function type for providing a net.Listener, typically net.Listen.
type listenFunc func(network, address string) (net.Listener, error)

func run(ctx context.Context, config map[string]string, listen listenFunc) error {
	handler, err := handlers.Handler(config)
	if err != nil {
		return fmt.Errorf("could not create handler: %w", err)
	}

	address := fmt.Sprintf(":%d", apiPort)
	listener, err := listen("tcp", address)
	if err != nil {
		return fmt.Errorf("error listening on tcp %s: %w", address, err)
	}

	server := api.NewServer(handler)
	server.Start(listener)
	log.WithContext(ctx).WithField("address", listener.Addr().String()).Info("HTTP server started and listening")

	// Start the ColdSigningNode gRPC server if configured.
	var grpcServer *api.GRPCServer
	if grpcPort, ok := config["COLD_CLUSTER_GRPC_PORT"]; ok && grpcPort != "" {
		nh, err := buildNodeHandler(config)
		if err != nil {
			return fmt.Errorf("build cold cluster node handler: %w", err)
		}
		grpcListener, err := listen("tcp", ":"+grpcPort)
		if err != nil {
			return fmt.Errorf("error listening on grpc port %s: %w", grpcPort, err)
		}
		grpcServer = api.NewGRPCServer(nh)
		grpcServer.Start(grpcListener)
		log.WithContext(ctx).WithField("address", grpcListener.Addr().String()).Info("ColdSigningNode gRPC server started")
	}

	// Wait for context cancellation from the OS signal (e.g. CTRL+C) or other termination reason.
	<-ctx.Done()
	log.WithContext(ctx).Info("Shutdown signal received, initiating graceful shutdown...")

	// Create a context for the graceful shutdown with a timeout.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()

	if grpcServer != nil {
		grpcServer.Shutdown(shutdownCtx)
	}

	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("server shutdown failed: %w", err)
	}

	log.WithContext(ctx).Info("Server shutdown completed successfully")
	return nil
}

// buildNodeHandler constructs the ColdSigningNode gRPC handler from config.
// Required config keys: COLD_CLUSTER_PARTY_INDEX, COLD_CLUSTER_APPROVAL_SECRET_HEX.
// Optional: COLD_CLUSTER_NODE_TYPE (defaults to "NITRO").
func buildNodeHandler(config map[string]string) (*coldcluster.NodeHandler, error) {
	partyStr, ok := config["COLD_CLUSTER_PARTY_INDEX"]
	if !ok || partyStr == "" {
		return nil, fmt.Errorf("COLD_CLUSTER_PARTY_INDEX is required when COLD_CLUSTER_GRPC_PORT is set")
	}
	partyIdx64, err := strconv.ParseInt(partyStr, 10, 32)
	if err != nil || partyIdx64 < 0 || partyIdx64 > 3 {
		return nil, fmt.Errorf("COLD_CLUSTER_PARTY_INDEX must be 0–3, got %q", partyStr)
	}

	secretHex, ok := config["COLD_CLUSTER_APPROVAL_SECRET_HEX"]
	if !ok || secretHex == "" {
		return nil, fmt.Errorf("COLD_CLUSTER_APPROVAL_SECRET_HEX is required when COLD_CLUSTER_GRPC_PORT is set")
	}
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return nil, fmt.Errorf("COLD_CLUSTER_APPROVAL_SECRET_HEX: %w", err)
	}

	// Determine node type: NITRO nodes use the NSM; BARE_METAL nodes do not.
	nodeType := config["COLD_CLUSTER_NODE_TYPE"]
	if nodeType == "" {
		nodeType = "NITRO"
	}

	var nsm coldcluster.NSMClient
	if nodeType == "NITRO" {
		nsm = coldcluster.NewNSMClient()
	}

	// DKLS session manager: stub implementation.
	// The real DKLS integration (using github.com/palisadeinc/dkls23) requires
	// access to the enclave's key shard, which is provisioned by the servitor's
	// existing key-management path.  The stub below satisfies the interface so
	// the server starts; replace with the real implementation when integrating
	// with the mpc library.
	dkls := coldcluster.NewStubDKLSSessionManager()

	return coldcluster.NewNodeHandler(int32(partyIdx64), nsm, dkls, secret), nil
}

func buildConfig() (map[string]string, error) {
	config := make(map[string]string)

	pairingKey, present := os.LookupEnv("PAIRING_KEY")
	if !present {
		return nil, fmt.Errorf("PAIRING_KEY is required")
	}
	config["PAIRING_KEY"] = pairingKey

	dbEncryptionKeyRef, present := os.LookupEnv("DB_ENCRYPTION_KEY_REF")
	if !present {
		return nil, fmt.Errorf("DB_ENCRYPTION_KEY_REF is required")
	}
	config["DB_ENCRYPTION_KEY_REF"] = dbEncryptionKeyRef

	dbDataSource, present := os.LookupEnv("DB_DATA_SOURCE")
	if !present {
		return nil, fmt.Errorf("DB_DATA_SOURCE is required")
	}
	config["DB_DATA_SOURCE"] = dbDataSource

	tsmDbDataSource, present := os.LookupEnv("TSM_DB_DATA_SOURCE")
	if !present {
		return nil, fmt.Errorf("TSM_DB_DATA_SOURCE is required")
	}

	config["TSM_DB_DATA_SOURCE"] = tsmDbDataSource
	config["LOG_LEVEL"], _ = os.LookupEnv("LOG_LEVEL") // LOG_LEVEL is optional
	config["DB_DRIVER"] = "postgres"

	signModeActive, ok := os.LookupEnv("SIGN_MODE_ACTIVE")
	if !ok {
		// default to true if not set
		signModeActive = "true"
	}
	config["SIGN_MODE_ACTIVE"] = signModeActive

	// Cold cluster gRPC config — optional; server only starts if port is set.
	config["COLD_CLUSTER_GRPC_PORT"], _ = os.LookupEnv("COLD_CLUSTER_GRPC_PORT")
	config["COLD_CLUSTER_PARTY_INDEX"], _ = os.LookupEnv("COLD_CLUSTER_PARTY_INDEX")
	config["COLD_CLUSTER_APPROVAL_SECRET_HEX"], _ = os.LookupEnv("COLD_CLUSTER_APPROVAL_SECRET_HEX")
	config["COLD_CLUSTER_NODE_TYPE"], _ = os.LookupEnv("COLD_CLUSTER_NODE_TYPE")

	return config, nil
}
