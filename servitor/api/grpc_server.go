package api

import (
	"context"
	"net"

	"github.com/palisadeinc/nitro-cloudsign/pkg/coldcluster"
	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
)

// GRPCServer wraps a gRPC server hosting the ColdSigningNode service.
type GRPCServer struct {
	s *grpc.Server
}

// NewGRPCServer constructs a gRPC server with the ColdSigningNode handler registered.
func NewGRPCServer(handler *coldcluster.NodeHandler) *GRPCServer {
	s := grpc.NewServer()
	cold_cluster_v1.RegisterColdSigningNodeServer(s, handler)
	return &GRPCServer{s: s}
}

// Start serves the gRPC server on the provided listener in a background goroutine.
func (g *GRPCServer) Start(l net.Listener) {
	go func() {
		if err := g.s.Serve(l); err != nil {
			log.WithError(err).Error("error serving grpc")
		}
	}()
}

// Shutdown performs a graceful stop of the gRPC server.
func (g *GRPCServer) Shutdown(_ context.Context) {
	g.s.GracefulStop()
}
