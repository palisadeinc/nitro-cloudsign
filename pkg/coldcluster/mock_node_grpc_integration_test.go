package coldcluster_test

// mock_node_grpc_integration_test.go verifies that MockColdSigningNode can be
// registered as a real gRPC server and that a gRPC client can execute the full
// Attest → InitSession → SignRound(1,2,3) protocol over a network connection.
// This validates the integration test outline in quickstart.md §7.

import (
	"context"
	"net"
	"testing"

	"github.com/palisadeinc/nitro-cloudsign/pkg/coldcluster"
	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestMockNode_GRPCServer_FullProtocol(t *testing.T) {
	const partyIndex = int32(0)
	vecs := coldcluster.DefaultNodeTestVectors(partyIndex)
	node := coldcluster.NewMockColdSigningNode(partyIndex, vecs)

	// Start a real in-process gRPC server.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	cold_cluster_v1.RegisterColdSigningNodeServer(srv, node)
	go srv.Serve(lis) //nolint:errcheck
	t.Cleanup(srv.GracefulStop)

	// Dial with an insecure credential (test-only).
	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Logf("conn.Close: %v", err)
		}
	})

	client := cold_cluster_v1.NewColdSigningNodeClient(conn)
	ctx := context.Background()

	// Step 1: Attest.
	attestResp, err := client.Attest(ctx, &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(attestResp.Document) == 0 {
		t.Fatal("Attest: empty document")
	}

	// Step 2: InitSession.
	initResp, err := client.InitSession(ctx, &cold_cluster_v1.InitSessionRequest{
		SessionId:            "qs-integration-session",
		CborPackage:          []byte("cbor-package"),
		ApprovalToken:        "approval-tok",
		ParticipatingParties: []int32{0, 1, 2},
	})
	if err != nil {
		t.Fatalf("InitSession: %v", err)
	}
	if initResp.PartyIndex != partyIndex {
		t.Errorf("InitSession party_index: want %d, got %d", partyIndex, initResp.PartyIndex)
	}
	if len(initResp.Round1Commitment) == 0 {
		t.Fatal("InitSession: empty Round1Commitment")
	}

	// Steps 3–5: SignRound 1, 2, 3.
	for _, round := range []int32{1, 2, 3} {
		resp, err := client.SignRound(ctx, &cold_cluster_v1.SignRoundRequest{
			SessionId:         "qs-integration-session",
			RoundNumber:       round,
			BroadcastMaterial: []byte("broadcast"),
		})
		if err != nil {
			t.Fatalf("SignRound(%d): %v", round, err)
		}
		if len(resp.Contribution) == 0 {
			t.Errorf("SignRound(%d): empty contribution", round)
		}
		wantSelfVerified := round == 3
		if resp.SelfVerified != wantSelfVerified {
			t.Errorf("SignRound(%d): SelfVerified want %v, got %v",
				round, wantSelfVerified, resp.SelfVerified)
		}
	}

	// Confirm call counts.
	if node.AttestCallCount() != 1 {
		t.Errorf("want 1 Attest call, got %d", node.AttestCallCount())
	}
	if node.InitSessionCallCount() != 1 {
		t.Errorf("want 1 InitSession call, got %d", node.InitSessionCallCount())
	}
	if node.SignRoundCallCount() != 3 {
		t.Errorf("want 3 SignRound calls, got %d", node.SignRoundCallCount())
	}
}
