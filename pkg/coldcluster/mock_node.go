package coldcluster

// mock_node.go provides a configurable in-process test double for the
// ColdSigningNode gRPC service. It is intended for unit and integration tests
// that need a controllable node implementation without a live DKLS23 cluster.
//
// Usage:
//
//	vecs := DefaultNodeTestVectors(0)
//	node := NewMockColdSigningNode(0, vecs)
//	node.SelfVerifiedR3 = true
//	// … register node with an in-process gRPC server (bufconn) …
//	require.Equal(t, 1, node.InitSessionCallCount())

import (
	"context"
	"encoding/binary"
	"sync"

	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// NodeTestVectors holds deterministic per-round material for one party.
// Round3Contribution must be exactly 96 bytes:
//
//	[0:32]  r  — big-endian x-coordinate of the joint nonce point R
//	[32:64] W  — big-endian partial-signature numerator scalar
//	[64:96] U  — big-endian partial-signature denominator scalar
type NodeTestVectors struct {
	Round1Commitment   []byte // returned by InitSession as Round1Commitment
	Round1Contribution []byte // returned by SignRound(round=1) as Contribution
	Round2Contribution []byte // returned by SignRound(round=2) as Contribution
	Round3Contribution []byte // returned by SignRound(round=3); must be 96 bytes
}

// defaultAttestation is the document returned when MockColdSigningNode.AttestDoc is nil.
var defaultAttestation = []byte("mock-nitro-attestation-document")

// MockColdSigningNode is a configurable in-process implementation of
// cold_cluster_v1.ColdSigningNodeServer for testing.
//
// All RPC methods record their requests for assertion after the test. Behaviour
// is controlled via public fields that may be set before (or between) calls.
// The struct is safe for concurrent use by multiple goroutines.
type MockColdSigningNode struct {
	cold_cluster_v1.UnimplementedColdSigningNodeServer

	mu sync.Mutex

	// ── Configuration ──────────────────────────────────────────────────────

	// PartyIndex is this node's DKLS23 party index (0–3).
	// Returned in every InitSessionResponse.
	PartyIndex int32

	// AttestDoc is the attestation document returned by Attest.
	// Defaults to defaultAttestation when nil.
	AttestDoc []byte

	// AttestErr, if non-nil, causes Attest to return an Internal gRPC error.
	AttestErr error

	// InitSessionErr, if non-nil, causes InitSession to return a
	// FailedPrecondition gRPC error.
	InitSessionErr error

	// SignRoundErr, if non-nil, causes every SignRound call to return an
	// Internal gRPC error.
	SignRoundErr error

	// Vectors holds the pre-loaded per-round contributions this node returns.
	Vectors NodeTestVectors

	// SelfVerifiedR3 sets the SelfVerified flag in round-3 SignRound responses.
	// Defaults to true (NewMockColdSigningNode sets it for you).
	SelfVerifiedR3 bool

	// ── Call recording ─────────────────────────────────────────────────────

	AttestCalls      []*cold_cluster_v1.AttestRequest
	InitSessionCalls []*cold_cluster_v1.InitSessionRequest
	SignRoundCalls   []*cold_cluster_v1.SignRoundRequest
}

// NewMockColdSigningNode constructs a mock node for the given partyIndex using
// the supplied test vectors. SelfVerifiedR3 is set to true so round-3 responses
// pass orchestrator validation without additional configuration.
func NewMockColdSigningNode(partyIndex int32, vectors NodeTestVectors) *MockColdSigningNode {
	return &MockColdSigningNode{
		PartyIndex:     partyIndex,
		Vectors:        vectors,
		SelfVerifiedR3: true,
	}
}

// ResetCalls clears all recorded call history. Safe to call between sub-tests.
func (m *MockColdSigningNode) ResetCalls() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AttestCalls = m.AttestCalls[:0]
	m.InitSessionCalls = m.InitSessionCalls[:0]
	m.SignRoundCalls = m.SignRoundCalls[:0]
}

// AttestCallCount returns the number of Attest calls received.
func (m *MockColdSigningNode) AttestCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.AttestCalls)
}

// InitSessionCallCount returns the number of InitSession calls received.
func (m *MockColdSigningNode) InitSessionCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.InitSessionCalls)
}

// SignRoundCallCount returns the total number of SignRound calls received.
func (m *MockColdSigningNode) SignRoundCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.SignRoundCalls)
}

// Attest implements cold_cluster_v1.ColdSigningNodeServer.
func (m *MockColdSigningNode) Attest(_ context.Context, req *cold_cluster_v1.AttestRequest) (*cold_cluster_v1.AttestResponse, error) {
	m.mu.Lock()
	m.AttestCalls = append(m.AttestCalls, req)
	attestErr := m.AttestErr
	doc := m.AttestDoc
	m.mu.Unlock()

	if attestErr != nil {
		return nil, status.Errorf(codes.Internal, "mock attest: %v", attestErr)
	}
	if doc == nil {
		doc = defaultAttestation
	}
	return &cold_cluster_v1.AttestResponse{Document: doc}, nil
}

// InitSession implements cold_cluster_v1.ColdSigningNodeServer.
func (m *MockColdSigningNode) InitSession(_ context.Context, req *cold_cluster_v1.InitSessionRequest) (*cold_cluster_v1.InitSessionResponse, error) {
	m.mu.Lock()
	m.InitSessionCalls = append(m.InitSessionCalls, req)
	initErr := m.InitSessionErr
	commitment := m.Vectors.Round1Commitment
	partyIndex := m.PartyIndex
	m.mu.Unlock()

	if initErr != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "mock init session: %v", initErr)
	}
	return &cold_cluster_v1.InitSessionResponse{
		PartyIndex:       partyIndex,
		Round1Commitment: commitment,
	}, nil
}

// SignRound implements cold_cluster_v1.ColdSigningNodeServer.
func (m *MockColdSigningNode) SignRound(_ context.Context, req *cold_cluster_v1.SignRoundRequest) (*cold_cluster_v1.SignRoundResponse, error) {
	m.mu.Lock()
	m.SignRoundCalls = append(m.SignRoundCalls, req)
	roundErr := m.SignRoundErr
	vectors := m.Vectors
	selfVerifiedR3 := m.SelfVerifiedR3
	m.mu.Unlock()

	if roundErr != nil {
		return nil, status.Errorf(codes.Internal, "mock sign round: %v", roundErr)
	}

	var contribution []byte
	var selfVerified bool
	switch req.RoundNumber {
	case 1:
		contribution = vectors.Round1Contribution
	case 2:
		contribution = vectors.Round2Contribution
	case 3:
		contribution = vectors.Round3Contribution
		selfVerified = selfVerifiedR3
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown round_number %d", req.RoundNumber)
	}

	return &cold_cluster_v1.SignRoundResponse{
		Contribution: contribution,
		SelfVerified: selfVerified,
	}, nil
}

// DefaultNodeTestVectors returns a complete, deterministic set of test vectors
// for the given partyIndex. The round-3 contributions use the following scalars:
//
//	r    = 42  (shared across all parties; represents the nonce x-coordinate)
//	W_i  = 100 * (partyIndex + 1)
//	U_i  =  10 * (partyIndex + 1)
//
// When parties 0, 1, 2 are used in a 3-of-4 aggregation:
//
//	sum_W = 100 + 200 + 300 = 600
//	sum_U =  10 +  20 +  30 =  60
//	s     = 600 * ModInverse(60, n) = 10 * ModInverse(1, n) = 10 (mod n)
//
// This produces a syntactically valid DER-encoded (r, s) suitable for testing
// the aggregation and DER-encoding paths without a real signing key.
func DefaultNodeTestVectors(partyIndex int32) NodeTestVectors {
	// Round-1 commitment: 8-byte value encoding the party index.
	commitment := make([]byte, 8)
	commitment[7] = byte(partyIndex + 1)

	// Round-1 and round-2 contributions: simple 8-byte party-specific bytes.
	r1 := make([]byte, 8)
	r1[7] = byte(10 * (partyIndex + 1))
	r2 := make([]byte, 8)
	r2[7] = byte(20 * (partyIndex + 1))

	// Round-3: 96-byte contribution: r(32) || W_i(32) || U_i(32), big-endian.
	// Use uint32 encoding in the last 4 bytes of each 32-byte field to avoid
	// byte overflow when partyIndex≥2 (e.g. 100*(2+1)=300 > 255).
	const rScalar = 42
	r3 := make([]byte, 96)
	r3[31] = rScalar                                                                  // r in bytes [0:32]
	binary.BigEndian.PutUint32(r3[32+28:32+32], uint32(100*(partyIndex+1)))           // W_i in bytes [32:64]
	binary.BigEndian.PutUint32(r3[64+28:64+32], uint32(10*(partyIndex+1)))            // U_i in bytes [64:96]

	return NodeTestVectors{
		Round1Commitment:   commitment,
		Round1Contribution: r1,
		Round2Contribution: r2,
		Round3Contribution: r3,
	}
}
