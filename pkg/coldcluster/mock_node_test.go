package coldcluster

// mock_node_test.go verifies that MockColdSigningNode correctly implements the
// 3-round protocol using known-answer test vectors.

import (
	"context"
	"errors"
	"testing"

	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ── DefaultNodeTestVectors ────────────────────────────────────────────────────

func TestDefaultNodeTestVectors_Round3ContributionLen(t *testing.T) {
	for partyIndex := int32(0); partyIndex < 4; partyIndex++ {
		vecs := DefaultNodeTestVectors(partyIndex)
		if len(vecs.Round3Contribution) != 96 {
			t.Errorf("party %d: Round3Contribution must be 96 bytes, got %d",
				partyIndex, len(vecs.Round3Contribution))
		}
	}
}

func TestDefaultNodeTestVectors_Round3RValueConsistent(t *testing.T) {
	// All parties share the same r value (x-coordinate of the joint nonce).
	vecs0 := DefaultNodeTestVectors(0)
	vecs1 := DefaultNodeTestVectors(1)
	for i := 0; i < 32; i++ {
		if vecs0.Round3Contribution[i] != vecs1.Round3Contribution[i] {
			t.Errorf("r bytes differ at index %d between party 0 and party 1", i)
		}
	}
}

func TestDefaultNodeTestVectors_Commitment1IndexedByParty(t *testing.T) {
	for partyIndex := int32(0); partyIndex < 4; partyIndex++ {
		vecs := DefaultNodeTestVectors(partyIndex)
		if len(vecs.Round1Commitment) == 0 {
			t.Errorf("party %d: Round1Commitment must not be empty", partyIndex)
		}
		// Parties must have distinct commitments.
		for other := int32(0); other < 4; other++ {
			if other == partyIndex {
				continue
			}
			otherVecs := DefaultNodeTestVectors(other)
			same := true
			for i := range vecs.Round1Commitment {
				if i >= len(otherVecs.Round1Commitment) || vecs.Round1Commitment[i] != otherVecs.Round1Commitment[i] {
					same = false
					break
				}
			}
			if same && len(vecs.Round1Commitment) == len(otherVecs.Round1Commitment) {
				t.Errorf("parties %d and %d have identical commitments", partyIndex, other)
			}
		}
	}
}

// ── Attest ────────────────────────────────────────────────────────────────────

func TestMockNode_Attest_DefaultDoc(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	resp, err := node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.Document) == 0 {
		t.Fatal("expected non-empty attestation document")
	}
	if node.AttestCallCount() != 1 {
		t.Errorf("expected 1 Attest call, got %d", node.AttestCallCount())
	}
}

func TestMockNode_Attest_CustomDoc(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	node.AttestDoc = []byte("custom-doc")
	resp, err := node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(resp.Document) != "custom-doc" {
		t.Errorf("expected custom-doc, got %s", resp.Document)
	}
}

func TestMockNode_Attest_ConfiguredError(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	node.AttestErr = errors.New("PCR mismatch")
	_, err := node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.Internal {
		t.Errorf("expected Internal, got %v", st.Code())
	}
	if node.AttestCallCount() != 1 {
		t.Errorf("expected call to be recorded even on error")
	}
}

// ── InitSession ───────────────────────────────────────────────────────────────

func TestMockNode_InitSession_ReturnsCommitment(t *testing.T) {
	vecs := DefaultNodeTestVectors(2)
	node := NewMockColdSigningNode(2, vecs)

	resp, err := node.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId:            "session-1",
		CborPackage:          []byte("cbor"),
		ApprovalToken:        "token",
		ParticipatingParties: []int32{0, 1, 2},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.PartyIndex != 2 {
		t.Errorf("expected party_index 2, got %d", resp.PartyIndex)
	}
	if string(resp.Round1Commitment) != string(vecs.Round1Commitment) {
		t.Errorf("commitment mismatch")
	}
	if node.InitSessionCallCount() != 1 {
		t.Errorf("expected 1 InitSession call, got %d", node.InitSessionCallCount())
	}
}

func TestMockNode_InitSession_ConfiguredError(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	node.InitSessionErr = errors.New("approval token expired")
	_, err := node.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId:            "session-1",
		CborPackage:          []byte("cbor"),
		ApprovalToken:        "bad-token",
		ParticipatingParties: []int32{0, 1, 2},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", st.Code())
	}
	if node.InitSessionCallCount() != 1 {
		t.Error("expected call to be recorded even on error")
	}
}

// ── SignRound ─────────────────────────────────────────────────────────────────

func TestMockNode_SignRound_AllThreeRounds(t *testing.T) {
	vecs := DefaultNodeTestVectors(1)
	node := NewMockColdSigningNode(1, vecs)

	cases := []struct {
		round          int32
		wantContrib    []byte
		wantSelfVerify bool
	}{
		{1, vecs.Round1Contribution, false},
		{2, vecs.Round2Contribution, false},
		{3, vecs.Round3Contribution, true},
	}

	for _, tc := range cases {
		resp, err := node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
			SessionId:         "session-1",
			RoundNumber:       tc.round,
			BroadcastMaterial: []byte("broadcast"),
		})
		if err != nil {
			t.Fatalf("round %d: unexpected error: %v", tc.round, err)
		}
		if string(resp.Contribution) != string(tc.wantContrib) {
			t.Errorf("round %d: contribution mismatch", tc.round)
		}
		if resp.SelfVerified != tc.wantSelfVerify {
			t.Errorf("round %d: SelfVerified: want %v, got %v", tc.round, tc.wantSelfVerify, resp.SelfVerified)
		}
	}

	if node.SignRoundCallCount() != 3 {
		t.Errorf("expected 3 SignRound calls, got %d", node.SignRoundCallCount())
	}
}

func TestMockNode_SignRound_ConfiguredError(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	node.SignRoundErr = errors.New("DKLS computation failed")
	_, err := node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId:         "session-1",
		RoundNumber:       1,
		BroadcastMaterial: []byte("broadcast"),
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.Internal {
		t.Errorf("expected Internal, got %v", st.Code())
	}
	if node.SignRoundCallCount() != 1 {
		t.Error("expected call to be recorded even on error")
	}
}

func TestMockNode_SignRound_UnknownRound(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	_, err := node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId:         "session-1",
		RoundNumber:       5,
		BroadcastMaterial: []byte("broadcast"),
	})
	if err == nil {
		t.Fatal("expected error for unknown round number")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", st.Code())
	}
}

func TestMockNode_SignRound_SelfVerifiedFalseOnRound3(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	node.SelfVerifiedR3 = false
	resp, err := node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId:         "session-1",
		RoundNumber:       3,
		BroadcastMaterial: []byte("broadcast"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.SelfVerified {
		t.Error("expected SelfVerified=false when SelfVerifiedR3=false")
	}
}

// ── Call recording and ResetCalls ─────────────────────────────────────────────

func TestMockNode_ResetCalls(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))

	_, _ = node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: []byte{1}})
	_, _ = node.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId: "s", CborPackage: []byte("c"), ApprovalToken: "t",
		ParticipatingParties: []int32{0},
	})
	_, _ = node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId: "s", RoundNumber: 1, BroadcastMaterial: []byte("b"),
	})

	if node.AttestCallCount() != 1 || node.InitSessionCallCount() != 1 || node.SignRoundCallCount() != 1 {
		t.Fatal("expected one call of each type before reset")
	}

	node.ResetCalls()

	if node.AttestCallCount() != 0 || node.InitSessionCallCount() != 0 || node.SignRoundCallCount() != 0 {
		t.Error("expected zero calls after reset")
	}
}

func TestMockNode_RecordsRequestPayloads(t *testing.T) {
	node := NewMockColdSigningNode(0, DefaultNodeTestVectors(0))
	nonce := []byte("test-nonce")
	_, _ = node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: nonce})
	if string(node.AttestCalls[0].Nonce) != string(nonce) {
		t.Error("Attest request nonce not recorded correctly")
	}

	_, _ = node.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId: "my-session", CborPackage: []byte("pkg"), ApprovalToken: "tok",
		ParticipatingParties: []int32{0, 1, 2},
	})
	if node.InitSessionCalls[0].SessionId != "my-session" {
		t.Error("InitSession request session_id not recorded correctly")
	}

	_, _ = node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId: "my-session", RoundNumber: 2, BroadcastMaterial: []byte("material"),
	})
	if node.SignRoundCalls[0].RoundNumber != 2 {
		t.Error("SignRound request round_number not recorded correctly")
	}
}

// ── Full 3-round protocol with known-answer vectors ───────────────────────────

// TestMockNode_FullProtocol_KnownAnswerVectors verifies that a complete
// Attest → InitSession → SignRound(1) → SignRound(2) → SignRound(3) sequence
// produces the expected per-round outputs matching the known-answer test vectors.
func TestMockNode_FullProtocol_KnownAnswerVectors(t *testing.T) {
	const partyIndex = int32(1)
	vecs := DefaultNodeTestVectors(partyIndex)
	node := NewMockColdSigningNode(partyIndex, vecs)

	// Step 1: Attest
	attestResp, err := node.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(attestResp.Document) == 0 {
		t.Fatal("Attest: empty document")
	}

	// Step 2: InitSession
	initResp, err := node.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId:            "full-protocol-session",
		CborPackage:          []byte("cbor-pkg"),
		ApprovalToken:        "approval-tok",
		ParticipatingParties: []int32{0, 1, 2},
	})
	if err != nil {
		t.Fatalf("InitSession: %v", err)
	}
	if initResp.PartyIndex != partyIndex {
		t.Errorf("InitSession party_index: want %d, got %d", partyIndex, initResp.PartyIndex)
	}
	if string(initResp.Round1Commitment) != string(vecs.Round1Commitment) {
		t.Error("InitSession Round1Commitment mismatch")
	}

	// Steps 3–5: SignRound 1, 2, 3
	expectedContribs := [][]byte{vecs.Round1Contribution, vecs.Round2Contribution, vecs.Round3Contribution}
	for i, round := range []int32{1, 2, 3} {
		resp, err := node.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
			SessionId:         "full-protocol-session",
			RoundNumber:       round,
			BroadcastMaterial: []byte("broadcast"),
		})
		if err != nil {
			t.Fatalf("SignRound(%d): %v", round, err)
		}
		if string(resp.Contribution) != string(expectedContribs[i]) {
			t.Errorf("SignRound(%d): contribution mismatch", round)
		}
		wantSelfVerified := round == 3
		if resp.SelfVerified != wantSelfVerified {
			t.Errorf("SignRound(%d): SelfVerified want %v, got %v", round, wantSelfVerified, resp.SelfVerified)
		}
	}

	// Verify call counts.
	if node.AttestCallCount() != 1 {
		t.Errorf("want 1 Attest call, got %d", node.AttestCallCount())
	}
	if node.InitSessionCallCount() != 1 {
		t.Errorf("want 1 InitSession call, got %d", node.InitSessionCallCount())
	}
	if node.SignRoundCallCount() != 3 {
		t.Errorf("want 3 SignRound calls, got %d", node.SignRoundCallCount())
	}

	// Verify round-3 contribution is the correct length for aggregation.
	r3 := vecs.Round3Contribution
	if len(r3) != 96 {
		t.Errorf("round-3 contribution: want 96 bytes, got %d", len(r3))
	}
	// r scalar is at bytes [0:32]; should be non-zero (= 42).
	rNonZero := false
	for _, b := range r3[0:32] {
		if b != 0 {
			rNonZero = true
			break
		}
	}
	if !rNonZero {
		t.Error("round-3 r scalar must be non-zero")
	}
}
