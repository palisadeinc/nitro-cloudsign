package coldcluster

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ── Test doubles ──────────────────────────────────────────────────────────────

type mockNSM struct {
	doc []byte
	err error
}

func (m *mockNSM) Attest(_ []byte) ([]byte, error) { return m.doc, m.err }

type mockDKLS struct {
	startFn func(ctx context.Context, id uuid.UUID, party int32, pkg []byte, parties []int32) ([]byte, error)
	roundFn func(ctx context.Context, id uuid.UUID, round int32, material []byte) ([]byte, bool, error)
	zeroed  []uuid.UUID
}

func (m *mockDKLS) Start(ctx context.Context, id uuid.UUID, party int32, pkg []byte, parties []int32) ([]byte, error) {
	return m.startFn(ctx, id, party, pkg, parties)
}

func (m *mockDKLS) Round(ctx context.Context, id uuid.UUID, round int32, material []byte) ([]byte, bool, error) {
	return m.roundFn(ctx, id, round, material)
}

func (m *mockDKLS) Zeroize(id uuid.UUID) { m.zeroed = append(m.zeroed, id) }

// ── Helpers ────────────────────────────────────────────────────────────────────

var testSecret = []byte("handler-test-secret")

func buildToken(t *testing.T, pkgID string) string {
	t.Helper()
	claims := approvalClaims{
		PackageID: pkgID,
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  []string{approvalAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testSecret)
	if err != nil {
		t.Fatalf("build token: %v", err)
	}
	return tok
}

func buildCBOR(t *testing.T, pkgID string) []byte {
	t.Helper()
	b, err := cbor.Marshal(map[string]string{"package_id": pkgID})
	if err != nil {
		t.Fatalf("marshal cbor: %v", err)
	}
	return b
}

func newHandler(nsm NSMClient, dkls DKLSSessionManager) *NodeHandler {
	return NewNodeHandler(0, nsm, dkls, testSecret)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

func TestAttest_NitroNode(t *testing.T) {
	nsm := &mockNSM{doc: []byte("attestation-doc")}
	h := newHandler(nsm, nil)
	resp, err := h.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(resp.Document) != "attestation-doc" {
		t.Fatalf("unexpected document: %v", resp.Document)
	}
}

func TestAttest_BareMetalReturnsUnimplemented(t *testing.T) {
	h := newHandler(nil, nil) // nil NSM → bare-metal
	_, err := h.Attest(context.Background(), &cold_cluster_v1.AttestRequest{Nonce: make([]byte, 32)})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("expected Unimplemented, got %v", err)
	}
}

func TestAttest_EmptyNonce(t *testing.T) {
	h := newHandler(&mockNSM{doc: []byte("doc")}, nil)
	_, err := h.Attest(context.Background(), &cold_cluster_v1.AttestRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got %v", err)
	}
}

func TestInitSession_Valid(t *testing.T) {
	pkgID := uuid.New().String()
	dkls := &mockDKLS{
		startFn: func(_ context.Context, _ uuid.UUID, _ int32, _ []byte, _ []int32) ([]byte, error) {
			return []byte("round1-commit"), nil
		},
	}
	h := newHandler(nil, dkls)
	req := &cold_cluster_v1.InitSessionRequest{
		SessionId:           uuid.New().String(),
		CborPackage:         buildCBOR(t, pkgID),
		ApprovalToken:       buildToken(t, pkgID),
		ParticipatingParties: []int32{0, 1, 2},
	}
	resp, err := h.InitSession(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(resp.Round1Commitment) != "round1-commit" {
		t.Fatalf("unexpected commitment: %v", resp.Round1Commitment)
	}
}

func TestInitSession_PackageIDMismatch(t *testing.T) {
	h := newHandler(nil, &mockDKLS{})
	req := &cold_cluster_v1.InitSessionRequest{
		SessionId:           uuid.New().String(),
		CborPackage:         buildCBOR(t, "pkg-A"),
		ApprovalToken:       buildToken(t, "pkg-B"), // different package
		ParticipatingParties: []int32{0, 1, 2},
	}
	_, err := h.InitSession(context.Background(), req)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got %v", err)
	}
}

func TestInitSession_DuplicateSession(t *testing.T) {
	pkgID := uuid.New().String()
	dkls := &mockDKLS{
		startFn: func(_ context.Context, _ uuid.UUID, _ int32, _ []byte, _ []int32) ([]byte, error) {
			return []byte("commit"), nil
		},
	}
	h := newHandler(nil, dkls)
	sessID := uuid.New().String()
	req := &cold_cluster_v1.InitSessionRequest{
		SessionId:           sessID,
		CborPackage:         buildCBOR(t, pkgID),
		ApprovalToken:       buildToken(t, pkgID),
		ParticipatingParties: []int32{0, 1, 2},
	}
	if _, err := h.InitSession(context.Background(), req); err != nil {
		t.Fatalf("first init: %v", err)
	}
	_, err := h.InitSession(context.Background(), req)
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("expected AlreadyExists on duplicate, got %v", err)
	}
}

func TestSignRound_Success(t *testing.T) {
	pkgID := uuid.New().String()
	sessID := uuid.New()
	dkls := &mockDKLS{
		startFn: func(_ context.Context, _ uuid.UUID, _ int32, _ []byte, _ []int32) ([]byte, error) {
			return []byte("commit"), nil
		},
		roundFn: func(_ context.Context, _ uuid.UUID, round int32, _ []byte) ([]byte, bool, error) {
			if round == 3 {
				contrib := make([]byte, 96) // well-formed round-3 contribution
				return contrib, true, nil
			}
			return []byte("contribution"), false, nil
		},
	}
	h := newHandler(nil, dkls)

	// init
	initReq := &cold_cluster_v1.InitSessionRequest{
		SessionId:           sessID.String(),
		CborPackage:         buildCBOR(t, pkgID),
		ApprovalToken:       buildToken(t, pkgID),
		ParticipatingParties: []int32{0, 1, 2},
	}
	if _, err := h.InitSession(context.Background(), initReq); err != nil {
		t.Fatalf("init: %v", err)
	}

	// rounds 1–3
	for round := int32(1); round <= 3; round++ {
		resp, err := h.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
			SessionId:         sessID.String(),
			RoundNumber:       round,
			BroadcastMaterial: []byte("broadcast"),
		})
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if round == 3 && !resp.SelfVerified {
			t.Fatal("expected SelfVerified on round 3")
		}
	}

	// Session must be gone after round 3.
	_, err := h.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId:         sessID.String(),
		RoundNumber:       1,
		BroadcastMaterial: []byte("broadcast"),
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound after session complete, got %v", err)
	}
}

func TestSignRound_DKLSError_ZeroizesSession(t *testing.T) {
	pkgID := uuid.New().String()
	sessID := uuid.New()
	dkls := &mockDKLS{
		startFn: func(_ context.Context, _ uuid.UUID, _ int32, _ []byte, _ []int32) ([]byte, error) {
			return []byte("commit"), nil
		},
		roundFn: func(_ context.Context, _ uuid.UUID, _ int32, _ []byte) ([]byte, bool, error) {
			return nil, false, errors.New("DKLS computation failed")
		},
	}
	h := newHandler(nil, dkls)

	if _, err := h.InitSession(context.Background(), &cold_cluster_v1.InitSessionRequest{
		SessionId:           sessID.String(),
		CborPackage:         buildCBOR(t, pkgID),
		ApprovalToken:       buildToken(t, pkgID),
		ParticipatingParties: []int32{0, 1, 2},
	}); err != nil {
		t.Fatalf("init: %v", err)
	}

	_, err := h.SignRound(context.Background(), &cold_cluster_v1.SignRoundRequest{
		SessionId:         sessID.String(),
		RoundNumber:       1,
		BroadcastMaterial: []byte("broadcast"),
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal error, got %v", err)
	}
	if len(dkls.zeroed) == 0 {
		t.Fatal("expected Zeroize to be called on DKLS error")
	}
}

func TestValidateRound3Contribution(t *testing.T) {
	if err := validateRound3Contribution(make([]byte, 96)); err != nil {
		t.Fatalf("unexpected error for valid 96-byte contribution: %v", err)
	}
	if err := validateRound3Contribution(make([]byte, 64)); err == nil {
		t.Fatal("expected error for 64-byte contribution")
	}
}
