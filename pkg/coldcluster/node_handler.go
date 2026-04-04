package coldcluster

// node_handler.go implements the ColdSigningNode gRPC service.
//
// The handler is stateless with respect to the gRPC framework; session state
// is held in an ephemeral NodeSigningSession that is zeroized on completion or
// failure.
//
// DKLS23 computation is abstracted behind DKLSSessionManager so the production
// implementation (using the mpc library) and test stubs can be swapped without
// changing the handler logic.
//
// Protocol flow per node (mirroring orchestrator steps 3–6):
//  1. Attest   — return NSM attestation document (NITRO) or UNIMPLEMENTED (bare-metal).
//  2. InitSession — decode CBOR package, verify approval JWT, start DKLS session,
//     return round-1 commitment.
//  3. SignRound(1) — advance DKLS round 1, return contribution.
//  4. SignRound(2) — advance DKLS round 2, return contribution.
//  5. SignRound(3) — advance DKLS round 3, encode (r, W_i, U_i) in 96 bytes,
//     self-verify against the shared public key.

import (
	"context"
	"fmt"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	cold_cluster_v1 "github.com/palisadeinc/nitro-cloudsign/pkg/proto/cold_cluster/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// NSMClient obtains an attestation document from the Nitro Security Module.
type NSMClient interface {
	// Attest fetches a COSE_Sign1 attestation document for the given nonce.
	Attest(nonce []byte) ([]byte, error)
}

// DKLSSessionManager abstracts the per-node DKLS23 computation.
// Each session has a fixed lifecycle: Start → Round1 → Round2 → Round3.
// All methods are called with the same sessionID that was passed to Start.
type DKLSSessionManager interface {
	// Start initialises the DKLS session for the given party, validates the
	// CBOR package, and returns the round-1 commitment bytes.
	Start(ctx context.Context, sessionID uuid.UUID, partyIndex int32, cborPackage []byte, participatingParties []int32) (round1Commitment []byte, err error)

	// Round advances the DKLS protocol by one round.  broadcastMaterial is the
	// aggregated material from all other nodes forwarded by the orchestrator.
	// Returns the node's contribution for this round.
	// selfVerified is only meaningful for round == 3.
	Round(ctx context.Context, sessionID uuid.UUID, round int32, broadcastMaterial []byte) (contribution []byte, selfVerified bool, err error)

	// Zeroize securely clears all session state for the given sessionID.
	Zeroize(sessionID uuid.UUID)
}

// cborPackageHeader is the minimal subset of the cold storage CBOR package
// used to extract the package_id for approval-token binding.
// The full package is processed by DKLSSessionManager.Start.
type cborPackageHeader struct {
	PackageID string `cbor:"package_id"`
}

// NodeHandler implements cold_cluster_v1.ColdSigningNodeServer.
type NodeHandler struct {
	cold_cluster_v1.UnimplementedColdSigningNodeServer

	partyIndex int32
	nsm        NSMClient      // nil for BARE_METAL nodes
	dkls       DKLSSessionManager
	approvals  *ApprovalVerifier

	mu       sync.Mutex
	sessions map[uuid.UUID]struct{} // tracks live sessions for dedup
}

// NewNodeHandler constructs a NodeHandler.
//   - partyIndex: this node's DKLS23 party index (0–3).
//   - nsm: NSM client; pass nil for BARE_METAL nodes (Attest will return UNIMPLEMENTED).
//   - dkls: DKLS session manager implementation.
//   - approvalSecret: HMAC-SHA256 secret for approval JWT verification.
func NewNodeHandler(
	partyIndex int32,
	nsm NSMClient,
	dkls DKLSSessionManager,
	approvalSecret []byte,
) *NodeHandler {
	return &NodeHandler{
		partyIndex: partyIndex,
		nsm:        nsm,
		dkls:       dkls,
		approvals:  NewApprovalVerifier(approvalSecret),
		sessions:   make(map[uuid.UUID]struct{}),
	}
}

// Attest returns a fresh NSM attestation document containing the supplied nonce.
// For BARE_METAL nodes (nsm == nil) this returns UNIMPLEMENTED — the orchestrator
// skips attestation for bare-metal nodes.
func (h *NodeHandler) Attest(_ context.Context, req *cold_cluster_v1.AttestRequest) (*cold_cluster_v1.AttestResponse, error) {
	if h.nsm == nil {
		return nil, status.Error(codes.Unimplemented, "bare-metal node does not support attestation")
	}
	if len(req.Nonce) == 0 {
		return nil, status.Error(codes.InvalidArgument, "nonce must not be empty")
	}
	doc, err := h.nsm.Attest(req.Nonce)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "NSM attest: %v", err)
	}
	return &cold_cluster_v1.AttestResponse{Document: doc}, nil
}

// InitSession validates the approval token, decodes the CBOR package, starts
// the DKLS session, and returns this node's round-1 commitment.
func (h *NodeHandler) InitSession(ctx context.Context, req *cold_cluster_v1.InitSessionRequest) (*cold_cluster_v1.InitSessionResponse, error) {
	sessionID, err := uuid.Parse(req.SessionId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid session_id: %v", err)
	}
	if len(req.CborPackage) == 0 {
		return nil, status.Error(codes.InvalidArgument, "cbor_package must not be empty")
	}
	if req.ApprovalToken == "" {
		return nil, status.Error(codes.InvalidArgument, "approval_token must not be empty")
	}
	if len(req.ParticipatingParties) < 3 {
		return nil, status.Error(codes.InvalidArgument, "at least 3 participating_parties required")
	}

	// Verify approval JWT and extract the bound package_id.
	boundPkgID, err := h.approvals.Verify(req.ApprovalToken)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "approval token: %v", err)
	}

	// Decode CBOR header to verify the package_id matches the approval token.
	var hdr cborPackageHeader
	if err := cbor.Unmarshal(req.CborPackage, &hdr); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "decode cbor_package: %v", err)
	}
	if hdr.PackageID == "" {
		return nil, status.Error(codes.InvalidArgument, "cbor_package missing package_id")
	}
	if hdr.PackageID != boundPkgID {
		return nil, status.Errorf(codes.InvalidArgument,
			"approval token package_id %q does not match cbor_package package_id %q",
			boundPkgID, hdr.PackageID)
	}

	// Deduplicate sessions.
	h.mu.Lock()
	if _, exists := h.sessions[sessionID]; exists {
		h.mu.Unlock()
		return nil, status.Errorf(codes.AlreadyExists, "session %s already initialised on this node", sessionID)
	}
	h.sessions[sessionID] = struct{}{}
	h.mu.Unlock()

	commitment, err := h.dkls.Start(ctx, sessionID, h.partyIndex, req.CborPackage, req.ParticipatingParties)
	if err != nil {
		h.removeSession(sessionID)
		return nil, status.Errorf(codes.Internal, "DKLS init: %v", err)
	}

	return &cold_cluster_v1.InitSessionResponse{
		PartyIndex:      h.partyIndex,
		Round1Commitment: commitment,
	}, nil
}

// SignRound advances the DKLS protocol for the given round and returns this
// node's contribution.  On round 3 the handler also sets SelfVerified.
func (h *NodeHandler) SignRound(ctx context.Context, req *cold_cluster_v1.SignRoundRequest) (*cold_cluster_v1.SignRoundResponse, error) {
	sessionID, err := uuid.Parse(req.SessionId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid session_id: %v", err)
	}
	if req.RoundNumber < 1 || req.RoundNumber > 3 {
		return nil, status.Errorf(codes.InvalidArgument, "round_number must be 1–3, got %d", req.RoundNumber)
	}
	if len(req.BroadcastMaterial) == 0 {
		return nil, status.Error(codes.InvalidArgument, "broadcast_material must not be empty")
	}

	h.mu.Lock()
	_, exists := h.sessions[sessionID]
	h.mu.Unlock()
	if !exists {
		return nil, status.Errorf(codes.NotFound, "session %s not found on this node", sessionID)
	}

	contribution, selfVerified, err := h.dkls.Round(ctx, sessionID, req.RoundNumber, req.BroadcastMaterial)
	if err != nil {
		// Zeroize and remove session on any DKLS error.
		h.dkls.Zeroize(sessionID)
		h.removeSession(sessionID)
		return nil, status.Errorf(codes.Internal, "DKLS round %d: %v", req.RoundNumber, err)
	}

	// After round 3 validate the contribution length and clean up the session.
	if req.RoundNumber == 3 {
		if err := validateRound3Contribution(contribution); err != nil {
			h.dkls.Zeroize(sessionID)
			h.removeSession(sessionID)
			return nil, status.Errorf(codes.Internal, "round-3 contribution invalid: %v", err)
		}
		h.dkls.Zeroize(sessionID)
		h.removeSession(sessionID)
	}

	return &cold_cluster_v1.SignRoundResponse{
		Contribution: contribution,
		SelfVerified: selfVerified,
	}, nil
}

// removeSession removes the session ID from the live-session map.
func (h *NodeHandler) removeSession(id uuid.UUID) {
	h.mu.Lock()
	delete(h.sessions, id)
	h.mu.Unlock()
}

// validateRound3Contribution is a lightweight sanity check on the 96-byte
// round-3 contribution produced by DKLSSessionManager.Round.
// Returns an error if the contribution is malformed.
func validateRound3Contribution(b []byte) error {
	if len(b) != 96 {
		return fmt.Errorf("round-3 contribution must be 96 bytes, got %d", len(b))
	}
	return nil
}
