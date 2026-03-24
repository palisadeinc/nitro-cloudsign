package attestation

// nsm.go — NSM (Nitro Security Module) client interface and mock for Phase 5 US2.
//
// In production the NSM client calls the /dev/nsm ioctl to obtain a CBOR COSE_Sign1
// attestation document from the Nitro Enclave hypervisor. The document is signed by
// the AWS Nitro Attestation PKI root and contains PCR0/1/2 measurements.
//
// Architecture:
//
//	NSMClient (interface)
//	    ├─ RealNSMClient   — uses /dev/nsm ioctl (linux only, enclave-only)
//	    └─ MockNSMClient   — in-memory stub for unit tests (any platform)
//
// SECURITY: The attestation nonce must be bound to the specific signing request
// to prevent replay of an older attestation document. Callers MUST pass a 32-byte
// value derived from the request (e.g., SHA-256(batchID || requestTimestamp)).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// ErrEnclaveDebugMode is returned by NSMClient.GetAttestationDocument when the
// enclave is running in debug mode. Debug-mode enclaves must not produce
// attestation documents that could be mistaken for production attestations.
var ErrEnclaveDebugMode = errors.New("enclave is in debug mode: attestation documents are not production-valid")

// NSMClient produces attestation documents from the Nitro Security Module.
type NSMClient interface {
	// GetAttestationDocument requests an attestation document with the given
	// 32-byte nonce bound to a specific request. Returns the raw CBOR COSE_Sign1
	// bytes as produced by the NSM.
	GetAttestationDocument(ctx context.Context, nonce []byte) ([]byte, error)
}

// AttestationDocument is the parsed attestation document produced by an NSMClient.
type AttestationDocument struct {
	// Raw is the unmodified CBOR COSE_Sign1 bytes from the NSM.
	Raw []byte

	// PCR0 is the 48-byte SHA-384 measurement of the enclave image (EIF file).
	PCR0 [48]byte
	// PCR1 is the 48-byte measurement of the kernel and bootstrap.
	PCR1 [48]byte
	// PCR2 is the 48-byte measurement of the application.
	PCR2 [48]byte

	// Nonce is the 32-byte request-bound nonce included in the document.
	Nonce [32]byte

	// GeneratedAt is the local timestamp when the NSM returned the document.
	// AWS enforces a maximum 3-hour validity on attestation documents.
	GeneratedAt time.Time

	// FromCache is true when this document was served from the HP cache rather than
	// generated fresh. HOT_VAULT mode always produces documents with FromCache=false.
	FromCache bool
}

// MaxAttestationAge is the AWS-enforced maximum validity of a Nitro attestation document.
const MaxAttestationAge = 3 * time.Hour

// HPCacheMaxAge is the maximum age of a cached attestation in HIGH_PERFORMANCE mode.
// AWS hard limit is 3h; we use 2h50m for a 10-minute clock-skew safety margin.
const HPCacheMaxAge = 2*time.Hour + 50*time.Minute

// HVMaxAge is the maximum acceptable staleness for a HOT_VAULT attestation document.
// HV mode requires fresh attestation per request with at most 5-minute staleness.
const HVMaxAge = 5 * time.Minute

// MockNSMClient is a deterministic in-memory NSMClient for unit tests.
// It produces plausible but NOT cryptographically valid attestation documents.
// MUST NOT be used in production.
type MockNSMClient struct {
	// Response is the fixed document bytes returned by GetAttestationDocument.
	// If nil, a deterministic mock document is generated from the nonce.
	Response []byte

	// PCR0 is the fixed PCR0 value the mock will embed in deterministic documents.
	PCR0 [48]byte
	// PCR1 is the fixed PCR1 value.
	PCR1 [48]byte
	// PCR2 is the fixed PCR2 value.
	PCR2 [48]byte

	// DebugMode, if true, causes GetAttestationDocument to return ErrEnclaveDebugMode.
	DebugMode bool

	// FailWith, if non-nil, causes GetAttestationDocument to return this error.
	FailWith error

	// CallCount tracks the number of GetAttestationDocument calls for test assertions.
	CallCount atomic.Int32
}

// NewMockNSMClient constructs a MockNSMClient with deterministic PCR values derived
// from a test seed string.
func NewMockNSMClient(testSeed string) *MockNSMClient {
	seedHash := sha256.Sum256([]byte(testSeed))
	var pcr0, pcr1, pcr2 [48]byte
	for i := 0; i < 48; i++ {
		pcr0[i] = seedHash[i%32]
		pcr1[i] = seedHash[(i+1)%32]
		pcr2[i] = seedHash[(i+2)%32]
	}
	return &MockNSMClient{PCR0: pcr0, PCR1: pcr1, PCR2: pcr2}
}

// GetAttestationDocument returns a mock attestation document.
//
// If DebugMode is true, returns ErrEnclaveDebugMode (production guard simulation).
// If FailWith is non-nil, returns that error.
// If Response is non-nil, returns Response.
// Otherwise returns a deterministic mock document: "MOCK:<nonce_hex>:<pcr0_hex>".
func (m *MockNSMClient) GetAttestationDocument(_ context.Context, nonce []byte) ([]byte, error) {
	m.CallCount.Add(1)

	if m.DebugMode {
		return nil, ErrEnclaveDebugMode
	}
	if m.FailWith != nil {
		return nil, m.FailWith
	}
	if m.Response != nil {
		return m.Response, nil
	}
	raw := fmt.Sprintf("MOCK:%s:%s",
		hex.EncodeToString(nonce),
		hex.EncodeToString(m.PCR0[:]),
	)
	return []byte(raw), nil
}
