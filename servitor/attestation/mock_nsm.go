package attestation

import (
	"context"
	"errors"
	"sync/atomic"
)

// MockNSMClient is a test double for NSMClient.
// Callers can inject fixed responses or error conditions.
type MockNSMClient struct {
	// Response is returned by GetAttestationDocument when Err is nil.
	Response []byte
	// Err is returned instead of Response when non-nil.
	Err error
	// DebugMode causes GetAttestationDocument to return ErrEnclaveDebugMode.
	DebugMode bool
	// CallCount tracks how many times GetAttestationDocument was called.
	CallCount atomic.Int64
}

// GetAttestationDocument implements NSMClient.
func (m *MockNSMClient) GetAttestationDocument(_ context.Context, nonce []byte) ([]byte, error) {
	m.CallCount.Add(1)
	if len(nonce) != 32 {
		return nil, ErrNonceLength
	}
	if m.DebugMode {
		return nil, ErrEnclaveDebugMode
	}
	if m.Err != nil {
		return nil, m.Err
	}
	if m.Response == nil {
		return nil, errors.New("MockNSMClient: no response configured")
	}
	// Return a copy so tests cannot mutate shared state.
	out := make([]byte, len(m.Response))
	copy(out, m.Response)
	return out, nil
}
