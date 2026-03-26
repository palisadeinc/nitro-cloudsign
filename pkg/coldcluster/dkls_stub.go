package coldcluster

// dkls_stub.go provides a no-op DKLSSessionManager that always returns
// UNIMPLEMENTED-style errors.  It exists so the gRPC server can be built and
// started before the real DKLS23 library integration is in place.
//
// The production implementation will replace this with a manager that delegates
// to github.com/palisadeinc/dkls23 using the key shard provisioned by the
// servitor's existing key-management path.

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// stubDKLSSessionManager satisfies DKLSSessionManager with stub behaviour.
type stubDKLSSessionManager struct{}

// NewStubDKLSSessionManager returns the stub DKLS session manager.
func NewStubDKLSSessionManager() DKLSSessionManager {
	return &stubDKLSSessionManager{}
}

func (s *stubDKLSSessionManager) Start(_ context.Context, _ uuid.UUID, _ int32, _ []byte, _ []int32) ([]byte, error) {
	return nil, fmt.Errorf("DKLS session manager not initialised: replace with production implementation")
}

func (s *stubDKLSSessionManager) Round(_ context.Context, _ uuid.UUID, _ int32, _ []byte) ([]byte, bool, error) {
	return nil, false, fmt.Errorf("DKLS session manager not initialised: replace with production implementation")
}

func (s *stubDKLSSessionManager) Zeroize(_ uuid.UUID) {}
