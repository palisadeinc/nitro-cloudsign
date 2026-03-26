package coldcluster

// nsm_stub.go provides a placeholder NSM client for environments where the
// AWS Nitro Security Module ioctl interface is not available (e.g., development
// hosts, bare-metal nodes).  The production implementation uses the NSM ioctl
// syscall directly and is built separately with build tags or replaced via
// dependency injection.

import "fmt"

// stubNSMClient returns a deterministic error.  Replace with the real NSM
// ioctl client for Nitro Enclave builds.
type stubNSMClient struct{}

func (s *stubNSMClient) Attest(_ []byte) ([]byte, error) {
	return nil, fmt.Errorf("NSM client not initialised: build with Nitro Enclave support")
}

// NewNSMClient returns the NSM client appropriate for this build.
// The stub is used in all non-enclave builds; production builds should
// replace this with an implementation backed by the NSM ioctl device.
func NewNSMClient() NSMClient {
	return &stubNSMClient{}
}
