package attestation_test

import (
	"context"
	"errors"
	"testing"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
)

// makeNonce returns a deterministic 32-byte nonce for tests.
func makeNonce(b byte) []byte {
	n := make([]byte, 32)
	for i := range n {
		n[i] = b
	}
	return n
}

// makeDoc returns a minimal fake CBOR document for test purposes.
func makeDoc() []byte {
	return []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03}
}

func TestMockNSMClient_ReturnsDocument(t *testing.T) {
	doc := makeDoc()
	mock := &attestation.MockNSMClient{Response: doc}
	nonce := makeNonce(0x01)

	got, err := mock.GetAttestationDocument(context.Background(), nonce)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != string(doc) {
		t.Errorf("got %v, want %v", got, doc)
	}
	if mock.CallCount.Load() != 1 {
		t.Errorf("call count = %d, want 1", mock.CallCount.Load())
	}
}

func TestMockNSMClient_NonceLengthValidation(t *testing.T) {
	mock := &attestation.MockNSMClient{Response: makeDoc()}

	_, err := mock.GetAttestationDocument(context.Background(), []byte("too-short"))
	if err == nil {
		t.Fatal("expected error for short nonce")
	}
	if !errors.Is(err, attestation.ErrNonceLength) {
		t.Errorf("got %v, want ErrNonceLength", err)
	}
}

func TestMockNSMClient_DebugModeRefusal(t *testing.T) {
	mock := &attestation.MockNSMClient{
		Response:  makeDoc(),
		DebugMode: true,
	}
	nonce := makeNonce(0x02)

	_, err := mock.GetAttestationDocument(context.Background(), nonce)
	if err == nil {
		t.Fatal("expected ErrEnclaveDebugMode")
	}
	if !errors.Is(err, attestation.ErrEnclaveDebugMode) {
		t.Errorf("got %v, want ErrEnclaveDebugMode (FR-011)", err)
	}
}

func TestMockNSMClient_PropagatesError(t *testing.T) {
	sentinel := errors.New("nsm device unavailable")
	mock := &attestation.MockNSMClient{Err: sentinel}
	nonce := makeNonce(0x03)

	_, err := mock.GetAttestationDocument(context.Background(), nonce)
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("got %v, want sentinel error", err)
	}
}

func TestMockNSMClient_ReturnsCopy(t *testing.T) {
	orig := []byte{0x01, 0x02, 0x03}
	mock := &attestation.MockNSMClient{Response: orig}
	nonce := makeNonce(0x04)

	got, err := mock.GetAttestationDocument(context.Background(), nonce)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Mutating the returned slice must not affect the stored Response.
	got[0] = 0xff
	if mock.Response[0] != 0x01 {
		t.Error("MockNSMClient must return a copy, not a reference to internal state")
	}
}

func TestMockNSMClient_CallCountIncrements(t *testing.T) {
	mock := &attestation.MockNSMClient{Response: makeDoc()}
	nonce := makeNonce(0x05)

	for i := int64(1); i <= 5; i++ {
		_, _ = mock.GetAttestationDocument(context.Background(), nonce)
		if mock.CallCount.Load() != i {
			t.Errorf("call count = %d, want %d", mock.CallCount.Load(), i)
		}
	}
}
