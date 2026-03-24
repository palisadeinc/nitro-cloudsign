package attestation

import (
	"crypto/x509"
	"encoding/hex"
	"testing"
)

func TestVerifier_MissingPCR(t *testing.T) {
	v := NewVerifier(ExpectedPCR{PCR0: "abcd"}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "test",
		PCRs:     map[int][]byte{},
	}
	result := v.Verify(doc)
	if result.PCRsMatch {
		t.Fatal("expected PCR mismatch for missing PCR0")
	}
	if result.Valid {
		t.Fatal("expected invalid result")
	}
}

func TestVerifier_PCRMatch(t *testing.T) {
	pcr0Bytes, _ := hex.DecodeString("abcdef0123456789")
	v := NewVerifier(ExpectedPCR{PCR0: "abcdef0123456789"}, x509.NewCertPool())
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{0: pcr0Bytes},
		Certificate: &x509.Certificate{},
	}
	result := v.Verify(doc)
	if !result.PCRsMatch {
		t.Fatalf("expected PCR match, errors: %v", result.Errors)
	}
}

func TestVerifier_EmptyExpectedPCR_Skips(t *testing.T) {
	v := NewVerifier(ExpectedPCR{}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "test",
		PCRs:     map[int][]byte{},
	}
	result := v.Verify(doc)
	if !result.PCRsMatch {
		t.Fatal("expected PCR match when no expected values")
	}
}
