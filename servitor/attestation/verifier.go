package attestation

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
)

// ExpectedPCR holds the expected PCR values for an enclave image.
// PCR0 = enclave image hash, PCR1 = kernel hash, PCR2 = application hash.
type ExpectedPCR struct {
	PCR0 string // hex-encoded SHA-384 of enclave image
	PCR1 string // hex-encoded SHA-384 of kernel
	PCR2 string // hex-encoded SHA-384 of application
}

// ParsedAttestationDocument represents a fully parsed NSM attestation document
// with certificate chain information for verification. This is the X.509-level
// view of the document, distinct from the raw AttestationDocument returned by
// the NSMClient.
type ParsedAttestationDocument struct {
	ModuleID    string
	Timestamp   uint64
	PCRs        map[int][]byte
	Certificate *x509.Certificate
	CABundle    []*x509.Certificate
	PublicKey   []byte
	UserData    []byte
	Nonce       []byte
}

// VerifyResult captures the outcome of attestation verification.
type VerifyResult struct {
	Valid     bool
	ModuleID  string
	PCRsMatch bool
	CertValid bool
	Errors    []string
}

// Verifier validates Nitro enclave attestation documents.
type Verifier struct {
	expectedPCRs ExpectedPCR
	rootCerts    *x509.CertPool
}

// NewVerifier creates a verifier with expected PCR values and AWS Nitro root CA.
func NewVerifier(expected ExpectedPCR, rootCerts *x509.CertPool) *Verifier {
	return &Verifier{
		expectedPCRs: expected,
		rootCerts:    rootCerts,
	}
}

// Verify checks an attestation document against expected PCR values and certificate chain.
func (v *Verifier) Verify(doc *ParsedAttestationDocument) *VerifyResult {
	result := &VerifyResult{
		ModuleID: doc.ModuleID,
	}

	// Verify PCR values
	pcrErrors := v.verifyPCRs(doc.PCRs)
	if len(pcrErrors) == 0 {
		result.PCRsMatch = true
	} else {
		result.Errors = append(result.Errors, pcrErrors...)
	}

	// Verify certificate chain
	if err := v.verifyCertChain(doc); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("certificate chain: %v", err))
	} else {
		result.CertValid = true
	}

	result.Valid = result.PCRsMatch && result.CertValid
	return result
}

func (v *Verifier) verifyPCRs(pcrs map[int][]byte) []string {
	var errors []string
	checks := map[int]string{
		0: v.expectedPCRs.PCR0,
		1: v.expectedPCRs.PCR1,
		2: v.expectedPCRs.PCR2,
	}
	for idx, expected := range checks {
		if expected == "" {
			continue
		}
		actual, ok := pcrs[idx]
		if !ok {
			errors = append(errors, fmt.Sprintf("PCR%d: missing", idx))
			continue
		}
		// Normalize to lowercase before comparing: AWS docs and nitro-cli
		// output PCR values in uppercase hex, but hex.EncodeToString always
		// produces lowercase. Comparing without normalization would cause a
		// silent mismatch for any uppercase config value.
		if hex.EncodeToString(actual) != strings.ToLower(expected) {
			errors = append(errors, fmt.Sprintf("PCR%d: mismatch (got %s, want %s)",
				idx, hex.EncodeToString(actual), strings.ToLower(expected)))
		}
	}
	return errors
}

func (v *Verifier) verifyCertChain(doc *ParsedAttestationDocument) error {
	if doc.Certificate == nil {
		return fmt.Errorf("no certificate in attestation document")
	}
	if v.rootCerts == nil {
		return fmt.Errorf("no root certificates configured")
	}

	intermediates := x509.NewCertPool()
	for _, ca := range doc.CABundle {
		intermediates.AddCert(ca)
	}

	_, err := doc.Certificate.Verify(x509.VerifyOptions{
		Roots:         v.rootCerts,
		Intermediates: intermediates,
	})
	return err
}
