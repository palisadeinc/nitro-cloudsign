package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"
)

// ─── cert helpers ─────────────────────────────────────────────────────────────

func makeTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeTestIntermediate(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-intermediate"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeTestLeaf(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "test-leaf"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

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

// TestVerifier_PCRMismatch verifies that a wrong PCR value is detected.
func TestVerifier_PCRMismatch(t *testing.T) {
	expected := "abcdef0123456789"
	actual, _ := hex.DecodeString("0000000000000000")
	v := NewVerifier(ExpectedPCR{PCR0: expected}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "test",
		PCRs:     map[int][]byte{0: actual},
	}
	result := v.Verify(doc)
	if result.PCRsMatch {
		t.Fatal("expected PCR mismatch when values differ")
	}
	if len(result.Errors) == 0 {
		t.Fatal("expected errors slice to be non-empty on PCR mismatch")
	}
	found := false
	for _, e := range result.Errors {
		if strings.Contains(e, "PCR0") && strings.Contains(e, "mismatch") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected PCR0 mismatch error, got: %v", result.Errors)
	}
}

// TestVerifier_AllThreePCRsMissing verifies that all three PCR checks report errors.
func TestVerifier_AllThreePCRsMissing(t *testing.T) {
	v := NewVerifier(ExpectedPCR{
		PCR0: "aabb",
		PCR1: "ccdd",
		PCR2: "eeff",
	}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "test",
		PCRs:     map[int][]byte{},
	}
	result := v.Verify(doc)
	if result.PCRsMatch {
		t.Fatal("expected all PCRs to be missing")
	}
	// Expect three "missing" errors (one per PCR index).
	missingCount := 0
	for _, e := range result.Errors {
		if strings.Contains(e, "missing") {
			missingCount++
		}
	}
	if missingCount != 3 {
		t.Errorf("expected 3 missing-PCR errors, got %d: %v", missingCount, result.Errors)
	}
}

// TestVerifier_PCR1PCR2Match verifies PCR1 and PCR2 checks work independently.
func TestVerifier_PCR1PCR2Match(t *testing.T) {
	pcr1Bytes, _ := hex.DecodeString("1111")
	pcr2Bytes, _ := hex.DecodeString("2222")
	v := NewVerifier(ExpectedPCR{PCR1: "1111", PCR2: "2222"}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "test",
		PCRs:     map[int][]byte{1: pcr1Bytes, 2: pcr2Bytes},
	}
	result := v.Verify(doc)
	if !result.PCRsMatch {
		t.Fatalf("expected PCR1+PCR2 match, errors: %v", result.Errors)
	}
}

// TestVerifier_NilCertificate verifies verifyCertChain returns an error when the
// document has no certificate.
func TestVerifier_NilCertificate(t *testing.T) {
	v := NewVerifier(ExpectedPCR{}, x509.NewCertPool())
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{},
		Certificate: nil, // no cert
	}
	result := v.Verify(doc)
	if result.CertValid {
		t.Fatal("expected CertValid=false when certificate is nil")
	}
	if result.Valid {
		t.Fatal("expected Valid=false when certificate is nil")
	}
	certErrFound := false
	for _, e := range result.Errors {
		if strings.Contains(e, "certificate") {
			certErrFound = true
		}
	}
	if !certErrFound {
		t.Errorf("expected certificate error in Errors, got: %v", result.Errors)
	}
}

// TestVerifier_NilRootCerts verifies verifyCertChain returns an error when no
// root certificates are configured.
func TestVerifier_NilRootCerts(t *testing.T) {
	v := NewVerifier(ExpectedPCR{}, nil) // nil rootCerts
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{},
		Certificate: &x509.Certificate{},
	}
	result := v.Verify(doc)
	if result.CertValid {
		t.Fatal("expected CertValid=false when rootCerts is nil")
	}
	rootErrFound := false
	for _, e := range result.Errors {
		if strings.Contains(e, "root") || strings.Contains(e, "certificate") {
			rootErrFound = true
		}
	}
	if !rootErrFound {
		t.Errorf("expected root cert error in Errors, got: %v", result.Errors)
	}
}

// TestVerifier_ModuleIDPropagated verifies the module ID is copied into the result.
func TestVerifier_ModuleIDPropagated(t *testing.T) {
	v := NewVerifier(ExpectedPCR{}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID: "i-0123456789abcdef0-enc12345",
		PCRs:     map[int][]byte{},
	}
	result := v.Verify(doc)
	if result.ModuleID != doc.ModuleID {
		t.Errorf("ModuleID not propagated: got %q, want %q", result.ModuleID, doc.ModuleID)
	}
}

// TestVerifier_ValidFalseWhenBothFail verifies Valid=false when both PCR and cert fail.
func TestVerifier_ValidFalseWhenBothFail(t *testing.T) {
	v := NewVerifier(ExpectedPCR{PCR0: "deadbeef"}, nil)
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{}, // missing PCR0
		Certificate: nil,              // no cert
	}
	result := v.Verify(doc)
	if result.Valid {
		t.Fatal("expected Valid=false when both PCR and cert checks fail")
	}
	if result.PCRsMatch {
		t.Fatal("expected PCRsMatch=false")
	}
	if result.CertValid {
		t.Fatal("expected CertValid=false")
	}
}

// TestVerifier_ValidCertChain exercises the CertValid=true path using a self-signed
// root CA and a leaf cert signed by it.
func TestVerifier_ValidCertChain(t *testing.T) {
	root, rootKey := makeTestCA(t)
	leaf := makeTestLeaf(t, root, rootKey)

	pool := x509.NewCertPool()
	pool.AddCert(root)

	v := NewVerifier(ExpectedPCR{}, pool)
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{},
		Certificate: leaf,
		CABundle:    nil, // no intermediates needed
	}
	result := v.Verify(doc)
	if !result.CertValid {
		t.Fatalf("expected CertValid=true with valid cert chain, errors: %v", result.Errors)
	}
	if !result.Valid {
		t.Fatalf("expected Valid=true, errors: %v", result.Errors)
	}
}

// TestVerifier_CertChainWithIntermediate exercises the CABundle loop in verifyCertChain
// by including an intermediate CA certificate in the bundle.
func TestVerifier_CertChainWithIntermediate(t *testing.T) {
	root, rootKey := makeTestCA(t)
	intermediate, intKey := makeTestIntermediate(t, root, rootKey)
	leaf := makeTestLeaf(t, intermediate, intKey)

	pool := x509.NewCertPool()
	pool.AddCert(root)

	v := NewVerifier(ExpectedPCR{}, pool)
	doc := &ParsedAttestationDocument{
		ModuleID:    "test",
		PCRs:        map[int][]byte{},
		Certificate: leaf,
		CABundle:    []*x509.Certificate{intermediate}, // exercises the for loop
	}
	result := v.Verify(doc)
	if !result.CertValid {
		t.Fatalf("expected CertValid=true with intermediate CA in bundle, errors: %v", result.Errors)
	}
	if !result.Valid {
		t.Fatalf("expected Valid=true, errors: %v", result.Errors)
	}
}
