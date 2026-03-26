package coldcluster

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func makeTestToken(t *testing.T, secret []byte, packageID string, aud []string, exp time.Time) string {
	t.Helper()
	claims := approvalClaims{
		PackageID: packageID,
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  aud,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return tok
}

func TestApprovalVerifier_Valid(t *testing.T) {
	secret := []byte("test-secret")
	v := NewApprovalVerifier(secret)
	tok := makeTestToken(t, secret, "pkg-abc", []string{approvalAudience}, time.Now().Add(time.Hour))
	pid, err := v.Verify(tok)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if pid != "pkg-abc" {
		t.Fatalf("expected package_id=pkg-abc, got %q", pid)
	}
}

func TestApprovalVerifier_WrongAudience(t *testing.T) {
	secret := []byte("test-secret")
	v := NewApprovalVerifier(secret)
	tok := makeTestToken(t, secret, "pkg-abc", []string{"wrong-audience"}, time.Now().Add(time.Hour))
	_, err := v.Verify(tok)
	if err == nil {
		t.Fatal("expected error for wrong audience")
	}
}

func TestApprovalVerifier_Expired(t *testing.T) {
	secret := []byte("test-secret")
	v := NewApprovalVerifier(secret)
	tok := makeTestToken(t, secret, "pkg-abc", []string{approvalAudience}, time.Now().Add(-time.Minute))
	_, err := v.Verify(tok)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestApprovalVerifier_WrongSecret(t *testing.T) {
	v := NewApprovalVerifier([]byte("correct-secret"))
	tok := makeTestToken(t, []byte("wrong-secret"), "pkg-abc", []string{approvalAudience}, time.Now().Add(time.Hour))
	_, err := v.Verify(tok)
	if err == nil {
		t.Fatal("expected error for wrong signing secret")
	}
}

func TestApprovalVerifier_MissingPackageID(t *testing.T) {
	secret := []byte("test-secret")
	v := NewApprovalVerifier(secret)
	// token with empty package_id
	claims := approvalClaims{
		PackageID: "",
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  []string{approvalAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	_, err = v.Verify(tok)
	if err == nil {
		t.Fatal("expected error for missing package_id")
	}
}
