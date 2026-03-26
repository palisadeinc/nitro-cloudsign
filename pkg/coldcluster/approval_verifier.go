package coldcluster

// approval_verifier.go verifies the operator approval JWT before any signing session.
// The token must satisfy:
//   - Signed with the cluster's HMAC-SHA256 key (HS256)
//   - aud = "cold-signing-cluster"
//   - package_id claim matches the CBOR package presented
//   - Standard exp/nbf/iat claims pass jwt/v5 validation

import (
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

const approvalAudience = "cold-signing-cluster"

// approvalClaims extends RegisteredClaims with the package_id binding claim.
type approvalClaims struct {
	PackageID string `json:"package_id"`
	jwt.RegisteredClaims
}

// ApprovalVerifier validates operator approval JWTs.
type ApprovalVerifier struct {
	secret []byte
}

// NewApprovalVerifier constructs a verifier using the given HMAC-SHA256 secret.
func NewApprovalVerifier(secret []byte) *ApprovalVerifier {
	return &ApprovalVerifier{secret: secret}
}

// Verify parses and validates the approval token.  It returns the bound
// package_id on success.  The caller should confirm the returned package_id
// matches the CBOR package being signed.
func (v *ApprovalVerifier) Verify(tokenString string) (packageID string, err error) {
	var claims approvalClaims
	_, err = jwt.ParseWithClaims(
		tokenString,
		&claims,
		func(_ *jwt.Token) (any, error) { return v.secret, nil },
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithAudience(approvalAudience),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return "", fmt.Errorf("approval token invalid: %w", err)
	}
	if claims.PackageID == "" {
		return "", fmt.Errorf("approval token missing package_id claim")
	}
	return claims.PackageID, nil
}
