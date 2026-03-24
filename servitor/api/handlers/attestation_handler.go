package handlers

// attestation_handler.go — serves GET /v1/attest (Phase 5 US2).
//
// Request:  GET /v1/attest?nonce=<64-hex-chars>   (32 bytes = 64 lowercase hex chars)
// Response: raw CBOR COSE_Sign1 attestation document bytes
//           Content-Type: application/cbor
//           X-Attestation-Cached: true|false
//
// Error responses:
//
//	400 Bad Request — nonce missing, wrong length, or not valid lowercase hex
//	403 Forbidden   — enclave is in debug mode (ErrEnclaveDebugMode)
//	500 Internal    — NSM call failed (ErrNSMUnavailable)

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
	log "github.com/sirupsen/logrus"
)

// AttestationHandler serves GET /v1/attest.
type AttestationHandler struct {
	cache *attestation.AttestationCache
}

// NewAttestationHandler constructs an AttestationHandler using the provided cache.
func NewAttestationHandler(cache *attestation.AttestationCache) *AttestationHandler {
	return &AttestationHandler{cache: cache}
}

// writeJSONError writes a JSON error body with the given HTTP status.
func writeJSONError(w http.ResponseWriter, status int, key string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body, _ := json.Marshal(map[string]string{"error": key})
	_, _ = w.Write(body)
}

// Handler is the http.HandlerFunc for GET /v1/attest.
//
// The nonce is supplied as a query parameter: ?nonce=<64 lowercase hex chars>.
// This matches the contract in http-attestation.md (GET, not POST).
func (h *AttestationHandler) Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	nonceHex := r.URL.Query().Get("nonce")
	if nonceHex == "" {
		writeJSONError(w, http.StatusBadRequest, "MISSING_NONCE")
		return
	}

	// Exactly 64 lowercase hex characters required (32 bytes).
	if len(nonceHex) != 64 {
		writeJSONError(w, http.StatusBadRequest, "INVALID_NONCE")
		return
	}

	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		// hex.DecodeString fails on non-hex or uppercase chars.
		writeJSONError(w, http.StatusBadRequest, "INVALID_NONCE")
		return
	}
	// len(nonce) == 32 is guaranteed by the len(nonceHex)==64 check above.

	doc, cached, err := h.cache.Get(r.Context(), nonce)
	if err != nil {
		if errors.Is(err, attestation.ErrEnclaveDebugMode) {
			writeJSONError(w, http.StatusForbidden, "ENCLAVE_DEBUG_MODE")
			return
		}
		log.WithError(err).Error("attestation: cache.Get failed")
		writeJSONError(w, http.StatusInternalServerError, "NSM_UNAVAILABLE")
		return
	}

	if cached {
		w.Header().Set("X-Attestation-Cached", "true")
	} else {
		w.Header().Set("X-Attestation-Cached", "false")
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}
