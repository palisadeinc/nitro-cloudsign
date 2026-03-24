package handlers

// attestation_handler.go — serves POST /v1/attest (Phase 5 US2).
//
// Request:  JSON {"nonce":"<64-hex-chars>"}  (32 bytes = 64 hex chars)
// Response: raw CBOR COSE_Sign1 attestation document bytes
//           Content-Type: application/cbor
//           X-Attestation-Cached: true|false
//
// Error responses:
//
//	400 Bad Request — nonce missing, wrong length, or not valid hex
//	403 Forbidden   — enclave is in debug mode (ErrEnclaveDebugMode)
//	500 Internal    — NSM call failed

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
	log "github.com/sirupsen/logrus"
)

// AttestationHandler serves POST /v1/attest.
type AttestationHandler struct {
	cache *attestation.AttestationCache
}

// NewAttestationHandler constructs an AttestationHandler using the provided cache.
func NewAttestationHandler(cache *attestation.AttestationCache) *AttestationHandler {
	return &AttestationHandler{cache: cache}
}

// attestRequest is the JSON body for POST /v1/attest.
type attestRequest struct {
	Nonce string `json:"nonce"` // 64 hex chars = 32 bytes
}

// Handler is the http.HandlerFunc for POST /v1/attest.
func (h *AttestationHandler) Handler(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if err := r.Body.Close(); err != nil {
			log.WithError(err).Warn("attestation: close request body")
		}
	}()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 512))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	var req attestRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	if req.Nonce == "" {
		http.Error(w, `{"error":"nonce is required"}`, http.StatusBadRequest)
		return
	}

	nonce, err := hex.DecodeString(req.Nonce)
	if err != nil {
		http.Error(w, `{"error":"nonce must be hex-encoded"}`, http.StatusBadRequest)
		return
	}
	if len(nonce) != 32 {
		http.Error(w, `{"error":"nonce must be exactly 32 bytes (64 hex chars)"}`, http.StatusBadRequest)
		return
	}

	doc, cached, err := h.cache.Get(r.Context(), nonce)
	if err != nil {
		if errors.Is(err, attestation.ErrEnclaveDebugMode) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"attestation_unavailable":"enclave_debug_mode"}`))
			return
		}
		log.WithError(err).Error("attestation: cache.Get failed")
		http.Error(w, "attestation document unavailable", http.StatusInternalServerError)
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
