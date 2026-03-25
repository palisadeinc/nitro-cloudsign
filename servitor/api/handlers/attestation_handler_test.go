package handlers

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
)

// validNonce is a 32-byte nonce expressed as 64 lowercase hex chars.
var validNonce = hex.EncodeToString(make([]byte, 32))

// validDoc is a minimal COSE_Sign1-like byte slice used as mock attestation output.
var validDoc = []byte{0x84, 0x40, 0xa0, 0x40, 0x58, 0x04, 0xde, 0xad, 0xbe, 0xef}

func newMockCache(doc []byte, debugMode bool) *attestation.AttestationCache {
	mock := &attestation.MockNSMClient{
		Response:  doc,
		DebugMode: debugMode,
	}
	return attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)
}

func TestAttestationHandler_MissingNonce(t *testing.T) {
	h := NewAttestationHandler(newMockCache(validDoc, false))
	req := httptest.NewRequest(http.MethodGet, "/v1/attest", nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	if body["error"] != "MISSING_NONCE" {
		t.Fatalf("expected error=MISSING_NONCE, got %q", body["error"])
	}
}

func TestAttestationHandler_InvalidNonce_WrongLength(t *testing.T) {
	h := NewAttestationHandler(newMockCache(validDoc, false))
	req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce=deadbeef", nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != "INVALID_NONCE" {
		t.Fatalf("expected INVALID_NONCE, got %q", body["error"])
	}
}

func TestAttestationHandler_InvalidNonce_NotHex(t *testing.T) {
	// 64 chars but not valid hex.
	notHex := strings.Repeat("zz", 32)
	h := NewAttestationHandler(newMockCache(validDoc, false))
	req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce="+notHex, nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != "INVALID_NONCE" {
		t.Fatalf("expected INVALID_NONCE, got %q", body["error"])
	}
}

func TestAttestationHandler_DebugMode(t *testing.T) {
	h := NewAttestationHandler(newMockCache(validDoc, true /* debugMode */))
	req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce="+validNonce, nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != "ENCLAVE_DEBUG_MODE" {
		t.Fatalf("expected ENCLAVE_DEBUG_MODE, got %q", body["error"])
	}
}

func TestAttestationHandler_Success(t *testing.T) {
	h := NewAttestationHandler(newMockCache(validDoc, false))
	req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce="+validNonce, nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/cbor" {
		t.Fatalf("expected Content-Type application/cbor, got %q", ct)
	}
	cached := w.Header().Get("X-Attestation-Cached")
	if cached != "true" && cached != "false" {
		t.Fatalf("expected X-Attestation-Cached to be 'true' or 'false', got %q", cached)
	}
	if w.Body.Len() == 0 {
		t.Fatal("expected non-empty CBOR body")
	}
}

func TestAttestationHandler_CachedFlag(t *testing.T) {
	// In HP mode the second request within TTL should return X-Attestation-Cached: true.
	cache := newMockCache(validDoc, false)
	h := NewAttestationHandler(cache)

	makeReq := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce="+validNonce, nil)
		w := httptest.NewRecorder()
		h.Handler(w, req)
		return w
	}

	// First request populates cache.
	w1 := makeReq()
	if w1.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d", w1.Code)
	}
	if w1.Header().Get("X-Attestation-Cached") != "false" {
		t.Fatalf("first request: expected X-Attestation-Cached=false, got %q",
			w1.Header().Get("X-Attestation-Cached"))
	}

	// Second request should hit cache.
	w2 := makeReq()
	if w2.Code != http.StatusOK {
		t.Fatalf("second request: expected 200, got %d", w2.Code)
	}
	if w2.Header().Get("X-Attestation-Cached") != "true" {
		t.Fatalf("second request: expected X-Attestation-Cached=true, got %q",
			w2.Header().Get("X-Attestation-Cached"))
	}
}

func TestAttestationHandler_MethodNotAllowed(t *testing.T) {
	h := NewAttestationHandler(newMockCache(validDoc, false))
	req := httptest.NewRequest(http.MethodPost, "/v1/attest?nonce="+validNonce, nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestAttestationHandler_NSMUnavailable(t *testing.T) {
	// Use a mock that returns a non-debug error to trigger the 500 NSM_UNAVAILABLE path.
	mock := &attestation.MockNSMClient{Err: errors.New("nsm device busy")}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHotVault)
	h := NewAttestationHandler(cache)

	req := httptest.NewRequest(http.MethodGet, "/v1/attest?nonce="+validNonce, nil)
	w := httptest.NewRecorder()

	h.Handler(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d; body: %s", w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if body["error"] != "NSM_UNAVAILABLE" {
		t.Fatalf("expected NSM_UNAVAILABLE, got %q", body["error"])
	}
}
