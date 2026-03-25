package attestation_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/palisadeinc/nitro-cloudsign/servitor/attestation"
)

// ─── test helpers ─────────────────────────────────────────────────────────────

// makeDoc returns a deterministic mock attestation document payload for tests.
func makeDoc() []byte {
	return []byte("MOCK:testdocument:pcr0hash")
}

// makeNonce returns a 32-byte nonce with all bytes set to b.
func makeNonce(b byte) []byte {
	n := make([]byte, 32)
	for i := range n {
		n[i] = b
	}
	return n
}

// ─── HP mode tests ────────────────────────────────────────────────────────────

// TestAttestationCache_HP_CacheHit verifies that HP mode returns the same
// document for 1,000 consecutive requests and sets cached=true after the
// first fetch (SC-NEW-004: HP overhead ≤0.1ms/request on cache hit).
func TestAttestationCache_HP_CacheHit(t *testing.T) {
	doc := makeDoc()
	mock := &attestation.MockNSMClient{Response: doc}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)
	nonce := makeNonce(0x10)

	const requests = 1000
	for i := 0; i < requests; i++ {
		got, cached, err := cache.Get(context.Background(), nonce)
		if err != nil {
			t.Fatalf("request %d: unexpected error: %v", i, err)
		}
		if string(got) != string(doc) {
			t.Fatalf("request %d: got wrong document", i)
		}
		if i == 0 && cached {
			t.Error("first call must be a cache miss")
		}
		if i > 0 && !cached {
			t.Errorf("request %d: expected cache hit, got miss", i)
		}
	}

	// NSM must be called exactly once — all other 999 requests served from cache.
	if mock.CallCount.Load() != 1 {
		t.Errorf("HP mode: NSM call count = %d, want 1 for 1000 requests", mock.CallCount.Load())
	}
}

// TestAttestationCache_HP_IsCached confirms IsCached reports correctly.
func TestAttestationCache_HP_IsCached(t *testing.T) {
	mock := &attestation.MockNSMClient{Response: makeDoc()}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)
	nonce := makeNonce(0x11)

	if cache.IsCached() {
		t.Error("cache should not be populated before first call")
	}
	_, _, err := cache.Get(context.Background(), nonce)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cache.IsCached() {
		t.Error("cache should be populated after first call")
	}
}

// TestAttestationCache_HP_Invalidate verifies that Invalidate discards the cached doc.
func TestAttestationCache_HP_Invalidate(t *testing.T) {
	mock := &attestation.MockNSMClient{Response: makeDoc()}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)
	nonce := makeNonce(0x12)

	_, _, err := cache.Get(context.Background(), nonce)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cache.IsCached() {
		t.Fatal("expected cache to be populated")
	}

	cache.Invalidate()
	if cache.IsCached() {
		t.Error("cache should be empty after Invalidate")
	}

	// Next call must fetch from NSM again (cache miss).
	_, cached, err := cache.Get(context.Background(), nonce)
	if err != nil {
		t.Fatalf("unexpected error after Invalidate: %v", err)
	}
	if cached {
		t.Error("post-Invalidate call must be a cache miss")
	}
	if mock.CallCount.Load() != 2 {
		t.Errorf("expected 2 NSM calls after Invalidate, got %d", mock.CallCount.Load())
	}
}

// TestAttestationCache_HP_FreshNonceBypassesCache verifies FR-027: a request
// with a different nonce bypasses the HP cache and fetches a fresh document.
func TestAttestationCache_HP_FreshNonceBypassesCache(t *testing.T) {
	doc := makeDoc()
	mock := &attestation.MockNSMClient{Response: doc}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)

	nonce1 := makeNonce(0x01)
	nonce2 := makeNonce(0x02)

	// First request with nonce1 — cache miss, NSM called.
	_, cached, err := cache.Get(context.Background(), nonce1)
	if err != nil {
		t.Fatalf("nonce1 first call: unexpected error: %v", err)
	}
	if cached {
		t.Error("first call must be a cache miss")
	}
	if mock.CallCount.Load() != 1 {
		t.Errorf("expected 1 NSM call after nonce1, got %d", mock.CallCount.Load())
	}

	// Second request with same nonce1 — cache hit, NSM not called.
	_, cached, err = cache.Get(context.Background(), nonce1)
	if err != nil {
		t.Fatalf("nonce1 second call: unexpected error: %v", err)
	}
	if !cached {
		t.Error("same-nonce second call must be a cache hit")
	}
	if mock.CallCount.Load() != 1 {
		t.Errorf("expected still 1 NSM call after nonce1 cache hit, got %d", mock.CallCount.Load())
	}

	// Third request with fresh nonce2 — must bypass cache and call NSM.
	_, cached, err = cache.Get(context.Background(), nonce2)
	if err != nil {
		t.Fatalf("nonce2 call: unexpected error: %v", err)
	}
	if cached {
		t.Error("fresh nonce must bypass cache (FR-027): got cache hit, want miss")
	}
	if mock.CallCount.Load() != 2 {
		t.Errorf("expected 2 NSM calls after fresh nonce2, got %d", mock.CallCount.Load())
	}
}

// ─── HV mode tests ────────────────────────────────────────────────────────────

// TestAttestationCache_HV_AlwaysFresh verifies that HV mode calls NSM on
// every request and never sets cached=true (SC-NEW-005).
func TestAttestationCache_HV_AlwaysFresh(t *testing.T) {
	doc := makeDoc()
	mock := &attestation.MockNSMClient{Response: doc}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHotVault)
	nonce := makeNonce(0x20)

	const requests = 10
	for i := 0; i < requests; i++ {
		got, cached, err := cache.Get(context.Background(), nonce)
		if err != nil {
			t.Fatalf("request %d: unexpected error: %v", i, err)
		}
		if string(got) != string(doc) {
			t.Fatalf("request %d: wrong document", i)
		}
		if cached {
			t.Errorf("request %d: HV mode must never return cached=true", i)
		}
	}

	if mock.CallCount.Load() != requests {
		t.Errorf("HV mode: NSM call count = %d, want %d", mock.CallCount.Load(), requests)
	}
}

// TestAttestationCache_HV_IsCachedAlwaysFalse verifies IsCached is always
// false in HV mode.
func TestAttestationCache_HV_IsCachedAlwaysFalse(t *testing.T) {
	cache := attestation.NewAttestationCache(&attestation.MockNSMClient{Response: makeDoc()}, attestation.PerformanceModeHotVault)
	if cache.IsCached() {
		t.Error("IsCached must be false before any call in HV mode")
	}
	_, _, _ = cache.Get(context.Background(), makeNonce(0x21))
	if cache.IsCached() {
		t.Error("IsCached must always be false in HV mode")
	}
}

// ─── Debug mode / error propagation tests ─────────────────────────────────────

// TestAttestationCache_DebugModeRefusal verifies that debug-mode NSM errors
// propagate through the cache layer without being swallowed.
func TestAttestationCache_DebugModeRefusal(t *testing.T) {
	for _, mode := range []attestation.PerformanceMode{
		attestation.PerformanceModeHighPerf,
		attestation.PerformanceModeHotVault,
	} {
		mock := &attestation.MockNSMClient{DebugMode: true}
		cache := attestation.NewAttestationCache(mock, mode)

		_, _, err := cache.Get(context.Background(), makeNonce(0x30))
		if err == nil {
			t.Fatalf("mode %d: expected ErrEnclaveDebugMode", mode)
		}
		if !errors.Is(err, attestation.ErrEnclaveDebugMode) {
			t.Errorf("mode %d: got %v, want ErrEnclaveDebugMode", mode, err)
		}
	}
}

// ─── Concurrency test ─────────────────────────────────────────────────────────

// TestAttestationCache_HP_FetchError verifies that NSM errors in HP mode are
// propagated correctly (getHP slow path error branch).
func TestAttestationCache_HP_FetchError(t *testing.T) {
	sentinel := errors.New("nsm unavailable")
	mock := &attestation.MockNSMClient{Err: sentinel}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)

	_, _, err := cache.Get(context.Background(), makeNonce(0x50))
	if err == nil {
		t.Fatal("HP mode: expected error from NSM fetch failure")
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("HP mode: got %v, want sentinel error", err)
	}
}

// TestAttestationCache_HV_FetchError verifies that NSM errors in HV mode are
// propagated correctly (getHV error branch).
func TestAttestationCache_HV_FetchError(t *testing.T) {
	sentinel := errors.New("nsm device not found")
	mock := &attestation.MockNSMClient{Err: sentinel}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHotVault)

	_, _, err := cache.Get(context.Background(), makeNonce(0x60))
	if err == nil {
		t.Fatal("HV mode: expected error from NSM fetch failure")
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("HV mode: got %v, want sentinel error", err)
	}
}

// TestAttestationCache_HV_ErrDocumentTooOld documents the ErrDocumentTooOld contract.
// The code path (time.Since(before) > HVMaxAge) requires sleeping > 5 minutes which
// is impractical in a unit test. We verify that ErrDocumentTooOld is a distinct sentinel
// error that callers can detect with errors.Is.
func TestAttestationCache_HV_ErrDocumentTooOld(t *testing.T) {
	if attestation.ErrDocumentTooOld == nil {
		t.Fatal("ErrDocumentTooOld must be a non-nil sentinel error")
	}
	// Confirm errors.Is works correctly with a wrapped form of the error.
	wrapped := fmt.Errorf("outer: %w", attestation.ErrDocumentTooOld)
	if !errors.Is(wrapped, attestation.ErrDocumentTooOld) {
		t.Error("errors.Is must find ErrDocumentTooOld through wrapping")
	}
}

// TestAttestationCache_HV_ErrDocumentTooOld_Branch triggers the getHV branch that
// returns ErrDocumentTooOld when the fetch round-trip exceeds HVMaxAge.
// It temporarily sets HVMaxAge to 1 nanosecond so any real function call exceeds it.
func TestAttestationCache_HV_ErrDocumentTooOld_Branch(t *testing.T) {
	old := attestation.HVMaxAge
	attestation.HVMaxAge = 1 * time.Nanosecond
	defer func() { attestation.HVMaxAge = old }()

	mock := &attestation.MockNSMClient{Response: makeDoc()}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHotVault)

	_, _, err := cache.Get(context.Background(), makeNonce(0x77))
	if err == nil {
		t.Fatal("expected ErrDocumentTooOld when HVMaxAge is tiny")
	}
	if !errors.Is(err, attestation.ErrDocumentTooOld) {
		t.Errorf("expected ErrDocumentTooOld, got: %v", err)
	}
}

// TestMockNSMClient_NilResponseNilErr exercises the branch where Response is nil
// but Err is also nil — MockNSMClient must return a descriptive error.
func TestMockNSMClient_NilResponseNilErr(t *testing.T) {
	mock := &attestation.MockNSMClient{} // no Response, no Err
	_, err := mock.GetAttestationDocument(context.Background(), makeNonce(0x78))
	if err == nil {
		t.Fatal("expected error from MockNSMClient with no response configured")
	}
}

// TestAttestationCache_HP_ConcurrentSafety runs concurrent Get calls to
// verify the cache is race-free (go test -race).
func TestAttestationCache_HP_ConcurrentSafety(t *testing.T) {
	mock := &attestation.MockNSMClient{Response: makeDoc()}
	cache := attestation.NewAttestationCache(mock, attestation.PerformanceModeHighPerf)
	nonce := makeNonce(0x40)

	done := make(chan struct{}, 50)
	for i := 0; i < 50; i++ {
		go func() {
			_, _, _ = cache.Get(context.Background(), nonce)
			done <- struct{}{}
		}()
	}
	timeout := time.After(5 * time.Second)
	for i := 0; i < 50; i++ {
		select {
		case <-done:
		case <-timeout:
			t.Fatal("concurrent Get calls timed out")
		}
	}
	// NSM should be called at most a handful of times (cache collapses contention).
	if mock.CallCount.Load() > 5 {
		t.Errorf("HP cache: NSM calls = %d, want ≤5 for 50 concurrent requests", mock.CallCount.Load())
	}
}
