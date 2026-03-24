package attestation

// cache.go — AttestationCache manages HP/HV attestation document caching (Phase 5 US2).
//
// Caching policy per vault performance mode:
//
//	HIGH_PERFORMANCE: returns the same cached document for up to HPCacheMaxAge (2h50m).
//	  Proactive refresh at 2h50m prevents thundering-herd expiry at the AWS 3h ceiling.
//	  Cached documents set X-Attestation-Cached: true in the signing response.
//
//	HOT_VAULT: always calls NSMClient.GetAttestationDocument() for a fresh document.
//	  Rejects any document whose fetch round-trip exceeded HVMaxAge (5 minutes).
//
// AttestationCache is safe for concurrent use.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// PerformanceMode controls attestation caching behaviour.
type PerformanceMode int

const (
	// PerformanceModeHighPerf caches the attestation document for up to HPCacheMaxAge.
	PerformanceModeHighPerf PerformanceMode = 1
	// PerformanceModeHotVault fetches a fresh document on every request (no cache).
	PerformanceModeHotVault PerformanceMode = 2
)

// ErrDocumentTooOld is returned by AttestationCache.Get in HV mode when the fetch
// round-trip exceeded HVMaxAge, indicating the document may already be stale.
var ErrDocumentTooOld = errors.New("attestation document age exceeds HV maximum of 5 minutes")

// cachedEntry holds an attestation document, the nonce it was generated with,
// and the time it was obtained.
// The nonce is stored so that only requests using the same nonce can be served
// from cache — a fresh nonce always bypasses the cache per FR-027.
type cachedEntry struct {
	data    []byte
	nonce   []byte
	fetchAt time.Time
}

// AttestationCache manages attestation document caching for HP and HV modes.
type AttestationCache struct {
	client NSMClient
	mode   PerformanceMode

	mu      sync.RWMutex
	current *cachedEntry
}

// NewAttestationCache constructs an AttestationCache for the given performance mode.
func NewAttestationCache(client NSMClient, mode PerformanceMode) *AttestationCache {
	return &AttestationCache{client: client, mode: mode}
}

// IsCached reports whether the HP cache currently holds a valid (non-expired) document.
// Always returns false in HV mode.
func (c *AttestationCache) IsCached() bool {
	if c.mode != PerformanceModeHighPerf {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.current != nil && time.Since(c.current.fetchAt) < HPCacheMaxAge
}

// Get returns an attestation document for the provided 32-byte nonce.
//
// In HP mode: returns the cached document if still valid; otherwise fetches and caches.
// The second return value (fromCache) is true on a cache hit.
//
// In HV mode: always fetches fresh. Returns ErrDocumentTooOld if the fetch took longer
// than HVMaxAge. fromCache is always false in HV mode.
func (c *AttestationCache) Get(ctx context.Context, nonce []byte) (doc []byte, cached bool, err error) {
	if c.mode == PerformanceModeHighPerf {
		return c.getHP(ctx, nonce)
	}
	return c.getHV(ctx, nonce)
}

// getHP serves from cache or fetches, then updates the cache.
//
// A "fresh" nonce (one that does not match the cached document's nonce) always
// bypasses the cache and triggers a new NSM fetch, per FR-027. This prevents
// the cache from returning a document whose embedded nonce does not match the
// caller's nonce — which would defeat the replay-prevention guarantee.
//
// Callers that reuse the same nonce within HPCacheMaxAge receive the cached doc.
func (c *AttestationCache) getHP(ctx context.Context, nonce []byte) ([]byte, bool, error) {
	// Fast path: return cached doc under read lock if nonce matches and not expired.
	c.mu.RLock()
	cur := c.current
	c.mu.RUnlock()

	if cur != nil && bytes.Equal(nonce, cur.nonce) && time.Since(cur.fetchAt) < HPCacheMaxAge {
		return cur.data, true, nil
	}

	// Slow path: write lock + double-check + fetch.
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.current != nil && bytes.Equal(nonce, c.current.nonce) && time.Since(c.current.fetchAt) < HPCacheMaxAge {
		return c.current.data, true, nil
	}

	data, err := c.client.GetAttestationDocument(ctx, nonce)
	if err != nil {
		return nil, false, fmt.Errorf("attestation cache HP fetch: %w", err)
	}
	nonceCopy := make([]byte, len(nonce))
	copy(nonceCopy, nonce)
	c.current = &cachedEntry{data: data, nonce: nonceCopy, fetchAt: time.Now()}
	return data, false, nil
}

// getHV always fetches fresh; rejects the result if the fetch took longer than HVMaxAge.
func (c *AttestationCache) getHV(ctx context.Context, nonce []byte) ([]byte, bool, error) {
	before := time.Now()
	data, err := c.client.GetAttestationDocument(ctx, nonce)
	if err != nil {
		return nil, false, fmt.Errorf("attestation cache HV fetch: %w", err)
	}
	// Reject if the round-trip itself exceeded the HV staleness bound.
	if time.Since(before) > HVMaxAge {
		return nil, false, ErrDocumentTooOld
	}
	return data, false, nil
}

// Invalidate discards the cached document. Called on HP→HV mode change to force
// the next request to fetch a fresh document from the NSM.
func (c *AttestationCache) Invalidate() {
	c.mu.Lock()
	c.current = nil
	c.mu.Unlock()
}
