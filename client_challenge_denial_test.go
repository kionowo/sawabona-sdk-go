package sawabona

// Comment 1 — a challenge-stage denial (HTTP 400/401/403/404) is AUTHORITATIVE:
// Validate() must invalidate the cache immediately and neither retry nor fall
// back to a stale cached entitlement. Before the fix, a challenge-stage non-2xx
// was a plain *Error, so the SDK retried and then served the cache — letting a
// revoked/denied client keep running offline. These tests seed a VALID cache and
// assert every definitive challenge status fails WITHOUT serving it.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// makeUnsignedJWT builds a syntactically valid (unsigned) JWT whose payload is
// the given claims — enough for the client's decodeJWTClaims / temporal check.
// The signature segment is a placeholder: this client never verifies HS256
// client-side (see decodeJWTClaims), so the value is irrelevant.
func makeUnsignedJWT(claims map[string]any) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".c2ln"
}

// validJWTToken returns a JWT that is temporally valid right now (exp well in
// the future) so a seeded cache would genuinely be served on fallback.
func validJWTToken() string {
	return makeUnsignedJWT(map[string]any{
		"features": []string{"f"},
		"exp":      time.Now().Add(24 * time.Hour).Unix(),
	})
}

// challengeServer returns the configured status for every challenge request and
// counts how many times the challenge endpoint was hit (to prove no-retry).
type challengeServer struct {
	status        int
	challengeHits int32
	validateHits  int32
}

func (s *challengeServer) mux() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/api/v1/geometric-proof/challenge", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.challengeHits, 1)
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(`{"detail":"denied"}`))
	})
	m.HandleFunc("/api/v1/licenses/validate", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.validateHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	return m
}

// newSeededCacheClient builds an InsecureUnsignedOfflineCache client and seeds a VALID
// (temporally valid, JWT) cache entry that WOULD be served on offline fallback.
func newSeededCacheClient(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL:                    url,
		LicenseKey:                   "CHALLENGE-DENIAL-KEY",
		ProductSlug:                  "demo",
		CacheDir:                     t.TempDir(),
		RetryAttempts:                2,
		InsecureUnsignedOfflineCache: true,
		AllowInsecureHTTP:            true,
		AllowUnsignedFallback:        true, // no trust anchor: the development opt-in
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Seed a valid cached token: quota, features, a future-dated JWT. If Validate
	// ever fell back to cache, THIS is what it would serve.
	c.saveCache(validJWTToken(), []string{"f"}, "pro", "tier2", "Pro", map[string]any{}, nil, "")
	if c.loadCache() == nil {
		t.Fatal("seed cache should be present and valid before the denial")
	}
	return c
}

// TestChallengeDenialInvalidatesCacheNoFallback: each definitive challenge
// status (400/401/403/404) must fail as *LicenseInvalidError, hit the challenge
// endpoint exactly once (NO retry), and delete the cached entry (NO fallback).
func TestChallengeDenialInvalidatesCacheNoFallback(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := &challengeServer{status: status}
			ts := httptest.NewServer(srv.mux())
			defer ts.Close()

			c := newSeededCacheClient(t, ts.URL)

			v, err := c.Validate()
			if v != nil {
				t.Fatalf("status %d: expected no validation, got %+v (cache was served)", status, v)
			}
			if _, ok := err.(*LicenseInvalidError); !ok {
				t.Fatalf("status %d: expected *LicenseInvalidError, got %T: %v", status, err, err)
			}
			// No retry: the challenge endpoint was hit exactly once.
			if hits := atomic.LoadInt32(&srv.challengeHits); hits != 1 {
				t.Fatalf("status %d: challenge hit %d times, want 1 (denial must not retry)", status, hits)
			}
			// No fallback: the seeded cache entry was invalidated (deleted).
			if _, statErr := os.Stat(c.cachePath()); !os.IsNotExist(statErr) {
				t.Fatalf("status %d: cached entry must be invalidated on a challenge denial", status)
			}
		})
	}
}

// TestChallengeTransientRetriesAndFallsBack locks the boundary: a NON-definitive
// challenge failure (500) keeps today's behaviour — it retries and then falls
// back to the valid cached entitlement.
func TestChallengeTransientRetriesAndFallsBack(t *testing.T) {
	srv := &challengeServer{status: 500}
	ts := httptest.NewServer(srv.mux())
	defer ts.Close()

	c := newSeededCacheClient(t, ts.URL)

	v, err := c.Validate()
	if err != nil {
		t.Fatalf("500 should retry then fall back to cache, got err %v", err)
	}
	if v == nil || v.Source != "cache_fallback" {
		t.Fatalf("500 should serve the cached entitlement, got %+v", v)
	}
	// It retried (RetryAttempts=2 → challenge hit twice) before falling back.
	if hits := atomic.LoadInt32(&srv.challengeHits); hits != 2 {
		t.Fatalf("challenge hit %d times, want 2 (transient error must retry)", hits)
	}
	// The cache survived — a transient error must not invalidate it.
	if _, statErr := os.Stat(c.cachePath()); statErr != nil {
		t.Fatalf("cache must survive a transient challenge error: %v", statErr)
	}
}
