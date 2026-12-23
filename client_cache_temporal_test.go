package sawabona

// Comment 6 — an UNSIGNED cached entitlement (served via InsecureUnsignedOfflineCache,
// with no key pinned or beside a pinned key with no signed envelope) carries no
// verifiable signature, so its only currency guard is the JWT's own exp/nbf
// claims. Before the fix, that path served the cached token WITHOUT decoding the
// JWT, so an already-expired token stayed usable for the whole offline grace
// window. These tests mirror the TS SDK's jwtIsTemporallyValid contract
// (../sawabona-sdk-ts/src/client.ts): exp/nbf with a 60s leeway, absent claims
// pass — plus Go's stricter fail-closed on an undecodable token.

import (
	"os"
	"testing"
	"time"
)

func newUnsignedCacheClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL: "https://x", LicenseKey: "temporal-key", ProductSlug: "p",
		CacheDir: t.TempDir(), InsecureUnsignedOfflineCache: true,
		AllowUnsignedFallback: true, // no trust anchor: the development opt-in
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// seedJWTEntry writes a fresh (within grace) cache entry whose token is a JWT
// carrying the given claims. writeEntryLocked initialises UsageDeltas itself.
func seedJWTEntry(c *Client, claims map[string]any) {
	c.writeEntryLocked(&cacheEntry{
		Token:    makeUnsignedJWT(claims),
		Features: []string{"f"},
		CachedAt: float64(time.Now().Unix()),
	})
}

// TestUnsignedCacheEnforcesJWTTemporalClaims is the TS parity matrix: expired
// exp and future nbf are refused (and invalidated); missing exp and a token
// within the clock leeway are served.
func TestUnsignedCacheEnforcesJWTTemporalClaims(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name   string
		claims map[string]any
		served bool
	}{
		{"expired_exp", map[string]any{"exp": now - 3600}, false},
		{"future_nbf", map[string]any{"exp": now + 86400, "nbf": now + 3600}, false},
		{"missing_exp", map[string]any{"features": []string{"f"}}, true},
		{"valid_within_leeway", map[string]any{"exp": now - 30}, true},
		{"valid_future", map[string]any{"exp": now + 86400}, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			c := newUnsignedCacheClient(t)
			seedJWTEntry(c, tc.claims)
			v := c.validateFromCache()
			if tc.served {
				if v == nil {
					t.Fatalf("%s: expected the cache to be served, got nil", tc.name)
				}
				if _, err := os.Stat(c.cachePath()); err != nil {
					t.Fatalf("%s: served entry must remain on disk: %v", tc.name, err)
				}
			} else {
				if v != nil {
					t.Fatalf("%s: expected refusal, got %+v (expired/not-yet-valid token served)", tc.name, v)
				}
				if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
					t.Fatalf("%s: a temporally-invalid entry must be invalidated", tc.name)
				}
			}
		})
	}
}

// TestUnsignedCacheFailsClosedOnUndecodableToken: an unsigned token that cannot
// be decoded as a JWT is refused (fail closed) and invalidated.
func TestUnsignedCacheFailsClosedOnUndecodableToken(t *testing.T) {
	c := newUnsignedCacheClient(t)
	c.writeEntryLocked(&cacheEntry{
		Token: "not-a-jwt", Features: []string{"f"}, CachedAt: float64(time.Now().Unix()),
	})
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("an undecodable unsigned token must fail closed, got %+v", v)
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("a failed-closed entry must be invalidated")
	}
}

// TestPinnedInsecureOfflineCacheEnforcesTemporal: the OTHER unsigned-fallback
// path (a key IS pinned but the cached entry has no signed envelope, tolerated
// via InsecureUnsignedOfflineCache) is temporally gated too.
func TestPinnedInsecureOfflineCacheEnforcesTemporal(t *testing.T) {
	now := time.Now().Unix()
	cfg := Config{
		ServerURL: "https://x", LicenseKey: "temporal-key2", ProductSlug: "p",
		CacheDir: t.TempDir(), TrustedKeys: map[string]string{katKid: katPubKeyB64},
		InsecureUnsignedOfflineCache: true,
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Expired token → refused + invalidated.
	c.writeEntryLocked(&cacheEntry{
		Token:    makeUnsignedJWT(map[string]any{"exp": now - 3600}),
		Features: []string{"f"}, CachedAt: float64(now),
	})
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("expired token on pinned+InsecureUnsignedOfflineCache must be refused, got %+v", v)
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("refused entry must be invalidated")
	}

	// Temporally valid token → served on the same path, by a client that has
	// not refused this cache. The one above has, and stays refused until an
	// online validation succeeds.
	c.writeEntryLocked(&cacheEntry{
		Token:    makeUnsignedJWT(map[string]any{"exp": now + 86400}),
		Features: []string{"f"}, CachedAt: float64(now),
	})
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("a client that refused its cache must not serve it again offline, got %+v", v)
	}
	fresh, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v := fresh.validateFromCache(); v == nil {
		t.Fatal("a valid token on pinned+InsecureUnsignedOfflineCache should be served")
	}
}
