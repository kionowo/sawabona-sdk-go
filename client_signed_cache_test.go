package sawabona

// Comment 2 — a trust anchor is required everywhere, and the unsigned offline
// cache is served only through the development-only InsecureUnsignedOfflineCache.
// Mirrors the Python SDK posture in _client.py: a forged/unsigned cached
// entitlement is never served offline once a key is pinned, and a client with
// no trust anchor is refused unless it takes the development opt-in.

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func freshUnsignedEntry(token string) *cacheEntry {
	return &cacheEntry{
		Token: token, Features: []string{"f"},
		UsageDeltas: map[string][]usageDelta{}, CachedAt: float64(time.Now().Unix()),
	}
}

// TestATrustAnchorIsRequiredInAndOutOfProduction: a client with no trust
// anchor is refused in development as in production. The development opt-in
// builds one outside production only, and the insecure offline cache is
// refused in production even beside a pinned key.
func TestATrustAnchorIsRequiredInAndOutOfProduction(t *testing.T) {
	clearEnvironment(t)
	base := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir()}

	// No key, no opt-in -> refused, in development too.
	if _, err := New(base); err == nil {
		t.Fatal("a client without a trust anchor must be refused outside production")
	}
	prod := base
	prod.Production = true
	if _, err := New(prod); err == nil {
		t.Fatal("a production client without a trust anchor must be refused")
	}
	t.Setenv("SAWABONA_ENVIRONMENT", "production")
	if _, err := New(base); err == nil {
		t.Fatal("SAWABONA_ENVIRONMENT=production without a trust anchor must be refused")
	}
	t.Setenv("SAWABONA_ENVIRONMENT", "")

	// Pinned key -> allowed, in production too.
	pinned := prod
	pinned.TrustedKeys = map[string]string{katKid: katPubKeyB64}
	if _, err := New(pinned); err != nil {
		t.Fatalf("a pinned key should permit construction: %v", err)
	}

	// The development opt-in builds without an anchor outside production only.
	dev := base
	dev.AllowUnsignedFallback = true
	if _, err := New(dev); err != nil {
		t.Fatalf("AllowUnsignedFallback builds without an anchor in development: %v", err)
	}
	devProd := dev
	devProd.Production = true
	if _, err := New(devProd); err == nil {
		t.Fatal("AllowUnsignedFallback must be refused in production")
	}

	// Production + insecure offline cache -> refused, even with a pinned key.
	insecure := pinned
	insecure.InsecureUnsignedOfflineCache = true
	if _, err := New(insecure); err == nil {
		t.Fatal("InsecureUnsignedOfflineCache must be refused in production")
	}
}

// TestNoProductionConfigServesAnUnsignedCache: every configuration a production
// client can be built with refuses to serve an unsigned cached token offline —
// with or without a pinned key, the deprecated AllowTLSTrustOnline, the
// insecure option or the unsigned fallback.
func TestNoProductionConfigServesAnUnsignedCache(t *testing.T) {
	jwt := validJWTToken()
	postures := []struct {
		name string
		prod bool
		env  string
	}{
		{"Config.Production", true, ""},
		{"SAWABONA_ENVIRONMENT=production", false, "production"},
		{"SAWABONA_ENVIRONMENT=prod", false, "prod"},
		{"SAWABONA_ENVIRONMENT=staging", false, "staging"},
		{"SAWABONA_ENVIRONMENT= Production ", false, " Production "},
	}
	for _, p := range postures {
		for _, pin := range []bool{false, true} {
			for _, online := range []bool{false, true} {
				for _, insecure := range []bool{false, true} {
					for _, fallback := range []bool{false, true} {
						name := fmt.Sprintf("%s/pin=%v/online=%v/insecure=%v/fallback=%v",
							p.name, pin, online, insecure, fallback)
						t.Run(name, func(t *testing.T) {
							clearEnvironment(t)
							t.Setenv("SAWABONA_ENVIRONMENT", p.env)
							cfg := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p",
								CacheDir: t.TempDir(), Production: p.prod, AllowTLSTrustOnline: online,
								InsecureUnsignedOfflineCache: insecure, AllowUnsignedFallback: fallback}
							if pin {
								cfg.TrustedKeys = map[string]string{katKid: katPubKeyB64}
							}
							c, err := New(cfg)
							if err != nil {
								return // not buildable in production: nothing to serve
							}
							c.writeEntryLocked(freshUnsignedEntry(jwt))
							if v := c.validateFromCache(); v != nil {
								t.Fatalf("an unsigned cache was served in production: %+v", v)
							}
						})
					}
				}
			}
		}
	}
}

// TestTheInsecureCacheStopsWhenTheEnvironmentBecomesProduction: built in dev,
// the option stops serving as soon as SAWABONA_ENVIRONMENT says production —
// and only that variable: ENVIRONMENT and NODE_ENV are the application's.
func TestTheInsecureCacheStopsWhenTheEnvironmentBecomesProduction(t *testing.T) {
	clearEnvironment(t)
	c, err := New(Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), InsecureUnsignedOfflineCache: true, AllowUnsignedFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	c.writeEntryLocked(freshUnsignedEntry(validJWTToken()))
	if v := c.validateFromCache(); v == nil {
		t.Fatal("in dev the insecure option serves the cache")
	}
	for _, name := range []string{"ENVIRONMENT", "NODE_ENV"} {
		t.Setenv(name, "production")
		if v := c.validateFromCache(); v == nil {
			t.Fatalf("%s=production means nothing to the SDK: the option still serves", name)
		}
		t.Setenv(name, "")
	}
	t.Setenv("SAWABONA_ENVIRONMENT", "production")
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("the insecure option must stop serving in production: %+v", v)
	}
}

// TestForgedUnsignedCacheRejectedWhenKeyPinned: a key is pinned but the cached
// entry has no signed entitlement — refuse the offline fallback AND drop it.
func TestForgedUnsignedCacheRejectedWhenKeyPinned(t *testing.T) {
	cfg := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), TrustedKeys: map[string]string{katKid: katPubKeyB64}}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.writeEntryLocked(freshUnsignedEntry("forged-token"))

	if v := c.validateFromCache(); v != nil {
		t.Fatalf("unsigned cache must not be served when a key is pinned: %+v", v)
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("refused entry must be invalidated (deleted)")
	}
}

// TestAllowUnsignedFallbackNeverServesAnUnsignedCache: the unsigned fallback is
// an ONLINE opt-in. A pinned-key client that takes it still refuses, and drops,
// a cached entry with no signed entitlement: offline, unsigned is forgeable.
func TestAllowUnsignedFallbackNeverServesAnUnsignedCache(t *testing.T) {
	clearEnvironment(t)
	c, err := New(Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), TrustedKeys: map[string]string{katKid: katPubKeyB64},
		AllowUnsignedFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	c.writeEntryLocked(freshUnsignedEntry(validJWTToken()))
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("AllowUnsignedFallback must not serve an unsigned cache: %+v", v)
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("refused entry must be invalidated (deleted)")
	}
}

// TestForgedSignedEntitlementRejected: a cached entry carrying an unverifiable
// (unknown-kid / tampered) signed entitlement is rejected and invalidated.
func TestForgedSignedEntitlementRejected(t *testing.T) {
	cfg := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), TrustedKeys: map[string]string{katKid: katPubKeyB64}}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := freshUnsignedEntry("forged-token")
	e.SignedEntitlement = []byte(`{"schema_version":1,"kid":"attacker","payload_b64":"","signature":""}`)
	c.writeEntryLocked(e)

	if v := c.validateFromCache(); v != nil {
		t.Fatalf("forged signed entitlement must be rejected: %+v", v)
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("rejected entry must be invalidated (deleted)")
	}
}

// TestUnsignedCacheNotServedWithoutPin: with no trust anchor (the development
// opt-in AllowUnsignedFallback) the cache is not offline-authoritative, and
// only the development-only InsecureUnsignedOfflineCache opts in.
func TestUnsignedCacheNotServedWithoutPin(t *testing.T) {
	clearEnvironment(t)
	dir := t.TempDir()
	base := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p", CacheDir: dir,
		AllowUnsignedFallback: true}

	// No pin, the online opt-in only -> the cache is not served offline.
	c, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	c.writeEntryLocked(freshUnsignedEntry("cached-token"))
	if v := c.validateFromCache(); v != nil {
		t.Fatalf("unsigned cache must not be offline-authoritative without a pin: %+v", v)
	}
	// The entry is left in place (not invalidated) — a key may be configured later.
	if _, err := os.Stat(c.cachePath()); err != nil {
		t.Fatalf("entry should be left in place, got stat err %v", err)
	}

	// Explicit dev opt-in -> the same cache is served (TLS-trust fallback). The token
	// must be a temporally-valid JWT: an unsigned fallback is now gated on the
	// JWT's exp/nbf claims, so a non-JWT / expired token is refused.
	optCfg := base
	optCfg.InsecureUnsignedOfflineCache = true
	c2, err := New(optCfg)
	if err != nil {
		t.Fatal(err)
	}
	jwt := validJWTToken()
	e2 := freshUnsignedEntry(jwt)
	c2.writeEntryLocked(e2)
	v := c2.validateFromCache()
	if v == nil || v.Token != jwt {
		t.Fatalf("InsecureUnsignedOfflineCache should serve the valid-JWT cached token in dev, got %+v", v)
	}
}
