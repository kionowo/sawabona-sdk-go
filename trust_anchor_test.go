package sawabona

// The hosted engine's key is built in, signed entitlements are
// required everywhere (not only in production), every development opt-in is
// refused in production, and SAWABONA_ENVIRONMENT is the only variable read.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const hostedURL = "https://api.sawabona.dev"

// clearEnvironment empties every variable these tests are about. An empty
// SAWABONA_ENVIRONMENT counts as unset.
func clearEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"SAWABONA_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"} {
		t.Setenv(name, "")
	}
}

func TestHostedTrustAnchorsAreTheCanonicalOnes(t *testing.T) {
	// sawabona/docs/hosted-trust-anchors.json
	if !reflect.DeepEqual(HostedEngineHosts, []string{"api.sawabona.dev"}) {
		t.Fatalf("HostedEngineHosts = %v", HostedEngineHosts)
	}
	want := map[string]string{"ed25519-catalog-1": "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo="}
	if !reflect.DeepEqual(HostedTrustAnchors, want) {
		t.Fatalf("HostedTrustAnchors = %v", HostedTrustAnchors)
	}
	if keys, err := ParseTrustedKeys(HostedTrustAnchors); err != nil || len(keys) != 1 {
		t.Fatalf("the built-in key must parse: %v, %v", keys, err)
	}
}

func TestAHostedEngineNeedsNoPin(t *testing.T) {
	clearEnvironment(t)
	want := HostedTrustAnchors["ed25519-catalog-1"]
	for _, u := range []string{hostedURL, "https://API.Sawabona.DEV/", hostedURL + ":443"} {
		c, err := New(Config{ServerURL: u, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir()})
		if err != nil {
			t.Fatalf("%s needs no pin: %v", u, err)
		}
		if got := base64.StdEncoding.EncodeToString(c.trustedKeys["ed25519-catalog-1"]); got != want {
			t.Fatalf("%s: the hosted key is not in force (got %q)", u, got)
		}
	}
}

func TestAnotherHostGetsNoEmbeddedKey(t *testing.T) {
	clearEnvironment(t)
	for _, u := range []string{
		"https://license.example.com",
		"https://api.sawabona.dev.evil.example",
		"https://evil.api.sawabona.dev",
		"https://sawabona.dev",
	} {
		_, err := New(Config{ServerURL: u, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir()})
		if err == nil {
			t.Fatalf("%s has no trust anchor and must be refused", u)
		}
		// The refusal says how to fix it, both ways.
		for _, says := range []string{
			"no trust anchor", "Config.TrustedKeys", "GET /api/v1/catalog/public-key",
			"Config.AllowUnsignedFallback", "refused in production",
		} {
			if !strings.Contains(err.Error(), says) {
				t.Fatalf("%s: the refusal should mention %q, said %q", u, says, err)
			}
		}
	}
}

func TestAnExplicitPinMergesWithTheEmbeddedKey(t *testing.T) {
	clearEnvironment(t)
	c, err := New(Config{
		ServerURL: hostedURL, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
		TrustedKeys: map[string]string{"ed25519-test-1": katPubKeyB64},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.trustedKeys) != 2 || c.trustedKeys["ed25519-catalog-1"] == nil || c.trustedKeys["ed25519-test-1"] == nil {
		t.Fatalf("the pin and the hosted key must both be trusted, got %v", c.trustedKeys)
	}
}

func TestACallerPinUnderTheHostedKidIsKept(t *testing.T) {
	clearEnvironment(t)
	if katPubKeyB64 == HostedTrustAnchors[katKid] {
		t.Fatal("the test key must differ from the hosted one")
	}
	c, err := New(Config{
		ServerURL: hostedURL, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
		TrustedKeys: map[string]string{katKid: katPubKeyB64},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(c.trustedKeys[katKid]); got != katPubKeyB64 || len(c.trustedKeys) != 1 {
		t.Fatalf("the caller's key under %s must be kept, got %v", katKid, c.trustedKeys)
	}
}

func TestAPinOnAnotherHostIsTheOnlyAnchor(t *testing.T) {
	clearEnvironment(t)
	c, err := New(Config{
		ServerURL: "https://license.example.com", LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
		TrustedKeys: map[string]string{"ed25519-test-1": katPubKeyB64},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.trustedKeys) != 1 || c.trustedKeys["ed25519-catalog-1"] != nil {
		t.Fatalf("another host gets no built-in key, got %v", c.trustedKeys)
	}
}

// ---------------------------------------------------------------------------
// The hosted client online. It is built for https://api.sawabona.dev, so the
// built-in anchor is in force; its transport is pointed at a local server.
// ---------------------------------------------------------------------------

type toTestServer struct{ target *url.URL }

func (rt toTestServer) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	out.URL.Scheme, out.URL.Host, out.Host = rt.target.Scheme, rt.target.Host, rt.target.Host
	return http.DefaultTransport.RoundTrip(out)
}

type hostedEngine struct {
	mu       sync.Mutex
	envelope json.RawMessage // nil: the answer carries no signed entitlement
}

func (e *hostedEngine) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/v1/geometric-proof/challenge":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge_id": revokeChallenge, "seed": 42, "ops": []any{}, "proof_version": 1,
		})
	case "/api/v1/licenses/validate":
		body := map[string]any{"valid": true, "token": "a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c"}
		e.mu.Lock()
		if e.envelope != nil {
			body["signed_entitlement"] = e.envelope
		}
		e.mu.Unlock()
		_ = json.NewEncoder(w).Encode(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func hostedClient(t *testing.T, pins map[string]string) (*Client, *hostedEngine) {
	t.Helper()
	clearEnvironment(t)
	engine := &hostedEngine{}
	ts := httptest.NewServer(http.HandlerFunc(engine.handler))
	t.Cleanup(ts.Close)
	target, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{
		ServerURL: hostedURL, LicenseKey: identKey, ProductSlug: identProduct,
		CacheDir: t.TempDir(), RetryAttempts: 1, TrustedKeys: pins,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.http.Transport = toTestServer{target}
	return c, engine
}

// envelopeSignedBy signs, with priv under kid, an entitlement that is right in
// every other respect for c and the hosted engine's challenge.
func envelopeSignedBy(t *testing.T, c *Client, priv ed25519.PrivateKey, kid string) json.RawMessage {
	t.Helper()
	now := time.Now().Unix()
	raw, err := json.Marshal(map[string]any{
		"schema_version": EntitlementSchemaVersion, "token_type": EntitlementTokenType,
		"kid": kid, "license_id": identLicenseID, "tenant_id": "tenant-abc",
		"product_slug": identProduct, "features": []string{"pro"},
		"device_hash": c.deviceHash, "challenge_nonce": revokeChallenge,
		"license_key_digest": LicenseKeyDigest(identKey),
		"jti":                "jti-hosted", "iat": now - 60, "nbf": now - 60, "exp": now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]any{
		"schema_version": EntitlementSchemaVersion, "kid": kid,
		"payload_b64": base64.StdEncoding.EncodeToString(raw),
		"signature":   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestTheHostedEngineRefusesAnUnsignedAnswer(t *testing.T) {
	c, _ := hostedClient(t, nil)
	_, err := c.Validate()
	var invalid *LicenseInvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "no signed entitlement") {
		t.Fatalf("an unsigned answer from the hosted engine must be refused, got %v", err)
	}
	if c.HasFeature("pro") {
		t.Fatal("a refused answer grants nothing")
	}
}

func TestTheHostedKeyRefusesAnEnvelopeAnotherKeySigned(t *testing.T) {
	c, engine := hostedClient(t, nil)
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.envelope = envelopeSignedBy(t, c, priv, "ed25519-catalog-1")
	_, err = c.Validate()
	var invalid *LicenseInvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("an envelope the hosted key did not sign must be refused, got %v", err)
	}
}

// The control for the two above: the same exchange verifies when the signer's
// key is pinned beside the built-in one, so the refusals are the anchor's.
func TestAKeyPinnedBesideTheHostedOneVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, engine := hostedClient(t, map[string]string{identKID: base64.StdEncoding.EncodeToString(pub)})
	engine.envelope = envelopeSignedBy(t, c, priv, identKID)
	v, err := c.Validate()
	if err != nil || v.Source != "online" || !c.HasFeature("pro") {
		t.Fatalf("a pinned signer must verify: %+v, %v", v, err)
	}
}

// ---------------------------------------------------------------------------
// Development opt-ins: accepted outside production, refused in it
// ---------------------------------------------------------------------------

type devOptIn struct {
	name string
	url  string
	set  func(*Config)
}

var devOptIns = []devOptIn{
	{"Config.AllowUnsignedFallback", hostedURL, func(c *Config) { c.AllowUnsignedFallback = true }},
	{"Config.InsecureUnsignedOfflineCache", hostedURL, func(c *Config) { c.InsecureUnsignedOfflineCache = true }},
	{"Config.AllowInsecureHTTP", "http://127.0.0.1:8080", func(c *Config) { c.AllowInsecureHTTP = true }},
}

func newWithOptIn(t *testing.T, o devOptIn) (*Client, error) {
	t.Helper()
	cfg := Config{
		ServerURL: o.url, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
		TrustedKeys: map[string]string{"ed25519-test-1": katPubKeyB64},
	}
	o.set(&cfg)
	return New(cfg)
}

func TestDevelopmentOptInsAreAcceptedOutsideProduction(t *testing.T) {
	clearEnvironment(t)
	for _, o := range devOptIns {
		if _, err := newWithOptIn(t, o); err != nil {
			t.Fatalf("%s outside production: %v", o.name, err)
		}
	}
}

func TestDevelopmentOptInsAreRefusedInProduction(t *testing.T) {
	for _, env := range []string{"production", "prod", "staging", " Production ", "STAGING"} {
		clearEnvironment(t)
		t.Setenv("SAWABONA_ENVIRONMENT", env)
		for _, o := range devOptIns {
			_, err := newWithOptIn(t, o)
			if err == nil || !strings.Contains(err.Error(), o.name) || !strings.Contains(err.Error(), "development-only") {
				t.Fatalf("SAWABONA_ENVIRONMENT=%q: %s must be refused, got %v", env, o.name, err)
			}
		}
	}
	// The explicit flag says the same as the variable.
	clearEnvironment(t)
	for _, o := range devOptIns {
		set := o.set
		o.set = func(c *Config) { set(c); c.Production = true }
		if _, err := newWithOptIn(t, o); err == nil || !strings.Contains(err.Error(), "development-only") {
			t.Fatalf("Config.Production: %s must be refused, got %v", o.name, err)
		}
	}
}

// AllowInsecureHTTP is refused in production whatever the URL, an https one
// included: the opt-in itself is what production does not take.
func TestAllowInsecureHTTPIsRefusedInProductionWhateverTheURL(t *testing.T) {
	clearEnvironment(t)
	t.Setenv("SAWABONA_ENVIRONMENT", "production")
	_, err := New(Config{
		ServerURL: hostedURL, LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
		AllowInsecureHTTP: true,
	})
	if err == nil || !strings.Contains(err.Error(), "Config.AllowInsecureHTTP") {
		t.Fatalf("AllowInsecureHTTP with an https URL in production: got %v", err)
	}
}

// ENVIRONMENT and NODE_ENV belong to the application and say nothing to the
// SDK: neither makes a deployment production.
func TestOtherVariablesMeanNothing(t *testing.T) {
	for _, name := range []string{"ENVIRONMENT", "NODE_ENV"} {
		clearEnvironment(t)
		t.Setenv(name, "production")
		for _, o := range devOptIns {
			if _, err := newWithOptIn(t, o); err != nil {
				t.Fatalf("%s=production must not refuse %s: %v", name, o.name, err)
			}
		}
	}
}

func TestAnEmptySawabonaEnvironmentIsUnset(t *testing.T) {
	for _, value := range []string{"", "   "} {
		clearEnvironment(t)
		t.Setenv("SAWABONA_ENVIRONMENT", value)
		for _, o := range devOptIns {
			if _, err := newWithOptIn(t, o); err != nil {
				t.Fatalf("SAWABONA_ENVIRONMENT=%q is unset, %s refused: %v", value, o.name, err)
			}
		}
	}
}

// Strictness is not a production setting: a development machine with no
// trust anchor is refused too, unless it opts in.
func TestStrictDoesNotDependOnProduction(t *testing.T) {
	clearEnvironment(t)
	t.Setenv("SAWABONA_ENVIRONMENT", "development")
	base := Config{ServerURL: "https://license.example.com", LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir()}
	if _, err := New(base); err == nil || !strings.Contains(err.Error(), "no trust anchor") {
		t.Fatalf("no trust anchor must be refused in development too, got %v", err)
	}
	base.AllowUnsignedFallback = true
	if _, err := New(base); err != nil {
		t.Fatalf("the development opt-in builds without an anchor: %v", err)
	}
	// InsecureUnsignedOfflineCache alone does not: it is about the cache.
	base.AllowUnsignedFallback = false
	base.InsecureUnsignedOfflineCache = true
	if _, err := New(base); err == nil || !strings.Contains(err.Error(), "no trust anchor") {
		t.Fatalf("InsecureUnsignedOfflineCache alone must not permit a client with no anchor, got %v", err)
	}
}

// AllowTLSTrustOnline used to let a client with no key be built in
// production. It is deprecated and weakens nothing any more.
func TestAllowTLSTrustOnlineNoLongerWeakensAnything(t *testing.T) {
	clearEnvironment(t)
	if _, err := New(Config{
		ServerURL: "https://license.example.com", LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), AllowTLSTrustOnline: true,
	}); err == nil || !strings.Contains(err.Error(), "no trust anchor") {
		t.Fatalf("AllowTLSTrustOnline must not stand in for a trust anchor, got %v", err)
	}
	// Ignored, not refused: a hosted client that still sets it builds, in
	// production too.
	t.Setenv("SAWABONA_ENVIRONMENT", "production")
	if _, err := New(Config{
		ServerURL: hostedURL, LicenseKey: "k", ProductSlug: "p",
		CacheDir: t.TempDir(), AllowTLSTrustOnline: true,
	}); err != nil {
		t.Fatalf("AllowTLSTrustOnline is ignored: %v", err)
	}
}
