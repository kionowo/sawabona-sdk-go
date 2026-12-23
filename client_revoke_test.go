package sawabona

// A refusal drops the licence from memory, whatever the disk does.
//
// A cached entitlement refused during the offline fallback (expired, say) was
// removed from disk, but nothing remembered the refusal: a valid entry that
// appeared afterwards — written by another process, restored from a backup —
// was served again on the next offline Validate, and CheckQuota kept reading
// the cache throughout. Only a successful online validation may lift a refusal.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

const revokeChallenge = "55555555-5555-5555-5555-555555555555"

type revokeServerState int32

const (
	revokeOnline revokeServerState = iota
	revokeUnreachable
	revokeDenied
)

// revokeServer answers a full online validation, a 503 (transient: retried,
// then the cache fallback), or a 403 refusal in the engine's envelope.
type revokeServer struct {
	state    atomic.Int32
	envelope json.RawMessage
}

func (s *revokeServer) set(st revokeServerState) { s.state.Store(int32(st)) }

func (s *revokeServer) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch revokeServerState(s.state.Load()) {
	case revokeUnreachable:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case revokeDenied:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"status":403,"message":"Licence revoked","reason":"license_revoked"}`))
		return
	}
	switch r.URL.Path {
	case "/api/v1/geometric-proof/challenge":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge_id": revokeChallenge, "seed": 42, "ops": []any{}, "proof_version": 1,
		})
	case "/api/v1/licenses/validate":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"valid": true, "token": "a.eyJmZWF0dXJlcyI6W119.c",
			"signed_entitlement": s.envelope,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// windowEnvelope signs an entitlement valid over [nbf, exp], answering the
// test server's challenge, with an unlimited api_calls_month.
func windowEnvelope(t *testing.T, c *Client, priv ed25519.PrivateKey, nbf, exp int64) json.RawMessage {
	t.Helper()
	payload := map[string]any{
		"schema_version": EntitlementSchemaVersion, "token_type": EntitlementTokenType,
		"kid": identKID, "license_id": identLicenseID, "tenant_id": "tenant-abc",
		"product_slug": identProduct, "features": []string{"pro"},
		"device_hash": c.deviceHash, "challenge_nonce": revokeChallenge,
		"license_key_digest": LicenseKeyDigest(identKey),
		"jti":                "jti-revoke", "iat": nbf, "nbf": nbf, "exp": exp,
		"entitlements": map[string]any{
			"features": []string{"pro"}, "limits": map[string]any{"api_calls_month": nil},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	envelope, err := json.Marshal(map[string]any{
		"schema_version": EntitlementSchemaVersion, "kid": identKID,
		"payload_b64": base64.StdEncoding.EncodeToString(raw),
		"signature":   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return envelope
}

// revokeClient is a pinned-key client talking to a fresh revokeServer.
func revokeClient(t *testing.T) (*Client, *revokeServer, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	srv := &revokeServer{}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	t.Cleanup(ts.Close)
	c, err := New(Config{
		ServerURL: ts.URL, LicenseKey: identKey, ProductSlug: identProduct,
		CacheDir: t.TempDir(), RetryAttempts: 1, AllowInsecureHTTP: true,
		TrustedKeys: map[string]string{identKID: base64.StdEncoding.EncodeToString(pub)},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Now().Unix()
	srv.envelope = windowEnvelope(t, c, priv, now-60, now+3600)
	return c, srv, priv
}

func cacheEnvelope(c *Client, envelope json.RawMessage) {
	c.saveCache("a.eyJmZWF0dXJlcyI6W119.c", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{}, envelope, identLicenseID)
}

func TestARefusedFallbackDropsTheFeaturesAndStaysRefused(t *testing.T) {
	c, srv, priv := revokeClient(t)
	if v, err := c.Validate(); err != nil || v.Source != "online" {
		t.Fatalf("online validation: %+v, %v", v, err)
	}
	if !c.HasFeature("pro") {
		t.Fatal("the online validation granted pro")
	}

	// Offline, and the cached entitlement has expired since.
	now := time.Now().Unix()
	cacheEnvelope(c, windowEnvelope(t, c, priv, now-7200, now-3600))
	srv.set(revokeUnreachable)
	if _, err := c.Validate(); err == nil {
		t.Fatal("an expired cached entitlement was served")
	}
	if c.HasFeature("pro") {
		t.Fatal("a refused cache left its features granted")
	}
	if _, err := os.Stat(c.cachePath()); !os.IsNotExist(err) {
		t.Fatal("the refused entry is still on disk")
	}

	// A valid entry appearing afterwards — another process, a restored backup —
	// does not bring the licence back to THIS client while it is offline.
	cacheEnvelope(c, srv.envelope)
	if v, err := c.Validate(); err == nil {
		t.Fatalf("a refused cache was served again: %+v", v)
	}
	if c.HasFeature("pro") {
		t.Fatal("a refused cache granted pro again")
	}
	if c.CheckQuota("api_call", 1) {
		t.Fatal("CheckQuota read a cache this client had refused")
	}

	// Only the server lifts the refusal; after that the cache serves again.
	srv.set(revokeOnline)
	if v, err := c.Validate(); err != nil || v.Source != "online" {
		t.Fatalf("online validation: %+v, %v", v, err)
	}
	srv.set(revokeUnreachable)
	if v, err := c.Validate(); err != nil || v.Source != "cache_fallback" {
		t.Fatalf("after an online success the cache serves again: %+v, %v", v, err)
	}
	if !c.HasFeature("pro") || !c.CheckQuota("api_call", 1) {
		t.Fatal("the cache fallback did not grant pro again")
	}
}
