package sawabona

// A valid signature is not an answer to "is this MY entitlement" (comments 2
// and 6).
//
// The engine signs who the entitlement is for: the licence, the product, the
// machine, and the challenge it answers. Only DeviceHash was compared, and only
// when present — so an envelope signed without one worked on every machine at
// once, and one lifted from another licence's cache file verified perfectly and
// was served.
//
// The quota told the same story from the other side: it came from the cache
// file's own Quota, and that file is sealed with a key derivable on this
// machine — the person being limited could raise their own limit.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

const (
	identKID       = "ed25519-test-1"
	identChallenge = "ch-001"
	identLicenseID = "22222222-2222-2222-2222-222222222222"
	identProduct   = "test-product"
	identKey       = "saw_key"
)

// identityClient returns a client pinned to a fresh key, plus the signer.
func identityClient(t *testing.T) (*Client, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	c, err := New(Config{
		ServerURL: "https://license.example.com", LicenseKey: identKey,
		ProductSlug: identProduct, CacheDir: t.TempDir(),
		TrustedKeys: map[string]string{identKID: base64.StdEncoding.EncodeToString(pub)},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, priv
}

// ourClaims fills every identity field the way the engine would.
func ourClaims(c *Client) *EntitlementClaims {
	return &EntitlementClaims{
		SchemaVersion: EntitlementSchemaVersion, TokenType: EntitlementTokenType,
		Kid: identKID, LicenseID: identLicenseID, TenantID: "tenant-abc",
		ProductSlug: identProduct, DeviceHash: c.deviceHash,
		ChallengeNonce: identChallenge, JTI: "jti-1",
		LicenseKeyDigest: LicenseKeyDigest(identKey),
	}
}

func TestAnEntitlementMustBeOurs(t *testing.T) {
	c, _ := identityClient(t)

	if err := c.assertEntitlementIsOurs(ourClaims(c), identChallenge, "", false); err != nil {
		t.Fatalf("our own entitlement must be accepted: %v", err)
	}

	for _, tc := range []struct {
		name  string
		spoil func(*EntitlementClaims)
		want  string
	}{
		{"another product", func(cl *EntitlementClaims) { cl.ProductSlug = "someone-else" }, "another product"},
		{"another machine", func(cl *EntitlementClaims) { cl.DeviceHash = "somebody-elses" }, "different device"},
		{"no machine", func(cl *EntitlementClaims) { cl.DeviceHash = "" }, "not bound to a device"},
		{"an earlier exchange", func(cl *EntitlementClaims) { cl.ChallengeNonce = "ch-000-old" }, "different challenge"},
		{"no challenge", func(cl *EntitlementClaims) { cl.ChallengeNonce = "" }, "not bound to a challenge"},
		{"no identity", func(cl *EntitlementClaims) { cl.LicenseID = "" }, "identity cannot be checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := ourClaims(c)
			tc.spoil(claims)
			err := c.assertEntitlementIsOurs(claims, identChallenge, "", false)
			if err == nil {
				t.Fatalf("%s must be refused", tc.name)
			}
			if got := err.Error(); !contains(got, tc.want) {
				t.Fatalf("refusal should say %q, said %q", tc.want, got)
			}
		})
	}

	// Offline: an envelope lifted from another licence's cache file.
	other := ourClaims(c)
	other.LicenseID = "99999999-9999-9999-9999-999999999999"
	if err := c.assertEntitlementIsOurs(other, "", identLicenseID, true); err == nil {
		t.Fatal("a cached entitlement from another licence must be refused")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

// signedEnvelope mints an envelope this client will verify, carrying limits.
func signedEnvelope(t *testing.T, c *Client, priv ed25519.PrivateKey, limits map[string]*int64) json.RawMessage {
	t.Helper()
	now := time.Now().Unix()
	payload := map[string]any{
		"schema_version": EntitlementSchemaVersion, "token_type": EntitlementTokenType,
		"kid": identKID, "license_id": identLicenseID, "tenant_id": "tenant-abc",
		"product_slug": identProduct, "features": []string{"pro"},
		"device_hash": c.deviceHash, "challenge_nonce": identChallenge,
		"license_key_digest": LicenseKeyDigest(identKey),
		"jti":                "jti-1", "iat": now, "nbf": now, "exp": now + 3600,
	}
	if limits != nil {
		payload["entitlements"] = map[string]any{"features": []string{"pro"}, "limits": limits}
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

func limit(n int64) *int64 { return &n }

func TestTheQuotaStandsOnTheSignedLimit(t *testing.T) {
	c, priv := identityClient(t)
	envelope := signedEnvelope(t, c, priv, map[string]*int64{"api_calls_month": limit(10)})
	// The cache carries a far larger quota of its own; it must not decide.
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{"quota": float64(1000000)}, envelope, identLicenseID)

	if !c.CheckQuota("api_call", 10) {
		t.Fatal("10 units are within the signed limit of 10")
	}
	if c.CheckQuota("api_call", 11) {
		t.Fatal("the cached quota decided the answer — it is not signed")
	}
	if c.CheckQuota("exports", 1) {
		t.Fatal("an event with no signed limit must fail closed")
	}
}

func TestAnUnlimitedSignedLimitIsHonoured(t *testing.T) {
	c, priv := identityClient(t)
	envelope := signedEnvelope(t, c, priv, map[string]*int64{"api_calls_month": nil})
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro", map[string]any{}, envelope, identLicenseID)

	if !c.CheckQuota("api_call", 1000000) {
		t.Fatal("a limit signed as null is unlimited")
	}
}

func TestACachedQuotaWithNothingSignedGrantsNothing(t *testing.T) {
	c, priv := identityClient(t)
	envelope := signedEnvelope(t, c, priv, nil) // no entitlements at all
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{"quota": float64(1000000)}, envelope, identLicenseID)

	if c.CheckQuota("api_call", 1) {
		t.Fatal("nothing signed says what this licence may do — must fail closed")
	}
}
