package sawabona

// The entitlement names the licence KEY it was issued for.
//
// An envelope taken from another customer's cache and dropped in here carries a
// real signature, this product, this machine, and a licence id copied out of the
// same file. The one thing it cannot carry is a digest of the key THIS client is
// configured with — which is what refuses it.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

const otherLicenceKey = "saw_key_of_somebody_else"

// envelopeForKey signs an otherwise perfect entitlement whose key binding is
// whatever `keyDigest` says. An empty digest omits the claim entirely, which is
// the envelope an engine that does not sign the field yet produces.
func envelopeForKey(
	t *testing.T, c *Client, priv ed25519.PrivateKey, keyDigest string,
	limits map[string]*int64,
) json.RawMessage {
	t.Helper()
	now := time.Now().Unix()
	payload := map[string]any{
		"schema_version": EntitlementSchemaVersion, "token_type": EntitlementTokenType,
		"kid": identKID, "license_id": identLicenseID, "tenant_id": "tenant-abc",
		"product_slug": identProduct, "features": []string{"pro"},
		"device_hash": c.deviceHash, "challenge_nonce": identChallenge,
		"jti": "jti-1", "iat": now, "nbf": now, "exp": now + 3600,
	}
	if keyDigest != "" {
		payload["license_key_digest"] = keyDigest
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

func TestOfflineRefusesAnEnvelopeIssuedForAnotherKey(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, LicenseKeyDigest(otherLicenceKey),
		map[string]*int64{"api_calls_month": limit(100)})
	// Transplanted WITH its licence id, which is what the cache document used
	// to be believed on.
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{}, envelope, identLicenseID)

	if c.CheckQuota("api_call", 1) {
		t.Fatal("an envelope issued for another licence key must not be served")
	}
	if _, err := c.verifySigned(envelope, time.Now().Unix(), "", identLicenseID, true); err == nil {
		t.Fatal("the transplant must be refused")
	} else if !contains(err.Error(), "another licence key") {
		t.Fatalf("refusal should name the key, said %q", err)
	}
}

func TestOnlineRefusesAnEnvelopeIssuedForAnotherKey(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, LicenseKeyDigest(otherLicenceKey), nil)
	_, err := c.verifySigned(envelope, time.Now().Unix(), identChallenge, "", false)
	if err == nil {
		t.Fatal("online must refuse an envelope issued for another licence key")
	}
	if !contains(err.Error(), "another licence key") {
		t.Fatalf("refusal should name the key, said %q", err)
	}
}

func TestOfflineRefusesAnEnvelopeWithNoKeyBinding(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, "", map[string]*int64{"api_calls_month": limit(100)})
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{}, envelope, identLicenseID)

	if c.CheckQuota("api_call", 1) {
		t.Fatal("an offline envelope with no key binding must not be served")
	}
	if _, err := c.verifySigned(envelope, time.Now().Unix(), "", identLicenseID, true); err == nil {
		t.Fatal("an offline envelope with no key binding must be refused")
	} else if !contains(err.Error(), "no licence-key binding") {
		t.Fatalf("refusal should name the missing binding, said %q", err)
	}
}

func TestOnlineStillAcceptsAnEnvelopeWithNoKeyBinding(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, "", nil)
	if _, err := c.verifySigned(envelope, time.Now().Unix(), identChallenge, "", false); err != nil {
		t.Fatalf("online must still accept an engine that does not sign the field yet: %v", err)
	}
}

func TestTheMatchingLicenceKeyIsServed(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, LicenseKeyDigest(identKey),
		map[string]*int64{"api_calls_month": limit(100)})
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{}, envelope, identLicenseID)

	if !c.CheckQuota("api_call", 1) {
		t.Fatal("the entitlement is this client's own and must be served")
	}
}

func TestTheDigestIsDomainSeparatedFromTheStoredHash(t *testing.T) {
	bare := sha256.Sum256([]byte(identKey))
	if LicenseKeyDigest(identKey) == hex.EncodeToString(bare[:]) {
		t.Fatal("the digest must not be the engine's stored credential hash")
	}
	if LicenseKeyDigest(identKey) == LicenseKeyDigest(otherLicenceKey) {
		t.Fatal("two keys must not share a digest")
	}
}
