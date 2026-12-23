package sawabona

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

const expectedKATGPVHex = "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e"

// KAT: the proof through the kernel C ABI (cgo) matches the shared golden GPV
// vector → byte-identical to the Rust/Python/TS/C/C++ SDKs.
func TestKATGPVProof(t *testing.T) {
	_, gpv, err := computeProof(
		"SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
		7654321, `[{"op_type":"rotate","params":{"angle":180}}]`,
		true)
	if err != nil {
		t.Fatalf("computeProof: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(gpv)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if got := hex.EncodeToString(raw); got != expectedKATGPVHex {
		t.Fatalf("KAT mismatch:\n got %s\n exp %s", got, expectedKATGPVHex)
	}
}

func TestRequireGPVFalseHasNoGPV(t *testing.T) {
	proof, gpv, err := computeProof(
		"SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
		7654321, `[{"op_type":"rotate","params":{"angle":180}}]`,
		false)
	if err != nil {
		t.Fatalf("computeProof: %v", err)
	}
	if proof == "" {
		t.Fatal("expected a proof")
	}
	if gpv != "" {
		t.Fatal("expected no gpv when requireGPV=false")
	}
}

func TestClientOffline(t *testing.T) {
	c, err := New(Config{
		ServerURL:             "http://localhost:9/",
		AllowInsecureHTTP:     true,
		AllowUnsignedFallback: true, // no trust anchor: the development opt-in
		LicenseKey:            "TEST-LICENSE-KEY",
		ProductSlug:           "demo",
		CacheDir:              t.TempDir(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.CheckQuota("api_call", 1) {
		t.Fatal("no cache → quota must deny")
	}
	if c.HasFeature("anything") {
		t.Fatal("no validation → no features")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config must error")
	}
}

func TestCacheSealRoundTrip(t *testing.T) {
	c, _ := New(Config{
		ServerURL: "https://x/", LicenseKey: "K", ProductSlug: "p", CacheDir: t.TempDir(),
		AllowUnsignedFallback: true,
	})
	q := 100
	c.writeEntryLocked(&cacheEntry{Token: "tok", Features: []string{"a", "b"}, Quota: &q,
		UsageDeltas: map[string][]usageDelta{"api_call": {{Units: 10}}}, CachedAt: float64(time.Now().Unix())})
	e := c.loadCache()
	if e == nil || e.Token != "tok" || len(e.Features) != 2 {
		t.Fatalf("round-trip failed: %+v", e)
	}
	if e.Quota == nil || *e.Quota != 100 || len(e.UsageDeltas["api_call"]) != 1 {
		t.Fatalf("round-trip lost a field: %+v", e)
	}
	// What this entry's `quota` does NOT do any more is decide an allowance:
	// the file is sealed with a key derivable on this machine, so that number
	// belongs to whoever is being limited. CheckQuota reads the SIGNED limit
	// (identity_binding_test.go); with no envelope here it grants nothing.
	if c.CheckQuota("api_call", 1) {
		t.Fatal("an unsigned cached quota must grant nothing")
	}
	// tamper detection: corrupt the file → loadCache returns nil
	_ = os.WriteFile(c.cachePath(), []byte(`{"data":"{\"token\":\"x\"}","mac":"deadbeef"}`), 0o600)
	if c.loadCache() != nil {
		t.Fatal("tampered cache must be rejected")
	}
}

func TestEntitlementDowngradeProtection(t *testing.T) {
	pub := "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE="
	now := time.Now().Unix()
	base := Config{ServerURL: "https://x", LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir()}

	// Key pinned + no signed entitlement -> deny by default (downgrade protection).
	cfg := base
	cfg.TrustedKeys = map[string]string{"ed25519-catalog-1": pub}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.verifySigned(nil, now, "", "", false); err == nil {
		t.Fatal("pinned key + missing entitlement must deny")
	}

	// + AllowUnsignedFallback -> tolerate (nil, nil).
	cfg2 := cfg
	cfg2.AllowUnsignedFallback = true
	c2, _ := New(cfg2)
	if claims, err := c2.verifySigned(nil, now, "", "", false); err != nil || claims != nil {
		t.Fatalf("opt-out should tolerate: claims=%v err=%v", claims, err)
	}

	// No key pinned (the development opt-in) -> TLS-trust (nil, nil).
	cfg3 := base
	cfg3.AllowUnsignedFallback = true
	c3, _ := New(cfg3)
	if claims, err := c3.verifySigned(nil, now, "", "", false); err != nil || claims != nil {
		t.Fatalf("no key -> TLS-trust: claims=%v err=%v", claims, err)
	}
}
