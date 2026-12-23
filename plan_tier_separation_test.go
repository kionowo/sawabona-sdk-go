// `Plan` and `Tier` are two different facts, on every path.
//
// Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
// ("kk_harmony"), `tier` is the commercial level ("tier2") that every product
// shares at that rank — widget_harmony, litatoli_harmony and pimatika_harmony
// are all tier2. A consumer keyed by slug cannot work from the level alone: it
// sees "tier2" and cannot tell which product's plan the licence holds.
//
// This SDK resolves a licence on FOUR paths, and the level must appear on all
// of them; wiring one would produce a client whose tier appears or vanishes
// depending on connectivity, which is harder to diagnose than the bug it
// replaces:
//
//	online  + signed entitlement (preferred)
//	online  + JWT fallback (no pinned key / server not signing yet)
//	offline + cache
//	offline + cached signed entitlement
package sawabona

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestTierIsParsedFromTheEnvelope(t *testing.T) {
	var c EntitlementClaims
	body := `{"license_id":"lid","tenant_id":"tid","product_slug":"kumbukumbu",
	          "plan":"kk_harmony","tier":"tier2","plan_name":"Kumbukumbu HARMONY"}`
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if c.Plan != "kk_harmony" || c.Tier != "tier2" {
		t.Fatalf("got plan=%q tier=%q", c.Plan, c.Tier)
	}
}

func TestEnvelopeSignedBeforeTheFieldExistedStillParses(t *testing.T) {
	// Old envelopes carry no tier. Empty means UNKNOWN — never a level guessed
	// from how the slug is spelled.
	var c EntitlementClaims
	body := `{"license_id":"lid","tenant_id":"tid","product_slug":"kumbukumbu",
	          "plan":"tier2","plan_name":"Kumbukumbu HARMONY"}`
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if c.Tier != "" {
		t.Fatalf("tier should be unknown, got %q", c.Tier)
	}
	if c.Plan != "tier2" {
		t.Fatalf("plan should be preserved verbatim, got %q", c.Plan)
	}
}

func TestValidationKeepsTheTwoDimensionsApart(t *testing.T) {
	v := &Validation{Plan: "kk_harmony", Tier: "tier2"}
	if v.Plan == v.Tier {
		t.Fatal("collapsing the two loses the product dimension")
	}
}

func TestCacheWrittenBeforeThisChangeStillLoads(t *testing.T) {
	// An offline client must not fail on a pre-existing cache file.
	var e cacheEntry
	legacy := `{"token":"t","features":["tier2"],"expires_at":"2030-01-01T00:00:00Z",
	            "plan":"kk_harmony","plan_name":"Kumbukumbu HARMONY"}`
	if err := json.Unmarshal([]byte(legacy), &e); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if e.Tier != nil {
		t.Fatal("absent must read as unknown, not as a guessed level")
	}
	if e.Plan == nil || *e.Plan != "kk_harmony" {
		t.Fatal("plan lost")
	}
}

func TestCacheRoundTripsTheTier(t *testing.T) {
	tier := "tier2"
	blob, err := json.Marshal(cacheEntry{Tier: &tier})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(blob), `"tier":"tier2"`) {
		t.Fatalf("tier not persisted: %s", blob)
	}
}

// Guard against wiring some paths and forgetting others.
func TestEveryResolutionPathReadsTheTier(t *testing.T) {
	for _, tc := range []struct{ file, needle, why string }{
		{"client.go", "signed.Tier", "the online signed-envelope path"},
		{"client.go", `claims["tier"]`, "the online JWT-fallback path"},
		{"cache.go", "*e.Tier", "the offline plain-cache path"},
		{"cache.go", "claims.Tier", "the offline cached-signed-envelope path"},
	} {
		src, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		if !strings.Contains(string(src), tc.needle) {
			t.Errorf("%s must carry the tier (%s missing in %s) — a client "+
				"whose tier depends on connectivity is worse than one without it",
				tc.why, tc.needle, tc.file)
		}
	}
}
