package sawabona

// "api_call" and "api_calls" are one signed allowance. Usage buffered under
// one spelling used to be invisible to a check made with the other, so the
// limit could be passed by alternating them. The check now sums every bucket
// of every spelling that shares the signed limit; the buckets themselves keep
// their spelling and their idempotency key, so the replay is unchanged.

import "testing"

func TestUsageUnderAnAliasCountsAgainstTheSharedLimit(t *testing.T) {
	c, priv := identityClient(t)
	envelope := envelopeForKey(t, c, priv, LicenseKeyDigest(identKey), map[string]*int64{"api_calls_month": limit(10)})
	c.saveCache("tok", []string{"pro"}, "pro", "tier2", "Pro",
		map[string]any{}, envelope, identLicenseID)
	if err := c.accumulateDelta("api_call", 4, "A"); err != nil {
		t.Fatal(err)
	}
	if err := c.accumulateDelta("api_calls", 5, "B"); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{"api_call", "api_calls"} {
		if !c.CheckQuota(spelling, 1) {
			t.Fatalf("%s: 4 + 5 + 1 <= 10 must be allowed", spelling)
		}
		if c.CheckQuota(spelling, 2) {
			t.Fatalf("%s: 4 + 5 + 2 > 10 must be refused", spelling)
		}
	}
	entry := c.loadCache()
	if entry == nil {
		t.Fatal("the cache entry is readable")
	}
	a, b := entry.UsageDeltas["api_call"], entry.UsageDeltas["api_calls"]
	if len(a) != 1 || a[0].Units != 4 || a[0].IdempotencyKey != "A" ||
		len(b) != 1 || b[0].Units != 5 || b[0].IdempotencyKey != "B" {
		t.Fatalf("the buckets keep their spelling and their keys: %+v / %+v", a, b)
	}
}
