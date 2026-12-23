package sawabona

// Comment 4 — concurrent offline replay must not merge distinct idempotency
// buckets. One event_type used to map to ONE bucket {units, key}; a live event
// whose response was lost (re-buffered under the key it already committed) could
// merge with NEW same-event usage under a fresh key. On replay the merged bucket
// carries the OLD (committed) key, so the server dedupes the whole thing and the
// new usage's units are silently LOST — a cross-key merge. The fix keeps a LIST
// of buckets per event_type, each replayed independently under its own key.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// sumUnits totals the units across every pending bucket of one event_type.
func sumUnits(list []usageDelta) int {
	n := 0
	for _, d := range list {
		n += d.Units
	}
	return n
}

// firstBucket asserts exactly one bucket exists for evt and returns it.
func firstBucket(t *testing.T, c *Client, evt string) usageDelta {
	t.Helper()
	list := c.loadCache().UsageDeltas[evt]
	if len(list) != 1 {
		t.Fatalf("expected exactly 1 bucket for %q, got %d: %+v", evt, len(list), list)
	}
	return list[0]
}

// TestConcurrentReplayNoCrossKeyMerge reproduces the exact interleaving:
//
//  1. A live event (key A) commits 5 units server-side but its response is lost
//     -> buffered under key A.
//  2. While the server is unreachable, NEW same-event usage (key B, 3 units) is
//     buffered. The replay of A during this call also fails and re-buffers A.
//  3. The server comes back; both buckets replay independently. A dedupes (it
//     already committed) and B commits — so key A is charged EXACTLY its 5
//     units, key B exactly 3, and NOTHING is merged or lost.
func TestConcurrentReplayNoCrossKeyMerge(t *testing.T) {
	srv := newIdempotentUsageServer()
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()

	c := newUsageClient(t, ts.URL)

	// Phase 1: live event key A commits 5, response dropped -> buffered under A.
	srv.dropFirstCmt = true
	u1, err := c.TrackUsage("api_call", 5, nil)
	if err != nil {
		t.Fatalf("TrackUsage #1: %v", err)
	}
	if !u1.Offline() {
		t.Fatalf("call #1 should report offline after a dropped response, got %q", u1.Status)
	}
	_, _, _, keysAfter1 := srv.snapshot()
	if len(keysAfter1) != 1 {
		t.Fatalf("server should have committed exactly key A once, got %v", keysAfter1)
	}
	keyA := keysAfter1[0]
	if got := firstBucket(t, c, "api_call"); got.Units != 5 || got.IdempotencyKey != keyA {
		t.Fatalf("phase 1 bucket = %+v, want {5, %q}", got, keyA)
	}

	// Phase 2: server unreachable. The replay of A fails (re-buffered under A) and
	// the new live event (key B, 3 units) is buffered as a SEPARATE bucket.
	srv.setUnreachable(true)
	u2, err := c.TrackUsage("api_call", 3, nil)
	if err != nil {
		t.Fatalf("TrackUsage #2: %v", err)
	}
	if !u2.Offline() {
		t.Fatalf("call #2 should be offline while the server is unreachable, got %q", u2.Status)
	}

	// Two distinct buckets must now be pending: {5, A} and {3, B} — no merge.
	list := c.loadCache().UsageDeltas["api_call"]
	if len(list) != 2 {
		t.Fatalf("expected 2 distinct pending buckets (no cross-key merge), got %d: %+v", len(list), list)
	}
	byKey := map[string]int{}
	for _, d := range list {
		byKey[d.IdempotencyKey] = d.Units
	}
	if byKey[keyA] != 5 {
		t.Fatalf("key A bucket = %d units, want 5 (new usage must NOT merge into it)", byKey[keyA])
	}
	var keyB string
	for k := range byKey {
		if k != keyA {
			keyB = k
		}
	}
	if keyB == "" || byKey[keyB] != 3 {
		t.Fatalf("expected a distinct key B bucket with 3 units, got %+v", byKey)
	}

	// Phase 3: server reachable again. Replay both buckets independently.
	srv.setUnreachable(false)
	c.replayOfflineUsage(c.cachedToken())

	commits, total, missing, keys := srv.snapshot()
	if missing != 0 {
		t.Fatalf("%d usage POST(s) arrived without an idempotency_key", missing)
	}
	// A committed once (deduped on replay) + B committed once = 2 commits, 8 units.
	if commits != 2 || total != 8 {
		t.Fatalf("commits=%d total=%d, want commits=2 total=8 "+
			"(cross-key merge would drop key B's 3 units, leaving total=5)", commits, total)
	}
	if u := srv.unitsForKey(keyA); u != 5 {
		t.Fatalf("key A committed %d units, want 5 (a merge would have replayed 8 under A)", u)
	}
	if u := srv.unitsForKey(keyB); u != 3 {
		t.Fatalf("key B committed %d units, want 3 (charged exactly once)", u)
	}
	if len(keys) != 2 {
		t.Fatalf("server should have seen exactly 2 distinct keys, got %v", keys)
	}
	// Buffer fully drained after the successful replay.
	if n := sumUnits(c.loadCache().UsageDeltas["api_call"]); n != 0 {
		t.Fatalf("residual buffered units %d after successful replay", n)
	}
}
