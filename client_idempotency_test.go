package sawabona

// Comment 3 — a stable idempotency key so a response lost AFTER a server-side
// commit can't re-bill offline usage on retry. Every usage POST (live and
// replayed) carries a top-level idempotency_key; the server dedupes on
// UNIQUE(license_id, idempotency_key). These tests stand up an httptest server
// that mimics that contract and, on the first commit, COMMITS the usage but
// DROPS the response (hijack + close the connection) so the SDK sees a transport
// error — the exact condition that used to double-bill.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// idempotentUsageServer records usage keyed by idempotency_key (first write per
// key wins, later writes with the same key are no-ops that return the original
// result). It can be told to drop the response of the first commit exactly once,
// simulating a lost response after a server-side commit.
type idempotentUsageServer struct {
	mu           sync.Mutex
	byKey        map[string]int // idempotency_key -> committed units
	keyOrder     []string       // keys in first-seen order
	commits      int            // number of distinct keys that incremented
	total        int            // sum of committed units
	missingKey   int            // requests that arrived with NO idempotency_key
	dropFirstCmt bool           // drop the response of the first commit, once
	unreachable  bool           // simulate transport failure: drop WITHOUT committing
}

func newIdempotentUsageServer() *idempotentUsageServer {
	return &idempotentUsageServer{byKey: map[string]int{}}
}

// setUnreachable toggles a network-down simulation: while set, every request is
// dropped (connection closed) WITHOUT committing, so the client sees a transport
// error — distinct from dropFirstCmt, which commits first and then drops.
func (s *idempotentUsageServer) setUnreachable(v bool) {
	s.mu.Lock()
	s.unreachable = v
	s.mu.Unlock()
}

// unitsForKey returns the units committed under a given idempotency key.
func (s *idempotentUsageServer) unitsForKey(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byKey[key]
}

func dropConn(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	if conn, _, err := hj.Hijack(); err == nil {
		_ = conn.Close()
	}
}

func (s *idempotentUsageServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	unreachable := s.unreachable
	s.mu.Unlock()
	if unreachable {
		// Network down: drop before committing so the client retries later.
		dropConn(w)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	key, _ := req["idempotency_key"].(string)
	units := 0
	if f, ok := req["units"].(float64); ok {
		units = int(f)
	}

	s.mu.Lock()
	if key == "" {
		s.missingKey++
	}
	_, seen := s.byKey[key]
	drop := false
	if key == "" || !seen {
		// First request for this key: COMMIT it.
		s.byKey[key] = units
		s.keyOrder = append(s.keyOrder, key)
		s.commits++
		s.total += units
		if s.dropFirstCmt {
			s.dropFirstCmt = false
			drop = true
		}
	}
	s.mu.Unlock()

	if drop {
		// COMMITTED above, but DROP the response: hijack and close the raw
		// connection so the client's Do() returns a transport error.
		dropConn(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *idempotentUsageServer) snapshot() (commits, total, missing int, keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commits, s.total, s.missingKey, append([]string(nil), s.keyOrder...)
}

func newUsageClient(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL:   url,
		LicenseKey:  "USAGE-IDEMPOTENCY-KEY",
		ProductSlug: "demo",
		CacheDir:    t.TempDir(),
		// httptest serves plain HTTP on loopback.
		AllowInsecureHTTP: true,
		// No trust anchor: the development opt-in.
		AllowUnsignedFallback: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Seed a cache entry so bumpDelta (which no-ops on a missing entry) has an
	// entry to accumulate offline usage into, mirroring a prior validate().
	c.saveCache("seed-token", nil, "", "", "", map[string]any{}, nil, "")
	return c
}

// TestLiveLostResponseNotRebilled drives the PUBLIC TrackUsage interface. The
// first live POST commits server-side but its response is dropped, so the SDK
// buffers the delta. The next TrackUsage replays that buffered delta with the
// SAME idempotency key; the server recognises the key and does NOT re-increment.
// Net effect: the 5-unit delta is recorded EXACTLY once across the retry.
func TestLiveLostResponseNotRebilled(t *testing.T) {
	srv := newIdempotentUsageServer()
	srv.dropFirstCmt = true
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()

	c := newUsageClient(t, ts.URL)

	// Call #1: live POST commits 5 units, response dropped -> buffered offline.
	u1, err := c.TrackUsage("api_call", 5, nil)
	if err != nil {
		t.Fatalf("TrackUsage #1: %v", err)
	}
	if !u1.Offline() {
		t.Fatalf("call #1 should report offline after a dropped response, got %q", u1.Status)
	}

	// The buffered delta must carry the SAME key the live POST already sent.
	_, _, _, keysAfter1 := srv.snapshot()
	if len(keysAfter1) != 1 {
		t.Fatalf("server should have exactly 1 committed key after call #1, got %v", keysAfter1)
	}
	liveKey := keysAfter1[0]
	buffered := firstBucket(t, c, "api_call")
	if buffered.Units != 5 {
		t.Fatalf("buffered units = %d, want 5", buffered.Units)
	}
	if buffered.IdempotencyKey != liveKey {
		t.Fatalf("buffered key %q != live POST key %q (lost response would re-bill)",
			buffered.IdempotencyKey, liveKey)
	}

	// Call #2: server now responds normally. replayOfflineUsage re-sends the
	// buffered delta under liveKey (deduped, no increment), then the live event
	// for THIS call commits its own new key.
	u2, err := c.TrackUsage("api_call", 3, nil)
	if err != nil {
		t.Fatalf("TrackUsage #2: %v", err)
	}
	if u2.Offline() {
		t.Fatalf("call #2 should be online, got offline")
	}

	commits, total, missing, keys := srv.snapshot()
	if missing != 0 {
		t.Fatalf("%d usage POST(s) arrived without an idempotency_key", missing)
	}
	// The 5-unit delta counted once (deduped on replay) + the 3-unit live event.
	if commits != 2 || total != 8 {
		t.Fatalf("commits=%d total=%d, want commits=2 total=8 "+
			"(lost-response delta must increment exactly once)", commits, total)
	}
	// Distinct deltas -> distinct keys.
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("distinct deltas must use distinct keys, got %v", keys)
	}
	for _, k := range keys {
		if l := len(k); l < 1 || l > 255 {
			t.Fatalf("idempotency_key %q out of the server's 1..255 bound (len=%d)", k, l)
		}
	}
	// Buffer fully drained after a successful replay.
	if n := sumUnits(c.loadCache().UsageDeltas["api_call"]); n != 0 {
		t.Fatalf("residual buffered units %d after successful replay", n)
	}
}

// TestReplayLostResponseNotRebilled isolates the replay path: an offline delta
// is buffered, its first replay commits server-side but the response is dropped
// (re-buffered VERBATIM under the same key), and the second replay dedupes.
func TestReplayLostResponseNotRebilled(t *testing.T) {
	srv := newIdempotentUsageServer()
	srv.dropFirstCmt = true
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()

	c := newUsageClient(t, ts.URL)

	// Buffer an offline delta and capture its minted key.
	c.bumpDelta("export", 7)
	origKey := firstBucket(t, c, "export").IdempotencyKey
	if origKey == "" {
		t.Fatal("bumpDelta must mint an idempotency key")
	}

	// Replay #1: commits 7 under origKey, response dropped -> re-buffered.
	c.replayOfflineUsage("seed-token")
	reBuffered := firstBucket(t, c, "export")
	if reBuffered.Units != 7 {
		t.Fatalf("re-buffered units = %d, want 7 (failed replay must not lose the delta)", reBuffered.Units)
	}
	if reBuffered.IdempotencyKey != origKey {
		t.Fatalf("re-buffered key %q != original %q (must survive take -> fail -> re-buffer)",
			reBuffered.IdempotencyKey, origKey)
	}

	// Replay #2: server responds; origKey already recorded -> no increment.
	c.replayOfflineUsage("seed-token")

	commits, total, missing, keys := srv.snapshot()
	if missing != 0 {
		t.Fatalf("%d replay POST(s) arrived without an idempotency_key", missing)
	}
	if commits != 1 || total != 7 {
		t.Fatalf("commits=%d total=%d, want commits=1 total=7 "+
			"(a committed-but-lost replay must not re-bill)", commits, total)
	}
	if len(keys) != 1 || keys[0] != origKey {
		t.Fatalf("both replays must send the SAME key %q, server saw %v", origKey, keys)
	}
	if n := sumUnits(c.loadCache().UsageDeltas["export"]); n != 0 {
		t.Fatalf("residual buffered units %d after successful replay", n)
	}
}

// TestTokenRefreshPreservesBufferedKey: a token refresh (saveCache) re-reads and
// merges buffered deltas; the idempotency key must survive verbatim so a delta
// replayed after the refresh still dedupes.
func TestTokenRefreshPreservesBufferedKey(t *testing.T) {
	c := newUsageClient(t, "http://localhost:9")

	c.bumpDelta("api_call", 4)
	before := firstBucket(t, c, "api_call")
	if before.IdempotencyKey == "" || before.Units != 4 {
		t.Fatalf("unexpected buffered delta before refresh: %+v", before)
	}

	// Simulate a token refresh: a fresh server token, no deltas of its own.
	c.saveCache("refreshed-token", []string{"f"}, "pro", "tier2", "Pro", map[string]any{}, nil, "")

	after := c.loadCache()
	if after.Token != "refreshed-token" {
		t.Fatalf("token not refreshed: %q", after.Token)
	}
	got := firstBucket(t, c, "api_call")
	if got.Units != 4 {
		t.Fatalf("units lost across token refresh: %d, want 4", got.Units)
	}
	if got.IdempotencyKey != before.IdempotencyKey {
		t.Fatalf("idempotency key changed across token refresh: %q -> %q",
			before.IdempotencyKey, got.IdempotencyKey)
	}
}

// TestDistinctDeltasDistinctKeys: separate buckets get separate keys.
func TestDistinctDeltasDistinctKeys(t *testing.T) {
	c := newUsageClient(t, "http://localhost:9")
	c.bumpDelta("api_call", 1)
	c.bumpDelta("export", 1)
	apiKey := firstBucket(t, c, "api_call").IdempotencyKey
	expKey := firstBucket(t, c, "export").IdempotencyKey
	if apiKey == "" || expKey == "" {
		t.Fatal("every bucket must have a key")
	}
	if apiKey == expKey {
		t.Fatal("distinct buckets must have distinct keys")
	}
	// A NEW bucket after a take gets a NEW key.
	_ = c.takeUsageDeltas()
	c.bumpDelta("api_call", 1)
	if reopened := firstBucket(t, c, "api_call").IdempotencyKey; reopened == apiKey {
		t.Fatal("a fresh bucket minted after a take must get a new key")
	}
}
