package sawabona

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	envCrashDir = "SAWABONA_CRASH_WORKER_DIR"
	envCrashURL = "SAWABONA_CRASH_WORKER_URL"
	crashKey    = "CRASH-REPLAY-LICENSE"
)

func crashClient(t *testing.T, dir, url string) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL: url, LicenseKey: crashKey,
		ProductSlug: "demo", CacheDir: dir,
		// httptest serves plain HTTP on loopback — exactly what the
		// development opt-in exists for.
		AllowInsecureHTTP: true,
		// No trust anchor: the development opt-in.
		AllowUnsignedFallback: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// TestAKilledReplayLosesNothingAndBillsOnce kills a REAL process in the one
// window that used to lose money.
//
// The old replay took the buffered buckets, which emptied the spool on disk,
// and then sent them. Between those two moments the only copy of the units was
// a local variable: a process that died there — a crash, a deploy, a laptop
// lid — lost usage the customer had really consumed, silently, and it was
// unrecoverable because nothing on disk remembered it.
//
// Here the server COMMITS the units, records that it did, and then never
// answers. The parent sees the commit and kills the child mid-request. That is
// the worst case: the server has been paid and the client has no idea.
//
// Two things must then hold. The units are still on disk, so they are neither
// lost nor invisible to the quota. And the next replay re-sends them under the
// SAME idempotency key, so the server recognises what it already committed and
// does NOT bill a second time.
func TestAKilledReplayLosesNothingAndBillsOnce(t *testing.T) {
	// Worker branch: a re-exec'd child. It replays what the parent buffered and
	// is killed while doing it.
	if dir := os.Getenv(envCrashDir); dir != "" {
		c := crashClient(t, dir, os.Getenv(envCrashURL))
		c.replayOfflineUsage("seed-token")
		return
	}

	var (
		mu        sync.Mutex
		byKey     = map[string]int{}
		commits   int
		total     int
		committed bool
	)
	dir := t.TempDir()
	marker := filepath.Join(dir, "committed.marker")
	done := make(chan struct{})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		key, _ := body["idempotency_key"].(string)
		units, _ := body["units"].(float64)

		mu.Lock()
		if _, seen := byKey[key]; !seen {
			byKey[key] = int(units)
			commits++
			total += int(units)
		}
		first := !committed
		committed = true
		mu.Unlock()

		if first {
			// Committed, and about to say nothing about it. This is the request
			// the child dies inside.
			_ = os.WriteFile(marker, []byte("committed"), 0o600)
			<-done
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer func() { close(done); ts.Close() }()

	parent := crashClient(t, dir, ts.URL)
	parent.saveCache("seed-token", nil, "", "", "", map[string]any{}, nil, "")
	if err := parent.accumulateDelta("export", 7, ""); err != nil {
		t.Fatalf("accumulateDelta: %v", err)
	}
	buffered := firstBucket(t, parent, "export")
	if buffered.IdempotencyKey == "" {
		t.Fatal("a buffered bucket must carry an idempotency key")
	}

	child := exec.Command(os.Args[0], "-test.run=^TestAKilledReplayLosesNothingAndBillsOnce$")
	child.Env = append(os.Environ(), envCrashDir+"="+dir, envCrashURL+"="+ts.URL)
	child.Stdout, child.Stderr = os.Stderr, os.Stderr
	if err := child.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}

	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			t.Fatal("the server never committed: the child never reached the replay POST")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Killed with the server already paid and the response never delivered.
	if err := child.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	_, _ = child.Process.Wait()

	// The units are still on disk. They are ALSO still counted against the
	// quota: a quota that stops seeing usage during a replay fails open.
	entry := parent.loadCache()
	if entry == nil {
		t.Fatal("the cache entry vanished when the child was killed")
	}
	if got := sumUnits(entry.UsageDeltas["export"]); got != 7 {
		t.Fatalf("units visible after the crash = %d, want 7 — the replay lost usage "+
			"the customer consumed, and the quota can no longer see it", got)
	}

	// The next replay re-sends the same key; the server must not bill twice.
	parent.replayOfflineUsage("seed-token")

	mu.Lock()
	gotCommits, gotTotal := commits, total
	mu.Unlock()
	if gotCommits != 1 || gotTotal != 7 {
		t.Fatalf("commits=%d total=%d, want 1 and 7 — a crash mid-replay must not "+
			"re-bill what the server had already taken", gotCommits, gotTotal)
	}
	if got := sumUnits(parent.loadCache().UsageDeltas["export"]); got != 0 {
		t.Fatalf("%d units still buffered after an acknowledged replay", got)
	}
}
