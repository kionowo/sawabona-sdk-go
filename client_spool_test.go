package sawabona

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Offline usage must be recorded before it is called recorded.
//
// TrackUsage answered "offline — usage tracked locally" whenever the server
// could not be reached, without looking at whether anything had been written.
// And the write had ways to do nothing quietly: the buffer lived INSIDE the
// cached token entry, so a licence that had never validated had nowhere to put
// an event and accumulateDelta simply returned.
//
// The buffer is bounded in both dimensions, as in every other cached SDK, and
// a drop is REPORTED: an outage must not be able to fill the disk, and it must
// not be able to make TrackUsage claim an event was recorded when it was not.

func spoolClient(t *testing.T, dir string) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL: "http://127.0.0.1:9/", AllowInsecureHTTP: true, LicenseKey: "SPOOL-KEY", ProductSlug: "demo",
		CacheDir: dir, RetryAttempts: 1, TimeoutSeconds: 2, AllowUnsignedFallback: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestAnEventIsRecordedBeforeAnyTokenExists(t *testing.T) {
	c := spoolClient(t, t.TempDir())
	if err := c.accumulateDelta("api_call", 3, "K1"); err != nil {
		t.Fatalf("a licence that never validated must still record usage: %v", err)
	}
	taken := c.takeUsageDeltas()
	if len(taken["api_call"]) != 1 || taken["api_call"][0].Units != 3 {
		t.Fatalf("the event was dropped: %+v", taken)
	}
}

func TestTrackUsageReportsWhenNothingCouldBeRecorded(t *testing.T) {
	// A cache directory that cannot be created: nothing can be written down,
	// and the caller must hear it rather than be told the event was kept.
	trackFails := func(t *testing.T, cacheDir string) {
		t.Helper()
		c := spoolClient(t, cacheDir)
		u, err := c.TrackUsage("api_call", 1, nil)
		if err == nil {
			t.Fatalf("nothing was written, yet the caller was told %+v", u)
		}
	}

	// A file where the cache's parent directory should be: no directory can
	// be made under it, on every OS and whoever runs the test.
	t.Run("parent is a file", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "not-a-directory")
		if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		trackFails(t, filepath.Join(parent, "cache"))
	})

	// The parent is closed (r-x), and the SDK cannot reopen it (it owns
	// neither).
	t.Run("parent directory closed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows has no directory permission bits: os.Chmod only sets FILE_ATTRIBUTE_READONLY, " +
				"which does not stop entries being created in a directory (denying that takes an ACL); " +
				"the \"parent is a file\" case covers the behaviour there")
		}
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permission bits")
		}
		parent := filepath.Join(t.TempDir(), "closed")
		if err := os.Mkdir(parent, 0o500); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		defer os.Chmod(parent, 0o700)
		trackFails(t, filepath.Join(parent, "cache"))
	})
}

func TestAStaleEntryDoesNotStopAnEventBeingRecorded(t *testing.T) {
	dir := t.TempDir()
	c := spoolClient(t, dir)
	// An entry far older than the grace window: staleness governs whether a
	// TOKEN may be served, not whether usage may be written down.
	c.writeEntryLocked(&cacheEntry{Token: "old", CachedAt: 1})
	if err := c.accumulateDelta("api_call", 2, ""); err != nil {
		t.Fatalf("a stale entry must not block the spool: %v", err)
	}
	if got := c.takeUsageDeltas(); len(got["api_call"]) != 1 {
		t.Fatalf("the event was dropped: %+v", got)
	}
}

func TestLegacyDeltasInsideTheEntryAreStillDrained(t *testing.T) {
	c := spoolClient(t, t.TempDir())
	// What an installation upgraded from the previous version looks like.
	c.writeEntryLocked(&cacheEntry{
		Token:       "tok",
		CachedAt:    1,
		UsageDeltas: map[string][]usageDelta{"api_call": {{Units: 7, IdempotencyKey: "legacy"}}},
	})
	if err := c.accumulateDelta("api_call", 2, "fresh"); err != nil {
		t.Fatalf("accumulate: %v", err)
	}
	taken := c.takeUsageDeltas()
	total := 0
	for _, b := range taken["api_call"] {
		total += b.Units
	}
	if total != 9 {
		t.Fatalf("an upgrade stranded buffered units: %+v", taken)
	}
}

func TestTheDistinctEventCapIsReportedNotSilentlyDropped(t *testing.T) {
	t.Setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "2")
	c := spoolClient(t, t.TempDir())

	if err := c.accumulateDelta("a", 1, ""); err != nil {
		t.Fatalf("first event: %v", err)
	}
	if err := c.accumulateDelta("b", 1, ""); err != nil {
		t.Fatalf("second event: %v", err)
	}
	// A third distinct event type does not fit, and the caller is told so.
	err := c.accumulateDelta("c", 1, "")
	if err == nil {
		t.Fatal("the third event type was dropped in silence")
	}
	if got := c.takeUsageDeltas(); len(got) != 2 {
		t.Fatalf("expected the two that fitted, got %+v", got)
	}
}

func TestThePerEventBucketCapIsReportedNotSilentlyDropped(t *testing.T) {
	t.Setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "3")
	c := spoolClient(t, t.TempDir())

	for i := 0; i < 3; i++ {
		if err := c.accumulateDelta("api_call", 1, fmt.Sprintf("key-%d", i)); err != nil {
			t.Fatalf("bucket %d: %v", i, err)
		}
	}
	// A fourth distinct key for the SAME event type does not fit either.
	if err := c.accumulateDelta("api_call", 1, "key-3"); err == nil {
		t.Fatal("the fourth bucket was dropped in silence")
	}
	// The same key still accumulates: it is one logical event, not a new bucket.
	if err := c.accumulateDelta("api_call", 5, "key-0"); err != nil {
		t.Fatalf("re-buffering a known key must still work: %v", err)
	}
}

func TestTrackUsageDoesNotClaimAnEventTheBufferRefused(t *testing.T) {
	t.Setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "1")
	dir := t.TempDir()
	c := spoolClient(t, dir)
	if err := c.accumulateDelta("first", 1, ""); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// The server is unreachable, so this takes the offline path — and the
	// buffer is full, so nothing can be written.
	u, err := c.TrackUsage("second", 1, nil)
	if err == nil {
		t.Fatalf("nothing was written, yet the caller was told %+v", u)
	}
}

func TestTheSpoolFileStaysBounded(t *testing.T) {
	t.Setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "8")
	dir := t.TempDir()
	c := spoolClient(t, dir)
	for i := 0; i < 200; i++ {
		_ = c.accumulateDelta(fmt.Sprintf("evt-%d", i), 1, "")
	}
	info, err := os.Stat(c.spoolPath())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	// Eight event types of one bucket each: kilobytes, not megabytes.
	if info.Size() > 8192 {
		t.Fatalf("an outage grew the spool to %d bytes", info.Size())
	}
}
