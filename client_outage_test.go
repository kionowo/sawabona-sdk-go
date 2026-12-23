package sawabona

// An outage with nothing to fall back on ends the licence in memory too.
//
// A Validate that failed because the server was unreachable AND no cache could
// be served returned an error — and left HasFeature answering with what the
// previous success had granted. Three ways to have nothing to serve: the entry
// is gone, it cannot be read, or it is older than OfflineGraceHours. None is a
// refusal, so usage buffered on disk survives for the next replay; and until a
// validation succeeds again, usage is kept locally rather than sent.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type usageRecord struct {
	units  int
	bearer string
}

// outageServer wraps revokeServer and answers the usage endpoint, recording
// every request it receives while online.
type outageServer struct {
	*revokeServer
	mu    sync.Mutex
	usage []usageRecord
}

func (s *outageServer) handler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/licenses/usage" && revokeServerState(s.state.Load()) == revokeOnline {
		var body struct {
			Units int `json:"units"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		s.usage = append(s.usage, usageRecord{units: body.Units, bearer: r.Header.Get("Authorization")})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	s.revokeServer.handler(w, r)
}

func (s *outageServer) sent() []usageRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]usageRecord(nil), s.usage...)
}

func outageClient(t *testing.T) (*Client, *outageServer) {
	t.Helper()
	c, inner, _ := revokeClient(t)
	srv := &outageServer{revokeServer: inner}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	t.Cleanup(ts.Close)
	c.cfg.ServerURL = ts.URL
	c.cfg.OfflineGraceHours = 1
	return c, srv
}

func spooledUnits(c *Client, eventType string) int {
	total := 0
	_ = c.withEntryLock(func() error {
		doc := c.readSpoolDocLocked()
		for _, section := range []map[string][]usageDelta{doc.UsageDeltas, doc.InFlight} {
			for _, d := range section[eventType] {
				total += d.Units
			}
		}
		return nil
	})
	return total
}

func TestAnOutageWithNoUsableCacheDropsTheFeatures(t *testing.T) {
	for _, state := range []string{"missing", "unreadable", "over_age"} {
		t.Run(state, func(t *testing.T) {
			c, srv := outageClient(t)
			if v, err := c.Validate(); err != nil || v.Source != "online" {
				t.Fatalf("online validation: %+v, %v", v, err)
			}
			if !c.HasFeature("pro") {
				t.Fatal("the online validation granted pro")
			}
			// Usage buffered before the outage must survive it.
			if err := c.accumulateDelta("api_call", 3, ""); err != nil {
				t.Fatalf("buffer: %v", err)
			}

			entry := c.cachePath()
			switch state {
			case "over_age":
				_ = c.withEntryLock(func() error {
					e := c.readEntryLocked()
					e.CachedAt = float64(time.Now().Unix() - 2*3600)
					c.writeEntryLocked(e)
					return nil
				})
			default:
				if err := os.Remove(entry); err != nil {
					t.Fatal(err)
				}
				if state == "unreadable" {
					// A directory where the entry belongs: reading it fails for
					// root as for anyone, which a chmod would not guarantee.
					if err := os.Mkdir(entry, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}

			srv.set(revokeUnreachable)
			if _, err := c.Validate(); err == nil {
				t.Fatal("validation succeeded with nothing to serve")
			}
			if c.HasFeature("pro") {
				t.Fatalf("cache %s: the features stayed granted", state)
			}
			if c.cacheIsRejected() {
				t.Fatal("an outage is not a refusal")
			}

			// The server is back but this client has not validated again: the
			// event is kept locally, never sent with a token it no longer holds.
			srv.set(revokeOnline)
			u, err := c.TrackUsage("api_call", 2, nil)
			if err != nil || u.Status != "offline" {
				t.Fatalf("usage while awaiting revalidation: %+v, %v", u, err)
			}
			if n := len(srv.sent()); n != 0 {
				t.Fatalf("%d usage request(s) went out before revalidation", n)
			}
			if got := spooledUnits(c, "api_call"); got != 5 {
				t.Fatalf("buffered units = %d, want 5", got)
			}

			// Recovery: the licence comes back and the kept usage goes out.
			if state == "unreadable" {
				_ = os.Remove(entry)
			}
			if v, err := c.Validate(); err != nil || v.Source != "online" {
				t.Fatalf("online validation: %+v, %v", v, err)
			}
			if !c.HasFeature("pro") {
				t.Fatal("recovery did not restore pro")
			}
			u, err = c.TrackUsage("api_call", 1, nil)
			if err != nil || u.Status != "ok" {
				t.Fatalf("usage after recovery: %+v, %v", u, err)
			}
			sent := srv.sent()
			units := []int{}
			for _, r := range sent {
				units = append(units, r.units)
				if !strings.HasPrefix(r.bearer, "Bearer ") {
					t.Fatalf("a usage request carried no token: %+v", r)
				}
			}
			sort.Ints(units)
			if len(units) != 3 || units[0] != 1 || units[1] != 2 || units[2] != 3 {
				t.Fatalf("sent units = %v, want [1 2 3]", units)
			}
			if got := spooledUnits(c, "api_call"); got != 0 {
				t.Fatalf("buffered units after replay = %d, want 0", got)
			}
		})
	}
}

func TestACacheFallbackEndsTheWaitForRevalidation(t *testing.T) {
	c, srv := outageClient(t)
	if _, err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	entry := c.cachePath()
	aside := entry + ".aside"
	if err := os.Rename(entry, aside); err != nil {
		t.Fatal(err)
	}
	srv.set(revokeUnreachable)
	if _, err := c.Validate(); err == nil {
		t.Fatal("validation succeeded with nothing to serve")
	}
	if !c.isAwaitingRevalidation() {
		t.Fatal("an outage with no cache did not mark the client")
	}

	if err := os.Rename(aside, entry); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Validate(); err != nil || v.Source != "cache_fallback" {
		t.Fatalf("cache fallback: %+v, %v", v, err)
	}
	if !c.HasFeature("pro") || c.isAwaitingRevalidation() {
		t.Fatal("an accepted cache fallback did not restore the licence")
	}
	srv.set(revokeOnline)
	if u, err := c.TrackUsage("api_call", 2, nil); err != nil || u.Status != "ok" {
		t.Fatalf("usage after the fallback was still buffered: %+v, %v", u, err)
	}
}

func TestARefusalEndsTheWaitForRevalidation(t *testing.T) {
	c, srv := outageClient(t)
	if _, err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(c.cachePath())
	srv.set(revokeUnreachable)
	_, _ = c.Validate()
	if !c.isAwaitingRevalidation() {
		t.Fatal("an outage with no cache did not mark the client")
	}
	srv.set(revokeDenied)
	if _, err := c.Validate(); err == nil {
		t.Fatal("a denial was not returned")
	}
	if c.isAwaitingRevalidation() || c.HasFeature("pro") {
		t.Fatal("a refusal left the client awaiting revalidation or licensed")
	}
}
