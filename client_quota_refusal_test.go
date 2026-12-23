package sawabona

// A quota refusal (429, reason "quota_exhausted") retires a buffered event: it
// can never be counted in its period, and after the reset it would be charged
// to the wrong one. A 429 with no reason is the request throttle and keeps the
// event under its key.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const quotaResetsAt = "2026-11-01T00:00:00Z"

type quotaEngine struct {
	mu           sync.Mutex
	down         bool
	allowance    int
	used         int
	seen         map[string]bool
	received     []string
	throttleNext int
}

func (e *quotaEngine) handler(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	if e.down {
		e.mu.Unlock()
		dropConn(w)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	key, _ := req["idempotency_key"].(string)
	units := int(req["units"].(float64))
	e.received = append(e.received, key)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case e.throttleNext > 0:
		e.throttleNext--
		e.mu.Unlock()
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"error":"rate_limited","message":"slow down","status":429}`))
	case e.seen[key]:
		e.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case e.used+units > e.allowance:
		e.mu.Unlock()
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"error":"rate_limited","message":"quota","status":429,` +
			`"reason":"quota_exhausted","resets_at":"` + quotaResetsAt + `"}`))
	default:
		e.seen[key] = true
		e.used += units
		e.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

func (e *quotaEngine) set(fn func(*quotaEngine)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn(e)
}

func bufferedKeys(c *Client, evt string) []string {
	var keys []string
	for _, d := range c.spoolPeek(evt) {
		keys = append(keys, d.IdempotencyKey)
	}
	return keys
}

// spoolPeek reads the buckets for evt, buffered or in flight, without removing them.
func (c *Client) spoolPeek(evt string) []usageDelta {
	var out []usageDelta
	_ = c.withEntryLock(func() error {
		doc := c.readSpoolDocLocked()
		out = append(append(out, doc.UsageDeltas[evt]...), doc.InFlight[evt]...)
		return nil
	})
	return out
}

func TestQuotaRefusalRetiresBufferedEventsAndNewOnesPassAfterReset(t *testing.T) {
	eng := &quotaEngine{down: true, seen: map[string]bool{}}
	ts := httptest.NewServer(http.HandlerFunc(eng.handler))
	defer ts.Close()
	c := newUsageClient(t, ts.URL)

	// Offline: three events are buffered.
	for i := 0; i < 3; i++ {
		u, err := c.TrackUsage("api_call", 1, nil)
		if err != nil || !u.Offline() {
			t.Fatalf("offline track #%d: u=%v err=%v", i, u, err)
		}
	}
	buffered := bufferedKeys(c, "api_call")
	if len(buffered) != 3 {
		t.Fatalf("want 3 buffered events, got %v", buffered)
	}

	// Back online with the allowance used up.
	eng.set(func(e *quotaEngine) { e.down = false; e.received = nil })
	_, err := c.TrackUsage("api_call", 1, nil)
	var qe *QuotaExhaustedError
	if !errors.As(err, &qe) {
		t.Fatalf("live track: want *QuotaExhaustedError, got %v", err)
	}
	want, _ := time.Parse(time.RFC3339, quotaResetsAt)
	if qe.Reason != "quota_exhausted" || !qe.ResetsAt.Equal(want) {
		t.Fatalf("error carries reason=%q resets_at=%v", qe.Reason, qe.ResetsAt)
	}
	if keys := bufferedKeys(c, "api_call"); len(keys) != 0 {
		t.Fatalf("refused events must leave the buffer (and the live one not enter it), got %v", keys)
	}
	dropped := c.TakeDroppedUsage()
	if len(dropped) != 3 {
		t.Fatalf("want 3 dropped events, got %v", dropped)
	}
	got := map[string]bool{}
	for _, d := range dropped {
		got[d.IdempotencyKey] = true
		if d.Reason != "quota_exhausted" || !d.ResetsAt.Equal(want) || d.Units != 1 || d.EventType != "api_call" {
			t.Fatalf("dropped event %+v", d)
		}
	}
	for _, k := range buffered {
		if !got[k] {
			t.Fatalf("buffered key %s not reported as dropped", k)
		}
	}
	if again := c.TakeDroppedUsage(); len(again) != 0 {
		t.Fatalf("each dropped event is handed over once, got %v", again)
	}

	// The period resets: new usage is accepted, nothing retired is resent.
	eng.set(func(e *quotaEngine) { e.used = 0; e.allowance = 10; e.received = nil })
	u, err := c.TrackUsage("api_call", 1, nil)
	if err != nil || u.Offline() {
		t.Fatalf("after reset: u=%v err=%v", u, err)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.received) != 1 || got[eng.received[0]] || eng.used != 1 {
		t.Fatalf("after reset the engine received %v (used=%d); retired keys must not be resent",
			eng.received, eng.used)
	}
}

func TestThrottleWithoutReasonKeepsBufferedEvent(t *testing.T) {
	eng := &quotaEngine{down: true, seen: map[string]bool{}, allowance: 10}
	ts := httptest.NewServer(http.HandlerFunc(eng.handler))
	defer ts.Close()
	c := newUsageClient(t, ts.URL)

	if _, err := c.TrackUsage("api_call", 1, nil); err != nil {
		t.Fatal(err)
	}
	key := bufferedKeys(c, "api_call")[0]

	eng.set(func(e *quotaEngine) { e.down = false; e.throttleNext = 1 })
	c.replayOfflineUsage("seed-token")
	if d := c.TakeDroppedUsage(); len(d) != 0 {
		t.Fatalf("a throttle must not drop anything, got %v", d)
	}
	if keys := bufferedKeys(c, "api_call"); len(keys) != 1 || keys[0] != key {
		t.Fatalf("throttled event must stay buffered under its key, got %v", keys)
	}

	c.replayOfflineUsage("seed-token")
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.received) != 2 || eng.received[1] != key || eng.used != 1 {
		t.Fatalf("retry must resend the same key once accepted: received=%v used=%d", eng.received, eng.used)
	}
	if keys := bufferedKeys(c, "api_call"); len(keys) != 0 {
		t.Fatalf("accepted event must leave the buffer, got %v", keys)
	}
}

func TestLiveThrottleIsNotAQuotaRefusal(t *testing.T) {
	eng := &quotaEngine{seen: map[string]bool{}, allowance: 10, throttleNext: 1}
	ts := httptest.NewServer(http.HandlerFunc(eng.handler))
	defer ts.Close()
	c := newUsageClient(t, ts.URL)
	_, err := c.TrackUsage("api_call", 1, nil)
	var qe *QuotaExhaustedError
	if err == nil || errors.As(err, &qe) {
		t.Fatalf("a throttle must be an ordinary error, got %v", err)
	}
}
