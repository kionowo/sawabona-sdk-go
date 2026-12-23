package sawabona

// Cross-process / cross-goroutine safety tests for the per-license entry lock.
// The lock must make every read-modify-write on a cache entry
// serialize so buffered usage deltas are NEITHER lost (a concurrent update
// clobbered) NOR duplicated (the same unit taken twice).

import (
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"
)

const (
	envWorkerDir   = "SAWABONA_LOCK_WORKER_DIR"
	envWorkerKey   = "SAWABONA_LOCK_WORKER_KEY"
	envWorkerIters = "SAWABONA_LOCK_WORKER_ITERS"
)

func newCacheClient(t *testing.T, dir, key string) *Client {
	t.Helper()
	c, err := New(Config{
		ServerURL: "http://localhost:9/", AllowInsecureHTTP: true, AllowUnsignedFallback: true, LicenseKey: key,
		ProductSlug: "demo", CacheDir: dir,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// TestMultiProcessUsageDeltas re-execs THIS test binary as N separate OS
// processes; each concurrently applies `iters` unit deltas to the same license
// entry. If the inter-process lock holds, the on-disk total equals procs*iters
// exactly — no delta lost to a read-modify-write race across processes.
func TestMultiProcessUsageDeltas(t *testing.T) {
	// Worker branch: a re-exec'd child. Do the bumps against the shared dir and
	// return (this makes the child's `go test` invocation pass trivially).
	if dir := os.Getenv(envWorkerDir); dir != "" {
		key := os.Getenv(envWorkerKey)
		iters, _ := strconv.Atoi(os.Getenv(envWorkerIters))
		c := newCacheClient(t, dir, key)
		for i := 0; i < iters; i++ {
			c.bumpDelta("api_call", 1)
		}
		return
	}

	const (
		procs = 3
		iters = 40
	)
	// A dir that outlives the children but is cleaned when the parent test ends.
	dir := t.TempDir()
	const key = "MULTIPROC-LICENSE-KEY"

	// Seed an entry so bumpDelta (which no-ops on a missing entry) has something
	// to accumulate into.
	parent := newCacheClient(t, dir, key)
	parent.saveCache("tok", nil, "", "", "", map[string]any{}, nil, "")

	cmds := make([]*exec.Cmd, procs)
	for i := range cmds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMultiProcessUsageDeltas$")
		cmd.Env = append(os.Environ(),
			envWorkerDir+"="+dir,
			envWorkerKey+"="+key,
			envWorkerIters+"="+strconv.Itoa(iters),
		)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start worker %d: %v", i, err)
		}
		cmds[i] = cmd
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
	}

	e := parent.loadCache()
	if e == nil {
		t.Fatal("cache entry vanished after concurrent bumps")
	}
	if got, want := sumUnits(e.UsageDeltas["api_call"]), procs*iters; got != want {
		t.Fatalf("cross-process delta total = %d, want %d (a delta was lost — lock failed)", got, want)
	}
}

// TestConcurrentBumpAndTakeNoDuplication runs many bumper goroutines against one
// taker goroutine. Every bumped unit must be returned by exactly one take: the
// sum of everything taken (plus a final drain) equals the total bumped — no unit
// lost, none double-counted.
func TestConcurrentBumpAndTakeNoDuplication(t *testing.T) {
	const (
		goroutines = 4
		iters      = 40
	)
	dir := t.TempDir()
	c := newCacheClient(t, dir, "TAKE-BUMP-LICENSE-KEY")
	c.saveCache("tok", nil, "", "", "", map[string]any{}, nil, "")

	var (
		mu       sync.Mutex
		taken    int
		bumpDone = make(chan struct{})
	)

	// Taker: drain repeatedly while bumps are in flight, then one final drain.
	takerDone := make(chan struct{})
	go func() {
		defer close(takerDone)
		drain := func() {
			for _, list := range c.takeUsageDeltas() {
				mu.Lock()
				taken += sumUnits(list)
				mu.Unlock()
			}
		}
		for {
			select {
			case <-bumpDone:
				drain() // final: nothing may remain after this
				return
			default:
				drain()
				time.Sleep(time.Millisecond)
			}
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				c.bumpDelta("api_call", 1)
			}
		}()
	}
	wg.Wait()
	close(bumpDone)
	<-takerDone

	// Nothing may remain: the final drain cleared it.
	if e := c.loadCache(); e != nil && sumUnits(e.UsageDeltas["api_call"]) != 0 {
		t.Fatalf("residual delta %d after final drain", sumUnits(e.UsageDeltas["api_call"]))
	}
	if want := goroutines * iters; taken != want {
		t.Fatalf("taken total = %d, want %d (a unit was lost or duplicated)", taken, want)
	}
}
