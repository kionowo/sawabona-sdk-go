package sawabona

// Usage is authenticated with the token the validation RETURNED, not with
// whatever the token file holds at the moment of the call.
//
// TrackUsage re-read the cached entry for its Bearer token on every call. Two
// ordinary situations then sent usage unauthenticated after an online
// validation the engine had just granted: a cache directory that cannot be
// written (the validation is best-effort about the cache, and succeeds), and
// a token file removed underneath the process. The server answered 401 to a
// client holding a perfectly good token.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const inMemoryToken = "Bearer a.eyJmZWF0dXJlcyI6W119.c"

func lastUsageBearer(t *testing.T, srv *outageServer, before int) string {
	t.Helper()
	sent := srv.sent()
	if len(sent) != before+1 {
		t.Fatalf("%d usage request(s) reached the server, expected %d", len(sent), before+1)
	}
	return sent[before].bearer
}

func TestUsageStaysAuthenticatedWhenTheTokenCacheCannotBeWritten(t *testing.T) {
	c, srv := outageClient(t)
	srv.set(revokeOnline)
	// The cache directory is a regular file: nothing can be written there.
	notADir := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.cfg.CacheDir = notADir

	v, err := c.Validate()
	if err != nil || !v.Valid || v.Source != "online" {
		t.Fatalf("validate with an unwritable cache: %v / %+v", err, v)
	}
	before := len(srv.sent())
	u, err := c.TrackUsage("api_call", 1, nil)
	if err != nil || u.Status != "ok" {
		t.Fatalf("usage after an unwritable cache: %v / %+v", err, u)
	}
	if got := lastUsageBearer(t, srv, before); got != inMemoryToken {
		t.Fatalf("usage carried %q, expected the validated token", got)
	}
}

func TestUsageStaysAuthenticatedAfterTheTokenFileIsRemoved(t *testing.T) {
	c, srv := outageClient(t)
	srv.set(revokeOnline)
	v, err := c.Validate()
	if err != nil || !v.Valid {
		t.Fatalf("validate: %v / %+v", err, v)
	}
	entries, err := os.ReadDir(c.cfg.CacheDir)
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "license_") {
			if err := os.RemoveAll(filepath.Join(c.cfg.CacheDir, e.Name())); err != nil {
				t.Fatal(err)
			}
			removed++
		}
	}
	if removed == 0 {
		t.Fatal("the validation wrote no cache entry to remove")
	}
	before := len(srv.sent())
	u, err := c.TrackUsage("api_call", 1, nil)
	if err != nil || u.Status != "ok" {
		t.Fatalf("usage after the token file was removed: %v / %+v", err, u)
	}
	if got := lastUsageBearer(t, srv, before); got != inMemoryToken {
		t.Fatalf("usage carried %q, expected the validated token", got)
	}
}

func TestARefusalClearsTheTokenWithTheGrant(t *testing.T) {
	c, srv := outageClient(t)
	srv.set(revokeOnline)
	if _, err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := c.InvalidateCache(); err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if got := c.bearerToken(); got != "" {
		t.Fatalf("a refused client still holds a bearer token: %q", got)
	}
}
