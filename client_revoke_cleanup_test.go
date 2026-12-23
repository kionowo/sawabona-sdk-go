package sawabona

// A cache that cannot be removed still loses the licence, and says so.
//
// InvalidateCache returned nothing and swallowed every removal failure: a
// refused licence whose files stayed on disk was reported as cleanly dropped,
// for the next process or the next start to find. A server denial now carries
// the cleanup failure beside it, and is never replaced by it.

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// blockSpool puts a non-empty directory where the usage spool belongs:
// os.Remove refuses it, which is a real removal failure, not a simulated one.
func blockSpool(t *testing.T, c *Client) {
	t.Helper()
	if err := os.Mkdir(c.spoolPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.spoolPath(), "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestACacheThatCannotBeRemovedStillLosesTheLicence(t *testing.T) {
	c, srv, _ := revokeClient(t)
	if _, err := c.Validate(); err != nil {
		t.Fatalf("online validation: %v", err)
	}
	if !c.HasFeature("pro") {
		t.Fatal("the online validation granted pro")
	}
	blockSpool(t, c)

	// InvalidateCache: returns the removal failure, licence gone anyway.
	err := c.InvalidateCache()
	if !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("InvalidateCache must report the file it could not remove, got %v", err)
	}
	if c.HasFeature("pro") {
		t.Fatal("a failed removal left the licence granted")
	}
	if c.CheckQuota("api_call", 1) {
		t.Fatal("CheckQuota read a cache this client had refused")
	}

	// An online validation brings it back...
	if _, err := c.Validate(); err != nil {
		t.Fatalf("online validation: %v", err)
	}
	if !c.HasFeature("pro") {
		t.Fatal("an online validation must lift the refusal")
	}

	// ...and a server denial with the same failing cleanup returns the DENIAL,
	// carrying the cleanup failure beside it.
	srv.set(revokeDenied)
	_, err = c.Validate()
	var refusal *LicenseInvalidError
	if !errors.As(err, &refusal) {
		t.Fatalf("the refusal was replaced: %T %v", err, err)
	}
	if refusal.Reason != "license_revoked" {
		t.Fatalf("reason = %q", refusal.Reason)
	}
	if refusal.CacheCleanupError == nil {
		t.Fatal("the cleanup failure was swallowed")
	}
	if c.HasFeature("pro") || c.CheckQuota("api_call", 1) {
		t.Fatal("a denied licence still grants")
	}
}

func TestInvalidatingAnAbsentCacheIsNotAFailure(t *testing.T) {
	c, _, _ := revokeClient(t)
	if err := c.InvalidateCache(); err != nil {
		t.Fatalf("nothing to remove is not a failure: %v", err)
	}
}
