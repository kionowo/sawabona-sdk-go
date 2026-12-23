package sawabona

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// usageDelta is one buffered offline usage bucket: an accumulated unit count
// plus a stable idempotency key minted ONCE, when the bucket is first created.
// The key rides with the delta VERBATIM through take-and-clear -> failed replay
// -> re-buffer -> token refresh so a response lost AFTER a server-side commit
// cannot re-bill on retry: the server dedupes on UNIQUE(license_id,
// idempotency_key) and returns the original result without incrementing.
//
// An event_type maps to a LIST of these buckets (see cacheEntry.UsageDeltas):
// units of DIFFERENT keys are NEVER merged. That isolation is the fix for
// A live event whose response was lost (re-buffered under the key it
// already committed) can coexist with genuinely-new same-event usage (a fresh
// key) without the two merging, which would otherwise drop or double-charge.
type usageDelta struct {
	Units          int    `json:"units"`
	IdempotencyKey string `json:"idempotency_key"`
}

// newIdempotencyKey mints a fresh 128-bit random key rendered as 32 hex chars —
// well within the server's 1..255 bound. Stamped on a buffered bucket exactly
// once and never regenerated for that bucket.
func newIdempotencyKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand should never fail; if it does, fall back to a
		// timestamp-derived value so we still send *some* key. An empty key
		// would make the server treat every retry as a fresh, re-billable event.
		return hex.EncodeToString([]byte(time.Now().Format("20060102150405.000000000")))
	}
	return hex.EncodeToString(b[:])
}

// cacheEntry is the inner, sealed payload (one file per license).
type cacheEntry struct {
	Token     string   `json:"token"`
	Features  []string `json:"features"`
	ExpiresAt string   `json:"expires_at"`
	Permit    *string  `json:"permit,omitempty"`
	Quota     *int     `json:"quota,omitempty"`
	Plan      *string  `json:"plan,omitempty"`
	// Tier is absent on caches written before the field existed; an offline
	// client must read that as unknown rather than guess a level.
	Tier     *string `json:"tier,omitempty"`
	PlanName *string `json:"plan_name,omitempty"`
	// UsageDeltas maps event_type -> a LIST of pending buckets, each with its own
	// idempotency key. A single event_type can hold multiple buckets at once;
	// units of different keys are replayed independently and never merged.
	UsageDeltas map[string][]usageDelta `json:"usage_deltas"`
	// LicenseID is the license_id of the VERIFIED envelope this entry was
	// written from. A cached envelope is only served back for the licence it
	// was issued to: without this, one lifted from another licence's cache file
	// verified perfectly — the signature is real — and was served.
	LicenseID string  `json:"license_id,omitempty"`
	CachedAt  float64 `json:"cached_at"`
	// SignedEntitlement is the Ed25519 envelope (verbatim), persisted so it
	// can be re-verified on cache load — re-verification closes the
	// forgeable-cache-seal gap. Nil for pre-signing servers.
	SignedEntitlement json.RawMessage `json:"signed_entitlement,omitempty"`
}

type sealedFile struct {
	Data string `json:"data"`
	MAC  string `json:"mac"`
}

func (c *Client) cachePath() string {
	sum := sha256.Sum256([]byte(c.cfg.LicenseKey))
	keyHash := hex.EncodeToString(sum[:])[:16]
	return filepath.Join(c.cfg.CacheDir, "license_"+keyHash+".json")
}

// lockPath returns the advisory-lock file that guards this license entry. It
// lives ADJACENT to the entry (…​.lock, never the …​.json entry itself): the
// entry is atomically renamed on every write, which would swap the locked inode
// out from under a waiting process. The lock file is created once and NEVER
// deleted — unlinking a lock file is itself racy. Mirrors _cache.py::_lock_file.
func (c *Client) lockPath() string {
	return strings.TrimSuffix(c.cachePath(), ".json") + ".lock"
}

// The offline buffer is bounded, like every other cached SDK's.
//
// Without a bound an outage is unbounded growth: every track call appends a
// bucket, and each append rewrites the whole sealed file, so the cost is
// quadratic in the number of events an outage produces. 256 distinct event
// types, and 256 buckets within one event type; override with
// SAWABONA_OFFLINE_USAGE_MAX_EVENTS, as the Python, TypeScript, Java, C# and C
// SDKs do.
const defaultOfflineUsageMaxEvents = 256

func maxOfflineUsageEvents() int {
	if raw := os.Getenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return defaultOfflineUsageMaxEvents
}

// spoolPath is where offline usage is buffered, SEPARATE from the cached token.
//
// It used to live inside the token entry, which meant a licence with no cached
// token had nowhere to put an event — accumulateDelta simply returned when
// readEntryLocked found nothing, while TrackUsage went on reporting "offline:
// usage tracked locally". A usage event happens before anything has been
// validated, which is the normal order, so its home cannot be the validation's
// home.
//
// Same seal and the SAME lock as the entry, so a take-and-clear stays atomic
// against a concurrent token refresh. Mirrors _cache.py::_spool_file.
func (c *Client) spoolPath() string {
	return strings.TrimSuffix(c.cachePath(), ".json") + ".usage.json"
}

// readSpoolLocked reads + unseals the spool. Caller holds the entry lock. An
// absent or tampered spool reads as empty, never as an error: it is STARTED on
// the next write rather than treated as a reason to drop the event.
// spoolDocument is the spool's on-disk shape. It carries `usage_deltas` so the
// file reads the same in every SDK — the Python and TypeScript spools are the
// same object, and one family with two shapes is how the next reader gets it
// wrong.
type spoolDocument struct {
	UsageDeltas map[string][]usageDelta `json:"usage_deltas"`
	// InFlight holds buckets a replay has CLAIMED but the server has not yet
	// acknowledged.
	//
	// Without it, a replay emptied the spool on disk and then held the only
	// copy of the units in a local variable. A process that died there — or
	// after a POST the server committed but whose response was lost — lost
	// them for good, silently, and they are money.
	//
	// Absent in a file written before this field existed. Absent reads as
	// empty, never as an error: an upgrade must not strand what was buffered
	// at the moment it happened.
	InFlight map[string][]usageDelta `json:"in_flight,omitempty"`
}

func (c *Client) readSpoolDocLocked() spoolDocument {
	doc := spoolDocument{
		UsageDeltas: map[string][]usageDelta{},
		InFlight:    map[string][]usageDelta{},
	}
	raw, err := os.ReadFile(c.spoolPath())
	if err != nil {
		return doc
	}
	var sf sealedFile
	if json.Unmarshal(raw, &sf) != nil {
		return doc
	}
	if !hmac.Equal([]byte(c.mac([]byte(sf.Data))), []byte(sf.MAC)) {
		return doc // tampered
	}
	var read spoolDocument
	if json.Unmarshal([]byte(sf.Data), &read) != nil {
		return doc
	}
	if read.UsageDeltas != nil {
		doc.UsageDeltas = read.UsageDeltas
	}
	if read.InFlight != nil {
		doc.InFlight = read.InFlight
	}
	return doc
}

// readSpoolLocked returns the buffered (not yet claimed) buckets.
func (c *Client) readSpoolLocked() map[string][]usageDelta {
	return c.readSpoolDocLocked().UsageDeltas
}

// writeSpoolLocked seals and atomically replaces the spool, and REPORTS whether
// it managed to. Caller holds the entry lock.
func (c *Client) writeSpoolLocked(deltas map[string][]usageDelta) error {
	// The in-flight section belongs to the replay, not to the caller changing
	// the buffer — carry it over rather than dropping it.
	doc := c.readSpoolDocLocked()
	doc.UsageDeltas = deltas
	return c.writeSpoolDocLocked(doc)
}

func (c *Client) writeSpoolDocLocked(doc spoolDocument) error {
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	out, err := json.Marshal(sealedFile{Data: string(data), MAC: c.mac(data)})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.cfg.CacheDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.cfg.CacheDir, "usage_*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, c.spoolPath()); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// withEntryLock runs fn while holding an exclusive inter-process lock on this
// license entry. The SAME lock guards every read-modify-write path (save/store
// token, usage-delta bump, take-and-clear, invalidate) so concurrent processes
// serialize consistently and usage deltas are neither lost nor duplicated.
// Mirrors _cache.py::_entry_lock.
//
// The lock is NOT reentrant: fn must call the lock-free *_Locked helpers, never
// another lock-acquiring method, or a second flock on a fresh fd would deadlock
// against the one already held.
func (c *Client) withEntryLock(fn func() error) error {
	if err := os.MkdirAll(c.cfg.CacheDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(c.lockPath(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := flockExclusive(f.Fd()); err != nil {
		return err
	}
	defer flockUnlock(f.Fd())
	return fn()
}

// sealKey mirrors the other SDKs: HMAC key = hex(sha256("cache:"+deviceHash)).
func (c *Client) sealKey() []byte {
	sum := sha256.Sum256([]byte("cache:" + c.deviceHash))
	return []byte(hex.EncodeToString(sum[:]))
}

func (c *Client) mac(serialized []byte) string {
	m := hmac.New(sha256.New, c.sealKey())
	m.Write(serialized)
	return hex.EncodeToString(m.Sum(nil))
}

// readEntryLocked reads + unseals the entry WITHOUT the age check and WITHOUT
// acquiring the lock (the caller must already hold it). Returns nil when the
// file is missing / unreadable / tampered. Mirrors _cache.py::_read_entry_locked.
func (c *Client) readEntryLocked() *cacheEntry {
	raw, err := os.ReadFile(c.cachePath())
	if err != nil {
		return nil
	}
	var sf sealedFile
	if json.Unmarshal(raw, &sf) != nil {
		return nil
	}
	if !hmac.Equal([]byte(c.mac([]byte(sf.Data))), []byte(sf.MAC)) {
		return nil // tampered
	}
	var e cacheEntry
	if json.Unmarshal([]byte(sf.Data), &e) != nil {
		return nil
	}
	return &e
}

// loadCache reads the entry under the entry lock and applies the offline-grace
// age check. Public read path (cachedToken / CheckQuota / validateFromCache).
func (c *Client) loadCache() *cacheEntry {
	var out *cacheEntry
	_ = c.withEntryLock(func() error {
		e := c.readEntryLocked()
		if e == nil {
			return nil
		}
		ageHours := (float64(time.Now().Unix()) - e.CachedAt) / 3600.0
		if ageHours > float64(c.cfg.OfflineGraceHours) {
			return nil // stale
		}
		if e.UsageDeltas == nil {
			e.UsageDeltas = map[string][]usageDelta{}
		}
		// The spool is its own file now; a caller reading UsageDeltas off the
		// loaded entry must still see what is buffered.
		//
		// In-flight buckets count too. They are units the customer has used
		// and the server has not yet acknowledged; leaving them out would make
		// consumption briefly invisible during a replay, and a quota that
		// cannot see usage FAILS OPEN — it would let through exactly what it
		// exists to stop.
		spool := c.readSpoolDocLocked()
		for _, section := range []map[string][]usageDelta{spool.UsageDeltas, spool.InFlight} {
			for k, list := range section {
				e.UsageDeltas[k] = append(e.UsageDeltas[k], list...)
			}
		}
		out = e
		return nil
	})
	return out
}

// writeEntryLocked atomically replaces the entry via a UNIQUE temp file + rename
// (os.CreateTemp in the cache dir, matching _cache.py::_atomic_write_sealed's
// mkstemp). Caller must hold the entry lock. A fixed ".tmp" name is unsafe:
// concurrent processes would clobber each other's temp before the rename.
func (c *Client) writeEntryLocked(e *cacheEntry) {
	if e.UsageDeltas == nil {
		e.UsageDeltas = map[string][]usageDelta{}
	}
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	sf := sealedFile{Data: string(data), MAC: c.mac(data)}
	out, err := json.Marshal(sf)
	if err != nil {
		return
	}
	if err := os.MkdirAll(c.cfg.CacheDir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(c.cfg.CacheDir, "license_*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = os.Chmod(tmpName, 0o600)
	if os.Rename(tmpName, c.cachePath()) != nil {
		_ = os.Remove(tmpName)
	}
}

func (c *Client) saveCache(token string, features []string, plan, tier, planName string, vr map[string]any, signedEntitlement json.RawMessage, licenseID string) {
	e := &cacheEntry{
		Token: token, Features: features, CachedAt: float64(time.Now().Unix()),
		UsageDeltas: map[string][]usageDelta{}, SignedEntitlement: signedEntitlement,
		LicenseID: licenseID,
	}
	if s, ok := vr["expires_at"].(string); ok {
		e.ExpiresAt = s
	}
	if s, ok := vr["permit"].(string); ok {
		e.Permit = &s
	}
	if f, ok := vr["quota"].(float64); ok {
		q := int(f)
		e.Quota = &q
	}
	if plan != "" {
		e.Plan = &plan
	}
	if tier != "" {
		e.Tier = &tier
	}
	if planName != "" {
		e.PlanName = &planName
	}
	// Whole read-modify-write under one lock. A fresh server token carries no
	// usage deltas, so writing it verbatim would silently ERASE deltas that were
	// accumulated offline: re-read the current entry under the SAME
	// lock and carry its buffered bucket lists over VERBATIM. Each bucket keeps
	// its own units + idempotency key, so a delta replayed after the refresh
	// still dedupes server-side and distinct keys stay isolated. Mirrors
	// save_token.
	_ = c.withEntryLock(func() error {
		if prior := c.readEntryLocked(); prior != nil && len(prior.UsageDeltas) > 0 {
			for k, list := range prior.UsageDeltas {
				e.UsageDeltas[k] = append(e.UsageDeltas[k], list...)
			}
		}
		c.writeEntryLocked(e)
		return nil
	})
}

// accumulateDelta buffers quantity units for eventType under the entry lock,
// re-reading and merging so a concurrent bump/save in another process is neither
// lost nor overwritten.
//
// Buckets are keyed by idempotency key and NEVER merged across keys:
//   - preferKey != "" reuses a caller-supplied key verbatim — used to (a)
//     re-buffer a delta whose replay POST was lost after a possible server
//     commit, and (b) carry the key a live TrackUsage POST already sent into the
//     buffer — so the retry dedupes on UNIQUE(license_id, idempotency_key). If a
//     bucket with that EXACT key already exists (an idempotent re-buffer), its
//     units accumulate; otherwise a NEW bucket is appended so the key stays
//     isolated from any other pending bucket for this event.
//   - preferKey == "" mints a fresh key and appends a NEW bucket (genuinely new
//     offline usage) — it never folds into an existing committed-key bucket, so
//     new usage can't merge into a bucket the server may already have charged.
//
// accumulateDelta buffers one offline usage delta and REPORTS whether it landed
// on disk. It returned nothing before, and every failure — no cached token, an
// unwritable cache directory, a rename that did not happen — was silent, while
// the caller went on to report the event as recorded.
func (c *Client) accumulateDelta(eventType string, quantity int, preferKey string) error {
	return c.withEntryLock(func() error {
		deltas := c.readSpoolLocked()
		cap := maxOfflineUsageEvents()
		if _, known := deltas[eventType]; !known && len(deltas) >= cap {
			// Dropped — and the caller is told, so TrackUsage does not report
			// an event as safely recorded when nothing was written.
			return &Error{Msg: fmt.Sprintf(
				"offline usage buffer full: %d distinct event types buffered (cap %d); "+
					"%q was not recorded", len(deltas), cap, eventType)}
		}
		key := preferKey
		if key == "" {
			key = newIdempotencyKey()
		}
		list := deltas[eventType]
		// Merge ONLY into a bucket carrying the SAME key (idempotent re-buffer of
		// a key that may already have committed). A different key is never merged
		// — it gets its own bucket so replay stays strictly per-key.
		merged := false
		for i := range list {
			if list[i].IdempotencyKey == key {
				list[i].Units += quantity
				merged = true
				break
			}
		}
		if !merged {
			if len(list) >= cap {
				// One event type's bucket list is bounded too: a storm of
				// distinct idempotency keys cannot grow it without limit.
				return &Error{Msg: fmt.Sprintf(
					"offline usage buffer full: %d buckets for %q (cap %d); "+
						"this event was not recorded", len(list), eventType, cap)}
			}
			list = append(list, usageDelta{Units: quantity, IdempotencyKey: key})
		}
		deltas[eventType] = list
		return c.writeSpoolLocked(deltas)
	})
}

// bumpDelta buffers genuinely new offline usage, minting a fresh idempotency key
// and appending a new bucket for eventType.
func (c *Client) bumpDelta(eventType string, quantity int) error {
	return c.accumulateDelta(eventType, quantity, "")
}

// takeUsageDeltas returns the buffered offline usage bucket lists and clears
// them (replay-and-clear) atomically under the entry lock, so each buffered unit
// is claimed by exactly one take — never lost, never double-counted. Mirrors _cache.py::take_usage_deltas.
// claimUsageDeltas moves every buffered bucket into the in-flight section and
// returns it, together with anything a previous run left in flight.
//
// The move is written to disk BEFORE anything is returned, so the units are
// never held only in memory. A process killed at any point afterwards leaves
// them recorded as in-flight, and the next replay re-sends them under the SAME
// idempotency key: the server dedupes on UNIQUE(license_id, idempotency_key),
// so a delta it had already committed is not billed twice, and one it had not
// is not lost.
//
// Anything already in flight is returned FIRST, because it is the older debt.
func (c *Client) claimUsageDeltas() map[string][]usageDelta {
	out := map[string][]usageDelta{}
	_ = c.withEntryLock(func() error {
		doc := c.readSpoolDocLocked()

		// An entry written before the spool existed still carries its deltas
		// inside it. Drain those into the claim too, or an upgrade strands
		// whatever was buffered at the moment it happened.
		var legacy *cacheEntry
		if e := c.readEntryLocked(); e != nil && len(e.UsageDeltas) > 0 {
			legacy = e
			for k, list := range e.UsageDeltas {
				doc.UsageDeltas[k] = append(doc.UsageDeltas[k], list...)
			}
		}

		if len(doc.UsageDeltas) == 0 && len(doc.InFlight) == 0 {
			return nil
		}
		for k, list := range doc.UsageDeltas {
			doc.InFlight[k] = append(doc.InFlight[k], list...)
		}
		doc.UsageDeltas = map[string][]usageDelta{}
		if err := c.writeSpoolDocLocked(doc); err != nil {
			// The move did not land, so nothing may be claimed: replaying what
			// is still buffered on disk would send it twice.
			return err
		}
		if legacy != nil {
			legacy.UsageDeltas = map[string][]usageDelta{}
			c.writeEntryLocked(legacy)
		}
		for k, list := range doc.InFlight {
			out[k] = append(out[k], list...)
		}
		return nil
	})
	return out
}

// acknowledgeDelta drops one in-flight bucket: the server has taken it.
func (c *Client) acknowledgeDelta(eventType, key string) {
	_ = c.withEntryLock(func() error {
		doc := c.readSpoolDocLocked()
		list := doc.InFlight[eventType]
		kept := list[:0]
		for _, d := range list {
			if d.IdempotencyKey != key {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			delete(doc.InFlight, eventType)
		} else {
			doc.InFlight[eventType] = kept
		}
		return c.writeSpoolDocLocked(doc)
	})
}

// releaseDelta puts one in-flight bucket back in the buffer, under its own key.
//
// A release that does not land is not a loss: the bucket stays in flight and
// the next claim returns it.
func (c *Client) releaseDelta(eventType string, d usageDelta) {
	_ = c.withEntryLock(func() error {
		doc := c.readSpoolDocLocked()
		list := doc.InFlight[eventType]
		kept := list[:0]
		for _, held := range list {
			if held.IdempotencyKey != d.IdempotencyKey {
				kept = append(kept, held)
			}
		}
		if len(kept) == 0 {
			delete(doc.InFlight, eventType)
		} else {
			doc.InFlight[eventType] = kept
		}
		// Merge only into a bucket carrying the SAME key; a different key is
		// never merged, so replay stays strictly per-key.
		// SET, never add. Two processes can hold the same in-flight bucket at
		// once — recovery hands an in-flight bucket back deliberately — and
		// both may then release it. Adding would double the units on every
		// such pass; under contention that compounds. The bucket carries one
		// absolute value under one key, so restoring it is idempotent, and the
		// double SEND that remains is what the idempotency key already covers.
		merged := false
		for i := range doc.UsageDeltas[eventType] {
			if doc.UsageDeltas[eventType][i].IdempotencyKey == d.IdempotencyKey {
				doc.UsageDeltas[eventType][i].Units = d.Units
				merged = true
				break
			}
		}
		if !merged {
			doc.UsageDeltas[eventType] = append(doc.UsageDeltas[eventType], d)
		}
		return c.writeSpoolDocLocked(doc)
	})
}

func (c *Client) takeUsageDeltas() map[string][]usageDelta {
	out := map[string][]usageDelta{}
	_ = c.withEntryLock(func() error {
		spooled := c.readSpoolLocked()
		if len(spooled) > 0 {
			for k, list := range spooled {
				out[k] = append(out[k], list...)
			}
			if err := c.writeSpoolLocked(map[string][]usageDelta{}); err != nil {
				// The clear did not land, so nothing may be claimed: returning
				// these while they stay on disk would replay them twice.
				return err
			}
		}
		// An entry written before the spool existed still carries its deltas
		// inside it. Drain those too, or an upgrade strands whatever was
		// buffered at the moment it happened.
		if e := c.readEntryLocked(); e != nil && len(e.UsageDeltas) > 0 {
			for k, list := range e.UsageDeltas {
				out[k] = append(out[k], list...)
			}
			e.UsageDeltas = map[string][]usageDelta{}
			c.writeEntryLocked(e)
		}
		return nil
	})
	return out
}

func (c *Client) cachedToken() string {
	if e := c.loadCache(); e != nil {
		return e.Token
	}
	return ""
}

// jwtClockLeewaySeconds bounds clock skew when checking a cached JWT's temporal
// claims on an UNSIGNED offline fallback. Mirrors the TS SDK (client.ts,
// jwtIsTemporallyValid → leeway 60s).
const jwtClockLeewaySeconds = 60

// jsonNumberField extracts a NUMERIC JWT claim. decodeJWTClaims unmarshals into
// map[string]any, so numbers arrive as float64 (json.Number tolerated too). An
// absent / non-numeric claim returns ok=false — the caller decides per claim.
func jsonNumberField(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	}
	return 0, false
}

// jwtTemporallyValid enforces the cached JWT's exp/nbf claims as
// defence-in-depth (NOT a signature check) before an UNSIGNED cached token is
// served offline. Mirrors the TS SDK's jwtIsTemporallyValid: a present-and-
// numeric exp that is past (beyond leeway), or a present-and-numeric nbf in the
// future (beyond leeway), fails; an absent claim passes. Leeway bounds skew.
func jwtTemporallyValid(claims map[string]any, now, leeway int64) bool {
	if exp, ok := jsonNumberField(claims["exp"]); ok {
		if now > exp+leeway {
			return false
		}
	}
	if nbf, ok := jsonNumberField(claims["nbf"]); ok {
		if now+leeway < nbf {
			return false
		}
	}
	return true
}

// jwtCacheTemporallyValid decodes the cached JWT and enforces its temporal
// claims before an UNSIGNED offline fallback is served. FAILS CLOSED when the
// token cannot be decoded: an unsigned token we can't even parse must never be
// served as authoritative.
func (c *Client) jwtCacheTemporallyValid(token string) bool {
	claims, err := decodeJWTClaims(token)
	if err != nil {
		return false
	}
	return jwtTemporallyValid(claims, time.Now().Unix(), jwtClockLeewaySeconds)
}

// validateFromCache serves the cached entitlement, or nil.
func (c *Client) validateFromCache() *Validation {
	v, _ := c.serveCache()
	return v
}

// serveCache serves the cached entitlement, or refuses it. On a refusal that
// drops the entry, the second value is the failure to remove its files — for
// the caller to attach to its own refusal, never to return in its place.
func (c *Client) serveCache() (*Validation, error) {
	// A cache this client already refused stays refused until the server says
	// otherwise: the fallback is not even read.
	if c.cacheIsRejected() {
		return nil, nil
	}
	e := c.loadCache()
	if e == nil {
		return nil, nil
	}
	features := e.Features
	var plan, tier, planName string
	if e.Plan != nil {
		plan = *e.Plan
	}
	if e.Tier != nil {
		tier = *e.Tier
	}
	if e.PlanName != nil {
		planName = *e.PlanName
	}

	// unsignedFallback marks a cached token about to be served WITHOUT any
	// cryptographic re-verification (no signed entitlement to check). Such a
	// token must still pass the JWT temporal check below, so a genuinely-minted
	// but now-EXPIRED token cannot ride the offline grace window past its own exp.
	unsignedFallback := false

	if len(c.trustedKeys) > 0 {
		if len(e.SignedEntitlement) > 0 {
			// Cryptographically RE-VERIFY the cached envelope on load. A forged
			// cache entry no longer carries a valid server signature — this is
			// what closes the forgeable-cache-seal gap. Also enforces nbf/exp.
			claims, err := c.verifySigned(e.SignedEntitlement, entitlementNow(), "", e.LicenseID, true)
			if err != nil {
				return nil, c.revoke()
			}
			if claims != nil {
				features = claims.Features
				plan = claims.Plan
				tier = claims.Tier
				planName = claims.PlanName
			}
		} else if !c.insecureUnsignedOfflineCache || c.cfg.isProduction() {
			// A key is pinned but the cached entry carries no signed entitlement
			// — refuse the fallback and drop the entry (downgrade protection).
			// AllowUnsignedFallback is an ONLINE opt-in and never reaches here:
			// offline, an unsigned entry is a forgeable one. Only the
			// development-only InsecureUnsignedOfflineCache serves it, and never
			// in production, including when the environment became production
			// after New.
			return nil, c.revoke()
		} else {
			// Key pinned, no signed entitlement, development-only
			// InsecureUnsignedOfflineCache — serve only after the JWT temporal
			// check.
			unsignedFallback = true
		}
	} else if !c.insecureUnsignedOfflineCache || c.cfg.isProduction() {
		// No trust anchor (only reachable with the development opt-in
		// AllowUnsignedFallback, which is online-only): the cache is NOT
		// offline-authoritative. Only the development-only
		// InsecureUnsignedOfflineCache serves it — and never in production,
		// including when the environment became production after New.
		// The entry is left in place (a key may be configured later / online may
		// succeed); it is simply not served here.
		return nil, nil
	} else {
		// No trust anchor, development-only InsecureUnsignedOfflineCache (never
		// production) — serve only after the JWT temporal check.
		unsignedFallback = true
	}

	// An unsigned fallback carries no verifiable signature, so its ONLY currency
	// guard is the JWT's own temporal claims. Enforce them (fail closed on a
	// token that won't decode, an expired exp, or a future nbf) so an expired
	// cached token is not served through the offline grace window.
	if unsignedFallback && !c.jwtCacheTemporallyValid(e.Token) {
		return nil, c.revoke()
	}

	v := &Validation{
		Valid: true, Status: "cache_fallback", Token: e.Token, Features: features,
		Source: "cache_fallback", Plan: plan, Tier: tier, PlanName: planName,
		DeviceCount: -1, DeviceLimit: -1,
	}
	// Mirror the online path: populate the client's held feature state so
	// HasFeature works in the offline cache-fallback scenario the cache exists for.
	c.grantFromCache(v.Token, features)
	return v, nil
}

// InvalidateCache drops the licence: the in-memory features first, then the
// cached token and usage spool on disk. The cache stays unusable to this client
// until an online validation succeeds.
//
// It returns the failure to remove a file. The licence is dropped either way;
// the error says the files are still there for another process, or the next
// start, to find.
func (c *Client) InvalidateCache() error {
	return c.revoke()
}

// removeCacheFiles deletes the cached token and the usage spool. The unlink
// runs under the entry lock so it cannot race a concurrent save/bumpDelta and
// delete a freshly written valid entry. The .lock file itself is
// left in place (unlinking lock files is racy).
//
// A missing file is not a failure; one still there is. Both removals are
// attempted before the first failure is returned. A lock that cannot be taken
// is a failure only when there is something to remove. Mirrors
// _cache.py::invalidate.
func (c *Client) removeCacheFiles() error {
	paths := []string{
		c.cachePath(),
		// The licence is refused; usage buffered for it is owed to nobody and
		// must not be replayed under a later token.
		c.spoolPath(),
	}
	var failures []error
	lockErr := c.withEntryLock(func() error {
		for _, p := range paths {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				failures = append(failures, err)
			}
		}
		return nil
	})
	if lockErr != nil {
		for _, p := range paths {
			if _, err := os.Lstat(p); err == nil {
				failures = append(failures, lockErr)
				break
			}
		}
	}
	if len(failures) > 0 {
		return failures[0]
	}
	return nil
}
