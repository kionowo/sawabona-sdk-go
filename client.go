// Package sawabona is a Go client for the Sawabona licensing platform.
//
// The geometric proof is computed by the shared sawabona-proof kernel through
// its C ABI (libsawabona_proof_ffi) via cgo, so proofs are byte-identical to
// every other Sawabona SDK's. Everything else — HTTP, JSON, SHA-256, HMAC,
// JWT — uses the Go standard library.
package sawabona

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kionowo/sawabona-sdk-go/internal/envelope"
	"github.com/kionowo/sawabona-sdk-go/internal/environment"
	"github.com/kionowo/sawabona-sdk-go/internal/loopback"
)

// Error is the base type for all SDK failures.
type Error struct {
	Msg string
	// CacheCleanupError is set when the SDK refused a cached licence, then
	// failed to remove its files. The refusal is still what is returned: a
	// cleanup failure must never replace it. The client has already dropped the
	// licence from memory and will not read that cache again until an online
	// validation succeeds; the files are worth reporting because another
	// process, or the next start, could still find them.
	CacheCleanupError error
}

func (e *Error) Error() string { return "sawabona: " + e.Msg }

// UpgradeRequiredError is the engine speaking a version of the proof exchange
// this client does not implement.
//
// It is NOT a licence refusal: the licence may be perfectly good, and treating
// it as one would invalidate a cache that is still correct. It is also not
// transient, which is what it used to be treated as — the mismatch returned a
// plain *Error, so Validate() retried it three times, replaced the message with
// "license validation failed after 3 attempts", and then FELL BACK TO THE
// CACHE. A client too old to speak the protocol went on serving, and the clear
// "upgrade the Sawabona SDK" the code writes reached nobody.
type UpgradeRequiredError struct {
	Msg string
	// ServerVersion is what the engine advertised; ClientVersion is what this
	// build implements. Both on the error, so a caller can report the pair
	// rather than parse a sentence.
	ServerVersion int
	ClientVersion int
}

func (e *UpgradeRequiredError) Error() string { return "sawabona: " + e.Msg }

// LicenseInvalidError indicates an authoritative rejection: the challenge or
// the validate stage returning 400/401/403/404, or a signed entitlement the SDK
// refused. It is not retryable and invalidates the token cache.
//
// A refusal a customer can act on has to say WHICH refusal it is. The engine
// answers an error envelope carrying `status`, a human `message`, and `reason`
// — a stable machine code, lowercase with underscores, never reworded once
// published. Collapsing the three into one opaque string is how "Activation
// limit reached (3/3). Deactivate a device first." — actionable — reached a
// customer as "Invalid license key", which is not.
//
// Reason is what a caller branches on; Detail is what it shows. Both are empty
// when the refusal did not arrive in the envelope.
type LicenseInvalidError struct {
	Msg string
	// StatusCode is the HTTP status of the refusal; 0 when it did not arrive
	// in the engine's envelope.
	StatusCode int
	// Detail is the engine's own sentence, for display.
	Detail string
	// Reason is the stable machine code, for branching. Empty means nobody has
	// named this one.
	Reason string
	// CacheCleanupError is set when the cached licence files could not be
	// removed after this refusal. The refusal stands either way; see
	// Error.CacheCleanupError.
	CacheCleanupError error
}

func (e *LicenseInvalidError) Error() string { return "sawabona: license invalid: " + e.Msg }

// QuotaExhaustedError is the engine refusing a usage event because the plan's
// allowance for the current billing period cannot hold it (HTTP 429 with
// reason "quota_exhausted"). Nothing was counted and the event is NOT buffered:
// sent again in this period it is refused again, and sent after ResetsAt it
// would be charged to a period it was never part of.
//
// A 429 without a reason is the request throttle, which is temporary; that one
// is not this error.
type QuotaExhaustedError struct {
	Msg string
	// Reason is the engine's stable code: "quota_exhausted".
	Reason string
	// ResetsAt is the start of the next billing period. Zero when the engine
	// sent none, or one this client could not read.
	ResetsAt time.Time
}

func (e *QuotaExhaustedError) Error() string { return "sawabona: " + e.Msg }

// DroppedUsage is a buffered usage event the engine refused for good during a
// replay. It has been removed from the offline buffer and will never be sent
// again. Read them with Client.TakeDroppedUsage.
type DroppedUsage struct {
	EventType      string
	Units          int
	IdempotencyKey string
	// Reason is the engine's stable code: "quota_exhausted".
	Reason string
	// ResetsAt is the start of the next billing period; zero when unknown.
	ResetsAt time.Time
}

// quotaRefusal reads the engine's quota refusal off a usage response. ok is
// false for anything else — notably a 429 without a reason, which is the
// request throttle and is retried.
func quotaRefusal(status int, body []byte) (reason string, resetsAt time.Time, ok bool) {
	if status != 429 {
		return "", time.Time{}, false
	}
	var parsed map[string]any
	if json.Unmarshal(body, &parsed) != nil {
		return "", time.Time{}, false
	}
	if r, _ := parsed["reason"].(string); r != "quota_exhausted" {
		return "", time.Time{}, false
	}
	if raw, isStr := parsed["resets_at"].(string); isStr {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			resetsAt = t
		}
	}
	return "quota_exhausted", resetsAt, true
}

// Config holds client options. Zero values select the documented defaults.
type Config struct {
	ServerURL         string // required (trailing '/' stripped)
	LicenseKey        string // required
	ProductSlug       string // required
	CacheDir          string // default $HOME/.sawabona_license_cache
	OfflineGraceHours int    // default 72
	RetryAttempts     int    // default 3
	TimeoutSeconds    int    // default 10

	// TrustedKeys pins {kid -> base64 Ed25519 public key} so the client can
	// verify the signed entitlement. Pin current + next for rotation. The hosted
	// engine's keys (HostedTrustAnchors) are built in and added for a ServerURL
	// whose host is one of HostedEngineHosts; a key pinned here under the same
	// kid is kept. A self-hosted engine signs with its own key, which must be
	// pinned here (read it once from the engine's GET
	// /api/v1/catalog/public-key and embed it as a constant), or New refuses
	// the client. The SDK fails closed on a missing/unverifiable entitlement
	// (downgrade protection).
	TrustedKeys map[string]string
	// AllowUnsignedFallback is a development-only opt-in: it accepts an online
	// answer that carries no signed entitlement (TLS trust instead of a
	// denial), and lets New build a client with no trust anchor at all, for a
	// local engine that does not sign. It never serves an unsigned offline
	// cache: that is InsecureUnsignedOfflineCache. Default false, and New
	// refuses it in production.
	AllowUnsignedFallback bool

	// AllowTLSTrustOnline is ignored.
	//
	// Deprecated: it let a production client with no pinned key validate on
	// TLS trust. Signed entitlements are now required everywhere and the
	// hosted engine's key is built in; a self-hosted engine's key is pinned in
	// TrustedKeys, and the way to run without a trust anchor during
	// development is AllowUnsignedFallback.
	AllowTLSTrustOnline bool

	// InsecureUnsignedOfflineCache serves offline a cached token that carries
	// no verifiable signed entitlement, pinned key or not. The cache seal uses
	// a key anyone on the machine can recompute, so such a token can be forged.
	// Development and tests only: New refuses it in production (see
	// Production), and the cache refuses to serve it if the environment has
	// become production since. It still refuses a token past its exp, and one
	// whose payload cannot be read.
	InsecureUnsignedOfflineCache bool

	// AllowInsecureHTTP is a development-only opt-in that accepts an http://
	// ServerURL. It reaches loopback addresses ONLY, and New refuses it in
	// production, whatever the URL. Without it an http:// URL is refused at
	// construction — the licence key travels in the request body, so plain
	// HTTP hands it to anyone on the path.
	AllowInsecureHTTP bool

	// Production marks the deployment as production. It is OR'd with the
	// environment: SAWABONA_ENVIRONMENT, trimmed and lower-cased, naming
	// production, prod or staging (an empty value counts as unset) — the one
	// variable every Sawabona SDK reads; ENVIRONMENT and NODE_ENV mean nothing
	// to it. In production New refuses every development opt-in:
	// AllowUnsignedFallback, InsecureUnsignedOfflineCache and
	// AllowInsecureHTTP. Defaults false.
	Production bool
}

// isProduction reports whether the deployment is production: set either
// explicitly (Config.Production) or by SAWABONA_ENVIRONMENT
// (environment.Production, the reading the billing client shares).
func (cfg Config) isProduction() bool {
	return cfg.Production || environment.Production()
}

// HostedEngineHosts are the engines Sawabona hosts. A client whose ServerURL
// names one of these hosts (exact match, case-insensitive, port ignored)
// trusts HostedTrustAnchors without the caller pinning anything. Canonical
// source: sawabona/docs/hosted-trust-anchors.json in the engine repository.
var HostedEngineHosts = []string{"api.sawabona.dev"}

// HostedTrustAnchors are the Ed25519 keys the hosted engine signs entitlements
// with, {kid -> base64 public key}. Canonical source:
// sawabona/docs/hosted-trust-anchors.json in the engine repository, which a
// parity test checks every SDK against.
//
// Compiled in on purpose: a licence's adversary is the machine's own user, who
// can install a CA and intercept https, so a key fetched at run time anchors
// nothing. Added to Config.TrustedKeys for a hosted host only; a self-hosted
// engine signs with its own key, which its caller pins.
var HostedTrustAnchors = map[string]string{
	"ed25519-catalog-1": "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=",
}

// hostedTrustAnchors returns a copy of HostedTrustAnchors when serverURL names
// a hosted engine, and nothing for any other host.
func hostedTrustAnchors(serverURL string) map[string]string {
	parsed, err := url.Parse(serverURL)
	if err != nil {
		return nil
	}
	host := strings.ToLower(parsed.Hostname())
	for _, hosted := range HostedEngineHosts {
		if host == strings.ToLower(hosted) {
			anchors := make(map[string]string, len(HostedTrustAnchors))
			for kid, key := range HostedTrustAnchors {
				anchors[kid] = key
			}
			return anchors
		}
	}
	return nil
}

// refuseDevOptInsInProduction refuses, in production, every development opt-in
// that is turned on, whatever URL the client names.
func refuseDevOptInsInProduction(cfg Config) error {
	if !cfg.isProduction() {
		return nil
	}
	var named []string
	if cfg.AllowUnsignedFallback {
		named = append(named, "Config.AllowUnsignedFallback")
	}
	if cfg.InsecureUnsignedOfflineCache {
		named = append(named, "Config.InsecureUnsignedOfflineCache")
	}
	if cfg.AllowInsecureHTTP {
		named = append(named, "Config.AllowInsecureHTTP")
	}
	if len(named) == 0 {
		return nil
	}
	return &Error{Msg: strings.Join(named, ", ") + ": development-only, refused in production " +
		"(Config.Production, or SAWABONA_ENVIRONMENT production, prod or staging)"}
}

// Validation is the outcome of validate().
type Validation struct {
	Valid    bool
	Status   string // "success" | "cache_fallback"
	Token    string
	Features []string
	Source   string // "online" | "cache_fallback"
	// Plan is the product's plan SLUG ("app_pro"). Not the level: see Tier.
	Plan string
	// Tier is the commercial LEVEL ("tier0".."tier3"). Every product's plan at
	// a given rank shares one tier, so the level alone cannot identify a plan.
	Tier        string
	PlanName    string
	DeviceCount int // -1 if unknown
	DeviceLimit int // -1 if unknown
}

// HasFeature reports whether the validation granted feature.
func (v *Validation) HasFeature(feature string) bool {
	for _, f := range v.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// Usage is the outcome of TrackUsage.
type Usage struct {
	Status       string // "ok" | "offline" | server status
	Message      string
	CurrentUsage int // -1 if unknown
	UsageLimit   int // -1 if unknown
}

func (u *Usage) Offline() bool { return u.Status == "offline" }

// Client talks to a Sawabona engine.
type Client struct {
	cfg                          Config
	deviceHash                   string
	http                         *http.Client
	trustedKeys                  map[string]ed25519.PublicKey
	allowUnsignedFallback        bool
	insecureUnsignedOfflineCache bool

	mu       sync.RWMutex // guards features, bearer and cacheRejected
	features []string
	// The bearer token the last accepted validation returned — an online
	// success or a verified cache fallback. Usage and replay send THIS, not
	// whatever the token file holds: a validation the engine granted is
	// authenticated whether or not the cache could be written, and a token
	// file removed or rewritten underneath does not change what this client
	// was granted. Cleared with the features on a refusal.
	bearer string
	// cacheRejected is set when this client refused its licence: a server
	// denial, a cached entitlement it would not serve, or InvalidateCache.
	// While set, the offline cache is not read at all — not by Validate, not
	// by CheckQuota — so a file that could not be removed, or one another
	// process wrote after the refusal, cannot bring the licence back. Only a
	// successful online validation clears it.
	cacheRejected bool
	// awaitingRevalidation is set when a Validate found neither the server nor
	// a cache this client would serve, and so dropped the features. Usage
	// tracked in that state is kept locally instead of being sent: the cached
	// token is not this client's to use until a validation succeeds again.
	// Cleared by an online success, an accepted cache fallback, and a refusal.
	awaitingRevalidation bool

	droppedMu sync.Mutex
	// dropped holds buffered events the engine refused for good during a
	// replay; TakeDroppedUsage hands them to the caller.
	dropped []DroppedUsage
}

// TakeDroppedUsage returns, and forgets, the buffered usage events the engine
// refused for good (reason "quota_exhausted") during a replay. They are already
// out of the offline buffer and will never be sent again. Each is returned once.
func (c *Client) TakeDroppedUsage() []DroppedUsage {
	c.droppedMu.Lock()
	defer c.droppedMu.Unlock()
	out := c.dropped
	c.dropped = nil
	return out
}

// setFeatures stores the held feature state under the lock.
func (c *Client) setFeatures(features []string) {
	c.mu.Lock()
	c.features = features
	c.mu.Unlock()
}

// grantFromCache stores what an accepted cache fallback serves. A token is
// usable again, so usage goes back to the server; a refusal is not lifted —
// only the server may do that.
func (c *Client) grantFromCache(token string, features []string) {
	c.mu.Lock()
	c.features = features
	c.bearer = token
	c.awaitingRevalidation = false
	c.mu.Unlock()
}

// dropAfterOutage clears what a previous success granted when a validation
// found neither the server nor a usable cache. Not a refusal: the cache files
// and the buffered usage stay for the next replay.
func (c *Client) dropAfterOutage() {
	c.mu.Lock()
	c.features = nil
	c.awaitingRevalidation = true
	c.mu.Unlock()
}

func (c *Client) isAwaitingRevalidation() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.awaitingRevalidation
}

// grantOnline stores what the server has just granted, and lifts a refusal
// of the cache: the server answering yes is the one thing that may.
func (c *Client) grantOnline(token string, features []string) {
	c.mu.Lock()
	c.features = features
	c.bearer = token
	c.cacheRejected = false
	c.awaitingRevalidation = false
	c.mu.Unlock()
}

// bearerToken is what usage and replay authenticate with: the token the last
// accepted validation returned. A client that has not validated yet in this
// process (a restart tracking usage before its first validation) falls back
// to the token file, unless it refused its cache.
func (c *Client) bearerToken() string {
	c.mu.RLock()
	bearer, rejected := c.bearer, c.cacheRejected
	c.mu.RUnlock()
	if bearer != "" || rejected {
		return bearer
	}
	return c.cachedToken()
}

func (c *Client) cacheIsRejected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cacheRejected
}

// revoke is the one way this client drops its licence.
//
// Memory is cleared FIRST, before any file is touched: while the files are
// being removed — or if removing them fails — HasFeature must already answer
// no. The cache is then marked refused, so whatever the removal leaves behind
// is never served by this client. The removal failure, if any, is returned
// for the caller to attach to its refusal, never to return in its place.
func (c *Client) revoke() error {
	c.mu.Lock()
	c.features = nil
	c.bearer = ""
	c.cacheRejected = true
	c.awaitingRevalidation = false
	c.mu.Unlock()
	return c.removeCacheFiles()
}

// isLoopbackHost names the hosts an insecure http:// ServerURL may name, and
// only in development. Anything else — a LAN address, a container name, a
// public host — is a network a third party can sit on, and the licence key
// travels in the body. The rule itself is shared with the billing client.
func isLoopbackHost(host string) bool {
	return loopback.IsHost(host)
}

// CheckServerURL refuses a server URL the licence key must not be sent to.
//
// The key travels in the body of every challenge and validate, so the transport
// is what keeps it secret — and http:// keeps nothing. It was accepted
// silently, which also meant a client could be pointed at a plain HTTP proxy
// and never notice it had stopped verifying anything.
//
// https:// is the only scheme accepted. allowInsecureHTTP is a development-only
// opt-in, it reaches loopback addresses only, and it is refused in production
// (the production argument).
//
// It returns the URL with any trailing slashes removed.
func CheckServerURL(serverURL string, allowInsecureHTTP, production bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if trimmed == "" {
		return "", &Error{Msg: "ServerURL is required"}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "", &Error{Msg: fmt.Sprintf(
			"ServerURL must be an absolute URL with a scheme and a host, got %q", serverURL)}
	}
	// `a@b` is host `b` with user `a`, which is the opposite of how it reads —
	// and credentials in a URL reach logs, proxies and Referer headers besides.
	// Nothing here needs them: the licence key is the credential and it travels
	// in the body.
	if parsed.User != nil {
		return "", &Error{Msg: fmt.Sprintf(
			"ServerURL must not carry user information, and %q does. The part before "+
				"'@' is the host to a reader and credentials to a parser, so a URL "+
				"written that way reaches a different engine than it appears to",
			serverURL)}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return trimmed, nil
	case "http":
	default:
		return "", &Error{Msg: fmt.Sprintf(
			"ServerURL scheme must be https, got %q — the licence key travels in the "+
				"request body and only TLS keeps it secret", parsed.Scheme)}
	}
	if !allowInsecureHTTP {
		return "", &Error{Msg: fmt.Sprintf(
			"ServerURL must use https, got %q. The licence key travels in the request "+
				"body, so plain HTTP hands it to anyone on the path. For a local engine "+
				"during development set Config.AllowInsecureHTTP=true", trimmed)}
	}
	if production {
		return "", &Error{Msg: "Config.AllowInsecureHTTP is a development-only option and is " +
			"refused in production (Config.Production, or SAWABONA_ENVIRONMENT production, prod or staging)"}
	}
	// Asked of the PARSER's host, and a name is loopback only when it is the
	// literal "localhost": net.ParseIP resolves nothing, so a name whose zone
	// answers 127.0.0.1 is refused. The policy must not depend on an answer
	// somebody else controls, and can change between this check and the
	// connection.
	if !isLoopbackHost(parsed.Hostname()) {
		return "", &Error{Msg: fmt.Sprintf(
			"Config.AllowInsecureHTTP reaches loopback addresses only, not %q — anywhere "+
				"else the licence key crosses a network in the clear. A name other than "+
				"`localhost` is refused whatever it resolves to", parsed.Hostname())}
	}
	return trimmed, nil
}

// newHTTPClient returns a client that does NOT follow redirects.
//
// Every request this SDK makes carries the licence key — in the body of the
// challenge and the validate, in the Authorization header of the usage call.
// net/http follows up to ten redirects by default, and 307/308 re-send the body
// unchanged: a server answering one would hand the key to a host that passed
// none of the checks in CheckServerURL, a plain-HTTP one included.
//
// Returning http.ErrUseLastResponse rather than an error hands the redirect
// response back as-is, so the caller sees the 3xx and classifies it like any
// other unexpected status. The engine does not redirect; if it ever does, the
// answer is to point the client at the new address, not to let a response
// choose where the key goes.
func newHTTPClient(timeoutSeconds int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeoutSeconds) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// New builds a client, applying defaults and deriving the device hash.
func New(cfg Config) (*Client, error) {
	if cfg.ServerURL == "" || cfg.LicenseKey == "" || cfg.ProductSlug == "" {
		return nil, &Error{Msg: "ServerURL, LicenseKey and ProductSlug are required"}
	}
	// The development opt-ins weaken what the client accepts; none of them is
	// honoured in production, whatever URL it names.
	if err := refuseDevOptInsInProduction(cfg); err != nil {
		return nil, err
	}
	// Checked before anything is stored: the licence key must not be assigned
	// to a client that would send it over a transport that does not protect it.
	checkedURL, err := CheckServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP, cfg.isProduction())
	if err != nil {
		return nil, err
	}
	cfg.ServerURL = checkedURL
	if cfg.CacheDir == "" {
		home, _ := os.UserHomeDir()
		cfg.CacheDir = home + "/.sawabona_license_cache"
	}
	if cfg.OfflineGraceHours <= 0 {
		cfg.OfflineGraceHours = 72
	}
	if cfg.RetryAttempts <= 0 {
		cfg.RetryAttempts = 3
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 10
	}
	host, hostErr := os.Hostname()
	if hostErr != nil {
		host = "unknown"
	}
	dh := sha256.Sum256([]byte(cfg.ProductSlug + ":" + host))
	// Trust anchors: the caller's pinned keys, plus the built-in hosted-engine
	// keys when the URL names a hosted engine. A key the caller pinned under
	// the same kid is kept.
	trustedKeys, keysErr := ParseTrustedKeys(cfg.TrustedKeys)
	if keysErr != nil {
		return nil, keysErr
	}
	hosted, keysErr := ParseTrustedKeys(hostedTrustAnchors(cfg.ServerURL))
	if keysErr != nil {
		return nil, keysErr
	}
	for kid, key := range hosted {
		if _, pinned := trustedKeys[kid]; !pinned {
			trustedKeys[kid] = key
		}
	}
	// Strict by default, everywhere: a client with no trust anchor could never
	// verify an answer. Refuse to build it rather than run on TLS trust, unless
	// the caller opted into that for development.
	if len(trustedKeys) == 0 && !cfg.AllowUnsignedFallback {
		return nil, &Error{Msg: fmt.Sprintf("refusing to build a license client with no trust anchor "+
			"for %q: the keys built into this SDK (HostedTrustAnchors) cover the hosted engine (%s) "+
			"only, and a self-hosted engine signs with its own key. Pin it with "+
			"Config.TrustedKeys = map[string]string{kid: publicKeyB64}, read once from the engine's "+
			"GET /api/v1/catalog/public-key. For development only, Config.AllowUnsignedFallback=true "+
			"runs without one (refused in production)",
			cfg.ServerURL, strings.Join(HostedEngineHosts, ", "))}
	}
	return &Client{
		cfg:                          cfg,
		deviceHash:                   fmt.Sprintf("%x", dh[:]),
		http:                         newHTTPClient(cfg.TimeoutSeconds),
		trustedKeys:                  trustedKeys,
		allowUnsignedFallback:        cfg.AllowUnsignedFallback,
		insecureUnsignedOfflineCache: cfg.InsecureUnsignedOfflineCache,
	}, nil
}

// post sends a JSON body; returns (status, body). status 0 means transport error.
func (c *Client) post(url string, body any, bearer string) (int, []byte, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, nil
}

// decodeJWTClaims base64url-decodes the JWT payload (no signature check; the
// server signed it) and returns its claims.
func decodeJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, &Error{Msg: "malformed JWT"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// tolerate padded segments
		raw, err = base64.URLEncoding.DecodeString(parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4))
		if err != nil {
			return nil, &Error{Msg: "JWT payload not base64url"}
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, &Error{Msg: "JWT payload not JSON"}
	}
	return claims, nil
}

func strList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (c *Client) validateOnline() (*Validation, error) {
	// 1. challenge
	chReq := map[string]string{
		"license_key":  c.cfg.LicenseKey,
		"product_slug": c.cfg.ProductSlug,
		"device_hash":  c.deviceHash,
	}
	status, body, err := c.post(c.cfg.ServerURL+"/api/v1/geometric-proof/challenge", chReq, "")
	if err != nil {
		return nil, &Error{Msg: "transport error: " + err.Error()}
	}
	// A challenge-stage 400/401/403/404 is an AUTHORITATIVE license denial (bad
	// key / wrong product / device not permitted / no such license) — the server
	// refused before we ever computed a proof. Classify it as *LicenseInvalidError
	// so Validate() invalidates any cached entitlement IMMEDIATELY and does NOT
	// retry or fall back to a stale cache: a denied client must not keep running
	// on cache. Every OTHER non-2xx / transport error stays a plain *Error and so
	// keeps today's retry + offline-cache fallback (the server may be unreachable
	// / flapping, which is exactly what the offline grace window is for).
	if status == 400 || status == 401 || status == 403 || status == 404 {
		return nil, newRefusal(fmt.Sprintf("challenge request denied: HTTP %d: %s", status, string(body)), status, body)
	}
	if status < 200 || status >= 300 {
		return nil, &Error{Msg: fmt.Sprintf("challenge request failed: %d", status)}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // keep seed full-width (u64)
	var ch map[string]any
	if err := dec.Decode(&ch); err != nil {
		return nil, &Error{Msg: "invalid challenge JSON"}
	}
	cid, _ := ch["challenge_id"].(string)
	opsRaw, hasOps := ch["ops"]
	if cid == "" || !hasOps {
		return nil, &Error{Msg: "challenge missing required fields"}
	}
	var seed uint64
	if n, ok := ch["seed"].(json.Number); ok {
		fmt.Sscan(n.String(), &seed)
	}
	// Honour the server-advertised proof_version. The kernel hard-pins v1, so a
	// different advertised version means this client is too old — surface a clear
	// "upgrade client" error instead of silently sending v1 and getting an opaque
	// server rejection. (The C SDK forwards the server value to the kernel.)
	if n, ok := ch["proof_version"].(json.Number); ok {
		if pv, perr := n.Int64(); perr == nil && pv != proofVersion {
			return nil, &UpgradeRequiredError{
				Msg: fmt.Sprintf(
					"server requires proof_version %d but this client only supports %d; upgrade the Sawabona SDK",
					pv, proofVersion),
				ServerVersion: int(pv),
				ClientVersion: proofVersion,
			}
		}
	}
	// No target_set: the challenge does not announce the figure family; the
	// kernel derives it from the bootstrap secret. Reading
	// it here defaulted to "greek" — one of three families, so two proofs in
	// three were computed against the wrong one and refused.
	requireGPV, _ := ch["require_gpv"].(bool)
	opsJSON, _ := json.Marshal(opsRaw)

	// 2. proof via the kernel
	proof, gpv, err := computeProof(c.cfg.LicenseKey, c.deviceHash, cid, seed, string(opsJSON), requireGPV)
	if err != nil {
		return nil, &Error{Msg: err.Error()}
	}

	// 3. submit
	proofObj := map[string]string{"challenge_id": cid, "proof": proof}
	if gpv != "" {
		proofObj["gpv_proof"] = gpv
	}
	subReq := map[string]any{
		"license_key":  c.cfg.LicenseKey,
		"product_slug": c.cfg.ProductSlug,
		"client_id":    c.deviceHash,
		// The server binds the challenge to the device hash sent at challenge
		// time and rejects a validate without the matching fingerprint
		// (anti-replay across devices).
		"device_fingerprint": c.deviceHash,
		"proof":              proofObj,
	}
	status, body, err = c.post(c.cfg.ServerURL+"/api/v1/licenses/validate", subReq, "")
	if err != nil {
		return nil, &Error{Msg: "transport error: " + err.Error()}
	}
	// 404 included: an unknown licence answers 404 on validate — the engine's own e2e suite asserts it. Classifying it as retryable meant the SDK retried, gave up, and then SERVED THE CACHE: a licence deleted at the engine kept working for the whole offline grace period. The challenge stage already listed 404; only validate did not.
	if status == 400 || status == 401 || status == 403 || status == 404 {
		return nil, newRefusal(fmt.Sprintf("HTTP %d: %s", status, string(body)), status, body)
	}
	if status < 200 || status >= 300 {
		return nil, &Error{Msg: fmt.Sprintf("server returned status %d", status)}
	}
	var vr map[string]any
	if err := json.Unmarshal(body, &vr); err != nil {
		return nil, &Error{Msg: "invalid validation JSON"}
	}
	token, ok := vr["token"].(string)
	if !ok || token == "" {
		return nil, &Error{Msg: "validation response missing token"}
	}

	// Authoritative claims: prefer the Ed25519-signed entitlement (the only
	// artifact this client can cryptographically verify, against a pinned
	// public key). It supersedes the HS256 JWT and the unsigned body. Fall
	// back to JWT-decoded claims only when no key is pinned / the server isn't
	// signing yet (and enforce is off).
	var envelopeRaw []byte
	if e, ok := vr["signed_entitlement"]; ok && e != nil {
		envelopeRaw, _ = json.Marshal(e)
	}
	signed, err := c.verifySigned(envelopeRaw, entitlementNow(), cid, "", false)
	if err != nil {
		return nil, err
	}

	var features []string
	var plan, tier, planName string
	if signed != nil {
		features = signed.Features
		plan = signed.Plan
		tier = signed.Tier
		planName = signed.PlanName
	} else if claims, err := decodeJWTClaims(token); err == nil {
		features = strList(claims["features"])
		plan, _ = claims["plan"].(string)
		tier, _ = claims["tier"].(string)
		planName, _ = claims["plan_name"].(string)
	}

	v := &Validation{
		Valid: true, Status: "success", Token: token, Features: features,
		Source: "online", Plan: plan, Tier: tier, PlanName: planName,
		DeviceCount: numOr(vr["device_count"], -1), DeviceLimit: numOr(vr["device_limit"], -1),
	}
	c.grantOnline(token, features)
	signedLicenseID := ""
	if signed != nil {
		signedLicenseID = signed.LicenseID
	}
	c.saveCache(token, features, plan, tier, planName, vr, envelopeRaw, signedLicenseID)
	return v, nil
}

func numOr(v any, def int) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return def
}

// Validate runs the online-first flow with retry + cache fallback.
//
// A denial returns *LicenseInvalidError. A refusal — a denial, or a cached
// entitlement the SDK will not serve — clears the features before the cache
// files are deleted, and this client ignores the cache until an online
// validation succeeds. A failure to delete those files is set on the returned
// refusal as CacheCleanupError, never returned in its place.
//
// When neither the server nor a usable cache answers, the features are dropped
// too (HasFeature answers false) and TrackUsage keeps events locally, without
// sending them, until a validation succeeds again.
func (c *Client) Validate() (*Validation, error) {
	for attempt := 1; attempt <= c.cfg.RetryAttempts; attempt++ {
		v, err := c.validateOnline()
		if err == nil {
			return v, nil
		}
		if refusal, invalid := err.(*LicenseInvalidError); invalid {
			// The denial is what the caller gets, whatever the disk does.
			if cerr := c.revoke(); cerr != nil {
				refusal.CacheCleanupError = cerr
			}
			return nil, refusal
		}
		// Permanent, and not a licence refusal: retrying cannot make this build
		// newer, and serving the cache would hide the one thing the operator has
		// to do. The cache is left alone — the licence is not what is wrong.
		if _, upgrade := err.(*UpgradeRequiredError); upgrade {
			return nil, err
		}
		if attempt < c.cfg.RetryAttempts {
			backoff := math.Min(0.1*math.Pow(2, float64(attempt-1)), 30)
			time.Sleep(time.Duration(backoff * float64(time.Second)))
			continue
		}
		cv, cleanupErr := c.serveCache()
		if cv != nil {
			return cv, nil
		}
		// Neither the server nor a cache this client accepts said yes: what a
		// previous success granted must stop answering HasFeature with yes.
		c.dropAfterOutage()
		return nil, &Error{
			Msg:               fmt.Sprintf("license validation failed after %d attempts", c.cfg.RetryAttempts),
			CacheCleanupError: cleanupErr,
		}
	}
	return nil, &Error{Msg: "license validation failed"}
}

// replayOfflineUsage flushes usage buffered while offline to the keyless
// endpoint.
//
// Claim, send, acknowledge — never take-and-clear. The spool is emptied only
// for a bucket the server has taken; until then the bucket sits in the
// in-flight section on disk, so a crash mid-replay loses nothing and the
// re-send dedupes on the key it already carried.
//
// Each bucket carries a stable
// idempotency_key minted at buffering time and sent VERBATIM on the POST, so a
// response lost AFTER a server-side commit does not re-bill on retry (the server
// dedupes on UNIQUE(license_id, idempotency_key) and returns the original result
// without incrementing). On a failed replay the not-yet-acknowledged delta is
// re-buffered with the SAME key via accumulateDelta so nothing is lost and the
// retry stays idempotent. Best-effort: any transport/non-2xx failure leaves the
// delta buffered for the next attempt — a throttle (429 with no reason)
// included — with one exception. A 429 with reason "quota_exhausted" means the
// period's allowance cannot hold the event, so it can never be counted where it
// belongs: the bucket is retired from the spool and recorded for
// TakeDroppedUsage, instead of being replayed forever, filling the buffer, and
// after the reset being charged to a period it was never part of.
func (c *Client) replayOfflineUsage(bearer string) {
	usageURL := c.cfg.ServerURL + "/api/v1/licenses/usage"
	for evt, list := range c.claimUsageDeltas() {
		// Each bucket owns a distinct idempotency key and is replayed
		// INDEPENDENTLY — units of different keys are never combined. A
		// bucket whose replay fails is re-buffered VERBATIM under its own key so
		// a committed-but-lost replay dedupes on the next attempt.
		for _, d := range list {
			// Keyless: the licence is derived from the Bearer JWT — the
			// plaintext key never goes in the URL.
			status, data, err := c.post(usageURL, map[string]any{
				"units": d.Units, "event_type": evt, "idempotency_key": d.IdempotencyKey,
			}, bearer)
			if err == nil {
				if reason, resetsAt, refused := quotaRefusal(status, data); refused {
					c.acknowledgeDelta(evt, d.IdempotencyKey)
					c.droppedMu.Lock()
					c.dropped = append(c.dropped, DroppedUsage{
						EventType: evt, Units: d.Units, IdempotencyKey: d.IdempotencyKey,
						Reason: reason, ResetsAt: resetsAt,
					})
					c.droppedMu.Unlock()
					continue
				}
			}
			if err != nil || status < 200 || status >= 300 {
				c.releaseDelta(evt, d)
				continue
			}
			// Acknowledged, and only now removed. Everything between the claim
			// and this line is recoverable: the bucket is on disk, in flight,
			// under the key the server deduped on.
			c.acknowledgeDelta(evt, d.IdempotencyKey)
		}
	}
}

// TrackUsage records a usage event; on transport failure it stores the delta
// locally and returns a Usage with Status=="offline".
//
// The metadata argument is kept for signature compatibility but is not part of
// the keyless usage contract, so it is not sent to the server.
func (c *Client) TrackUsage(eventType string, quantity int, metadata map[string]string) (*Usage, error) {
	_ = metadata
	// Stamp the live event with its own idempotency key. If the response is lost
	// AFTER the server commits (transport error below), the delta is re-buffered
	// under this SAME key, so the eventual replay dedupes instead of re-billing.
	idemKey := newIdempotencyKey()
	if c.isAwaitingRevalidation() {
		// The last Validate found neither server nor usable cache: the cached
		// token is not this client's to send. Keep the event for the replay
		// after the next successful validation.
		if rerr := c.accumulateDelta(eventType, quantity, idemKey); rerr != nil {
			return nil, &Error{Msg: fmt.Sprintf(
				"usage could not be tracked: the licence awaits revalidation AND the event "+
					"could not be recorded locally (%v), so it is lost unless you retry it", rerr)}
		}
		return &Usage{Status: "offline", Message: "Usage tracked locally", CurrentUsage: -1, UsageLimit: -1}, nil
	}
	bearer := c.bearerToken()
	// Replay-and-clear buffered offline usage before the live event.
	c.replayOfflineUsage(bearer)
	body := map[string]any{"units": quantity, "event_type": eventType, "idempotency_key": idemKey}
	// Keyless usage endpoint: the licence is derived from the Bearer JWT
	// (validate-issued token) — the plaintext key never goes in the URL.
	usageURL := c.cfg.ServerURL + "/api/v1/licenses/usage"
	status, data, err := c.post(usageURL, body, bearer)
	if err != nil {
		// "Tracked locally" used to be returned whatever happened, including
		// when nothing had been written. The caller then dropped an event it
		// believed was safe.
		if rerr := c.accumulateDelta(eventType, quantity, idemKey); rerr != nil {
			return nil, &Error{Msg: fmt.Sprintf(
				"usage could not be tracked: the server is unreachable AND the event "+
					"could not be recorded locally (%v), so it is lost unless you retry it", rerr)}
		}
		return &Usage{Status: "offline", Message: "Usage tracked locally", CurrentUsage: -1, UsageLimit: -1}, nil
	}
	if reason, resetsAt, refused := quotaRefusal(status, data); refused {
		// Nothing was counted, and the event is not buffered: it can never be
		// counted in this period.
		msg := "usage quota exhausted for the current billing period"
		if !resetsAt.IsZero() {
			msg += "; the allowance resets at " + resetsAt.Format(time.RFC3339)
		}
		return nil, &QuotaExhaustedError{Msg: msg, Reason: reason, ResetsAt: resetsAt}
	}
	if status == 401 || status == 403 {
		return nil, &Error{Msg: fmt.Sprintf("usage tracking authorization failed: %d", status)}
	}
	if status < 200 || status >= 300 {
		return nil, &Error{Msg: fmt.Sprintf("usage tracking failed: %d", status)}
	}
	var j map[string]any
	json.Unmarshal(data, &j)
	u := &Usage{Status: "ok", CurrentUsage: -1, UsageLimit: -1}
	if s, ok := j["status"].(string); ok {
		u.Status = s
	}
	if m, ok := j["message"].(string); ok {
		u.Message = m
	}
	u.CurrentUsage = numOr(j["current_usage"], -1)
	u.UsageLimit = numOr(j["usage_limit"], -1)
	return u, nil
}

// signedLimitForEvent names which signed limit an event type is measured
// against. The engine signs entitlements.limits; anything not named here has no
// signed limit and the answer is no.
var signedLimitForEvent = map[string]string{
	"api_call": "api_calls_month", "api_calls": "api_calls_month",
	"device": "devices", "devices": "devices",
}

// CheckQuota is an optimistic local pre-check: can quantity more units of
// eventType fit under the signed limit, as far as this client knows?
//
// This is not the engine's answer. It compares the signed monthly limit with
// the usage this client has buffered offline and not yet sent. It does not know
// what the engine has already counted this period — usage sent and acknowledged
// earlier, usage from other devices — nor that the month rolled over. So it can
// answer true to an event the engine will refuse. The engine's 429
// quota_exhausted on TrackUsage is the decision; use this to skip work that is
// certainly over the limit, never to prove there is room.
//
// The allowance comes from the SIGNED entitlement, never from the cache file's
// own Quota: that file is sealed with a key derivable on this machine, so the
// number deciding a limit was the limited party's to edit. The envelope is
// re-verified exactly as an offline validation re-verifies it, and the limit is
// read from entitlements.limits. Fails closed when nothing signed says what
// this licence may do.
func (c *Client) CheckQuota(eventType string, quantity int) bool {
	if c.cacheIsRejected() {
		return false // refused by this client; only an online validation lifts it
	}
	entry := c.loadCache()
	if entry == nil {
		return false
	}
	claims, err := c.verifySigned(entry.SignedEntitlement, entitlementNow(), "", entry.LicenseID, true)
	if err != nil || claims == nil || claims.Entitlements == nil {
		return false
	}
	limitName, named := signedLimitForEvent[eventType]
	if !named {
		return false
	}
	limit, present := claims.Entitlements.Limits[limitName]
	if !present {
		return false
	}
	if limit == nil {
		return true // signed as unlimited
	}
	// Sum every pending bucket of every event type that shares this signed
	// limit — each holds units under its own idempotency key; together
	// they are the buffered usage not yet flushed. "api_call" and "api_calls"
	// are one allowance: usage buffered under either spelling counts against
	// it. Each bucket keeps its spelling and its key; only the sum reads
	// across them, and the replay is untouched.
	used := 0
	for alias, shared := range signedLimitForEvent {
		if shared != limitName {
			continue
		}
		for _, d := range entry.UsageDeltas[alias] {
			used += d.Units
		}
	}
	return used+quantity <= int(*limit)
}

// HasFeature reports whether the last successful validation granted feature.
func (c *Client) HasFeature(feature string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, f := range c.features {
		if f == feature {
			return true
		}
	}
	return false
}

// newRefusal builds a LicenseInvalidError carrying the engine's own envelope.
//
// Read with the shared envelope rule (internal/envelope): Detail is the
// engine's message, else the legacy error sentence; Reason is the stable
// machine code a caller branches on, and error (a generic code such as
// "bad_request" on the current envelope) is never taken for either. A body
// that is not the envelope yields the message alone — absent is honest, and a
// fabricated code would be branched on.
func newRefusal(msg string, status int, body []byte) *LicenseInvalidError {
	r := envelope.Read(body)
	return &LicenseInvalidError{Msg: msg, StatusCode: status, Detail: r.Sentence, Reason: r.Reason}
}
