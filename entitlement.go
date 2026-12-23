package sawabona

// Client-side verification of the Ed25519 signed entitlement envelope.
//
// The validation response carries two integrity artifacts:
//
//   - token — an HS256 JWT. Symmetric: only the server (holding the secret)
//     can verify it. This client has no secret and must never ship one, so it
//     cannot cryptographically verify the JWT — online it trusts TLS.
//   - signed_entitlement — an Ed25519-signed envelope. Asymmetric: this client
//     verifies it against a build-time-pinned public key, no secret required.
//     This is the real integrity anchor.
//
// The verifier runs both online AND on cache load — verifying a cached
// envelope is what closes the forgeable-offline-cache-seal gap.
//
// There is deliberately no "alg" field on the envelope: the algorithm is
// fixed Ed25519, removing the JWT algorithm-confusion attack surface.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// entitlementNow is the instant a signed entitlement's nbf/exp are checked
// against. The wall clock, always, outside tests: the shared conformance
// vectors are signed for a fixed instant (their `now`), and a test that cannot
// name that instant can only re-sign the claims — at which point it is no
// longer running the vectors.
var entitlementNow = func() int64 { return time.Now().Unix() }

// EntitlementSchemaVersion is the signed-payload format version this SDK speaks.
const EntitlementSchemaVersion = 1

// EntitlementTokenType is the fixed discriminator embedded in the payload.
const EntitlementTokenType = "entitlement_v1"

// LicenseKeyBindingDomain is the domain separator for LicenseKeyDigest. A
// separator, and not a bare sha256(key), so the value compared here is not the
// same string as the key_hash the engine stores: the digest sits in an artifact
// the licence holder keeps on disk and must not double as the stored
// credential hash.
const LicenseKeyBindingDomain = "sawabona-entitlement-key-binding:v1:"

// LicenseKeyDigest is the digest binding a signed entitlement to the licence
// key presented.
//
// Every other identity claim names something the holder can also read off
// somebody else's envelope. The license_id a cached envelope was compared
// against came out of the cache file beside it, and that file is written
// locally — so an envelope lifted from another licence's cache, copied with its
// license_id line, verified perfectly and was served. This digest is derived
// from the key the client is CONFIGURED with, so a transplanted envelope names
// a key the client does not hold.
//
// Every SDK computes the same string: lowercase hex SHA-256 over
// LicenseKeyBindingDomain concatenated with the licence key.
func LicenseKeyDigest(licenseKey string) string {
	sum := sha256.Sum256([]byte(LicenseKeyBindingDomain + licenseKey))
	return hex.EncodeToString(sum[:])
}

// SignedEntitlement is the Ed25519-signed envelope (server response / cache).
type SignedEntitlement struct {
	SchemaVersion int    `json:"schema_version"`
	Kid           string `json:"kid"`
	PayloadB64    string `json:"payload_b64"`
	Signature     string `json:"signature"`
}

// EntitlementClaims are the signed claims recovered from a verified payload.
type EntitlementClaims struct {
	SchemaVersion int    `json:"schema_version"`
	TokenType     string `json:"token_type"`
	Kid           string `json:"kid"`
	LicenseID     string `json:"license_id"`
	TenantID      string `json:"tenant_id"`
	ProductSlug   string `json:"product_slug"`
	Plan          string `json:"plan"`
	// Tier is the commercial LEVEL ("tier0".."tier3"). Empty on envelopes
	// signed before the field existed — empty means UNKNOWN, never a level
	// inferred from how the slug is spelled.
	Tier           string   `json:"tier"`
	PlanName       string   `json:"plan_name"`
	Features       []string `json:"features"`
	DeviceHash     string   `json:"device_hash"`
	ChallengeNonce string   `json:"challenge_nonce"`
	// LicenseKeyDigest binds the envelope to the licence KEY, not merely the
	// licence row's id. Empty only on envelopes signed before the field
	// existed — an offline envelope without it is refused.
	LicenseKeyDigest string `json:"license_key_digest"`
	// Entitlements carries the plan's features and the numeric limits the
	// engine SIGNED. CheckQuota reads its limits: the cache file's own `quota`
	// is sealed with a key derivable on the machine being limited, so the
	// number that decided an allowance was the user's to edit.
	Entitlements *SignedEntitlements `json:"entitlements,omitempty"`
	JTI          string              `json:"jti"`
	IAT          int64               `json:"iat"`
	NBF          int64               `json:"nbf"`
	EXP          int64               `json:"exp"`
}

// SignedEntitlements is the signed projection of a plan: its features and its
// numeric limits. A limit PRESENT and null means "unlimited"; a limit that is
// absent means nothing signed says what this event may do, and the caller must
// fail closed rather than fall back to an unsigned number.
type SignedEntitlements struct {
	Features []string          `json:"features"`
	Limits   map[string]*int64 `json:"limits"`
}

// ParseTrustedKeys turns a {kid -> base64 pubkey} pin map into verifiers, the
// keys VerifyEntitlement and VerifyOfflineToken take.
// Pin the publisher's key(s) at build/init time; ship more than one to allow
// rotation. Never fetch the key from the server — when the adversary is the
// client operator, a fetched key is no trust anchor.
func ParseTrustedKeys(pins map[string]string) (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey, len(pins))
	for kid, b64 := range pins {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, &Error{Msg: fmt.Sprintf("bad pinned key base64 for kid %q: %v", kid, err)}
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, &Error{Msg: fmt.Sprintf(
				"pinned Ed25519 key for kid %q must be %d bytes, got %d",
				kid, ed25519.PublicKeySize, len(raw))}
		}
		keys[kid] = ed25519.PublicKey(raw)
	}
	return keys, nil
}

// VerifyEntitlement verifies a signed-entitlement envelope (raw JSON bytes)
// against the pinned keys and the wall clock (now, unix seconds). It returns
// the claims on success; every failure is an authoritative *LicenseInvalidError
// denial — callers MUST NOT fall back to the unsigned body or a cached value.
func VerifyEntitlement(envelopeRaw []byte, keys map[string]ed25519.PublicKey, now int64) (*EntitlementClaims, error) {
	var env SignedEntitlement
	if err := json.Unmarshal(envelopeRaw, &env); err != nil {
		return nil, &LicenseInvalidError{Msg: "malformed entitlement envelope: " + err.Error()}
	}

	if env.SchemaVersion != EntitlementSchemaVersion {
		return nil, &LicenseInvalidError{Msg: fmt.Sprintf(
			"unsupported entitlement schema_version %d (this SDK speaks %d)",
			env.SchemaVersion, EntitlementSchemaVersion)}
	}

	// Unknown kid -> denial (never "skip the check").
	pub, ok := keys[env.Kid]
	if !ok {
		return nil, &LicenseInvalidError{Msg: fmt.Sprintf("no pinned public key for kid %q", env.Kid)}
	}

	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, &LicenseInvalidError{Msg: "bad signature base64: " + err.Error()}
	}
	payload, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return nil, &LicenseInvalidError{Msg: "bad payload base64: " + err.Error()}
	}

	if !ed25519.Verify(pub, payload, sig) {
		return nil, &LicenseInvalidError{Msg: "entitlement signature verification failed"}
	}

	var claims EntitlementClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, &LicenseInvalidError{Msg: "malformed entitlement payload: " + err.Error()}
	}

	// The signed copies are authoritative — reject a swapped envelope.
	if claims.SchemaVersion != env.SchemaVersion {
		return nil, &LicenseInvalidError{Msg: "entitlement schema_version mismatch"}
	}
	if claims.Kid != env.Kid {
		return nil, &LicenseInvalidError{Msg: "entitlement kid mismatch between envelope and signed payload"}
	}
	if claims.TokenType != EntitlementTokenType {
		return nil, &LicenseInvalidError{Msg: fmt.Sprintf("unexpected entitlement token_type %q", claims.TokenType)}
	}

	// Authenticity != currency: enforce the temporal window. Reject an expired
	// entitlement even within an offline grace window — the grace window
	// replays a cached token and exp is what bounds that replay.
	if now < claims.NBF {
		return nil, &LicenseInvalidError{Msg: fmt.Sprintf("entitlement not yet valid (nbf=%d, now=%d)", claims.NBF, now)}
	}
	if now >= claims.EXP {
		return nil, &LicenseInvalidError{Msg: fmt.Sprintf("entitlement expired (exp=%d, now=%d)", claims.EXP, now)}
	}

	return &claims, nil
}

// verifySigned applies the client's pinned-key policy to an optional envelope.
//
//   - No trust anchor      -> (nil, nil): only reachable with the development
//     opt-in AllowUnsignedFallback (New refuses it otherwise), so the caller
//     falls back to TLS-trust.
//   - Key pinned + present  -> verify; bad sig/kid/exp/device -> (nil, err).
//   - Key pinned + absent   -> (nil, err) by default: refusing to silently
//     downgrade to unsigned is the point of pinning a key. Only the
//     development opt-in allowUnsignedFallback turns this back into (nil, nil).
//
// assertEntitlementIsOurs refuses a validly-signed entitlement that is not THIS
// one. The engine signs who it is for; only DeviceHash was compared, and only
// when present, so an envelope signed without one worked on every machine at
// once and one lifted from another licence's cache file was served here.
//
// challengeNonce is the challenge in flight (online only); expectLicenseID binds
// a CACHED envelope to the licence its entry was written for. A claim that is
// missing is a denial: skipping a comparison that cannot be made accepts
// exactly the envelope an attacker can supply.
func (c *Client) assertEntitlementIsOurs(claims *EntitlementClaims, challengeNonce, expectLicenseID string, requireKeyBinding bool) error {
	for name, value := range map[string]string{
		"license_id":   claims.LicenseID,
		"tenant_id":    claims.TenantID,
		"product_slug": claims.ProductSlug,
		"jti":          claims.JTI,
	} {
		if value == "" {
			return &LicenseInvalidError{Msg: fmt.Sprintf(
				"entitlement carries no %s — refusing an entitlement whose identity cannot be checked", name)}
		}
	}
	if claims.ProductSlug != c.cfg.ProductSlug {
		return &LicenseInvalidError{Msg: fmt.Sprintf(
			"entitlement is for another product (%s, not %s)", claims.ProductSlug, c.cfg.ProductSlug)}
	}
	if claims.DeviceHash == "" {
		return &LicenseInvalidError{Msg: "entitlement is not bound to a device"}
	}
	if claims.DeviceHash != c.deviceHash {
		return &LicenseInvalidError{Msg: "entitlement is bound to a different device"}
	}
	if challengeNonce != "" {
		// Anti-replay: the engine signs the challenge it consumed, so an
		// entitlement from an earlier exchange cannot answer this one.
		if claims.ChallengeNonce == "" {
			return &LicenseInvalidError{Msg: "entitlement is not bound to a challenge"}
		}
		if claims.ChallengeNonce != challengeNonce {
			return &LicenseInvalidError{Msg: "entitlement answers a different challenge"}
		}
	}
	// Anti-transplant: the entitlement names the licence KEY it was issued for,
	// and the comparison is made every time the claim is there — online and
	// offline alike. Everything above compares the envelope against something
	// the holder can also copy; this compares it against the key THIS client is
	// configured with, which a transplanted envelope cannot name.
	if claims.LicenseKeyDigest != "" {
		if claims.LicenseKeyDigest != LicenseKeyDigest(c.cfg.LicenseKey) {
			return &LicenseInvalidError{Msg: "entitlement was issued for another licence key"}
		}
	} else if requireKeyBinding {
		// Refused OFFLINE, where the only other anchor is the cache document —
		// written locally, and transplantable whole. Online the engine answered
		// the key we just sent it, so an envelope from an engine that does not
		// sign the field yet is still tolerated there.
		return &LicenseInvalidError{Msg: "cached entitlement carries no licence-key binding — " +
			"refusing an offline envelope that cannot be tied to the configured key"}
	}
	// Kept as defence in depth, never as the sole identity: this value comes out
	// of the cache document beside the envelope, and that document is local.
	if expectLicenseID != "" && claims.LicenseID != expectLicenseID {
		return &LicenseInvalidError{Msg: "cached entitlement belongs to another licence"}
	}
	return nil
}

func (c *Client) verifySigned(envelopeRaw []byte, now int64, challengeNonce, expectLicenseID string, requireKeyBinding bool) (*EntitlementClaims, error) {
	if len(c.trustedKeys) == 0 {
		return nil, nil // no trust anchor (development opt-in) -> TLS-trust
	}
	if len(envelopeRaw) > 0 {
		claims, err := VerifyEntitlement(envelopeRaw, c.trustedKeys, now)
		if err != nil {
			return nil, err
		}
		if err := c.assertEntitlementIsOurs(claims, challengeNonce, expectLicenseID, requireKeyBinding); err != nil {
			return nil, err
		}
		return claims, nil
	}
	// Key pinned but no signed entitlement — downgrade attempt or an engine not
	// signing yet. Fail closed unless the development opt-in is set.
	if c.allowUnsignedFallback {
		return nil, nil
	}
	return nil, &LicenseInvalidError{Msg: "server returned no signed entitlement but a public key is pinned " +
		"— refusing to downgrade to unsigned (Config.AllowUnsignedFallback accepts it, in development only)"}
}
