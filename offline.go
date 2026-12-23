package sawabona

// Verifying an offline licence token with no network at all.
//
// The engine issues it to POST /api/v1/licenses/{id}/offline-token (an
// operator) or POST /api/v1/licenses/self/offline-token (the holder, where the
// plan allows): one JSON envelope, {schema_version, payload_b64, signature,
// kid}, whose signature is Ed25519 over the decoded bytes of payload_b64. The
// product owner's registered key signs it, or the engine's catalogue key when
// the owner registered none; kid names which.
//
// This file needs nothing but the bytes, the pinned keys and the time. It
// opens no connection and uses no Client.
//
// The keys are the caller's, passed in code. Never read them from a file or the
// environment the holder controls, and never fetch them: on a machine the
// holder owns, a key the program obtains at run time is no anchor.
//
// Every Sawabona SDK runs the same checks in the same order, and all are held
// to sawabona/docs/security/offline_token_kat.json.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// OfflineTokenSchemaVersion is the envelope and payload schema_version this
// SDK reads.
const OfflineTokenSchemaVersion = 1

// OfflineTokenType is the payload's token_type.
const OfflineTokenType = "offline_license_token_v1"

// OfflineClockSkew is how far now may be before issued_at and still be
// accepted: a machine clock a few minutes behind the engine's must not refuse
// a fresh token.
const OfflineClockSkew = 300 * time.Second

// OfflineTokenMaxBytes is the largest envelope read. An engine envelope is
// under 2 KiB.
const OfflineTokenMaxBytes = 64 * 1024

// The stable refusal codes. Never reworded once published.
const (
	// OfflineTokenUnreadable: not an envelope this SDK can read — too large,
	// not UTF-8, not JSON, a field missing or of the wrong type, base64 that is
	// not canonical, a payload that is not a JSON object, or a timestamp that
	// is not YYYY-MM-DDTHH:MM:SSZ.
	OfflineTokenUnreadable = "offline_token_unreadable"
	// OfflineTokenUnknownKey: kid names no key the caller pinned.
	OfflineTokenUnknownKey = "offline_token_unknown_key"
	// OfflineTokenSignatureInvalid: the signature does not verify over the
	// payload with that key.
	OfflineTokenSignatureInvalid = "offline_token_signature_invalid"
	// OfflineTokenUnsupported: a schema_version other than 1, or a token_type
	// other than offline_license_token_v1.
	OfflineTokenUnsupported = "offline_token_unsupported"
	// OfflineTokenWrongProduct: the token is for another product.
	OfflineTokenWrongProduct = "offline_token_wrong_product"
	// OfflineTokenNotYetValid: now is more than OfflineClockSkew before
	// issued_at.
	OfflineTokenNotYetValid = "offline_token_not_yet_valid"
	// OfflineTokenExpired: now is at or after expires_at.
	OfflineTokenExpired = "offline_token_expired"
)

// OfflineRefusals lists every refusal code, in the order the checks run.
var OfflineRefusals = []string{
	OfflineTokenUnreadable,
	OfflineTokenUnknownKey,
	OfflineTokenSignatureInvalid,
	OfflineTokenUnsupported,
	OfflineTokenWrongProduct,
	OfflineTokenNotYetValid,
	OfflineTokenExpired,
}

// OfflineTokenRefused is a refused offline token: Reason is the code to branch
// on (one of OfflineRefusals), Message a sentence to show.
type OfflineTokenRefused struct {
	Reason  string
	Message string
}

func (e *OfflineTokenRefused) Error() string {
	return fmt.Sprintf("%s (%s)", e.Message, e.Reason)
}

func refuseOffline(reason, format string, args ...any) error {
	return &OfflineTokenRefused{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// OfflineLicence is a verified offline token's payload. Times are UTC.
type OfflineLicence struct {
	// Kid is the key that signed it.
	Kid       string
	LicenseID string
	// LicenseKeyHash is the SHA-256 hex of the licence key, for a product that
	// also holds the key.
	LicenseKeyHash string
	TenantID       string
	ProductSlug    string
	PlanSlug       string
	Tier           string
	IssuedAt       time.Time
	ExpiresAt      time.Time
	// Scope is what of the product the licence covers, in the vendor's words.
	// nil means all of it; the product decides what a word opens.
	Scope []string
	// Metadata is the vendor's own key-value pairs. Empty, never nil, when the
	// token carries none.
	Metadata map[string]string
	// Quantity is how many of the product the licence grants, at least 1. nil
	// when the token says nothing.
	Quantity *int32
	// MaxActivations is how many machines the licence may run on: the
	// engine's "Max activations", signed for a licence that counts machines,
	// at least 1. nil when the token states no ceiling, as every token issued
	// before the field did. The SDK counts nothing against it; the product
	// does.
	MaxActivations *int32
}

var offlinePayloadStrings = []string{
	"license_id",
	"license_key_hash",
	"tenant_id",
	"product_slug",
	"plan_slug",
	"tier",
	"issued_at",
	"expires_at",
}

// jsonString decodes raw as a JSON string; ok is false for any other type,
// null included.
func jsonString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// jsonUint64 decodes raw as a JSON integer literal that is not negative and
// fits 64 bits. A fraction, an exponent, a sign, a bool or a string is not.
func jsonUint64(raw json.RawMessage) (uint64, bool) {
	raw = bytes.TrimSpace(raw)
	if !jsonDigits(raw) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	return n, err == nil
}

func jsonDigits(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// jsonAbsent reports whether a field is missing or null.
func jsonAbsent(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

// strictJSON refuses what encoding/json would accept by changing the
// document: a key written twice in one object, at any depth (it keeps the last
// value, so the first one the signer saw is not the one read), and an escaped
// lone surrogate (it substitutes U+FFFD). Both are unreadable in every SDK.
func strictJSON(raw []byte) error {
	if err := loneSurrogate(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// One entry per open container: the keys seen, nil for an array.
	var stack []map[string]bool
	expectKey := func() bool {
		return len(stack) > 0 && stack[len(stack)-1] != nil
	}
	// Inside an object, tokens alternate key, value; a nested container is
	// one value.
	var afterKey []bool
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		inObject := expectKey()
		isKey := inObject && !afterKey[len(afterKey)-1]
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				if inObject {
					afterKey[len(afterKey)-1] = false
				}
				stack = append(stack, map[string]bool{})
				afterKey = append(afterKey, false)
			case '[':
				if inObject {
					afterKey[len(afterKey)-1] = false
				}
				stack = append(stack, nil)
				afterKey = append(afterKey, false)
			default:
				stack = stack[:len(stack)-1]
				afterKey = afterKey[:len(afterKey)-1]
			}
		default:
			if isKey {
				key := v.(string)
				seen := stack[len(stack)-1]
				if seen[key] {
					return fmt.Errorf("the key %q is written twice", key)
				}
				seen[key] = true
				afterKey[len(afterKey)-1] = true
			} else if inObject {
				afterKey[len(afterKey)-1] = false
			}
		}
	}
}

// loneSurrogate finds a \uD800-\uDFFF escape inside a JSON string that is not
// a high surrogate followed at once by an escaped low one.
func loneSurrogate(raw []byte) error {
	hex4 := func(i int) (int, bool) {
		if i+4 > len(raw) {
			return 0, false
		}
		n, err := strconv.ParseUint(string(raw[i:i+4]), 16, 16)
		return int(n), err == nil
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return nil // malformed; the decoder reports it
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			u, ok := hex4(i + 2)
			if !ok {
				return nil
			}
			i += 5
			switch {
			case u >= 0xDC00 && u <= 0xDFFF:
				return fmt.Errorf("a lone surrogate escape \\u%04X", u)
			case u >= 0xD800 && u <= 0xDBFF:
				low, ok := 0, false
				if i+2 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
					low, ok = hex4(i + 3)
				}
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return fmt.Errorf("a lone surrogate escape \\u%04X", u)
				}
				i += 6
			}
		}
	}
	return nil
}

// decodeStdBase64 is canonical standard base64 with padding, and nothing
// else: Go's decoder skips CR and LF, which the other SDKs refuse, and Strict
// refuses unused trailing bits that are not zero.
func decodeStdBase64(s string) ([]byte, bool) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// VerifyOfflineToken verifies an offline token and returns its payload.
//
// envelope is the file's bytes. keys are the pinned keys, kid to public key
// (ParseTrustedKeys builds them from base64). productSlug is the product this
// build is. now is the current time; the machine's clock is the only one an
// air-gapped site has.
//
// The checks run in this order and the first failure is returned as an
// *OfflineTokenRefused: the envelope is readable, kid is pinned, the signature
// verifies, the versions and type are this SDK's, the payload is complete, the
// product matches, and now is inside [issued_at - 300 s, expires_at).
func VerifyOfflineToken(envelope []byte, keys map[string]ed25519.PublicKey, productSlug string, now time.Time) (*OfflineLicence, error) {
	if len(envelope) > OfflineTokenMaxBytes {
		return nil, refuseOffline(OfflineTokenUnreadable,
			"the token is %d bytes, over the %d read", len(envelope), OfflineTokenMaxBytes)
	}
	if !utf8.Valid(envelope) {
		return nil, refuseOffline(OfflineTokenUnreadable, "not an offline-token envelope: not UTF-8")
	}
	if err := strictJSON(envelope); err != nil {
		return nil, refuseOffline(OfflineTokenUnreadable, "not an offline-token envelope: %v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(envelope, &env); err != nil {
		return nil, refuseOffline(OfflineTokenUnreadable, "not an offline-token envelope: %v", err)
	}
	envVersion, versionOK := jsonUint64(env["schema_version"])
	payloadB64, ok1 := jsonString(env["payload_b64"])
	signatureB64, ok2 := jsonString(env["signature"])
	kid, ok3 := jsonString(env["kid"])
	if !versionOK || !ok1 || !ok2 || !ok3 {
		return nil, refuseOffline(OfflineTokenUnreadable,
			"not an offline-token envelope: schema_version, payload_b64, signature and kid are required")
	}

	payloadBytes, ok := decodeStdBase64(payloadB64)
	if !ok {
		return nil, refuseOffline(OfflineTokenUnreadable, "payload_b64 is not base64")
	}
	signature, ok := decodeStdBase64(signatureB64)
	if !ok || len(signature) != ed25519.SignatureSize {
		return nil, refuseOffline(OfflineTokenUnreadable, "signature is not 64 bytes of base64")
	}

	key, ok := keys[kid]
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, refuseOffline(OfflineTokenUnknownKey, "no pinned key for kid %q", kid)
	}
	if !ed25519.Verify(key, payloadBytes, signature) {
		return nil, refuseOffline(OfflineTokenSignatureInvalid,
			"the signature does not verify with key %q", kid)
	}

	if !utf8.Valid(payloadBytes) {
		return nil, refuseOffline(OfflineTokenUnreadable, "the signed payload is not a token: not UTF-8")
	}
	if err := strictJSON(payloadBytes); err != nil {
		return nil, refuseOffline(OfflineTokenUnreadable, "the signed payload is not a token: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, refuseOffline(OfflineTokenUnreadable, "the signed payload is not a token: %v", err)
	}
	payloadVersion, hasVersion := payload["schema_version"]
	tokenTypeRaw, hasType := payload["token_type"]
	if !hasVersion || !hasType {
		return nil, refuseOffline(OfflineTokenUnreadable, "the signed payload is not a token")
	}
	// A JSON integer equal to 1 has one spelling: leading zeros are not JSON.
	if envVersion != OfflineTokenSchemaVersion ||
		!bytes.Equal(bytes.TrimSpace(payloadVersion), []byte("1")) {
		return nil, refuseOffline(OfflineTokenUnsupported,
			"schema_version %d / %s (this SDK reads %d)",
			envVersion, bytes.TrimSpace(payloadVersion), OfflineTokenSchemaVersion)
	}
	if tokenType, ok := jsonString(tokenTypeRaw); !ok || tokenType != OfflineTokenType {
		return nil, refuseOffline(OfflineTokenUnsupported,
			"token_type %s is not %s", bytes.TrimSpace(tokenTypeRaw), OfflineTokenType)
	}

	fields := make(map[string]string, len(offlinePayloadStrings))
	var missing []string
	for _, name := range offlinePayloadStrings {
		s, ok := jsonString(payload[name])
		if !ok {
			missing = append(missing, name)
			continue
		}
		fields[name] = s
	}
	var scope []string
	if raw := bytes.TrimSpace(payload["scope"]); !jsonAbsent(raw) {
		var words []json.RawMessage
		scopeOK := raw[0] == '[' && json.Unmarshal(raw, &words) == nil
		scope = make([]string, 0, len(words))
		for _, w := range words {
			s, ok := jsonString(w)
			if !ok {
				scopeOK = false
				break
			}
			scope = append(scope, s)
		}
		if !scopeOK {
			missing = append(missing, "scope")
		}
	}
	metadata := map[string]string{}
	if raw := bytes.TrimSpace(payload["metadata"]); !jsonAbsent(raw) {
		var entries map[string]json.RawMessage
		metadataOK := raw[0] == '{' && json.Unmarshal(raw, &entries) == nil
		for k, v := range entries {
			s, ok := jsonString(v)
			if !ok {
				metadataOK = false
				break
			}
			metadata[k] = s
		}
		if !metadataOK {
			missing = append(missing, "metadata")
		}
	}
	quantity, ok := offlineCount(payload["quantity"])
	if !ok {
		missing = append(missing, "quantity")
	}
	maxActivations, ok := offlineCount(payload["max_activations"])
	if !ok {
		missing = append(missing, "max_activations")
	}
	if len(missing) > 0 {
		return nil, refuseOffline(OfflineTokenUnreadable,
			"the signed payload is incomplete: %s", strings.Join(missing, ", "))
	}
	issuedAt, ok := parseOfflineUTC(fields["issued_at"])
	if !ok {
		return nil, refuseOffline(OfflineTokenUnreadable,
			"issued_at %q is not YYYY-MM-DDTHH:MM:SSZ", fields["issued_at"])
	}
	expiresAt, ok := parseOfflineUTC(fields["expires_at"])
	if !ok {
		return nil, refuseOffline(OfflineTokenUnreadable,
			"expires_at %q is not YYYY-MM-DDTHH:MM:SSZ", fields["expires_at"])
	}

	if fields["product_slug"] != productSlug {
		return nil, refuseOffline(OfflineTokenWrongProduct,
			"the token is for %q, this is %q", fields["product_slug"], productSlug)
	}
	nowUnix := now.Unix()
	if nowUnix < issuedAt.Unix()-int64(OfflineClockSkew/time.Second) {
		return nil, refuseOffline(OfflineTokenNotYetValid,
			"the token is valid from %s; check this machine's clock", fields["issued_at"])
	}
	if nowUnix >= expiresAt.Unix() {
		return nil, refuseOffline(OfflineTokenExpired, "the token expired at %s", fields["expires_at"])
	}

	return &OfflineLicence{
		Kid:            kid,
		LicenseID:      fields["license_id"],
		LicenseKeyHash: fields["license_key_hash"],
		TenantID:       fields["tenant_id"],
		ProductSlug:    fields["product_slug"],
		PlanSlug:       fields["plan_slug"],
		Tier:           fields["tier"],
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
		Scope:          scope,
		Metadata:       metadata,
		Quantity:       quantity,
		MaxActivations: maxActivations,
	}, nil
}

// offlineCount reads a count the way quantity and max_activations are read:
// absent or null is none (nil, true), a whole number from 1 to MaxInt32 is
// that number, and anything else is unreadable (nil, false), never "no limit".
func offlineCount(field json.RawMessage) (*int32, bool) {
	raw := bytes.TrimSpace(field)
	if jsonAbsent(raw) {
		return nil, true
	}
	n, err := strconv.ParseInt(string(raw), 10, 32)
	if !jsonDigits(raw) || err != nil || n < 1 {
		return nil, false
	}
	q := int32(n)
	return &q, true
}

// parseOfflineUTC reads YYYY-MM-DDTHH:MM:SSZ, the one form the engine writes.
// Any other form, or a field out of range (year 0000, month 13, February 30,
// hour 24, second 60), is refused.
func parseOfflineUTC(s string) (time.Time, bool) {
	if len(s) != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' ||
		s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return time.Time{}, false
	}
	num := func(from, to int) (int, bool) {
		n := 0
		for i := from; i < to; i++ {
			c := s[i]
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int(c-'0')
		}
		return n, true
	}
	y, ok1 := num(0, 4)
	mo, ok2 := num(5, 7)
	d, ok3 := num(8, 10)
	hh, ok4 := num(11, 13)
	mm, ok5 := num(14, 16)
	ss, ok6 := num(17, 19)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return time.Time{}, false
	}
	if y < 1 || mo < 1 || mo > 12 || d < 1 || hh > 23 || mm > 59 || ss > 59 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(mo), d, hh, mm, ss, 0, time.UTC)
	// time.Date normalises February 30 into March; a day that moved did not
	// exist.
	if t.Day() != d || int(t.Month()) != mo {
		return time.Time{}, false
	}
	return t, true
}
