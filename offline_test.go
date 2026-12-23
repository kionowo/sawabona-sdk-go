package sawabona

// The offline token verifier against the engine's Known-Answer Test.
//
// The vectors are read from the engine's checkout beside this repository,
// never copied here: a copy keeps passing after the engine re-signs them.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const offlineKATPath = "../sawabona/docs/security/offline_token_kat.json"

type offlineKATCase struct {
	Name         string          `json:"name"`
	Envelope     json.RawMessage `json:"envelope"`
	EnvelopeText *string         `json:"envelope_text"`
	EnvelopeB64  *string         `json:"envelope_b64"`
	Now          int64           `json:"now"`
	ProductSlug  string          `json:"product_slug"`
	Reason       string          `json:"reason"`
	Payload      struct {
		LicenseID      string            `json:"license_id"`
		LicenseKeyHash string            `json:"license_key_hash"`
		TenantID       string            `json:"tenant_id"`
		ProductSlug    string            `json:"product_slug"`
		PlanSlug       string            `json:"plan_slug"`
		Tier           string            `json:"tier"`
		IssuedAt       string            `json:"issued_at"`
		ExpiresAt      string            `json:"expires_at"`
		Scope          []string          `json:"scope"`
		Metadata       map[string]string `json:"metadata"`
		Quantity       *int32            `json:"quantity"`
		MaxActivations *int32            `json:"max_activations"`
	} `json:"payload"`
}

type offlineKAT struct {
	Kid              string           `json:"kid"`
	PubkeyB64        string           `json:"pubkey_b64"`
	ClockSkewSeconds int64            `json:"clock_skew_seconds"`
	Accepted         []offlineKATCase `json:"accepted"`
	Refused          []offlineKATCase `json:"refused"`
}

func loadOfflineKAT(t *testing.T) offlineKAT {
	t.Helper()
	raw, err := os.ReadFile(offlineKATPath)
	if err != nil {
		abs, _ := filepath.Abs(offlineKATPath)
		t.Fatalf("the offline-token KAT is required at %s (check out kionowo/sawabona beside this repository): %v", abs, err)
	}
	var kat offlineKAT
	if err := json.Unmarshal(raw, &kat); err != nil {
		t.Fatalf("parse %s: %v", offlineKATPath, err)
	}
	if len(kat.Accepted) == 0 || len(kat.Refused) == 0 {
		t.Fatalf("%s has %d accepted and %d refused cases", offlineKATPath, len(kat.Accepted), len(kat.Refused))
	}
	return kat
}

func (c offlineKATCase) envelopeBytes(t *testing.T) []byte {
	t.Helper()
	switch {
	case c.EnvelopeText != nil:
		return []byte(*c.EnvelopeText)
	case c.EnvelopeB64 != nil:
		raw, err := base64.StdEncoding.DecodeString(*c.EnvelopeB64)
		if err != nil {
			t.Fatalf("case %s: envelope_b64: %v", c.Name, err)
		}
		return raw
	case len(c.Envelope) > 0:
		return c.Envelope
	}
	t.Fatalf("case %s gives no envelope", c.Name)
	return nil
}

func TestOfflineKATClockSkewIsOurs(t *testing.T) {
	kat := loadOfflineKAT(t)
	if time.Duration(kat.ClockSkewSeconds)*time.Second != OfflineClockSkew {
		t.Fatalf("KAT clock skew %d s, SDK %v", kat.ClockSkewSeconds, OfflineClockSkew)
	}
}

func TestOfflineKATAccepted(t *testing.T) {
	kat := loadOfflineKAT(t)
	keys, _ := ParseTrustedKeys(map[string]string{kat.Kid: kat.PubkeyB64})
	for _, c := range kat.Accepted {
		t.Run(c.Name, func(t *testing.T) {
			got, err := VerifyOfflineToken(c.envelopeBytes(t), keys, c.ProductSlug, time.Unix(c.Now, 0))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			p := c.Payload
			issued, _ := time.Parse(time.RFC3339, p.IssuedAt)
			expires, _ := time.Parse(time.RFC3339, p.ExpiresAt)
			want := &OfflineLicence{
				Kid:            kat.Kid,
				LicenseID:      p.LicenseID,
				LicenseKeyHash: p.LicenseKeyHash,
				TenantID:       p.TenantID,
				ProductSlug:    p.ProductSlug,
				PlanSlug:       p.PlanSlug,
				Tier:           p.Tier,
				IssuedAt:       issued.UTC(),
				ExpiresAt:      expires.UTC(),
				Scope:          p.Scope,
				Metadata:       p.Metadata,
				Quantity:       p.Quantity,
				MaxActivations: p.MaxActivations,
			}
			if want.Metadata == nil {
				want.Metadata = map[string]string{}
			}
			if got.Metadata == nil {
				t.Fatalf("Metadata is nil; an absent one is an empty map")
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
			if got.IssuedAt.Location() != time.UTC || got.ExpiresAt.Location() != time.UTC {
				t.Fatalf("times are not UTC: %v / %v", got.IssuedAt, got.ExpiresAt)
			}
		})
	}
}

func TestOfflineKATRefused(t *testing.T) {
	kat := loadOfflineKAT(t)
	keys, _ := ParseTrustedKeys(map[string]string{kat.Kid: kat.PubkeyB64})
	for _, c := range kat.Refused {
		t.Run(c.Name, func(t *testing.T) {
			_, err := VerifyOfflineToken(c.envelopeBytes(t), keys, c.ProductSlug, time.Unix(c.Now, 0))
			var refused *OfflineTokenRefused
			if !errors.As(err, &refused) {
				t.Fatalf("want refusal %s, got %v", c.Reason, err)
			}
			if refused.Reason != c.Reason {
				t.Fatalf("reason %s, want %s (%s)", refused.Reason, c.Reason, refused.Message)
			}
		})
	}
}

func TestOfflineKATRefusalsAreAllKnown(t *testing.T) {
	kat := loadOfflineKAT(t)
	known := map[string]bool{}
	for _, code := range OfflineRefusals {
		known[code] = true
	}
	for _, c := range kat.Refused {
		if !known[c.Reason] {
			t.Errorf("KAT case %s expects %s, which OfflineRefusals does not list", c.Name, c.Reason)
		}
	}
}

func TestOfflineTokenOverTheSizeLimitIsUnreadable(t *testing.T) {
	kat := loadOfflineKAT(t)
	keys, _ := ParseTrustedKeys(map[string]string{kat.Kid: kat.PubkeyB64})
	c := kat.Accepted[0]
	padded := append([]byte(strings.Repeat(" ", OfflineTokenMaxBytes)), c.envelopeBytes(t)...)
	_, err := VerifyOfflineToken(padded, keys, c.ProductSlug, time.Unix(c.Now, 0))
	var refused *OfflineTokenRefused
	if !errors.As(err, &refused) || refused.Reason != OfflineTokenUnreadable {
		t.Fatalf("want %s, got %v", OfflineTokenUnreadable, err)
	}
}

func TestOfflineTimestampForms(t *testing.T) {
	if got, ok := parseOfflineUTC("1970-01-01T00:00:00Z"); !ok || got.Unix() != 0 {
		t.Fatalf("epoch: %v %v", got, ok)
	}
	if got, ok := parseOfflineUTC("2024-02-29T12:00:00Z"); !ok || got.Unix() != 1709208000 {
		t.Fatalf("leap day: %v %v", got, ok)
	}
	if _, ok := parseOfflineUTC("0001-01-01T00:00:00Z"); !ok {
		t.Fatalf("year 0001 refused")
	}
	for _, s := range []string{
		"2023-02-29T00:00:00Z",
		"2026-09-10 09:40:00",
		"2026-09-10T09:40:00+00:00",
		"2026-13-01T00:00:00Z",
		"2026-09-10T24:00:00Z",
		"2026-09-10T09:40:60Z",
		"2026-04-31T00:00:00Z",
		"0000-01-01T00:00:00Z",
	} {
		if _, ok := parseOfflineUTC(s); ok {
			t.Errorf("%s parsed", s)
		}
	}
}

func TestReadmeListsEveryOfflineRefusal(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(raw)
	for _, code := range OfflineRefusals {
		if !strings.Contains(readme, "`"+code+"`") {
			t.Errorf("README.md does not list `%s`", code)
		}
	}
}

func TestOfflineEnvelopeVersionOver64BitsIsUnreadable(t *testing.T) {
	kat := loadOfflineKAT(t)
	keys, _ := ParseTrustedKeys(map[string]string{kat.Kid: kat.PubkeyB64})
	c := kat.Accepted[0]
	var env map[string]json.RawMessage
	if err := json.Unmarshal(c.envelopeBytes(t), &env); err != nil {
		t.Fatal(err)
	}
	env["schema_version"] = json.RawMessage("18446744073709551616")
	raw, _ := json.Marshal(env)
	_, err := VerifyOfflineToken(raw, keys, c.ProductSlug, time.Unix(c.Now, 0))
	var refused *OfflineTokenRefused
	if !errors.As(err, &refused) || refused.Reason != OfflineTokenUnreadable {
		t.Fatalf("want %s, got %v", OfflineTokenUnreadable, err)
	}
}

func TestOfflineStrictJSON(t *testing.T) {
	// An emoji written as an escaped surrogate pair is one character, not two
	// lone halves.
	for _, ok := range []string{
		`{"a":"\uD83D\uDE00"}`,
		`{"\ud83d\ude00":1,"b":[{"a":1},{"a":2}]}`,
		`{"a":"\\uD800"}`,
	} {
		if err := strictJSON([]byte(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"a":"\uD800"}`,
		`{"a":"\uDE00"}`,
		`{"a":"\uD83Dx"}`,
		`{"\uD800":1}`,
		`{"a":1,"a":2}`,
		`{"m":{"k":"x","k":"y"}}`,
		`[{"a":{"b":1,"b":1}}]`,
		// An escaped key is the same key.
		`{"a":"x","\u0061":1}`,
	} {
		if err := strictJSON([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
