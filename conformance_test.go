// The shared conformance vectors, run against this SDK.
//
// Every Sawabona SDK runs the same file:
// `tests/conformance/sawabona-sdk/vectors.json` in the engine (`sawabona`), read and not
// copied — a copy passes after the contract moves. `SAWABONA_VECTORS` points at
// it for a CI job that lays the repositories out differently.
//
// Three behaviours, and all three were previously checked by scanning this
// source for a word. A constant defined and never used passes that; so does a
// field parsed and thrown away. These drive the public `Validate()` instead.

package sawabona

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type conformanceVectors struct {
	TrustedKeys             map[string]string `json:"trusted_keys"`
	LicenseKeyBindingDomain string            `json:"license_key_binding_domain"`
	Cases                   map[string]json.RawMessage
	// What a test needs to SEAL an envelope for this machine: the device hash
	// is machine-specific and cannot live in a shared file.
	SigningSeedHex string
	Kid            string
	Now            int64
	ClaimsTemplate map[string]map[string]any
}

func loadVectors(t *testing.T) (*conformanceVectors, map[string]json.RawMessage) {
	t.Helper()
	path := os.Getenv("SAWABONA_VECTORS")
	if path == "" {
		path = filepath.Join("..", "sawabona", "tests", "conformance", "sawabona-sdk", "vectors.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("the shared conformance vectors are not at %s: %v", path, err)
	}
	var whole struct {
		TrustedKeys             map[string]string          `json:"trusted_keys"`
		LicenseKeyBindingDomain string                     `json:"license_key_binding_domain"`
		Cases                   map[string]json.RawMessage `json:"cases"`
		SigningSeedHex          string                     `json:"signing_seed_hex"`
		Kid                     string                     `json:"kid"`
		Now                     int64                      `json:"now"`
		ClaimsTemplate          map[string]map[string]any  `json:"claims_template"`
	}
	// UseNumber: the claims are re-signed, and an integer that round-trips
	// through float64 is a different payload the day it no longer fits.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&whole); err != nil {
		t.Fatalf("the vectors are not valid JSON: %v", err)
	}
	return &conformanceVectors{
		TrustedKeys:             whole.TrustedKeys,
		LicenseKeyBindingDomain: whole.LicenseKeyBindingDomain,
		SigningSeedHex:          whole.SigningSeedHex,
		Kid:                     whole.Kid,
		Now:                     whole.Now,
		ClaimsTemplate:          whole.ClaimsTemplate,
	}, whole.Cases
}

// One string, nine languages. A retyped separator is a digest that matches
// nowhere, and running one SDK says nothing about the other eight — so this
// one is compared against the vectors rather than exercised.
func TestConformanceBindingDomainMatchesTheVectors(t *testing.T) {
	v, cases := loadVectors(t)
	var accepted struct {
		ConfiguredLicenseKey string `json:"configured_license_key"`
	}
	if err := json.Unmarshal(cases["an_entitlement_for_our_own_key_is_accepted"], &accepted); err != nil {
		t.Fatalf("case: %v", err)
	}
	// The digest the SDK derives has to be the one the vectors were built with.
	sum := sha256.Sum256([]byte(v.LicenseKeyBindingDomain + accepted.ConfiguredLicenseKey))
	want := hex.EncodeToString(sum[:])
	if got := LicenseKeyDigest(accepted.ConfiguredLicenseKey); got != want {
		t.Fatalf("LicenseKeyDigest = %s, the vectors say %s. The domain separator "+
			"is retyped in every SDK; one character and the digest matches nowhere.", got, want)
	}
}

// The challenge says which version of the exchange is running. A client that
// answers in the version it was built with is refused by the engine and reports
// a protocol upgrade to the customer as an invalid licence.
func TestConformanceProofVersionReachesTheProof(t *testing.T) {
	_, cases := loadVectors(t)
	var vector struct {
		Challenge map[string]any `json:"challenge"`
		Expect    struct {
			ProofVersionUsed int `json:"proof_version_used"`
		} `json:"expect"`
	}
	if err := json.Unmarshal(cases["proof_version_reaches_the_proof"], &vector); err != nil {
		t.Fatalf("case: %v", err)
	}

	seen := make(chan int, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/geometric-proof/challenge":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(vector.Challenge)
		default:
			// The proof the client computed, as it submits it. The version it
			// answered in is what this whole case is about.
			var body struct {
				Proof map[string]any `json:"proof"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if pv, ok := body.Proof["proof_version"]; ok {
				if f, ok := pv.(float64); ok {
					seen <- int(f)
				}
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"stop here","reason":"license_expired"}`))
		}
	}))
	defer ts.Close()

	c, err := New(Config{
		ServerURL: ts.URL, LicenseKey: "CONFORMANCE", ProductSlug: "conformance", AllowUnsignedFallback: true,
		CacheDir: t.TempDir(), AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, validateErr := c.Validate()

	// Two shapes are correct, and the vectors say so: answer in the version the
	// challenge advertised, or refuse BECAUSE of it. This SDK pins the kernel to
	// one version, so it takes the second — and naming the version is what makes
	// a refusal actionable rather than an opaque denial.
	//
	// What is refused is the third shape: submitting a proof in the version the
	// client was built with, silently. That is a protocol upgrade reported to
	// the customer as an invalid licence.
	select {
	case got := <-seen:
		if got != vector.Expect.ProofVersionUsed {
			t.Fatalf("the challenge advertised %d and the proof was submitted for %d",
				vector.Expect.ProofVersionUsed, got)
		}
	default:
		if validateErr == nil {
			t.Fatal("no proof carried the advertised version and Validate() succeeded")
		}
		if !strings.Contains(validateErr.Error(), "proof_version") {
			t.Fatalf("the client neither answered in the advertised version nor "+
				"said that is why it refused: %v", validateErr)
		}
	}

}

// license_expired, license_revoked and license_pending_activation share HTTP
// 400 and call for three different actions. An SDK that drops the code leaves
// one sentence for all three; one that invents "unknown" gives a client a
// branch the engine never reaches.
func TestConformanceRefusalCodeReachesThePublicError(t *testing.T) {
	_, cases := loadVectors(t)
	var vector struct {
		Responses []struct {
			Status int            `json:"status"`
			Body   map[string]any `json:"body"`
			Expect struct {
				Reason *string `json:"reason"`
			} `json:"expect"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(cases["the_engine_refusal_code_reaches_the_public_error"], &vector); err != nil {
		t.Fatalf("case: %v", err)
	}
	if len(vector.Responses) == 0 {
		t.Fatal("the vectors carry no refusal responses")
	}

	challenge := map[string]any{
		"challenge_id": "c", "seed": 1, "ops": []any{}, "proof_version": 1,
	}
	for _, response := range vector.Responses {
		response := response
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/geometric-proof/challenge" {
				_ = json.NewEncoder(w).Encode(challenge)
				return
			}
			w.WriteHeader(response.Status)
			_ = json.NewEncoder(w).Encode(response.Body)
		}))
		c, err := New(Config{
			ServerURL: ts.URL, LicenseKey: "CONFORMANCE", ProductSlug: "conformance", AllowUnsignedFallback: true,
			CacheDir: t.TempDir(), AllowInsecureHTTP: true,
		})
		if err != nil {
			ts.Close()
			t.Fatalf("New: %v", err)
		}
		_, err = c.Validate()
		ts.Close()

		invalid, ok := err.(*LicenseInvalidError)
		if !ok {
			t.Fatalf("status %d: got %T (%v), want *LicenseInvalidError",
				response.Status, err, err)
		}
		want := ""
		if response.Expect.Reason != nil {
			want = *response.Expect.Reason
		}
		if invalid.Reason != want {
			t.Fatalf("the engine answered reason=%v and the public error carries %q",
				response.Body["reason"], invalid.Reason)
		}
	}
}

// seal mints one of the two envelopes for THIS machine and THIS exchange.
//
// The template carries no device_hash and no challenge_nonce: both are specific
// to a machine and to one challenge, so they cannot live in a shared file. This
// client checks both online, so an envelope without them is refused first — and
// the key-binding case then passes for a reason that has nothing to do with the
// key. Empty arguments leave the claim out, which is how the vectors' own
// envelopes were made.
func seal(t *testing.T, v *conformanceVectors, which, deviceHash, challengeNonce string) json.RawMessage {
	t.Helper()
	seed, err := hex.DecodeString(v.SigningSeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("signing_seed_hex is not a %d-byte seed: %v", ed25519.SeedSize, err)
	}
	template, ok := v.ClaimsTemplate[which]
	if !ok {
		t.Fatalf("the vectors carry no claims_template.%s", which)
	}
	claims := make(map[string]any, len(template)+2)
	for k, val := range template {
		claims[k] = val
	}
	if deviceHash != "" {
		claims["device_hash"] = deviceHash
	}
	if challengeNonce != "" {
		claims["challenge_nonce"] = challengeNonce
	}
	// Canonical JSON: encoding/json sorts map keys and writes no spaces. HTML
	// escaping is off so a claim holding < > & is signed as written.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(claims); err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	envelope, err := json.Marshal(map[string]any{
		"schema_version": claims["schema_version"],
		"kid":            v.Kid,
		"payload_b64":    base64.StdEncoding.EncodeToString(payload),
		"signature": base64.StdEncoding.EncodeToString(
			ed25519.Sign(ed25519.NewKeyFromSeed(seed), payload)),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return envelope
}

type keyBindingCase struct {
	ConfiguredLicenseKey string          `json:"configured_license_key"`
	Envelope             json.RawMessage `json:"envelope"`
	Expect               struct {
		Refused        bool     `json:"refused"`
		CacheConsulted *bool    `json:"cache_consulted"`
		Features       []string `json:"features"`
	} `json:"expect"`
}

// The seal above is only worth something if it signs what the vectors signed.
// Ed25519 is deterministic, so with nothing added the envelope must come out
// byte-for-byte as the file carries it — or the canonical form has drifted and
// every case below is signing a different payload from the other eight SDKs.
func TestConformanceSealReproducesTheVectorsEnvelopes(t *testing.T) {
	v, cases := loadVectors(t)
	for name, which := range map[string]string{
		"an_entitlement_for_another_key_is_refused":  "their_key",
		"an_entitlement_for_our_own_key_is_accepted": "our_key",
	} {
		var c keyBindingCase
		if err := json.Unmarshal(cases[name], &c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var want, got SignedEntitlement
		_ = json.Unmarshal(c.Envelope, &want)
		_ = json.Unmarshal(seal(t, v, which, "", ""), &got)
		if got != want {
			t.Fatalf("%s: sealing claims_template.%s does not reproduce the vectors' "+
				"envelope.\n got: %+v\nwant: %+v", name, which, got, want)
		}
	}
}

// keyBindingRun is one pass through the public Validate(): a cache that WOULD
// answer is primed for the configured key, and the engine then answers with the
// envelope `which` names, sealed for this machine and this challenge.
type keyBindingRun struct {
	client     *Client
	theirs     json.RawMessage // what the engine answered
	validation *Validation
	err        error
	validated  bool // the validate endpoint was reached
}

func runKeyBindingCase(t *testing.T, caseName, which string) (*conformanceVectors, keyBindingCase, keyBindingRun) {
	t.Helper()
	v, cases := loadVectors(t)
	var kc keyBindingCase
	if err := json.Unmarshal(cases[caseName], &kc); err != nil {
		t.Fatalf("case: %v", err)
	}
	if kc.ConfiguredLicenseKey == "" {
		t.Fatalf("%s carries no configured_license_key", caseName)
	}
	product, _ := v.ClaimsTemplate["our_key"]["product_slug"].(string)

	// The envelopes are signed for the vectors' instant, not today's.
	previous := entitlementNow
	entitlementNow = func() int64 { return v.Now }
	t.Cleanup(func() { entitlementNow = previous })

	// proof_version 1 is what this build's kernel speaks; the vectors' own
	// challenge advertises 2 on purpose, for the case that is about versions.
	const challengeID = "44444444-4444-4444-4444-444444444444"
	challenge := map[string]any{
		"challenge_id": challengeID, "seed": 1, "ops": []any{}, "proof_version": 1,
	}

	var run keyBindingRun
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/geometric-proof/challenge":
			_ = json.NewEncoder(w).Encode(challenge)
		case "/api/v1/licenses/validate":
			run.validated = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid": true, "token": "fresh", "features": kc.Expect.Features,
				"signed_entitlement": run.theirs,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)

	c, err := New(Config{
		ServerURL: ts.URL, LicenseKey: kc.ConfiguredLicenseKey, ProductSlug: product,
		TrustedKeys: v.TrustedKeys, CacheDir: t.TempDir(), AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	run.client = c

	// A cache that WOULD answer, so a refusal cannot be mistaken for a client
	// that had nothing to fall back on.
	ours := seal(t, v, "our_key", c.deviceHash, "")
	licenseID, _ := v.ClaimsTemplate["our_key"]["license_id"].(string)
	c.saveCache("cached", []string{"alpha", "beta"}, "premium", "tier2", "",
		map[string]any{}, ours, licenseID)
	if c.validateFromCache() == nil {
		t.Fatal("the cache was not primed, so a refusal below proves nothing about falling back")
	}
	c.setFeatures(nil)

	run.theirs = seal(t, v, which, c.deviceHash, challengeID)
	run.validation, run.err = c.Validate()
	return v, kc, run
}

// A transplanted envelope carries a genuine signature, this product and this
// machine. Only the key digest names something the thief does not hold — and a
// good cache is exactly where a fallback is tempting and wrong.
func TestConformanceAnEntitlementForAnotherKeyIsRefused(t *testing.T) {
	_, kc, run := runKeyBindingCase(t, "an_entitlement_for_another_key_is_refused", "their_key")
	if !kc.Expect.Refused {
		t.Fatal("the vectors no longer expect this case to be refused; this test is stale")
	}
	if !run.validated {
		t.Fatalf("the engine's validate endpoint was never reached, so the envelope "+
			"was not what refused: %v", run.err)
	}
	invalid, ok := run.err.(*LicenseInvalidError)
	if !ok {
		t.Fatalf("Validate() = (%+v, %v); want a *LicenseInvalidError", run.validation, run.err)
	}
	// Refused for the KEY — not the device, the challenge or the clock, any of
	// which would make this pass without the binding existing.
	if !strings.Contains(invalid.Error(), "another licence key") {
		t.Fatalf("refused, but not for the key binding: %v", invalid)
	}
	if run.validation != nil {
		t.Fatalf("a refusal must not come with a validation: %+v", run.validation)
	}
	if kc.Expect.CacheConsulted != nil && !*kc.Expect.CacheConsulted {
		if run.client.HasFeature("alpha") {
			t.Fatal("the refusal fell through to the cache: its features are held")
		}
		if cv := run.client.validateFromCache(); cv != nil {
			t.Fatalf("the primed cache survived the refusal and would still be "+
				"served offline: %+v", cv)
		}
	}
	// Nothing on disk may carry the envelope that was refused, or a later
	// offline run serves it.
	var payload struct {
		PayloadB64 string `json:"payload_b64"`
	}
	_ = json.Unmarshal(run.theirs, &payload)
	_ = filepath.Walk(run.client.cfg.CacheDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if data, rerr := os.ReadFile(path); rerr == nil && bytes.Contains(data, []byte(payload.PayloadB64)) {
			t.Errorf("the refused envelope was written to the cache at %s", path)
		}
		return nil
	})
}

// The control. Without it the case above passes against a client that refuses
// every envelope.
func TestConformanceAnEntitlementForOurOwnKeyIsAccepted(t *testing.T) {
	_, kc, run := runKeyBindingCase(t, "an_entitlement_for_our_own_key_is_accepted", "our_key")
	if kc.Expect.Refused {
		t.Fatal("the vectors no longer expect this case to be accepted; this test is stale")
	}
	if run.err != nil {
		t.Fatalf("our own key's envelope was refused through the same path: %v", run.err)
	}
	if run.validation.Source != "online" {
		t.Fatalf("accepted from %q, not from the engine's answer", run.validation.Source)
	}
	if strings.Join(run.validation.Features, ",") != strings.Join(kc.Expect.Features, ",") {
		t.Fatalf("features = %v, the vectors say %v", run.validation.Features, kc.Expect.Features)
	}
	entry := run.client.loadCache()
	if entry == nil || !bytes.Equal(entry.SignedEntitlement, run.theirs) {
		t.Fatal("the accepted envelope is not the one the cache now holds")
	}
}
