package sawabona

// Verification tests for the Ed25519 signed entitlement envelope.
//
// The KAT (Known-Answer Test) vector is the cross-impl parity anchor — the
// exact same envelope + public key the engine and every other SDK verify
// (see ../sawabona/docs/security/entitlement_kat.json).

import (
	"encoding/json"
	"testing"
)

const (
	katPubKeyB64  = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE="
	katKid        = "ed25519-catalog-1"
	katPayloadB64 = "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ=="
	katSignature  = "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ=="
	katIAT        = int64(1781258400)
	katEXP        = int64(1781431200)
	katNow        = katIAT + 3600
)

func katEnvelope() []byte {
	b, _ := json.Marshal(SignedEntitlement{
		SchemaVersion: 1, Kid: katKid, PayloadB64: katPayloadB64, Signature: katSignature,
	})
	return b
}

func katKeys(t *testing.T) map[string]string {
	return map[string]string{katKid: katPubKeyB64}
}

func parsedKAT(t *testing.T, pins map[string]string) (claims *EntitlementClaims, err error) {
	keys, perr := ParseTrustedKeys(pins)
	if perr != nil {
		t.Fatalf("ParseTrustedKeys: %v", perr)
	}
	return VerifyEntitlement(katEnvelope(), keys, katNow)
}

func TestKATVerifiesAndRecoversClaims(t *testing.T) {
	claims, err := parsedKAT(t, katKeys(t))
	if err != nil {
		t.Fatalf("expected verify ok, got %v", err)
	}
	if claims.LicenseID != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("license_id = %q", claims.LicenseID)
	}
	if claims.TenantID != "tenant-abc" || claims.ProductSlug != "widget" {
		t.Errorf("tenant/product = %q/%q", claims.TenantID, claims.ProductSlug)
	}
	if claims.Plan != "harmony" || claims.PlanName != "Harmony" {
		t.Errorf("plan/name = %q/%q", claims.Plan, claims.PlanName)
	}
	if len(claims.Features) != 1 || claims.Features[0] != "harmony" {
		t.Errorf("features = %v", claims.Features)
	}
	if claims.DeviceHash != "device-hash-xyz" {
		t.Errorf("device_hash = %q", claims.DeviceHash)
	}
}

func TestKATTamperedPayloadIsDenied(t *testing.T) {
	var env SignedEntitlement
	_ = json.Unmarshal(katEnvelope(), &env)
	b := []byte(env.PayloadB64)
	if b[10] == 'B' {
		b[10] = 'A'
	} else {
		b[10] = 'B'
	}
	env.PayloadB64 = string(b)
	raw, _ := json.Marshal(env)
	keys, _ := ParseTrustedKeys(katKeys(t))
	if _, err := VerifyEntitlement(raw, keys, katNow); err == nil {
		t.Fatal("tampered payload must be denied")
	}
}

func TestKATWrongKeyIsDenied(t *testing.T) {
	if _, err := parsedKAT(t, map[string]string{katKid: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}); err == nil {
		t.Fatal("wrong key must be denied")
	}
}

func TestKATUnknownKidIsDenied(t *testing.T) {
	if _, err := parsedKAT(t, map[string]string{"other-kid": katPubKeyB64}); err == nil {
		t.Fatal("unknown kid must be denied")
	}
}

func TestKATEmptyKeysetDenies(t *testing.T) {
	keys, _ := ParseTrustedKeys(map[string]string{})
	if _, err := VerifyEntitlement(katEnvelope(), keys, katNow); err == nil {
		t.Fatal("empty keyset must be denied")
	}
}

func TestKATExpiredIsDenied(t *testing.T) {
	keys, _ := ParseTrustedKeys(katKeys(t))
	if _, err := VerifyEntitlement(katEnvelope(), keys, katEXP+1); err == nil {
		t.Fatal("expired must be denied")
	}
}

func TestKATNotYetValidIsDenied(t *testing.T) {
	keys, _ := ParseTrustedKeys(katKeys(t))
	if _, err := VerifyEntitlement(katEnvelope(), keys, katIAT-1); err == nil {
		t.Fatal("not-yet-valid must be denied")
	}
}

func TestKATSchemaMismatchIsDenied(t *testing.T) {
	var env SignedEntitlement
	_ = json.Unmarshal(katEnvelope(), &env)
	env.SchemaVersion = 2
	raw, _ := json.Marshal(env)
	keys, _ := ParseTrustedKeys(katKeys(t))
	if _, err := VerifyEntitlement(raw, keys, katNow); err == nil {
		t.Fatal("schema mismatch must be denied")
	}
}
