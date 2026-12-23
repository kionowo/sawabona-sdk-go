package sawabona

import "testing"

// The engine moves from {error: sentence, reason} to {error: code, message:
// sentence, status, reason}. Either way the sentence reaches Detail and the
// code reaches Reason; "bad_request" reaches neither.
func TestARefusalReadsBothEnvelopes(t *testing.T) {
	const sentence = "This licence has been revoked."
	for name, body := range map[string]string{
		"legacy":  `{"error":"This licence has been revoked.","reason":"license_revoked"}`,
		"current": `{"error":"bad_request","message":"This licence has been revoked.","status":400,"reason":"license_revoked"}`,
	} {
		e := newRefusal("license validation failed", 400, []byte(body))
		if e.Detail != sentence || e.Reason != "license_revoked" || e.StatusCode != 400 {
			t.Errorf("%s: got %+v", name, *e)
		}
	}
	// An empty message is no sentence: the legacy one is still read.
	e := newRefusal("x", 403, []byte(`{"error":"Activation limit reached.","message":""}`))
	if e.Detail != "Activation limit reached." || e.Reason != "" {
		t.Errorf("empty message: got %+v", *e)
	}
}
