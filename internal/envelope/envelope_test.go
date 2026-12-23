package envelope

import "testing"

func TestRead(t *testing.T) {
	cases := []struct {
		name, body, sentence, reason string
	}{
		{"legacy", `{"error":"This licence has been revoked.","reason":"license_revoked"}`,
			"This licence has been revoked.", "license_revoked"},
		{"current", `{"error":"bad_request","message":"This licence has been revoked.","status":400,"reason":"license_revoked"}`,
			"This licence has been revoked.", "license_revoked"},
		{"current without reason", `{"error":"unauthorized","message":"Unauthorized: Invalid API key","status":401}`,
			"Unauthorized: Invalid API key", ""},
		{"empty message falls back", `{"error":"tenant is required","message":"  "}`, "tenant is required", ""},
		{"non-string fields", `{"error":1,"message":{},"reason":2}`, "", ""},
		{"not json", `<html>Bad gateway</html>`, "", ""},
		{"array", `[1,2]`, "", ""},
	}
	for _, c := range cases {
		got := Read([]byte(c.body))
		if got.Sentence != c.sentence || got.Reason != c.reason {
			t.Errorf("%s: got %+v, want sentence %q reason %q", c.name, got, c.sentence, c.reason)
		}
		if got.Sentence == "bad_request" {
			t.Errorf("%s: the generic code was taken for the sentence", c.name)
		}
	}
}
