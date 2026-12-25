// A program that depends on the SDK the way a user's does, for
// testdata/consumer/run.sh. It runs a licence validation against a fake
// engine on loopback that hands out the kernel's known-answer challenge, and
// checks the proof the client computed and sent: present, a 32-byte GPV
// second factor, and the same bytes from a second, separate client.
//
// The golden GPV itself is pinned for the device hash "kat-device-hash";
// a client derives its device hash from the host name, so the exact bytes are
// checked by the SDK's own KAT test, which run.sh runs from this module too.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"

	sawabona "github.com/kionowo/sawabona-sdk-go"
)

type sent struct {
	Proof struct {
		ChallengeID string `json:"challenge_id"`
		Proof       string `json:"proof"`
		GPV         string `json:"gpv_proof"`
	} `json:"proof"`
}

func main() {
	var mu sync.Mutex
	var got []sent
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/v1/geometric-proof/challenge":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"challenge_id":"chal_kat0000000001","seed":7654321,`+
				`"ops":[{"op_type":"rotate","params":{"angle":180}}],"require_gpv":true,"proof_version":1}`)
		case "/api/v1/licenses/validate":
			var s sent
			if err := json.Unmarshal(body, &s); err == nil {
				mu.Lock()
				got = append(got, s)
				mu.Unlock()
			}
			// A refusal ends the validation: only the proof matters here.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden","reason":"consumer_smoke","message":"consumer smoke test"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer engine.Close()

	for i := 0; i < 2; i++ {
		c, err := sawabona.New(sawabona.Config{
			ServerURL:             engine.URL,
			AllowInsecureHTTP:     true,
			AllowUnsignedFallback: true,
			LicenseKey:            "SAW-KAT-FIXED-KEY",
			ProductSlug:           "consumer-smoke",
			CacheDir:              must(os.MkdirTemp("", "sawabona-consumer")),
		})
		if err != nil {
			fail("New: %v", err)
		}
		if _, err := c.Validate(); err == nil {
			fail("the fake engine refuses every licence, Validate must fail")
		}
	}

	if len(got) != 2 {
		fail("the engine received %d validations, want 2", len(got))
	}
	a, b := got[0].Proof, got[1].Proof
	if a.ChallengeID != "chal_kat0000000001" || a.Proof == "" {
		fail("no proof was sent: %+v", a)
	}
	gpv, err := base64.StdEncoding.DecodeString(a.GPV)
	if err != nil || len(gpv) != 32 {
		fail("the GPV second factor is not 32 bytes of base64: %q", a.GPV)
	}
	if a != b {
		fail("two clients computed different proofs for one challenge:\n%+v\n%+v", a, b)
	}
	fmt.Printf("consumer OK: proof %d chars, gpv %x\n", len(a.Proof), gpv)
}

func must(dir string, err error) string {
	if err != nil {
		fail("%v", err)
	}
	return dir
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "consumer FAIL: "+format+"\n", args...)
	os.Exit(1)
}
