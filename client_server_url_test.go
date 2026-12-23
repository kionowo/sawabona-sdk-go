package sawabona

// The licence key is not handed to a transport that does not protect it.
//
// The key travels in the body of every challenge and validate, so http://
// publishes it to anyone on the path. It was accepted silently. https:// is now
// the only scheme a client is built on; a local engine during development is
// reached through an opt-in that is named, is limited to loopback, and is
// refused in production.

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestServerURLMustBeHTTPS(t *testing.T) {
	base := func() Config {
		return Config{
			LicenseKey: "k", ProductSlug: "p", CacheDir: t.TempDir(),
			AllowUnsignedFallback: true,
		}
	}

	t.Run("plain http is refused", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "http://license.example.com"
		if _, err := New(cfg); err == nil {
			t.Fatal("http must be refused")
		} else if !contains(err.Error(), "must use https") {
			t.Fatalf("refusal should say so, said %q", err)
		}
	})

	t.Run("https is accepted", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "https://license.example.com/"
		c, err := New(cfg)
		if err != nil {
			t.Fatalf("https must be accepted: %v", err)
		}
		if c.cfg.ServerURL != "https://license.example.com" {
			t.Fatalf("trailing slash should be stripped, got %q", c.cfg.ServerURL)
		}
	})

	t.Run("loopback http needs the development opt-in", func(t *testing.T) {
		for _, url := range []string{"http://127.0.0.1:8080/", "http://localhost:8080"} {
			cfg := base()
			cfg.ServerURL = url
			if _, err := New(cfg); err == nil {
				t.Fatalf("%s must need the opt-in", url)
			}
			cfg.AllowInsecureHTTP = true
			if _, err := New(cfg); err != nil {
				t.Fatalf("%s with the opt-in: %v", url, err)
			}
		}
	})

	t.Run("the opt-in does not reach off the machine", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "http://192.168.1.10:8080"
		cfg.AllowInsecureHTTP = true
		if _, err := New(cfg); err == nil {
			t.Fatal("a LAN address must be refused")
		} else if !contains(err.Error(), "loopback") {
			t.Fatalf("refusal should say loopback, said %q", err)
		}
	})

	t.Run("the opt-in is refused in production", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "http://127.0.0.1:8080"
		cfg.AllowInsecureHTTP = true
		cfg.Production = true
		if _, err := New(cfg); err == nil {
			t.Fatal("the opt-in must be refused in production")
		} else if !contains(err.Error(), "development-only") {
			t.Fatalf("refusal should say so, said %q", err)
		}
	})

	t.Run("the opt-in is refused in production whatever the URL", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "https://license.example.com"
		cfg.AllowInsecureHTTP = true
		cfg.Production = true
		if _, err := New(cfg); err == nil {
			t.Fatal("the opt-in must be refused in production, an https URL included")
		} else if !contains(err.Error(), "Config.AllowInsecureHTTP") {
			t.Fatalf("refusal should name the opt-in, said %q", err)
		}
	})

	t.Run("another scheme is refused", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "ftp://license.example.com"
		if _, err := New(cfg); err == nil {
			t.Fatal("ftp must be refused")
		} else if !contains(err.Error(), "scheme must be https") {
			t.Fatalf("refusal should say so, said %q", err)
		}
	})

	t.Run("a url with no scheme is refused", func(t *testing.T) {
		cfg := base()
		cfg.ServerURL = "license.example.com"
		if _, err := New(cfg); err == nil {
			t.Fatal("a bare host must be refused")
		} else if !contains(err.Error(), "absolute URL") {
			t.Fatalf("refusal should say so, said %q", err)
		}
	})
}

// ---------------------------------------------------------------------------
// The shapes a hand-written parse reads the wrong half of
// ---------------------------------------------------------------------------

// `a@b` is host `b` with user `a`, which is the opposite of how it reads — and
// credentials in a URL reach logs, proxies and Referer headers besides. Nothing
// here needs them: the licence key is the credential and it travels in the body.
func TestUserInformationIsRefused(t *testing.T) {
	for _, url := range []string{
		"https://127.0.0.1@evil.example/",
		"https://evil.example@127.0.0.1/",
		"http://127.0.0.1@evil.example/",
		"http://evil.example@127.0.0.1/",
		"https://user:password@license.example.com/",
		"https://user@license.example.com/",
	} {
		_, err := CheckServerURL(url, true, false)
		if err == nil {
			t.Fatalf("%s carries user information and must be refused", url)
		}
		if !contains(err.Error(), "user information") {
			t.Fatalf("%s: refusal should say so, said %q", url, err)
		}
	}
}

// A name that resolves to 127.0.0.1 is still a name. Accepting it makes the
// policy depend on a resolver's answer — which the owner of the zone chooses,
// and can change between this check and the connection.
func TestADNSNamePointingAtLoopbackIsStillRefused(t *testing.T) {
	for _, url := range []string{
		"http://localtest.me:8080", // a real zone answering 127.0.0.1
		"http://127.0.0.1.nip.io:8080",
		"http://loopback.example:8080",
		"http://localhost.evil.example:8080",
		"http://notlocalhost:8080",
	} {
		_, err := CheckServerURL(url, true, false)
		if err == nil {
			t.Fatalf("%s is a name, not a loopback address", url)
		}
		if !contains(err.Error(), "loopback") {
			t.Fatalf("%s: refusal should say loopback, said %q", url, err)
		}
	}
}

func TestEveryLoopbackAddressIsAcceptedAndNothingElseIs(t *testing.T) {
	for _, url := range []string{
		"http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1",
		"http://localhost:1", "http://LOCALHOST:1",
	} {
		if _, err := CheckServerURL(url, true, false); err != nil {
			t.Fatalf("%s is this machine: %v", url, err)
		}
	}
	for _, url := range []string{
		"http://192.168.1.10:1", "http://10.0.0.1:1", "http://[::2]:1", "http://0.0.0.0:1",
	} {
		if _, err := CheckServerURL(url, true, false); err == nil {
			t.Fatalf("%s is off this machine and must be refused", url)
		}
	}
}

// ---------------------------------------------------------------------------
// A redirect must not choose where the licence key goes
// ---------------------------------------------------------------------------

// 307 and 308 re-send the body unchanged. net/http follows up to ten redirects
// by default, so a server answering one used to hand the licence key to a host
// that passed none of the checks above — including a plain-HTTP one.
func TestARedirectIsNotFollowed(t *testing.T) {
	var reachedElsewhere int32

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reachedElsewhere, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"challenge_id":"ch","seed":1,"ops":[]}`))
	}))
	defer elsewhere.Close()

	for _, status := range []int{301, 302, 303, 307, 308} {
		engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, status)
		}))

		c, err := New(Config{
			ServerURL: engine.URL, AllowInsecureHTTP: true,
			LicenseKey: "REDIRECT-TEST-KEY", ProductSlug: "demo",
			CacheDir: t.TempDir(), RetryAttempts: 1, TimeoutSeconds: 3,
			AllowUnsignedFallback: true,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// The redirect is an unexpected status, so validation fails. The point
		// is that it fails HERE rather than succeeding somewhere else.
		if _, err := c.Validate(); err == nil {
			t.Fatalf("status %d: a redirect must not produce a validation", status)
		}
		engine.Close()
	}

	if n := atomic.LoadInt32(&reachedElsewhere); n != 0 {
		t.Fatalf("the licence key reached the redirect target %d time(s)", n)
	}
}

// The usage call carries the validate-issued token in Authorization; not
// following at all removes every question about which hosts keep it.
func TestAUsageRedirectIsNotFollowed(t *testing.T) {
	var reached int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reached, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer elsewhere.Close()

	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, 307)
	}))
	defer engine.Close()

	c, err := New(Config{
		ServerURL: engine.URL, AllowInsecureHTTP: true,
		LicenseKey: "REDIRECT-USAGE-KEY", ProductSlug: "demo",
		CacheDir: t.TempDir(), RetryAttempts: 1, TimeoutSeconds: 3,
		AllowUnsignedFallback: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, _ = c.TrackUsage("api_call", 1, nil)

	if n := atomic.LoadInt32(&reached); n != 0 {
		t.Fatalf("the bearer token reached the redirect target %d time(s)", n)
	}
}
