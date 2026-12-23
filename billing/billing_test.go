package billing

// The billing client against a local engine stand-in. Every method is checked
// for the shape it reads, the refusal it reports, and the one request contract
// they share: the API key in an `ApiKey` Authorization header, the provider
// always named, and the key never sent to a URL that would not protect it.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "sk_test_billing"

// seen is what the stand-in engine received.
type seen struct {
	method string
	path   string
	query  map[string]string
	auth   string
	ctype  string
	body   map[string]string
}

// engine answers every request with status and reply, and records it.
func engine(t *testing.T, status int, reply string) (*Client, *seen) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path = r.Method, r.URL.Path
		got.auth, got.ctype = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		got.query = map[string]string{}
		for k, v := range r.URL.Query() {
			got.query[k] = v[0]
		}
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			if err := json.Unmarshal(raw, &got.body); err != nil {
				t.Errorf("request body is not a JSON object of strings: %s", raw)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: srv.URL + "/", APIKey: testKey, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, got
}

func checkAuth(t *testing.T, got *seen) {
	t.Helper()
	if got.auth != "ApiKey "+testKey {
		t.Fatalf("Authorization = %q, want the ApiKey scheme", got.auth)
	}
}

// ---------------------------------------------------------------------------
// The shapes
// ---------------------------------------------------------------------------

func TestCapabilities(t *testing.T) {
	c, got := engine(t, 200, `{"hosted_checkout":true,"one_off_checkout":false,
		"billing_portal":true,"states_period_end":true,"mobile_money":false,
		"owns_prices":true,"emails_receipt":true,"price_id_example":"price_1Abc",
		"changes_plan_in_place":true,"meters_usage":false,"bills_plan_change_now":true,
		"cancels_at_period_end":true,"resumes_cancellation":true,
		"a_field_added_later":{"nested":1}}`)

	caps, err := c.Capabilities(context.Background(), "stripe", "acme")
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	checkAuth(t, got)
	if got.method != "GET" || got.path != "/api/v1/payment-capabilities" {
		t.Fatalf("request = %s %s", got.method, got.path)
	}
	if got.query["provider"] != "stripe" || got.query["tenant"] != "acme" {
		t.Fatalf("query = %v", got.query)
	}
	want := Capabilities{
		HostedCheckout: true, BillingPortal: true, StatesPeriodEnd: true, OwnsPrices: true,
		EmailsReceipt: true, PriceIDExample: "price_1Abc", ChangesPlanInPlace: true,
		BillsPlanChangeNow: true, CancelsAtPeriodEnd: true, ResumesCancellation: true,
	}
	if *caps != want {
		t.Fatalf("capabilities = %+v, want %+v", *caps, want)
	}
}

// The tenant is optional for capabilities, and an empty one is not sent as
// `tenant=` — which the engine would read as a tenant named "".
func TestCapabilitiesWithoutATenantDoesNotSendOne(t *testing.T) {
	c, got := engine(t, 200, `{"hosted_checkout":true}`)
	if _, err := c.Capabilities(context.Background(), "paddle", ""); err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	if _, sent := got.query["tenant"]; sent {
		t.Fatalf("an empty tenant was sent: %v", got.query)
	}
	if got.query["provider"] != "paddle" {
		t.Fatalf("query = %v", got.query)
	}
}

func TestSubscription(t *testing.T) {
	c, got := engine(t, 200, `{"provider":"stripe","plan_slug":"pro","plan_name":"Pro",
		"status":"canceling","renews":false,"current_period_end":"2027-01-31T00:00:00Z",
		"can_cancel":false,"can_resume":true,"can_change_plan":true,
		"plan_change_billed_now":true,"billing_portal":true}`)

	sub, err := c.Subscription(context.Background(), "acme", "stripe")
	if err != nil {
		t.Fatalf("Subscription: %v", err)
	}
	checkAuth(t, got)
	if got.method != "GET" || got.path != "/api/v1/subscription" ||
		got.query["tenant"] != "acme" || got.query["provider"] != "stripe" {
		t.Fatalf("request = %s %s %v", got.method, got.path, got.query)
	}
	want := Subscription{
		Provider: "stripe", PlanSlug: "pro", PlanName: "Pro", Status: StatusCanceling,
		Renews: false, CurrentPeriodEnd: time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
		CanResume: true, CanChangePlan: true, PlanChangeBilledNow: true, BillingPortal: true,
	}
	if !sub.CurrentPeriodEnd.Equal(want.CurrentPeriodEnd) {
		t.Fatalf("CurrentPeriodEnd = %v", sub.CurrentPeriodEnd)
	}
	sub.CurrentPeriodEnd, want.CurrentPeriodEnd = time.Time{}, time.Time{}
	if *sub != want {
		t.Fatalf("subscription = %+v, want %+v", *sub, want)
	}
}

// A tenant with no plan answers nulls; they read as the zero values the
// fields document, not as an error.
func TestSubscriptionWithNulls(t *testing.T) {
	c, _ := engine(t, 200, `{"provider":"stripe","plan_slug":null,"plan_name":null,
		"status":"canceled","renews":false,"current_period_end":null,"can_cancel":false,
		"can_resume":false,"can_change_plan":false,"plan_change_billed_now":false,
		"billing_portal":false}`)
	sub, err := c.Subscription(context.Background(), "acme", "stripe")
	if err != nil {
		t.Fatalf("Subscription: %v", err)
	}
	if sub.PlanSlug != "" || sub.PlanName != "" || !sub.CurrentPeriodEnd.IsZero() || sub.Status != StatusCanceled {
		t.Fatalf("subscription = %+v", *sub)
	}
}

func TestCancel(t *testing.T) {
	c, got := engine(t, 200, `{"status":"canceling","renews":false,"current_period_end":"2027-01-31T00:00:00Z"}`)
	r, err := c.Cancel(context.Background(), "acme", "stripe")
	if err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	checkAuth(t, got)
	if got.method != "POST" || got.path != "/api/v1/subscription/cancel" || got.ctype != "application/json" {
		t.Fatalf("request = %s %s (%s)", got.method, got.path, got.ctype)
	}
	if got.body["tenant"] != "acme" || got.body["provider"] != "stripe" || len(got.body) != 2 {
		t.Fatalf("body = %v", got.body)
	}
	if r.Status != StatusCanceling || r.Renews || r.CurrentPeriodEnd.Year() != 2027 {
		t.Fatalf("renewal = %+v", *r)
	}
}

func TestResume(t *testing.T) {
	c, got := engine(t, 200, `{"status":"active","renews":true,"current_period_end":"2027-01-31T00:00:00Z"}`)
	r, err := c.Resume(context.Background(), "acme", "paddle")
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	checkAuth(t, got)
	if got.method != "POST" || got.path != "/api/v1/subscription/resume" {
		t.Fatalf("request = %s %s", got.method, got.path)
	}
	if got.body["tenant"] != "acme" || got.body["provider"] != "paddle" {
		t.Fatalf("body = %v", got.body)
	}
	if r.Status != StatusActive || !r.Renews {
		t.Fatalf("renewal = %+v", *r)
	}
}

func TestChangePlan(t *testing.T) {
	c, got := engine(t, 200, `{"from_plan":"basic","to_plan":"pro","effective":"at_renewal",
		"effective_at":"2027-01-31T00:00:00Z"}`)
	pc, err := c.ChangePlan(context.Background(), "acme", "pro", Annual, "stripe")
	if err != nil {
		t.Fatalf("ChangePlan: %v", err)
	}
	checkAuth(t, got)
	if got.method != "POST" || got.path != "/api/v1/subscription/plan" {
		t.Fatalf("request = %s %s", got.method, got.path)
	}
	want := map[string]string{"tenant": "acme", "plan_slug": "pro", "billing_interval": "annual", "provider": "stripe"}
	for k, v := range want {
		if got.body[k] != v {
			t.Fatalf("body[%s] = %q, want %q (body %v)", k, got.body[k], v, got.body)
		}
	}
	if pc.FromPlan != "basic" || pc.ToPlan != "pro" || pc.Effective != EffectiveAtRenewal ||
		!pc.EffectiveAt.Equal(time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("plan change = %+v", *pc)
	}
}

func TestBillingPortal(t *testing.T) {
	c, got := engine(t, 200, `{"portal_url":"https://billing.stripe.com/p/session/abc"}`)
	u, err := c.BillingPortal(context.Background(), "acme", "https://app.example.com/account", "stripe")
	if err != nil {
		t.Fatalf("BillingPortal: %v", err)
	}
	checkAuth(t, got)
	if got.method != "POST" || got.path != "/api/v1/billing-portal" {
		t.Fatalf("request = %s %s", got.method, got.path)
	}
	if got.body["return_url"] != "https://app.example.com/account" || got.body["tenant"] != "acme" ||
		got.body["provider"] != "stripe" {
		t.Fatalf("body = %v", got.body)
	}
	if u != "https://billing.stripe.com/p/session/abc" {
		t.Fatalf("portal url = %q", u)
	}
}

// No subscription to manage is a page state, not a failure.
func TestBillingPortalWithNothingToManageIsEmptyNotAnError(t *testing.T) {
	c, _ := engine(t, 404, `{"error":"No subscription to manage","reason":"no_subscription"}`)
	u, err := c.BillingPortal(context.Background(), "acme", "https://app.example.com/account", "stripe")
	if err != nil || u != "" {
		t.Fatalf("BillingPortal on 404 = (%q, %v), want (\"\", nil)", u, err)
	}
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

// Every method reports the engine's refusal as a *BillingRefusedError carrying the
// status, the stable reason and the engine's sentence.
func TestEveryMethodReportsARefusalWithItsReason(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Client) error{
		"Capabilities": func(c *Client) error { _, err := c.Capabilities(ctx, "stripe", ""); return err },
		"Subscription": func(c *Client) error { _, err := c.Subscription(ctx, "acme", "stripe"); return err },
		"Cancel":       func(c *Client) error { _, err := c.Cancel(ctx, "acme", "stripe"); return err },
		"Resume":       func(c *Client) error { _, err := c.Resume(ctx, "acme", "stripe"); return err },
		"ChangePlan":   func(c *Client) error { _, err := c.ChangePlan(ctx, "acme", "pro", Monthly, "stripe"); return err },
		"BillingPortal": func(c *Client) error {
			_, err := c.BillingPortal(ctx, "acme", "https://app.example.com", "stripe")
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			c, _ := engine(t, 409, `{"error":"The subscription is already set to cancel","reason":"already_canceling"}`)
			err := call(c)
			var refused *BillingRefusedError
			if !errors.As(err, &refused) {
				t.Fatalf("want *BillingRefusedError, got %T %v", err, err)
			}
			if refused.Status != 409 || refused.Reason != "already_canceling" ||
				refused.Message != "The subscription is already set to cancel" {
				t.Fatalf("refusal = %+v", *refused)
			}
			if !strings.Contains(err.Error(), "already_canceling") {
				t.Fatalf("message should carry the reason: %q", err)
			}
		})
	}
}

// Statuses the contract uses beside 409 come through the same way, including
// a 404 from anything but the portal.
//
// Both shapes the engine answers: the legacy one, where error is the sentence,
// and the current one, where error is a generic code and the sentence is
// message. The sentence shown is the sentence in both, never the code.
func TestRefusalStatuses(t *testing.T) {
	shapes := map[string]string{
		"legacy":  `{"error":"Nothing to resume","reason":"some_reason"}`,
		"current": `{"error":"bad_request","message":"Nothing to resume","status":400,"reason":"some_reason"}`,
	}
	for shape, body := range shapes {
		for _, status := range []int{400, 402, 404, 409, 501, 502, 503} {
			c, _ := engine(t, status, body)
			_, err := c.Subscription(context.Background(), "acme", "stripe")
			var refused *BillingRefusedError
			if !errors.As(err, &refused) || refused.Status != status || refused.Reason != "some_reason" ||
				refused.Message != "Nothing to resume" {
				t.Fatalf("%s, status %d: got %T %v", shape, status, err, err)
			}
		}
	}
}

// A load balancer answering in the engine's place has no envelope. It is still
// a refusal, with no reason and a message that names the status.
func TestARefusalWithoutAnEnvelopeNamesTheStatus(t *testing.T) {
	c, _ := engine(t, 502, `<html><body>Bad Gateway</body></html>`)
	_, err := c.Cancel(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("want *BillingRefusedError, got %T %v", err, err)
	}
	if refused.Status != 502 || refused.Reason != "" || !strings.Contains(refused.Message, "502") {
		t.Fatalf("refusal = %+v", *refused)
	}
}

// The engine's authentication layer answers {error: code, message: sentence,
// status} and no reason: the sentence is the message, and no reason is
// invented.
func TestAnAuthenticationRefusalReadsTheEnginesSentence(t *testing.T) {
	c, _ := engine(t, 401, `{"error":"unauthorized","message":"Unauthorized: Invalid API key","status":401}`)
	_, err := c.Subscription(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if !errors.As(err, &refused) || refused.Status != 401 || refused.Reason != "" ||
		refused.Message != "Unauthorized: Invalid API key" {
		t.Fatalf("got %T %v", err, err)
	}
}

// A refusal without a reason keeps the engine's sentence.
func TestARefusalWithoutAReasonKeepsTheMessage(t *testing.T) {
	c, _ := engine(t, 400, `{"error":"tenant is required"}`)
	_, err := c.Subscription(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if !errors.As(err, &refused) || refused.Reason != "" || refused.Message != "tenant is required" {
		t.Fatalf("got %T %v", err, err)
	}
}

// Nothing answered: that is not the engine's decision and must not look like
// one, or a caller would stop retrying a blip.
func TestATransportFailureIsNotARefusal(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	c, err := New(Config{BaseURL: base, APIKey: testKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = c.Subscription(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("a dead engine must be a transport error, got %T %v", err, err)
	}
	if strings.Contains(err.Error(), "tenant=acme") {
		t.Fatalf("the error should not carry the query: %q", err)
	}
}

// A 2xx that is not the answer is an error too, and not a refusal.
func TestAnUnreadableSuccessIsNotARefusal(t *testing.T) {
	c, _ := engine(t, 200, `not json`)
	_, err := c.Subscription(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("got %T %v", err, err)
	}
}

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

func TestAnEmptyAPIKeyIsRefused(t *testing.T) {
	for _, key := range []string{"", "   "} {
		if _, err := New(Config{BaseURL: "https://api.sawabona.dev", APIKey: key}); err == nil ||
			!strings.Contains(err.Error(), "APIKey is required") {
			t.Fatalf("key %q: got %v", key, err)
		}
	}
}

// The API key travels in the Authorization header, so http:// publishes it.
// A local engine during development is the one exception, and only on this
// machine: unlike the licence client there is no opt-in that reaches further.
func TestTheBaseURLMustProtectTheKey(t *testing.T) {
	refused := map[string]string{
		"http://api.sawabona.dev":            "must use https",
		"http://192.168.1.10:8080":           "must use https",
		"http://localtest.me:8080":           "must use https", // a name, whatever it resolves to
		"ftp://api.sawabona.dev":             "scheme must be https",
		"api.sawabona.dev":                   "absolute URL",
		"":                                   "BaseURL is required",
		"https://user:pw@api.sawabona.dev":   "user information",
		"https://127.0.0.1@evil.example.com": "user information",
	}
	for u, why := range refused {
		_, err := New(Config{BaseURL: u, APIKey: testKey})
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("%q: want a refusal saying %q, got %v", u, why, err)
		}
		if err != nil && strings.Contains(err.Error(), testKey) {
			t.Fatalf("%q: the refusal leaks the key: %q", u, err)
		}
	}
	t.Setenv("SAWABONA_ENVIRONMENT", "")
	for _, u := range []string{
		"https://api.sawabona.dev", "https://api.sawabona.dev/",
		"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080",
	} {
		if _, err := New(Config{BaseURL: u, APIKey: testKey}); err != nil {
			t.Fatalf("%q must be accepted: %v", u, err)
		}
	}
}

// Loopback http is a development allowance: production and staging refuse it,
// as SAWABONA_ENVIRONMENT or Config.Production says.
func TestLoopbackHTTPIsRefusedInProduction(t *testing.T) {
	t.Setenv("ENVIRONMENT", "")
	t.Setenv("NODE_ENV", "")
	for _, env := range []string{"production", "prod", "staging", "Staging", " Production "} {
		t.Setenv("SAWABONA_ENVIRONMENT", env)
		for _, u := range []string{"http://127.0.0.1:8080", "http://localhost:8080"} {
			_, err := New(Config{BaseURL: u, APIKey: testKey})
			if err == nil || !strings.Contains(err.Error(), "development-only") {
				t.Fatalf("SAWABONA_ENVIRONMENT=%q %s: got %v", env, u, err)
			}
		}
		if _, err := New(Config{BaseURL: "https://api.sawabona.dev", APIKey: testKey}); err != nil {
			t.Fatalf("https must be accepted in production: %v", err)
		}
	}
	t.Setenv("SAWABONA_ENVIRONMENT", "")
	_, err := New(Config{BaseURL: "http://127.0.0.1:8080", APIKey: testKey, Production: true})
	if err == nil || !strings.Contains(err.Error(), "development-only") {
		t.Fatalf("Config.Production: got %v", err)
	}
}

// SAWABONA_ENVIRONMENT is the only variable read: ENVIRONMENT and NODE_ENV are
// the application's, and an empty SAWABONA_ENVIRONMENT counts as unset.
func TestOnlySawabonaEnvironmentMeansProduction(t *testing.T) {
	for _, name := range []string{"ENVIRONMENT", "NODE_ENV"} {
		t.Setenv("SAWABONA_ENVIRONMENT", "")
		t.Setenv("ENVIRONMENT", "")
		t.Setenv("NODE_ENV", "")
		t.Setenv(name, "production")
		if _, err := New(Config{BaseURL: "http://127.0.0.1:8080", APIKey: testKey}); err != nil {
			t.Fatalf("%s=production must mean nothing: %v", name, err)
		}
	}
	t.Setenv("ENVIRONMENT", "")
	t.Setenv("NODE_ENV", "")
	for _, value := range []string{"", "   "} {
		t.Setenv("SAWABONA_ENVIRONMENT", value)
		if _, err := New(Config{BaseURL: "http://127.0.0.1:8080", APIKey: testKey}); err != nil {
			t.Fatalf("SAWABONA_ENVIRONMENT=%q is unset: %v", value, err)
		}
	}
}

// provider has no default, and the required arguments are checked before any
// request leaves.
func TestMissingArgumentsAreRefusedBeforeAnyRequest(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, APIKey: testKey})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	cases := map[string]error{}
	_, cases["Capabilities without provider"] = c.Capabilities(ctx, "", "acme")
	_, cases["Subscription without provider"] = c.Subscription(ctx, "acme", "")
	_, cases["Subscription without tenant"] = c.Subscription(ctx, "", "stripe")
	_, cases["Cancel without provider"] = c.Cancel(ctx, "acme", "")
	_, cases["Resume without provider"] = c.Resume(ctx, "acme", "")
	_, cases["ChangePlan without provider"] = c.ChangePlan(ctx, "acme", "pro", Monthly, "")
	_, cases["ChangePlan without plan"] = c.ChangePlan(ctx, "acme", "", Monthly, "stripe")
	_, cases["ChangePlan without interval"] = c.ChangePlan(ctx, "acme", "pro", "", "stripe")
	_, cases["BillingPortal without provider"] = c.BillingPortal(ctx, "acme", "https://x.example", "")
	_, cases["BillingPortal without return url"] = c.BillingPortal(ctx, "acme", "", "stripe")
	for name, err := range cases {
		if err == nil || !strings.Contains(err.Error(), "is required") {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("%d request(s) left with a missing argument", n)
	}
}

// A redirect must not choose where the API key goes, even through a client
// the caller supplied.
func TestARedirectIsNotFollowed(t *testing.T) {
	var reached int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reached, 1)
		_, _ = w.Write([]byte(`{"status":"active","renews":true}`))
	}))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	own := &http.Client{Timeout: 3 * time.Second}
	c, err := New(Config{BaseURL: srv.URL, APIKey: testKey, HTTPClient: own})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = c.Resume(context.Background(), "acme", "stripe")
	var refused *BillingRefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusTemporaryRedirect {
		t.Fatalf("a redirect should come back as a refusal naming it, got %T %v", err, err)
	}
	if n := atomic.LoadInt32(&reached); n != 0 {
		t.Fatalf("the request reached the redirect target %d time(s)", n)
	}
	if own.CheckRedirect != nil {
		t.Fatal("the caller's client was modified")
	}
}
