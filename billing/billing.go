// Package billing drives an ISV's customer subscriptions through the Sawabona
// engine: read the subscription, change the plan, cancel at the end of the paid
// period, resume, and open the payment provider's billing portal.
//
// SERVER-SIDE ONLY. Every call authenticates with an engine API key, which
// manages billing for every tenant of the vendor. It belongs on the vendor's
// own backend and nowhere else: never in a browser, never in the application
// shipped to end users. The licence client in the parent package is the one
// that ships inside the app; it carries a licence key, which answers for one
// customer and cannot change anybody's subscription.
//
// The package is separate from the licence client on purpose. It imports
// nothing of it, so a backend that only manages billing builds without cgo and
// without the proof kernel's native library.
package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kionowo/sawabona-sdk-go/internal/envelope"
	"github.com/kionowo/sawabona-sdk-go/internal/environment"
	"github.com/kionowo/sawabona-sdk-go/internal/loopback"
)

// DefaultTimeout bounds each request when Config.Timeout is zero.
const DefaultTimeout = 10 * time.Second

// maxResponseBytes caps what is read from a response. Every answer this
// client expects is a few hundred bytes; the cap keeps a misbehaving proxy from
// filling the backend's memory.
const maxResponseBytes = 1 << 20

// Config holds the billing client's options.
type Config struct {
	// BaseURL is the engine, e.g. "https://api.sawabona.dev" (trailing '/'
	// stripped). https is required; http is accepted for a loopback address
	// only, which is a local engine during development, and never in
	// production: when Production is set, or SAWABONA_ENVIRONMENT is
	// production, prod or staging (trimmed, any case; empty is unset).
	// ENVIRONMENT and NODE_ENV mean nothing to it.
	BaseURL string
	// APIKey is the engine API key. Required. Keep it in the backend's secret
	// store; it must never reach a browser or the shipped application.
	APIKey string
	// Timeout bounds each request. Zero selects DefaultTimeout. Ignored when
	// HTTPClient is set: that client's own Timeout applies.
	Timeout time.Duration
	// HTTPClient, when set, is used for the requests — for a proxy, custom
	// TLS roots or instrumentation. A copy is taken and set not to follow
	// redirects; the caller's client is not modified.
	HTTPClient *http.Client
	// Production refuses plain http even to a loopback address, as the
	// licence client's option of the same name does. It is OR'd with the
	// environment: false never relaxes an environment that says production.
	Production bool
}

// Client calls the engine's billing endpoints. It is safe for concurrent use.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// Status is a subscription's state as the engine reports it.
type Status string

const (
	StatusActive     Status = "active"
	StatusTrialing   Status = "trialing"
	StatusPastDue    Status = "past_due"
	StatusPaused     Status = "paused"
	StatusIncomplete Status = "incomplete"
	StatusUnpaid     Status = "unpaid"
	// StatusCanceling is a subscription set to stop renewing. It is still
	// paid for, and access continues until CurrentPeriodEnd.
	StatusCanceling Status = "canceling"
	StatusCanceled  Status = "canceled"
)

// Interval is how often a plan bills.
type Interval string

const (
	Monthly Interval = "monthly"
	Annual  Interval = "annual"
)

// Effective says when a plan change takes hold.
type Effective string

const (
	EffectiveImmediately Effective = "immediately"
	EffectiveAtRenewal   Effective = "at_renewal"
)

// Capabilities is what a payment provider supports, so a portal offers only
// the buttons that will work. Fields the engine adds later are ignored.
type Capabilities struct {
	HostedCheckout      bool   `json:"hosted_checkout"`
	OneOffCheckout      bool   `json:"one_off_checkout"`
	BillingPortal       bool   `json:"billing_portal"`
	StatesPeriodEnd     bool   `json:"states_period_end"`
	MobileMoney         bool   `json:"mobile_money"`
	OwnsPrices          bool   `json:"owns_prices"`
	EmailsReceipt       bool   `json:"emails_receipt"`
	PriceIDExample      string `json:"price_id_example"`
	ChangesPlanInPlace  bool   `json:"changes_plan_in_place"`
	MetersUsage         bool   `json:"meters_usage"`
	BillsPlanChangeNow  bool   `json:"bills_plan_change_now"`
	CancelsAtPeriodEnd  bool   `json:"cancels_at_period_end"`
	ResumesCancellation bool   `json:"resumes_cancellation"`
}

// Subscription is a tenant's subscription with one provider.
type Subscription struct {
	Provider string `json:"provider"`
	// PlanSlug and PlanName are empty when the tenant has no plan.
	PlanSlug string `json:"plan_slug"`
	PlanName string `json:"plan_name"`
	Status   Status `json:"status"`
	// Renews is false once the subscription is set to stop at period end.
	Renews bool `json:"renews"`
	// CurrentPeriodEnd is zero when the provider states none.
	CurrentPeriodEnd    time.Time `json:"current_period_end"`
	CanCancel           bool      `json:"can_cancel"`
	CanResume           bool      `json:"can_resume"`
	CanChangePlan       bool      `json:"can_change_plan"`
	PlanChangeBilledNow bool      `json:"plan_change_billed_now"`
	BillingPortal       bool      `json:"billing_portal"`
}

// Renewal is the subscription after a Cancel or a Resume.
type Renewal struct {
	Status Status `json:"status"`
	Renews bool   `json:"renews"`
	// CurrentPeriodEnd is when a cancelled subscription's access ends, or the
	// next renewal of a resumed one. Zero when the provider states none.
	CurrentPeriodEnd time.Time `json:"current_period_end"`
}

// PlanChange is the engine's answer to ChangePlan.
type PlanChange struct {
	FromPlan    string    `json:"from_plan"`
	ToPlan      string    `json:"to_plan"`
	Effective   Effective `json:"effective"`
	EffectiveAt time.Time `json:"effective_at"`
}

// BillingRefusedError is the engine declining a billing call: any non-2xx
// answer. The name repeats the package's on purpose: it is the name every
// Sawabona SDK gives this refusal, beside the root package's
// LicenseInvalidError.
//
// It is a separate type from a transport failure on purpose. A refusal is the
// engine's decision — retrying it unchanged gets the same answer — while a
// network error says nothing about the subscription and may well succeed on a
// second try. A caller that cannot tell them apart either retries decisions or
// gives up on blips.
type BillingRefusedError struct {
	// Status is the HTTP status: 400, 402, 404, 409, 501, 502 or 503 from the
	// engine, anything else from whatever answered in its place.
	Status int
	// Reason is the engine's stable machine code, for branching. Empty when the
	// answer carried none, e.g. a proxy's own error page, or the engine's
	// authentication refusal (401).
	Reason string
	// Message is the engine's sentence, or one naming the HTTP status when the
	// answer had none.
	Message string
}

func (e *BillingRefusedError) Error() string {
	if e.Reason != "" {
		return "sawabona billing: " + e.Message + " (" + e.Reason + ")"
	}
	return "sawabona billing: " + e.Message
}

// New builds a billing client. It refuses an empty API key and a base URL the
// key must not be sent to.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("sawabona billing: APIKey is required")
	}
	// Checked before the client exists: the key is not assigned to anything
	// that would send it over a transport that does not protect it.
	production := cfg.Production || environment.Production()
	base, err := checkBaseURL(cfg.BaseURL, production)
	if err != nil {
		return nil, err
	}
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	} else {
		hc.Timeout = cfg.Timeout
		if hc.Timeout <= 0 {
			hc.Timeout = DefaultTimeout
		}
	}
	// Redirects are not followed, for the reason the licence client gives:
	// 307 and 308 re-send the body, and a response must not choose where a
	// request carrying the key goes. A 3xx comes back as a BillingRefusedError naming it.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: base, apiKey: cfg.APIKey, http: &hc}, nil
}

// checkBaseURL applies the licence client's URL rule with the API key in the
// licence key's place: https, or http to this machine outside production.
// There is no opt-in for plain HTTP elsewhere — the key manages billing for
// every tenant, so no network it crosses in the clear is acceptable.
func checkBaseURL(raw string, production bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("sawabona billing: BaseURL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "", fmt.Errorf("sawabona billing: BaseURL must be an absolute URL with a scheme and a host, got %q", raw)
	}
	// `a@b` is host `b` with user `a`, the opposite of how it reads; and the
	// API key is the credential, so nothing belongs there.
	if parsed.User != nil {
		return "", fmt.Errorf("sawabona billing: BaseURL must not carry user information, and %q does", raw)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return trimmed, nil
	case "http":
		if !loopback.IsHost(parsed.Hostname()) {
			return "", fmt.Errorf("sawabona billing: BaseURL must use https, got %q. The API key "+
				"travels in the Authorization header, so plain HTTP hands it to anyone on the path; "+
				"http is accepted for a loopback address only", trimmed)
		}
		if production {
			return "", fmt.Errorf("sawabona billing: BaseURL must use https when the environment is "+
				"production or staging, got %q. Plain http to a loopback address is a "+
				"development-only allowance", trimmed)
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("sawabona billing: BaseURL scheme must be https, got %q", parsed.Scheme)
	}
}

// Capabilities reports what provider supports. tenant is optional: pass it to
// get that tenant's view where the engine distinguishes, "" otherwise.
func (c *Client) Capabilities(ctx context.Context, provider, tenant string) (*Capabilities, error) {
	if err := required("provider", provider); err != nil {
		return nil, err
	}
	q := url.Values{"provider": {provider}}
	if tenant != "" {
		q.Set("tenant", tenant)
	}
	var out Capabilities
	if err := c.do(ctx, http.MethodGet, "/api/v1/payment-capabilities?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Subscription reads tenant's subscription with provider.
func (c *Client) Subscription(ctx context.Context, tenant, provider string) (*Subscription, error) {
	if err := required("tenant", tenant, "provider", provider); err != nil {
		return nil, err
	}
	q := url.Values{"tenant": {tenant}, "provider": {provider}}
	var out Subscription
	if err := c.do(ctx, http.MethodGet, "/api/v1/subscription?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Cancel stops tenant's subscription from renewing. It is not a refund and
// not an immediate cut-off: the customer keeps access until CurrentPeriodEnd,
// which they have paid for, and Resume undoes it until then.
func (c *Client) Cancel(ctx context.Context, tenant, provider string) (*Renewal, error) {
	return c.renewal(ctx, "/api/v1/subscription/cancel", tenant, provider)
}

// Resume undoes a Cancel while the paid period still runs, so the
// subscription renews again.
func (c *Client) Resume(ctx context.Context, tenant, provider string) (*Renewal, error) {
	return c.renewal(ctx, "/api/v1/subscription/resume", tenant, provider)
}

func (c *Client) renewal(ctx context.Context, path, tenant, provider string) (*Renewal, error) {
	if err := required("tenant", tenant, "provider", provider); err != nil {
		return nil, err
	}
	body := map[string]string{"tenant": tenant, "provider": provider}
	var out Renewal
	if err := c.do(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ChangePlan moves tenant to planSlug at interval. Whether it takes hold now
// or at renewal is the provider's rule, not the caller's choice: read
// PlanChange.Effective, and Subscription.PlanChangeBilledNow beforehand to
// warn the customer when the change is charged at once.
func (c *Client) ChangePlan(ctx context.Context, tenant, planSlug string, interval Interval, provider string) (*PlanChange, error) {
	if err := required("tenant", tenant, "planSlug", planSlug, "interval", string(interval), "provider", provider); err != nil {
		return nil, err
	}
	body := map[string]string{
		"tenant":           tenant,
		"plan_slug":        planSlug,
		"billing_interval": string(interval),
		"provider":         provider,
	}
	var out PlanChange
	if err := c.do(ctx, http.MethodPost, "/api/v1/subscription/plan", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BillingPortal returns a one-time URL to the provider's billing portal for
// tenant, which sends the customer back to returnURL. Redirect the customer's
// browser to it; do not store it.
//
// It returns ("", nil) when the tenant has no subscription to manage — the
// engine's 404. That is an ordinary state for a portal page to render, not a
// failure, so it is not reported as one.
func (c *Client) BillingPortal(ctx context.Context, tenant, returnURL, provider string) (string, error) {
	if err := required("tenant", tenant, "returnURL", returnURL, "provider", provider); err != nil {
		return "", err
	}
	body := map[string]string{"tenant": tenant, "return_url": returnURL, "provider": provider}
	var out struct {
		PortalURL string `json:"portal_url"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/billing-portal", body, &out); err != nil {
		var refused *BillingRefusedError
		if errors.As(err, &refused) && refused.Status == http.StatusNotFound {
			return "", nil
		}
		return "", err
	}
	return out.PortalURL, nil
}

// required refuses a missing argument before any request is made. provider
// in particular has no default: a vendor on two providers must say which one
// it means, and guessing would act on the wrong subscription.
func required(pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		if strings.TrimSpace(pairs[i+1]) == "" {
			return fmt.Errorf("sawabona billing: %s is required", pairs[i])
		}
	}
	return nil
}

// do sends one request and decodes a 2xx answer into out. A non-2xx answer is
// a *BillingRefusedError; anything that stops a request from completing is returned as a
// wrapped transport error, never as a *BillingRefusedError.
func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("sawabona billing: encoding the request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("sawabona billing: %w", err)
	}
	req.Header.Set("Authorization", "ApiKey "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	where := method + " " + pathOnly(path)
	resp, err := c.http.Do(req)
	if err != nil {
		// *url.Error prints the full URL, query and all; the cause beneath it
		// keeps what a caller tests for (a timeout, context.Canceled).
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("sawabona billing: %s: %w", where, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("sawabona billing: reading the response to %s: %w", where, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return refusal(resp.StatusCode, data)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("sawabona billing: unreadable response to %s: %w", where, err)
	}
	return nil
}

// refusal reads the engine's refusal envelope with the shared rule
// (internal/envelope): the sentence is message, else the legacy error sentence;
// the code is reason only — on the current envelope error is a generic code
// such as "bad_request", neither shown nor branched on. Whatever answered may
// not be the engine — a load balancer's 502 page has no envelope — so a body
// that does not parse still yields a BillingRefusedError, with a message naming
// the status.
func refusal(status int, body []byte) *BillingRefusedError {
	r := envelope.Read(body)
	msg := r.Sentence
	if msg == "" {
		msg = fmt.Sprintf("the engine refused the request with HTTP %d", status)
		if text := http.StatusText(status); text != "" {
			msg += " " + text
		}
	}
	return &BillingRefusedError{Status: status, Reason: r.Reason, Message: msg}
}

// pathOnly drops the query from a path for error messages: tenant ids are the
// vendor's customers and need not travel into every log line.
func pathOnly(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i]
	}
	return path
}
