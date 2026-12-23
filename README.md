# Sawabona Go SDK

A Go client for the [Sawabona](https://sawabona.dev) licensing platform.

The geometric proof is computed by the shared `sawabona-proof` kernel through
its C ABI (`libsawabona_proof_ffi`) via cgo — **the same code** every other
Sawabona SDK runs — so proofs are byte-identical by construction. Everything else (HTTP, JSON, SHA-256, HMAC, JWT) uses the Go
standard library.

## Requirements

- Go 1.21+ with cgo enabled (`CGO_ENABLED=1`) and a C compiler.
- `libsawabona_proof_ffi` built from the `sawabona` repository and available on
  the linker path. `make ffi` builds it and stages the shared object into `lib/`.

## Getting the source

It is not on any package registry. The SDK binds the proof kernel, which is
built from the engine's repository, so the two are checked out side by side — the Makefile looks
for the engine at `../sawabona`:

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-go.git
cd sawabona-sdk-go
```

Cloned alone, `make` stops at `cd: can't cd to ../sawabona`. With the engine elsewhere, pass `SAWABONA_FFI_DIR=/path/to/sawabona` to `make`.

## Build & test

```sh
make test     # build the kernel C ABI, stage it, then `go test ./...`
```

Override `SAWABONA_FFI_DIR` / `FFI_TARGET` if your checkout differs.

The cgo `LDFLAGS` set an rpath to this checkout's `lib/`, an absolute path on
the machine that built the binary. On any other machine, ship
`libsawabona_proof_ffi.so` with your binary and put it on the loader path (for
example `LD_LIBRARY_PATH`).

## Using it from your module

The module is not served by the Go module proxy in a usable form: cgo links
the kernel from this checkout's `lib/`, which `make ffi` fills. Require it and
point it at the checkout, in your `go.mod`:

```
require github.com/kionowo/sawabona-sdk-go v0.0.0

replace github.com/kionowo/sawabona-sdk-go => ../sawabona-sdk-go
```

## Usage

```go
// The hosted engine: its key is built in, nothing to pin. A self-hosted
// engine needs its key pinned (see "Trust and production").
client, err := sawabona.New(sawabona.Config{
    ServerURL:   "https://api.sawabona.dev",
    LicenseKey:  "saw_...",
    ProductSlug: "my-product",
})
if err != nil { log.Fatal(err) }

v, err := client.Validate()
var invalid *sawabona.LicenseInvalidError
switch {
case errors.As(err, &invalid):
    log.Fatalf("license invalid: %v", err)
case err != nil:
    log.Fatalf("validation error: %v", err)
}
if v.Valid {
    fmt.Printf("plan=%s source=%s\n", v.Plan, v.Source)
    if v.HasFeature("advanced_export") { /* ... */ }
}

u, _ := client.TrackUsage("api_call", 1, nil)
if u.Offline() { /* recorded locally; flushed on a later online call */ }

if !client.CheckQuota("api_call", 1) { /* over quota */ }
```

## Trust and production

`Validate()` also returns a **signed entitlement**: an Ed25519 envelope the SDK
verifies (Go's `crypto/ed25519`, stdlib) against a **trust anchor**, a public
key compiled into your program. This is the real client-side integrity check
(the `token` JWT is HS256 and can't be verified client-side), and it is
**verified again when the cache is read**, so a forged offline cache entry is
rejected too. Signed entitlements are required **everywhere by default**, not
only in production.

- **The hosted engine needs no pinning.** For a `ServerURL` whose host is
  `api.sawabona.dev` (any case, any port), the SDK trusts the hosted engine's
  key, which it carries as `sawabona.HostedTrustAnchors` (the hosts are
  `sawabona.HostedEngineHosts`). It is built in rather than fetched because a
  licence's adversary is the machine's own user, who can install a certificate
  authority and answer in the engine's place: a key the program obtains at run
  time anchors nothing.
- **A self-hosted engine: pin its key.** For any other host nothing is built
  in, and `New` refuses a client with no key, with an error that says how to
  fix it. Read the key once from `GET https://<engine>/api/v1/catalog/public-key`
  (`{"public_key_b64": "...", "kid": "..."}`) and embed it as a constant, as
  below. A key you pin for the hosted engine is added to the built-in one (pinned
  under the same `kid`, yours is kept).

```go
client, _ := sawabona.New(sawabona.Config{
    ServerURL:   "https://licence.example.com", // your engine
    LicenseKey:  "saw_...",
    ProductSlug: "my-product",
    TrustedKeys: map[string]string{"ed25519-catalog-1": pubkeyB64}, // pin current + next
})
```

- **Verification is fail-closed.** A bad signature, an unknown `kid`, an
  expired entitlement, another product, machine, challenge or licence key,
  **or a response with no signed entitlement at all** (a downgrade attempt) is
  an authoritative `*LicenseInvalidError`. The SDK never falls back to the
  unsigned body or to a cache it cannot verify, and `Features`, `Plan` and
  `Tier` come from the **verified** entitlement.
- **Development opt-ins**, set in code, for a local engine that does not sign:
  `Config.AllowUnsignedFallback` accepts an unsigned online answer (TLS trust,
  and it lets a client with no trust anchor be built; it never serves the
  offline cache), `Config.InsecureUnsignedOfflineCache` serves an unsigned
  offline cache, `Config.AllowInsecureHTTP` accepts `http://` to a loopback
  address. **`New` refuses each of them in production**, whatever the URL.
  `Config.AllowTLSTrustOnline` is deprecated and ignored.
- **Production** is `Config.Production`, or `SAWABONA_ENVIRONMENT` set to
  `production`, `prod` or `staging` (trimmed, any case; unset or empty is not
  production). **`SAWABONA_ENVIRONMENT` is the only variable the SDK reads**:
  `ENVIRONMENT` and `NODE_ENV` belong to your application and mean nothing to
  the SDK. The billing client applies the same rule.

## Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `VerifyOfflineToken` reads it with nothing but the bytes,
the pinned keys and the clock. It needs no `Client` and opens no connection.

```go
// Pinned in the build: the vendor's registered key, or the engine's
// catalogue key (`GET /api/v1/catalog/public-key`). Pin the next one beside
// the current one before a rotation.
keys, err := sawabona.ParseTrustedKeys(map[string]string{"ed25519-catalog-1": pubkeyB64})
if err != nil { log.Fatal(err) }
data, err := os.ReadFile(path)
if err != nil { log.Fatal(err) }

licence, err := sawabona.VerifyOfflineToken(data, keys, "my-product", time.Now())
var refused *sawabona.OfflineTokenRefused
switch {
case errors.As(err, &refused) && refused.Reason == sawabona.OfflineTokenExpired:
    // ask for a new file
case err != nil:
    log.Fatal(err)
default:
    fmt.Printf("%s until %s\n", licence.PlanSlug, licence.ExpiresAt)
}
```

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns.

The checks run in this order, and the first failure is the refusal. Each
`Reason` is a stable code, never reworded. `sawabona.OfflineRefusals` lists
them in this order:

| Check | `Reason` when it fails |
|---|---|
| At most 64 KiB, UTF-8, JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, canonical base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| The payload JSON with no key written twice and no lone surrogate escape, every payload field present with its type, `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ` (years 0001 to 9999), `metadata` an object of strings, `quantity` and `max_activations` whole numbers of at least 1 | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s (`OfflineClockSkew`) before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `*OfflineLicence` carries `Kid`, `LicenseID`, `LicenseKeyHash`,
`TenantID`, `ProductSlug`, `PlanSlug`, `Tier`, `IssuedAt` and `ExpiresAt`
(`time.Time`, UTC), and `Scope`: `nil` means the whole product, a list names
what of it the licence covers, in the vendor's words. `Metadata`
(`map[string]string`) holds the vendor's own key-value pairs; it is an empty
map, never `nil`, when the token carries none. `Quantity` (`*int32`) is how
many the licence grants, at least 1; `nil` when the token says nothing.
`MaxActivations` (`*int32`) is how many machines the licence may run on, the
engine's "Max activations" (payload field `max_activations`), at least 1; `nil`
when the token states no ceiling, as tokens issued before the field do.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `MaxActivations` keeps its own count.

Every SDK checks itself against the same Known-Answer Test,
`sawabona/docs/security/offline_token_kat.json`, which the engine re-signs.
The tests read it from the `sawabona` checkout beside this repository and fail
when it is absent.

## Engine refusals

A refusal carries the engine's sentence and its stable code apart:
`LicenseInvalidError.Detail` and `BillingRefusedError.Message` are the engine's
`message`, falling back to `error` for a body that carries the sentence
there; `Reason` is the engine's `reason` only. Branch on `Reason`; `error` is a
generic code such as `bad_request` and is never surfaced as either.

## Behaviour

Identical to the other SDKs — online-first `Validate()` with retry/backoff,
authoritative `features`/`plan` from the **verified signed entitlement** (or the
JWT claims, with the development opt-in `AllowUnsignedFallback` only),
`400/401/403/404` →
`*LicenseInvalidError` (cache invalidated, no retry), cache fallback within the
offline grace window; `TrackUsage` with `Bearer` auth and offline-delta
fallback; an optimistic local `CheckQuota` (signed limit minus usage buffered
offline — it does not see what the engine already counted, and the engine's
`429 quota_exhausted` on `TrackUsage` is the decision); one HMAC-sealed JSON
cache file per license.

A refused licence stays refused. When the server denies the licence, or the SDK
rejects a cached entitlement, the client clears its features first, so
`HasFeature` answers `false` at once. It then deletes the cache files. Until an
online validation succeeds, this client does not read the cache again:
`Validate()` gets no offline fallback and `CheckQuota` returns `false`. If the
files could not be deleted, the refusal carries that failure in
`CacheCleanupError` (on `*LicenseInvalidError` and `*Error`); it does not
replace the refusal.

### When the allowance is used up

The engine answers `429` with `reason: "quota_exhausted"` and a `resets_at`
date. That event can never be counted: sent again it is refused again, and sent
after the reset it would be charged to the wrong period. So the SDK does not
keep it:

- a live `TrackUsage` returns `*QuotaExhaustedError` (`Reason`, `ResetsAt
  time.Time`) and does not buffer the event;
- a buffered event refused this way during replay is removed from the buffer
  and never sent again. `client.TakeDroppedUsage()` returns it as a
  `DroppedUsage` (`EventType`, `Units`, `IdempotencyKey`, `Reason`,
  `ResetsAt`); each is returned once.

```go
_, err := client.TrackUsage("api_call", 1, nil)
var qe *sawabona.QuotaExhaustedError
if errors.As(err, &qe) { /* allowance used up until qe.ResetsAt */ }
for _, d := range client.TakeDroppedUsage() { log.Printf("dropped %s x%d", d.EventType, d.Units) }
```

A `429` without a `reason` is the engine's request throttle. A buffered event
it refuses stays in the buffer and is retried later with the same key, as after
a network error.

`InvalidateCache()` drops the licence the same way and returns an `error` when
a cache file could not be removed. The licence is dropped either way.

## Billing management (server-side)

The `billing` package lets **your own backend** run your customers' billing
page: show the subscription, change plan, cancel at the end of the paid period,
resume, and open the payment provider's billing portal.

> **Never in the browser, never in the shipped app.** Every billing call
> authenticates with an engine **API key**, and that key manages billing for
> every one of your tenants. Keep it in your server's secret store. The licence
> client above is what ships inside your application; it carries a licence key,
> which answers for one customer and cannot change anybody's subscription. Your
> app asks your backend, and your backend calls this.

`billing` imports nothing from the licence client, so a backend that uses only
billing builds without cgo or `libsawabona_proof_ffi`.

```go
import "github.com/kionowo/sawabona-sdk-go/billing"

bc, err := billing.New(billing.Config{
    BaseURL: "https://api.sawabona.dev",
    APIKey:  os.Getenv("SAWABONA_API_KEY"), // a server secret
})
if err != nil { log.Fatal(err) }

ctx := r.Context()
sub, err := bc.Subscription(ctx, tenantID, "stripe")
var refused *billing.BillingRefusedError
switch {
case errors.As(err, &refused):
    // the engine's decision: refused.Status, refused.Reason (stable code), refused.Message
case err != nil:
    // the engine was not reached; worth retrying
case sub.Status == billing.StatusCanceling:
    fmt.Printf("ends %s\n", sub.CurrentPeriodEnd)
}

// Every call names the provider: there is no default.
_, _ = bc.Cancel(ctx, tenantID, "stripe") // stops renewal; access runs to period end
_, _ = bc.Resume(ctx, tenantID, "stripe") // undoes it while the period runs
pc, _ := bc.ChangePlan(ctx, tenantID, "pro", billing.Annual, "stripe")
// pc.Effective is billing.EffectiveImmediately or billing.EffectiveAtRenewal

portal, err := bc.BillingPortal(ctx, tenantID, "https://app.example.com/account", "stripe")
if err == nil && portal == "" { /* no subscription to manage */ }
```

| Method | Engine call |
|---|---|
| `Capabilities(ctx, provider, tenant)` | `GET /api/v1/payment-capabilities` (`tenant` optional, `""` omits it) |
| `Subscription(ctx, tenant, provider)` | `GET /api/v1/subscription` |
| `Cancel(ctx, tenant, provider)` | `POST /api/v1/subscription/cancel` |
| `Resume(ctx, tenant, provider)` | `POST /api/v1/subscription/resume` |
| `ChangePlan(ctx, tenant, planSlug, interval, provider)` | `POST /api/v1/subscription/plan` |
| `BillingPortal(ctx, tenant, returnURL, provider)` | `POST /api/v1/billing-portal` (`""`, `nil` on 404) |

Any non-2xx answer is a `*billing.BillingRefusedError` with `Status`, `Reason`
(empty when the answer carried none) and `Message`. The name repeats the
package's so it matches every other Sawabona SDK and the root package's
`LicenseInvalidError`. A request that never completed (DNS, connection,
timeout) is a plain wrapped error, never a `*BillingRefusedError`. `New`
refuses an empty `APIKey`, a `BaseURL` carrying user information
(`user@host`), and any `BaseURL` that is not `https://`, except `http://` to a
loopback address for a local engine — and even that is refused in production:
when `Config.Production` is set, or `SAWABONA_ENVIRONMENT` is
`production`, `prod` or `staging` (`ENVIRONMENT` and `NODE_ENV` are not read).
Redirects are not followed.

## License

Apache-2.0.
