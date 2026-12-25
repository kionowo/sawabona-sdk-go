# sawabona-sdk-go 0.1.0

The first release of the Sawabona Go SDK, as a Go module.

```sh
go get github.com/kionowo/sawabona-sdk-go@v0.1.0
```

## What it does

- **Validate a licence** against a Sawabona engine over HTTPS (`New(Config)`,
  `Client.Validate`): the challenge, the geometric proof, then the
  validation, retried with backoff. The proof is computed by the
  `sawabona-proof` kernel, the same Rust code the engine uses, through its C
  ABI.
- **Verify the signed entitlement** (Ed25519, `crypto/ed25519`), everywhere
  and by default. The hosted engine's key (`api.sawabona.dev`,
  `ed25519-catalog-1`) is built in; a self-hosted engine's key is pinned in
  your build (`Config.TrustedKeys`), and `New` refuses a client with no trust
  anchor. An entitlement that does not verify, or one issued for another
  product, machine, challenge or licence key, is refused, and a response with
  no entitlement at all is refused too. `Features`, `Plan` and `Tier` come
  from the verified entitlement. The development opt-ins
  (`AllowUnsignedFallback`, `InsecureUnsignedOfflineCache`,
  `AllowInsecureHTTP`) are refused in production: `Config.Production`, or
  `SAWABONA_ENVIRONMENT` set to `production`, `prod` or `staging`, the only
  variable the SDK reads for this.
- **Work through an outage**: the last validation is cached in an HMAC-sealed
  file and served for up to `OfflineGraceHours` (72 by default), only while
  its entitlement verifies again. Usage tracked offline is kept on disk and
  replayed under its original idempotency key; several processes can share one
  cache directory.
- **Track usage** (`TrackUsage`) and pre-check a signed limit (`CheckQuota`).
  An allowance used up (`429` `quota_exhausted`) returns
  `*QuotaExhaustedError` and the event is not kept; buffered events refused
  that way are returned by `TakeDroppedUsage()`.
- **Read an offline licence token with no network** (`VerifyOfflineToken`):
  eight checks in a fixed order, each refusal an `*OfflineTokenRefused` with a
  stable `Reason` code, the payload returned as `*OfflineLicence`, including
  `Scope`, `Metadata`, `Quantity` and `MaxActivations`.
- **Verify an entitlement without a client** (`VerifyEntitlement`,
  `ParseTrustedKeys`, `LicenseKeyDigest`).
- **Manage subscriptions from your server** (package `billing`): read, change
  plan, cancel at period end, resume, payment capabilities and the provider's
  billing portal; a refusal is `*billing.BillingRefusedError`. It imports
  nothing from the licence client and builds without cgo.

The SDK checks itself against the engine's shared conformance vectors and its
offline-token Known-Answer Test, like every Sawabona SDK.

## Platforms

Go 1.21 or later, with cgo (`CGO_ENABLED=1`) and a C compiler (gcc or clang)
on the machine that builds (MinGW-w64 gcc on Windows). No Rust toolchain and
no engine checkout.

| Platform | `GOOS/GOARCH` | Runs on |
|---|---|---|
| Linux x86_64 | `linux/amd64` | glibc 2.28 or later; not musl (Alpine) |
| Linux arm64 | `linux/arm64` | glibc 2.28 or later; not musl |
| macOS Intel | `darwin/amd64` | what your Go version supports |
| macOS Apple silicon | `darwin/arm64` | what your Go version supports |
| Windows x86_64 | `windows/amd64` | Windows 10 or later (MinGW-w64 gcc to build) |

The kernel is `sawabona-proof-ffi` 0.1.1, committed in the module as one static
library per platform (`internal/ffi/lib/`), byte for byte the engine's release
archives (`internal/ffi/lib/release-SHA256SUMS`, checked in CI). It is linked
into your program statically: there is no shared library to ship and nothing
to set on the loader path. On Linux the program loads only `libc`, `libm` and
`libgcc_s`.

On Windows the kernel is the release's MinGW build (`x86_64-pc-windows-gnu`),
the toolchain cgo uses there; the program imports only Windows system DLLs.
Other platforms stop at compile time, with the reason in the error; the
`billing` package builds everywhere.

The module is about 20 MB to download, because it carries the kernel for the
five platforms; Go fetches it once into the module cache.

## Licence

Apache-2.0. The embedded `sawabona-proof` kernel is Apache-2.0 too; its LICENSE
and NOTICE are in `internal/ffi/lib/`, and a program that links it carries its
notice with this SDK's.
