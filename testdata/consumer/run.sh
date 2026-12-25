#!/usr/bin/env bash
# Use the SDK from a fresh module, as a user does, and check what comes out.
#
#   testdata/consumer/run.sh replace              the SDK from this checkout (a replace directive)
#   testdata/consumer/run.sh proxy <dir> [<ver>]  the SDK from a file:// GOPROXY (scripts/module-zip.sh --proxy)
#   testdata/consumer/run.sh public [<ver>]       the SDK from proxy.golang.org, checked against sum.golang.org
#
# In a new module: `go get` the SDK, build testdata/consumer/main.go with
# CGO_ENABLED=1 and run it (a validation against a fake engine, see main.go),
# check the binary does not load the kernel as a shared library, and run the
# kernel's known-answer test from the SDK as this module resolved it. In proxy
# mode the SDK is extracted into the module cache, read-only, the way
# proxy.golang.org serves it. Runs on Linux, macOS and Windows (Git Bash, with
# MinGW-w64 gcc on PATH).
set -euo pipefail

# Paths handed to the go command itself (environment, -replace, file:// URLs)
# must be native ones: on Windows, C:/... rather than Git Bash's /c/... or /tmp.
native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}
file_url() {
  local p
  p=$(native "$1")
  case "$p" in
    /*) printf 'file://%s' "$p" ;;
    *) printf 'file:///%s' "$p" ;;
  esac
}

mode=${1:?usage: run.sh replace | proxy <dir> [<version>] | public [<version>]}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
module=github.com/kionowo/sawabona-sdk-go
version=v0.1.0

work=$(mktemp -d "${TMPDIR:-/tmp}/sawabona-consumer.XXXXXX")
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/app"
cp "$here/main.go" "$work/app/"
cd "$work/app"
go mod init example.com/sawabona-consumer >/dev/null 2>&1

export CGO_ENABLED=1 GOFLAGS=-mod=mod GOWORK=off
case "$mode" in
  replace)
    go mod edit -replace="$module=$(native "$root")"
    # Nothing is fetched: the replacement answers for the version.
    GOPROXY=off GONOSUMDB=$module go get "$module@$version"
    ;;
  proxy)
    dir=$(cd "${2:?proxy mode needs the file proxy directory}" && pwd)
    version=${3:-$version}
    # A private module cache, so the SDK really comes from the proxy. The
    # checksum database has never seen this zip: it is not asked.
    GOMODCACHE=$(native "$work/modcache")
    GOPROXY=$(file_url "$dir")
    export GOMODCACHE GOPROXY GONOSUMDB=$module
    go get "$module@$version"
    echo "SDK extracted to: $(go list -m -f '{{.Dir}}' "$module")"
    ;;
  public)
    version=${2:-$version}
    GOMODCACHE=$(native "$work/modcache")
    export GOMODCACHE GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
    go get "$module@$version"
    echo "SDK extracted to: $(go list -m -f '{{.Dir}}' "$module")"
    grep -F "$module $version" go.sum
    ;;
  *) echo "unknown mode: $mode" >&2; exit 2 ;;
esac
cat go.mod

exe=$(go env GOEXE)
go build -o "consumer$exe" .
"./consumer$exe"

echo "== linkage"
case "$(uname -s)" in
  Linux)
    ldd ./consumer
    if readelf -d ./consumer | grep -F NEEDED | grep -qi sawabona; then
      echo "the binary loads the kernel as a shared library" >&2; exit 1
    fi
    ;;
  Darwin)
    otool -L ./consumer
    if otool -L ./consumer | grep -qi sawabona; then
      echo "the binary loads the kernel as a shared library" >&2; exit 1
    fi
    ;;
  MINGW*|MSYS*|CYGWIN*)
    # The PE import table; whole output first (grep -q and pipefail).
    imports=$(objdump -p "./consumer$exe" | sed -n 's/^[[:space:]]*DLL Name: //p')
    echo "$imports"
    [[ -n "$imports" ]] || { echo "objdump listed no DLL imports" >&2; exit 1; }
    if grep -qi sawabona <<<"$imports"; then
      echo "the binary loads the kernel as a DLL" >&2; exit 1
    fi
    ;;
esac
echo "the kernel is linked statically"

echo "== the kernel's known answer, from the SDK this module resolved"
go test -count=1 "$module/internal/ffi"
