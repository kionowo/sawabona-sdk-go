#!/usr/bin/env bash
# Install, or check, the prebuilt proof kernel this module links.
#
#   scripts/update-ffi.sh <version>             download and install a release
#   scripts/update-ffi.sh --check [<version>]   download and compare; exit 1 on any difference
#
# <version> is a sawabona-proof-ffi release (tag sawabona-proof-ffi-v<version>
# on github.com/kionowo/sawabona); --check defaults to the one recorded in
# internal/ffi/lib/VERSION. The script downloads the release's SHA256SUMS and
# the archive of every supported target, checks each archive against it,
# refuses an archive holding anything but the contract's flat layout, and
# builds the tree the module commits:
#
#   internal/ffi/include/sawabona_proof.h              the release's header, byte for byte
#   internal/ffi/lib/<GOOS>_<GOARCH>/libsawabona_proof_ffi.a
#   internal/ffi/lib/<GOOS>_<GOARCH>/native-static-libs.txt
#   internal/ffi/lib/LICENSE, NOTICE                   the kernel's (Apache-2.0)
#   internal/ffi/lib/VERSION                           the release installed
#   internal/ffi/lib/release-SHA256SUMS                the release's SHA256SUMS, verbatim
#   internal/ffi/lib/SHA256SUMS                        every committed file above, for audit
#
# It also keeps the `#cgo LDFLAGS` line of internal/ffi/link_<GOOS>_<GOARCH>.go
# equal to the archive followed by native-static-libs.txt: install rewrites
# it, --check fails when it differs.
#
# Nothing is rebuilt and no file is altered: what the module links is what the
# engine's release workflow built and smoke-tested.
#
# Environment: FFI_REPO (default kionowo/sawabona), FFI_DOWNLOAD_DIR (a
# directory already holding the release files; nothing is downloaded then).
set -euo pipefail

usage() { sed -n '2,6p' "$0" >&2; exit 2; }

mode=install
if [[ "${1:-}" == "--check" ]]; then
  mode=check
  shift
fi
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ffi="$root/internal/ffi"
version=${1:-}
if [[ -z "$version" ]]; then
  [[ "$mode" == check && -s "$ffi/lib/VERSION" ]] || usage
  version=$(tr -d '[:space:]' < "$ffi/lib/VERSION")
fi
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || { echo "not a version: $version" >&2; exit 2; }

repo=${FFI_REPO:-kionowo/sawabona}
tag="sawabona-proof-ffi-v$version"
url="https://github.com/$repo/releases/download/$tag"

# Rust target triple -> Go platform directory. A target added to the release
# is one more line here and one more link_<GOOS>_<GOARCH>.go. Windows is the
# MinGW archive (x86_64-pc-windows-gnu, from 0.1.1): cgo on Windows links with
# MinGW gcc, which cannot link the MSVC static library.
targets=(
  "x86_64-unknown-linux-gnu linux_amd64"
  "aarch64-unknown-linux-gnu linux_arm64"
  "x86_64-apple-darwin darwin_amd64"
  "aarch64-apple-darwin darwin_arm64"
  "x86_64-pc-windows-gnu windows_amd64"
)

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

work=$(mktemp -d "${TMPDIR:-/tmp}/sawabona-ffi.XXXXXX")
trap 'rm -rf "$work"' EXIT
dl="$work/dl"
mkdir -p "$dl"

fetch() {
  local name=$1
  if [[ -n "${FFI_DOWNLOAD_DIR:-}" ]]; then
    cp "$FFI_DOWNLOAD_DIR/$name" "$dl/$name"
  else
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$dl/$name" "$url/$name"
  fi
}

echo "sawabona-proof-ffi $version ($repo, $tag)"
fetch SHA256SUMS
for t in "${targets[@]}"; do
  triple=${t%% *}
  archive="sawabona-proof-ffi-$version-$triple.tar.gz"
  fetch "$archive"
  # Exactly one line names the archive, and it matches.
  line=$(awk -v f="$archive" '$2 == f || $2 == "*" f' "$dl/SHA256SUMS")
  [[ $(printf '%s\n' "$line" | grep -c .) -eq 1 ]] \
    || { echo "SHA256SUMS does not list $archive exactly once" >&2; exit 1; }
  want=${line%% *}
  have=$(sha256 "$dl/$archive" | cut -d' ' -f1)
  [[ "$have" == "$want" ]] \
    || { echo "$archive: sha256 $have, SHA256SUMS says $want" >&2; exit 1; }
  echo "  $archive  sha256 OK"
done

# The archives are flat and hold only the contract's files: nothing absolute,
# no `..`, no links.
allowed='^(\./)?(include/?|include/sawabona_proof\.h|lib/?|lib/[A-Za-z0-9_.-]+|LICENSE|NOTICE)$'
stage="$work/stage"
mkdir -p "$stage/include" "$stage/lib"
first=""
for t in "${targets[@]}"; do
  triple=${t%% *}
  plat=${t##* }
  archive="$dl/sawabona-proof-ffi-$version-$triple.tar.gz"
  while IFS= read -r entry; do
    [[ "$entry" =~ $allowed ]] || { echo "$triple: unexpected archive entry: $entry" >&2; exit 1; }
  done < <(tar -tzf "$archive")
  if tar -tvzf "$archive" | grep -q '^[lh]'; then
    echo "$triple: the archive holds a link" >&2; exit 1
  fi
  x="$work/x/$triple"
  mkdir -p "$x"
  tar -xzf "$archive" -C "$x" --no-same-owner
  for f in include/sawabona_proof.h lib/libsawabona_proof_ffi.a lib/native-static-libs.txt LICENSE NOTICE; do
    [[ -s "$x/$f" ]] || { echo "$triple: the archive has no $f" >&2; exit 1; }
  done
  # One header, one licence, one notice, whatever the target.
  if [[ -z "$first" ]]; then
    first=$x
    cp "$x/include/sawabona_proof.h" "$stage/include/"
    cp "$x/LICENSE" "$x/NOTICE" "$stage/lib/"
  else
    for f in include/sawabona_proof.h LICENSE NOTICE; do
      cmp -s "$first/$f" "$x/$f" || { echo "$triple: $f differs from the other targets'" >&2; exit 1; }
    done
  fi
  mkdir -p "$stage/lib/$plat"
  cp "$x/lib/libsawabona_proof_ffi.a" "$x/lib/native-static-libs.txt" "$stage/lib/$plat/"
  chmod 0644 "$stage/lib/$plat/"*
done
chmod 0644 "$stage/include/"* "$stage/lib/LICENSE" "$stage/lib/NOTICE"
printf '%s\n' "$version" > "$stage/lib/VERSION"
cp "$dl/SHA256SUMS" "$stage/lib/release-SHA256SUMS"
(
  cd "$stage"
  find include lib -type f ! -name SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done
) > "$work/SHA256SUMS"
mv "$work/SHA256SUMS" "$stage/lib/SHA256SUMS"

# The #cgo LDFLAGS line each platform's link file must carry.
ldflags_line() {
  local plat=$1
  local native
  native=$(tr -d '\r\n' < "$stage/lib/$plat/native-static-libs.txt")
  [[ "$native" =~ ^[A-Za-z0-9_.:/+=\ -]+$ ]] \
    || { echo "$plat: native-static-libs.txt holds unexpected characters" >&2; exit 1; }
  # shellcheck disable=SC2016 # ${SRCDIR} is cgo's, written literally.
  printf '#cgo LDFLAGS: ${SRCDIR}/lib/%s/libsawabona_proof_ffi.a %s' "$plat" "$native"
}

status=0
if [[ "$mode" == check ]]; then
  for d in include lib; do
    if ! diff -r "$stage/$d" "$ffi/$d"; then
      echo "internal/ffi/$d differs from sawabona-proof-ffi $version" >&2
      status=1
    fi
  done
  for t in "${targets[@]}"; do
    plat=${t##* }
    want=$(ldflags_line "$plat")
    got=$(grep '^#cgo LDFLAGS:' "$ffi/link_$plat.go" || true)
    if [[ "$got" != "$want" ]]; then
      printf 'internal/ffi/link_%s.go:\n  has  %s\n  want %s\n' "$plat" "$got" "$want" >&2
      status=1
    fi
  done
  if [[ $status -eq 0 ]]; then
    echo "internal/ffi matches sawabona-proof-ffi $version"
  else
    echo "run scripts/update-ffi.sh $version and commit the result" >&2
  fi
  exit $status
fi

rm -rf "${ffi:?}/include" "${ffi:?}/lib"
cp -R "$stage/include" "$stage/lib" "$ffi/"
for t in "${targets[@]}"; do
  plat=${t##* }
  file="$ffi/link_$plat.go"
  [[ -f "$file" ]] || { echo "$file is missing: write it from link_linux_amd64.go" >&2; exit 1; }
  want=$(ldflags_line "$plat")
  LINE="$want" awk '/^#cgo LDFLAGS:/ { print ENVIRON["LINE"]; next } { print }' "$file" > "$work/link.go"
  cat "$work/link.go" > "$file"
done
echo "installed sawabona-proof-ffi $version into internal/ffi:"
(cd "$ffi" && ls -l include lib lib/*/)
