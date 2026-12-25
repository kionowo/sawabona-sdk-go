#!/usr/bin/env bash
# Build the module zip a tag would publish, check it, and print its size.
#
#   scripts/module-zip.sh [<version>] [--proxy <dir>]
#
# The files are the ones git would put in the tag: tracked, plus untracked
# files git does not ignore (so a change not yet committed is seen too).
# golang.org/x/mod/zip, the code the go command and proxy.golang.org use,
# builds the zip and refuses one the proxy would refuse (500 MB zipped or
# unzipped, file names, nested modules). With --proxy, the zip is also laid out
# as a file:// GOPROXY in <dir>, so a consumer module can `go get` the module
# from the module cache exactly as it will come from proxy.golang.org:
#
#   GOPROXY=file://<dir> GONOSUMDB=github.com/kionowo/sawabona-sdk-go \
#     go get github.com/kionowo/sawabona-sdk-go@<version>
set -euo pipefail

version=v0.1.0
proxy=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --proxy) proxy=${2:?--proxy needs a directory}; shift 2 ;;
    v*) version=$1; shift ;;
    *) sed -n '2,4p' "$0" >&2; exit 2 ;;
  esac
done

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
module=$(cd "$root" && go list -m)
work=$(mktemp -d "${TMPDIR:-/tmp}/sawabona-modzip.XXXXXX")
trap 'rm -rf "$work"' EXIT

# The tree a tag would hold.
mkdir -p "$work/src"
(
  cd "$root"
  git ls-files -co --exclude-standard -z \
    | while IFS= read -r -d '' f; do [[ -f "$f" ]] && printf '%s\0' "$f"; done \
    | tar --null -T - -cf -
) | tar -xf - -C "$work/src"

# x/mod pinned: the version decides which limits are enforced.
mkdir -p "$work/helper"
cat > "$work/helper/main.go" <<'EOF'
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	dir, path, version, out := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	f, err := os.Create(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := zip.CreateFromDir(f, module.Version{Path: path, Version: version}, dir); err != nil {
		fmt.Fprintln(os.Stderr, "the proxy would refuse this module:", err)
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cf, err := zip.CheckZip(module.Version{Path: path, Version: version}, out)
	if err != nil || cf.Err() != nil {
		fmt.Fprintln(os.Stderr, "zip check failed:", err, cf.Err())
		os.Exit(1)
	}
	type entry struct {
		name string
		size int64
	}
	var files []entry
	var total int64
	for _, name := range cf.Valid {
		st, err := os.Stat(dir + "/" + strings.TrimPrefix(name, path+"@"+version+"/"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		files = append(files, entry{name, st.Size()})
		total += st.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].size > files[j].size })
	st, _ := os.Stat(out)
	fmt.Printf("%s@%s: %d files, %.1f MB unzipped, %.1f MB zipped (proxy limit 500 MB each)\n",
		path, version, len(files), float64(total)/1e6, float64(st.Size())/1e6)
	for _, e := range files[:min(6, len(files))] {
		fmt.Printf("  %8.1f MB  %s\n", float64(e.size)/1e6, e.name)
	}
}
EOF
(
  cd "$work/helper"
  go mod init modzip >/dev/null 2>&1
  go get golang.org/x/mod@v0.43.0 >/dev/null 2>&1
  go build -o "$work/modzip$(go env GOEXE)" .
)
zipfile="$work/$version.zip"
# Native paths for the helper on Windows (Git Bash's /tmp is not a Windows path).
native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}
"$work/modzip$(go env GOEXE)" "$(native "$work/src")" "$module" "$version" "$(native "$zipfile")"

if [[ -n "$proxy" ]]; then
  d="$proxy/$module/@v"
  mkdir -p "$d"
  cp "$zipfile" "$d/$version.zip"
  cp "$work/src/go.mod" "$d/$version.mod"
  printf '{"Version":"%s","Time":"%s"}\n' "$version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$d/$version.info"
  printf '%s\n' "$version" > "$d/list"
  echo "file proxy: $proxy"
fi
