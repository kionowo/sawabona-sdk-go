//go:build cgo && sawabona_ffi_local

package ffi

// Developer path: a kernel built from an engine checkout, for working on the
// kernel and this SDK together. `make ffi-local` builds it and stages the
// engine's header and shared library into local/ (git-ignored); `make
// test-local` runs the tests against it with -tags sawabona_ffi_local. The
// rpath is an absolute path on this machine: never ship a binary built so.

/*
#cgo CFLAGS: -I${SRCDIR}/local/include
#cgo LDFLAGS: -L${SRCDIR}/local/lib -lsawabona_proof_ffi -Wl,-rpath,${SRCDIR}/local/lib
*/
import "C"
