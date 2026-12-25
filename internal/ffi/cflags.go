//go:build cgo && !sawabona_ffi_local

package ffi

// The header committed beside the libraries: byte for byte the release's
// include/sawabona_proof.h, which scripts/update-ffi.sh --check verifies.

/*
#cgo CFLAGS: -I${SRCDIR}/include
*/
import "C"
