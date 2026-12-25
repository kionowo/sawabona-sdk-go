//go:build cgo && !sawabona_ffi_local

package ffi

// Linux x86_64 (glibc 2.28+): the static kernel, then the system libraries it needs, verbatim
// from the release's lib/native-static-libs.txt (scripts/update-ffi.sh --check
// compares the two).

/*
#cgo LDFLAGS: ${SRCDIR}/lib/linux_amd64/libsawabona_proof_ffi.a -lc -lm -lrt -lpthread -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
*/
import "C"
