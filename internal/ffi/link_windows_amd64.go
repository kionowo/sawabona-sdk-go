//go:build cgo && !sawabona_ffi_local

package ffi

// Windows x86_64: the MinGW static kernel (x86_64-pc-windows-gnu), then the
// system libraries it needs, verbatim from the release's
// lib/native-static-libs.txt (scripts/update-ffi.sh --check compares the two).
// cgo on Windows links with MinGW-w64 gcc; the release's MSVC library is not
// usable here.

/*
#cgo LDFLAGS: ${SRCDIR}/lib/windows_amd64/libsawabona_proof_ffi.a -lbcrypt -ladvapi32 -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
*/
import "C"
