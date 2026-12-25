//go:build cgo && !sawabona_ffi_local && !(linux && amd64) && !(linux && arm64) && !(darwin && amd64) && !(darwin && arm64) && !(windows && amd64)

package ffi

// No prebuilt kernel for this GOOS/GOARCH. Without this file the build would
// fail later, at link time, on undefined sawabona_* symbols; this makes it
// fail at compile time with the reason in the identifier. Supported: linux
// and darwin on amd64 and arm64, and windows on amd64.
var _ = sawabona_has_no_prebuilt_proof_kernel_for_this_GOOS_GOARCH__supported_are_linux_darwin_amd64_arm64_and_windows_amd64
