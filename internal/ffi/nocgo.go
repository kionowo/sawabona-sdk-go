//go:build !cgo

package ffi

// The licence client computes its proof in the shared kernel, through cgo.
// With CGO_ENABLED=0 (the default when no C compiler is found, and when cross
// compiling) the build stops here, with the reason in the identifier. The
// billing package does not import this one and builds without cgo.
var _ = sawabona_licence_client_requires_cgo__build_with_CGO_ENABLED_1_and_a_C_compiler
