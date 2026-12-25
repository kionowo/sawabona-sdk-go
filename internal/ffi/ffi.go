//go:build cgo

// Package ffi binds the shared Sawabona proof kernel (sawabona-proof-ffi)
// through its C ABI. It is the only cgo in the SDK.
//
// The kernel is linked statically: the module carries the prebuilt archive
// for each supported platform under lib/<GOOS>_<GOARCH>/ (Linux and macOS on
// amd64 and arm64, Windows on amd64 with MinGW), taken byte for byte
// from the engine's sawabona-proof-ffi release (see lib/SHA256SUMS and
// scripts/update-ffi.sh), and the link_<GOOS>_<GOARCH>.go files name it. A
// program built with this SDK therefore needs no shared library at run time.
//
// Building with -tags sawabona_ffi_local links a kernel built from an engine
// checkout instead (link_local.go, `make ffi-local`).
package ffi

/*
#include <stdlib.h>
#include "sawabona_proof.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

// ComputeProof drives the kernel's sawabona_compute_proof_v2. It returns the
// base64 proof and, when requireGPV is true, the base64 GPV second factor
// ("" otherwise). The error carries the kernel's own message.
func ComputeProof(licenseKey, deviceHash, challengeID string, seed uint64,
	opsJSON string, proofVersion uint8, requireGPV bool) (string, string, error) {

	cLicense := C.CString(licenseKey)
	cDevice := C.CString(deviceHash)
	cChallenge := C.CString(challengeID)
	cOps := C.CString(opsJSON)
	defer C.free(unsafe.Pointer(cLicense))
	defer C.free(unsafe.Pointer(cDevice))
	defer C.free(unsafe.Pointer(cChallenge))
	defer C.free(unsafe.Pointer(cOps))

	var outProof, outGPV, outErr *C.char
	var rg C.int
	if requireGPV {
		rg = 1
	}

	rc := C.sawabona_compute_proof_v2(
		cLicense, cDevice, cChallenge, C.uint64_t(seed), cOps,
		C.uint8_t(proofVersion), rg,
		&outProof, &outGPV, &outErr,
	)
	defer C.sawabona_string_free(outProof)
	defer C.sawabona_string_free(outGPV)
	defer C.sawabona_string_free(outErr)

	if rc != C.SAWABONA_OK {
		msg := "proof computation failed"
		if outErr != nil {
			msg = C.GoString(outErr)
		}
		return "", "", errors.New(msg)
	}
	proof := ""
	if outProof != nil {
		proof = C.GoString(outProof)
	}
	gpv := ""
	if outGPV != nil {
		gpv = C.GoString(outGPV)
	}
	return proof, gpv, nil
}

// ABIVersion is the ABI generation the linked kernel implements
// (sawabona_abi_version). The header this package compiles against is
// generation 2: sawabona_compute_proof_v2.
func ABIVersion() uint32 { return uint32(C.sawabona_abi_version()) }

// ProofVersion is the proof protocol version the linked kernel implements.
func ProofVersion() uint8 { return uint8(C.sawabona_proof_version()) }
