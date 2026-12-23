package sawabona

/*
#cgo CFLAGS: -I${SRCDIR}/include
#cgo LDFLAGS: -L${SRCDIR}/lib -lsawabona_proof_ffi -Wl,-rpath,${SRCDIR}/lib
#include <stdlib.h>
#include "sawabona_proof.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// proofVersion is the only protocol version this SDK speaks.
const proofVersion = 1

// computeProof drives the shared kernel through its C ABI. The proof is
// byte-identical to every other Sawabona SDK because it is the same code.
// Returns (proofB64, gpvB64). gpvB64 is "" when requireGPV is false.
// No targetSet parameter. The figure family is derived from the bootstrap
// secret inside the kernel, on both sides — nothing announces it. This used to
// read `target_set` off the challenge and default to "greek" when absent; the
// engine does not send it and there are three families, so the default was
// right one time in three and the engine rejected the rest.
func computeProof(licenseKey, deviceHash, challengeID string, seed uint64,
	opsJSON string, requireGPV bool) (string, string, error) {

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
		return "", "", fmt.Errorf("sawabona: %s", msg)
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
