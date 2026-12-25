package sawabona

import (
	"fmt"

	"github.com/kionowo/sawabona-sdk-go/internal/ffi"
)

// proofVersion is the only protocol version this SDK speaks.
const proofVersion = 1

// computeProof drives the shared kernel through its C ABI (internal/ffi, the
// SDK's only cgo). The proof is byte-identical to every other Sawabona SDK
// because it is the same code.
// Returns (proofB64, gpvB64). gpvB64 is "" when requireGPV is false.
// No targetSet parameter. The figure family is derived from the bootstrap
// secret inside the kernel, on both sides — nothing announces it. This used to
// read `target_set` off the challenge and default to "greek" when absent; the
// engine does not send it and there are three families, so the default was
// right one time in three and the engine rejected the rest.
func computeProof(licenseKey, deviceHash, challengeID string, seed uint64,
	opsJSON string, requireGPV bool) (string, string, error) {

	proof, gpv, err := ffi.ComputeProof(licenseKey, deviceHash, challengeID, seed,
		opsJSON, proofVersion, requireGPV)
	if err != nil {
		return "", "", fmt.Errorf("sawabona: %s", err.Error())
	}
	return proof, gpv, nil
}
