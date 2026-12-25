//go:build cgo

package ffi

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// The kernel linked is the generation the header describes. A header and a
// library from different releases would otherwise show up as wrong proofs.
func TestLinkedKernelVersions(t *testing.T) {
	if got := ABIVersion(); got != 2 {
		t.Fatalf("sawabona_abi_version() = %d, the header is generation 2", got)
	}
	if got := ProofVersion(); got != 1 {
		t.Fatalf("sawabona_proof_version() = %d, want 1", got)
	}
}

// The golden GPV every Sawabona SDK pins (sawabona-proof tests/kat.rs).
func TestKATThroughLinkedKernel(t *testing.T) {
	_, gpv, err := ComputeProof("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
		7654321, `[{"op_type":"rotate","params":{"angle":180}}]`, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(gpv)
	if err != nil {
		t.Fatal(err)
	}
	const want = "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e"
	if got := hex.EncodeToString(raw); got != want {
		t.Fatalf("GPV %s, want %s", got, want)
	}
}

func TestKernelErrorIsReported(t *testing.T) {
	_, _, err := ComputeProof("k", "d", "c", 1, `not json`, 1, false)
	if err == nil || err.Error() == "" {
		t.Fatalf("bad ops JSON must be refused with the kernel's message, got %v", err)
	}
}
