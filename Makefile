# Sawabona Go SDK — build + test.
#
# cgo binds the shared proof kernel through libsawabona_proof_ffi; everything
# else uses the Go standard library. The kernel lib is built from the
# `sawabona` repository checked out beside this one and staged into ./lib (the
# path cgo links against).

SAWABONA_FFI_DIR ?= ../sawabona
# The engine's own target directory: its dependencies are already compiled
# there, and /tmp is often a small tmpfs that a Rust build fills.
FFI_TARGET       ?= $(abspath $(SAWABONA_FFI_DIR))/target

.PHONY: ffi test clean

# Build the kernel C ABI and stage the shared object where cgo expects it.
ffi:
	mkdir -p lib include
	cd $(SAWABONA_FFI_DIR) && CARGO_TARGET_DIR=$(FFI_TARGET) cargo build --release -p sawabona-proof-ffi
	cp $(FFI_TARGET)/release/libsawabona_proof_ffi.so lib/
	# The header is the engine's, not ours. Six SDKs used to keep private
	# copies of it and every one of them went stale together when the ABI
	# changed: C compares no signatures across a shared object, so a stale
	# header links cleanly and passes arguments into the wrong slots.
	cp $(SAWABONA_FFI_DIR)/sawabona-proof-ffi/include/sawabona_proof.h include/

test: ffi
	CGO_ENABLED=1 go test ./...

clean:
	rm -f lib/*.so
