# Sawabona Go SDK — build + test.
#
# cgo links the shared proof kernel (sawabona-proof-ffi) statically, from the
# prebuilt archives committed under internal/ffi/lib/<GOOS>_<GOARCH>/. They
# come byte for byte from the engine's sawabona-proof-ffi release; nothing here
# needs Rust or an engine checkout.

.PHONY: test vet check-ffi update-ffi module-zip ffi-local test-local clean

test:
	CGO_ENABLED=1 go test ./...

vet:
	CGO_ENABLED=1 go vet ./...

# The committed kernel is the release recorded in internal/ffi/lib/VERSION.
check-ffi:
	scripts/update-ffi.sh --check

# make update-ffi VERSION=0.1.1
update-ffi:
	@test -n "$(VERSION)" || { echo "usage: make update-ffi VERSION=<sawabona-proof-ffi version>"; exit 2; }
	scripts/update-ffi.sh $(VERSION)

# The module zip a tag would publish: built from the files git would tag,
# checked against the module proxy's limits, and its size printed.
module-zip:
	scripts/module-zip.sh

# --- Developer path: a kernel built from an engine checkout ----------------
#
# For changing the kernel and this SDK together. Builds the engine's
# sawabona-proof-ffi, stages its header and shared library into
# internal/ffi/local/ (git-ignored), and tests with -tags sawabona_ffi_local.
# The default build never looks there.

SAWABONA_FFI_DIR ?= ../sawabona
# The engine's own target directory: its dependencies are already compiled
# there, and /tmp is often a small tmpfs that a Rust build fills.
FFI_TARGET       ?= $(abspath $(SAWABONA_FFI_DIR))/target
LOCAL            := internal/ffi/local

ffi-local:
	mkdir -p $(LOCAL)/lib $(LOCAL)/include
	cd $(SAWABONA_FFI_DIR) && CARGO_TARGET_DIR=$(FFI_TARGET) cargo build --release -p sawabona-proof-ffi
	cp $(SAWABONA_FFI_DIR)/sawabona-proof-ffi/include/sawabona_proof.h $(LOCAL)/include/
	if [ -f $(FFI_TARGET)/release/libsawabona_proof_ffi.dylib ]; then \
	  cp $(FFI_TARGET)/release/libsawabona_proof_ffi.dylib $(LOCAL)/lib/; \
	else \
	  cp $(FFI_TARGET)/release/libsawabona_proof_ffi.so $(LOCAL)/lib/; \
	fi

test-local: ffi-local
	CGO_ENABLED=1 go test -tags sawabona_ffi_local ./...

clean:
	rm -rf $(LOCAL)
