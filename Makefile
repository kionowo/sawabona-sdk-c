# Sawabona C SDK — build + test.
#
# Links the shared proof kernel through its C ABI (libsawabona_proof_ffi) plus
# libcurl (HTTP), libcjson (JSON) and libsodium (Ed25519 verify for the signed
# entitlement).
#
# Where the kernel comes from, FFI_FROM:
#   release (default)  the prebuilt sawabona-proof-ffi-v$(FFI_VERSION) release,
#                      fetched and checked by scripts/fetch-ffi.sh into
#                      $(FFI_PREFIX) (third_party/sawabona-proof-ffi)
#   local              an already extracted release archive at $(FFI_PREFIX),
#                      used as it is
#   engine             built with cargo from the `sawabona` checkout at
#                      $(SAWABONA_FFI_DIR), as before the kernel was released
# FFI_LIBDIR and FFI_INCDIR can still be set directly.

SDK_VERSION      := $(shell cat VERSION)
FFI_VERSION      ?= 0.1.0
FFI_FROM         ?= release
FFI_PREFIX       ?= third_party/sawabona-proof-ffi
# The engine checkout. The tests read the conformance vectors and the offline
# token KAT from it whatever FFI_FROM says; FFI_FROM=engine also builds the
# kernel there.
SAWABONA_FFI_DIR ?= ../sawabona
ifeq ($(FFI_FROM),engine)
# The engine's own target directory: its dependencies are already compiled
# there, and /tmp is often a small tmpfs that a Rust build fills.
FFI_TARGET       ?= $(abspath $(SAWABONA_FFI_DIR))/target
FFI_LIBDIR       ?= $(FFI_TARGET)/release
FFI_INCDIR       ?= $(SAWABONA_FFI_DIR)/sawabona-proof-ffi/include
else ifneq ($(filter release local,$(FFI_FROM)),)
FFI_LIBDIR       ?= $(abspath $(FFI_PREFIX))/lib
FFI_INCDIR       ?= $(abspath $(FFI_PREFIX))/include
else
$(error FFI_FROM must be release, local or engine, not '$(FFI_FROM)')
endif

CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -O2 -Iinclude
PKG_CFLAGS := $(shell pkg-config --cflags libcurl libcjson libsodium)
PKG_LIBS   := $(shell pkg-config --libs libcurl libcjson libsodium)
FFI_LINK   := -L$(FFI_LIBDIR) -lsawabona_proof_ffi -Wl,-rpath,$(FFI_LIBDIR)

BUILD := build

# GCC 12's ASan can spin forever under this kernel's high mmap ASLR entropy, so ASan binaries run with ASLR off where setarch allows it.
ASAN_RUN := $(shell setarch $$(uname -m) -R true >/dev/null 2>&1 && echo "setarch $$(uname -m) -R")

.PHONY: all ffi dist consumer-smoke test test-trust test-offline test-lock test-guard test-replay test-quota test-identity test-url test-transport test-leak test-revocation test-b64 test-token test-ubsan clean
all: $(BUILD)/libsawabona.a

# Get the kernel C ABI (shared + static library, header): the checked release
# archive by default, or a cargo build in the sawabona repository.
ffi:
	mkdir -p include
ifeq ($(FFI_FROM),release)
	scripts/fetch-ffi.sh $(FFI_VERSION) $(FFI_PREFIX)
else ifeq ($(FFI_FROM),engine)
	cd $(SAWABONA_FFI_DIR) && CARGO_TARGET_DIR=$(FFI_TARGET) cargo build --release -p sawabona-proof-ffi
endif
	# The header is the engine's, not ours. Six SDKs used to keep private
	# copies of it and every one of them went stale together when the ABI
	# changed: C compares no signatures across a shared object, so a stale
	# header links cleanly and passes arguments into the wrong slots.
	cp $(FFI_INCDIR)/sawabona_proof.h include/

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/sawabona.o: src/sawabona.c include/sawabona.h include/sawabona_proof.h | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) -c $< -o $@

$(BUILD)/libsawabona.a: $(BUILD)/sawabona.o
	$(AR) rcs $@ $<

# test_kat links the SDK + kernel + curl/cjson and runs the offline KAT.
$(BUILD)/test_kat: test/test_kat.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

# test_lock forks N processes that concurrently apply usage deltas to the same
# cache entry, asserting the per-license inter-process lock loses none.
$(BUILD)/test_lock: test/test_lock.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-lock: ffi $(BUILD)/test_lock
	$(BUILD)/test_lock

# test_guard checks the production offline-cache posture: construction
# refusal without a pinned key, and offline-serve refusal of an unsigned cache.
$(BUILD)/test_guard: test/test_offline_guard.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-guard: ffi $(BUILD)/test_guard
	$(BUILD)/test_guard

# test_replay drives the offline take-and-clear + HTTP replay + rebuffer
# protocol against an in-process mock server, proving exactly-once replay
# and that a token refresh does not drop buffered deltas. interleave_mock.c is
# the concurrent_replay scenario the C++ and Ada suites run as well.
$(BUILD)/test_replay: test/test_replay.c test/interleave_mock.c test/interleave_mock.h $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) test/test_replay.c test/interleave_mock.c $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-replay: ffi $(BUILD)/test_replay
	$(BUILD)/test_replay

# A quota refusal retires a buffered event; a throttle keeps it.
$(BUILD)/test_quota: test/test_quota_refusal.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-quota: ffi $(BUILD)/test_quota
	$(BUILD)/test_quota

# test_plan_tier checks that the plan SLUG and the commercial LEVEL stay two
# independent fields on every resolution path, and that the struct owns both.
$(BUILD)/test_plan_tier: test/test_plan_tier.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-plan-tier: ffi $(BUILD)/test_plan_tier
	$(BUILD)/test_plan_tier

# Every failing validation, repeated, must leave the heap where it found it.
# The challenge nonce outlives its request, and seven of the nine ways out of
# validate_online used to walk past it. The C++ and Ada suites run the same
# scenarios.
# Built under AddressSanitizer, and the LIBRARY is compiled in rather than
# linked from the archive: LeakSanitizer then names the function that lost the
# allocation instead of reporting an anonymous block. Measuring the allocator
# instead was tried and abandoned — glibc arena noise is the same order of
# magnitude as the leak being looked for, which makes a flaky gate. The
# two-window byte figures the run prints are context for a human; the gate is
# LeakSanitizer's own verdict, which is this binary's exit code.
$(BUILD)/test_validate_leak: test/test_validate_leak.c test/validate_leak_mock.c \
    test/validate_leak_mock.h src/sawabona.c include/sawabona.h | $(BUILD)
	$(CC) -std=c11 -g -O1 -fsanitize=address -fno-omit-frame-pointer \
	    -Wall -Wextra -Iinclude -Itest $(PKG_CFLAGS) \
	    test/test_validate_leak.c test/validate_leak_mock.c src/sawabona.c \
	    -o $@ $(FFI_LINK) $(PKG_LIBS)

# Every string goes home to the allocator that made it: a kernel string to the
# kernel's destructor, an SDK string to libc. ASan cannot tell the two apart
# (both are malloc/free to it), so the linker routes the SDK's calls to the
# three kernel producers, the kernel destructor and free() through wrappers
# in the test that keep a register of what the kernel handed out and name the
# mistake. Built with the sanitizer as well, for an outright bad free.
ALLOCATOR_WRAPS := -Wl,--wrap=free -Wl,--wrap=sawabona_string_free \
    -Wl,--wrap=sawabona_sha256_hex -Wl,--wrap=sawabona_hmac_sha256 \
    -Wl,--wrap=sawabona_compute_proof_v2
$(BUILD)/test_allocator: test/test_allocator.c src/sawabona.c | $(BUILD)
	$(CC) -g -O1 -fsanitize=address -fno-omit-frame-pointer \
	    -Wall -Wextra -Iinclude $(PKG_CFLAGS) \
	    test/test_allocator.c src/sawabona.c \
	    -o $@ $(ALLOCATOR_WRAPS) $(FFI_LINK) $(PKG_LIBS)

# The Base64 decoder behind signature verification, driven directly: the
# function is file-local, so the SDK source is compiled into the test.
$(BUILD)/test_b64: test/test_b64.c src/sawabona.c | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) test/test_b64.c -o $@ $(FFI_LINK) $(PKG_LIBS)

test-b64: ffi $(BUILD)/test_b64
	$(BUILD)/test_b64

# Usage is authenticated with the token the validation returned, held in
# memory, not re-read from a token file that may be unwritable or gone.
$(BUILD)/test_token_in_memory: test/test_token_in_memory.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-token: ffi $(BUILD)/test_token_in_memory
	$(BUILD)/test_token_in_memory

# The entitlement known-answer tests under UndefinedBehaviorSanitizer, which
# is what caught nothing while the decoder shifted a signed int past its
# width on every signature check: the sanitizer was never in the build.
# `-fno-sanitize-recover` makes the first report the exit code.
$(BUILD)/test_kat_ubsan: test/test_kat.c src/sawabona.c | $(BUILD)
	$(CC) -std=c11 -g -O1 -fsanitize=undefined -fno-sanitize-recover=all \
	    -Wall -Wextra -Iinclude $(PKG_CFLAGS) \
	    test/test_kat.c src/sawabona.c \
	    -o $@ $(FFI_LINK) $(PKG_LIBS)

test-ubsan: ffi $(BUILD)/test_kat_ubsan
	$(BUILD)/test_kat_ubsan

# The offline licence token verifier against the engine's Known-Answer Test,
# read from the sawabona checkout (never transcribed; a missing file fails),
# plus edge cases on tokens the test signs itself, and the README's list of
# codes. Built with UndefinedBehaviorSanitizer: it is a parser of untrusted
# bytes.
OFFLINE_KAT := $(SAWABONA_FFI_DIR)/docs/security/offline_token_kat.json
$(BUILD)/test_offline_token: test/test_offline_token.c src/sawabona.c include/sawabona.h | $(BUILD)
	$(CC) -std=c11 -g -O1 -fsanitize=undefined,address -fno-sanitize-recover=all \
	    -fno-omit-frame-pointer -Wall -Wextra -Iinclude $(PKG_CFLAGS) \
	    test/test_offline_token.c src/sawabona.c \
	    -o $@ $(FFI_LINK) $(PKG_LIBS)

test-offline: ffi $(BUILD)/test_offline_token
	ASAN_OPTIONS=detect_leaks=1 $(ASAN_RUN) $(BUILD)/test_offline_token $(OFFLINE_KAT) README.md

test-allocator: ffi $(BUILD)/test_allocator
	ASAN_OPTIONS=detect_leaks=0 $(ASAN_RUN) $(BUILD)/test_allocator

test-leak: ffi $(BUILD)/test_validate_leak
	ASAN_OPTIONS=detect_leaks=1 $(ASAN_RUN) $(BUILD)/test_validate_leak

# test_identity_binding mints its own Ed25519 envelopes (libsodium is already
# linked) and proves an entitlement is refused unless it is THIS licence's, for
# this product and this machine — and that the quota comes from the signed
# limits rather than the cache file's own number. C++ and Ada wrap this client,
# so what it proves holds for them.
$(BUILD)/test_identity: test/test_identity_binding.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

# The shared conformance vectors. conformance_mock.c is the engine the C++ and
# Ada suites fork as well; it seals the key-binding case's cache entry with
# transplant_mock.c, the one copy of the sealed cache format the tests keep.
$(BUILD)/test_conformance: test/test_conformance.c test/conformance_mock.c \
    test/conformance_mock.h test/transplant_mock.c test/transplant_mock.h \
    $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) -Itest $(PKG_CFLAGS) test/test_conformance.c test/conformance_mock.c \
	    test/transplant_mock.c $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-conformance: ffi $(BUILD)/test_conformance
	$(BUILD)/test_conformance

test-identity: ffi $(BUILD)/test_identity
	$(BUILD)/test_identity

# A refusal drops the licence from memory before touching the disk, keeps the
# refused cache out of every later offline read until an online validation
# succeeds, and reports a cleanup failure beside the refusal, never instead of it.
$(BUILD)/test_revocation: test/test_revocation.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-revocation: ffi $(BUILD)/test_revocation
	$(BUILD)/test_revocation

# The hosted engine's embedded key, strict-by-default construction, and every
# development opt-in refused when SAWABONA_ENVIRONMENT says production.
$(BUILD)/test_trust_anchor: test/test_trust_anchor.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-trust: ffi $(BUILD)/test_trust_anchor
	$(BUILD)/test_trust_anchor

$(BUILD)/test_server_url: test/test_server_url.c test/server_url_cases.c \
    test/server_url_cases.h $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) -Itest $(PKG_CFLAGS) test/test_server_url.c test/server_url_cases.c \
	    $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS)

test-url: ffi $(BUILD)/test_server_url
	$(BUILD)/test_server_url

# The transport's two silent guarantees: the development loopback mode ignores
# a system proxy, and libcurl is initialised before the first libcurl call —
# which now happens during construction, not at the first request.
$(BUILD)/test_transport_guards: test/test_transport_guards.c $(BUILD)/libsawabona.a | $(BUILD)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) $< $(BUILD)/libsawabona.a -o $@ $(FFI_LINK) $(PKG_LIBS) -lpthread

test-transport: ffi $(BUILD)/test_transport_guards
	$(BUILD)/test_transport_guards

test: ffi $(BUILD)/test_trust_anchor $(BUILD)/test_transport_guards $(BUILD)/test_server_url $(BUILD)/test_allocator $(BUILD)/test_kat $(BUILD)/test_kat_ubsan $(BUILD)/test_b64 $(BUILD)/test_token_in_memory $(BUILD)/test_lock $(BUILD)/test_guard $(BUILD)/test_replay $(BUILD)/test_quota $(BUILD)/test_plan_tier $(BUILD)/test_identity $(BUILD)/test_validate_leak $(BUILD)/test_revocation $(BUILD)/test_offline_token
	$(BUILD)/test_kat
	$(BUILD)/test_kat_ubsan
	$(BUILD)/test_b64
	$(BUILD)/test_token_in_memory
	$(BUILD)/test_guard
	$(BUILD)/test_lock
	$(BUILD)/test_replay
	$(BUILD)/test_quota
	$(BUILD)/test_plan_tier
	$(BUILD)/test_identity
	$(BUILD)/test_revocation
	$(BUILD)/test_server_url
	$(BUILD)/test_trust_anchor
	$(BUILD)/test_transport_guards
	ASAN_OPTIONS=detect_leaks=0 $(ASAN_RUN) $(BUILD)/test_allocator
	ASAN_OPTIONS=detect_leaks=1 $(ASAN_RUN) $(BUILD)/test_validate_leak
	ASAN_OPTIONS=detect_leaks=1 $(ASAN_RUN) $(BUILD)/test_offline_token $(OFFLINE_KAT) README.md

# The release archive for this machine, under dist/: the SDK's header and
# static library, the kernel's header and libraries, a pkg-config file and a
# CMake package. Packs the fetched release kernel only (FFI_FROM=release).
dist: ffi all
	scripts/package.sh $(SDK_VERSION) $(FFI_PREFIX)

# Extracts the archive in a clean directory and builds examples/ against it
# with pkg-config and with CMake, the commands the README gives.
consumer-smoke:
	scripts/consumer-smoke.sh dist/sawabona-sdk-c-$(SDK_VERSION)-*.tar.gz

clean:
	rm -rf $(BUILD) dist
