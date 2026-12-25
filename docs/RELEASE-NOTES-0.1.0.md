# sawabona-sdk-c 0.1.0

First public release of the Sawabona C SDK, as prebuilt archives attached to
this GitHub release. It is not on any package registry.

## Archives

| Target | Archive |
|---|---|
| Linux x86_64 (glibc) | `sawabona-sdk-c-0.1.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 (glibc) | `sawabona-sdk-c-0.1.0-aarch64-unknown-linux-gnu.tar.gz` |

`SHA256SUMS` lists the SHA-256 of each archive: `sha256sum -c SHA256SUMS --ignore-missing`.

Each archive has one top-level directory, `sawabona-sdk-c-0.1.0-<target>/`:

| Path | Content |
|---|---|
| `include/sawabona.h` | this SDK's header |
| `include/sawabona_proof.h` | the proof kernel's header, byte for byte the one in the kernel release |
| `lib/libsawabona.a` | this SDK, static library |
| `lib/libsawabona_proof_ffi.so`, `lib/libsawabona_proof_ffi.a` | the proof kernel, shared and static, as released |
| `lib/native-static-libs.txt` | the system libraries the static kernel needs |
| `lib/pkgconfig/sawabona-sdk.pc` | `pkg-config --cflags --libs sawabona-sdk` |
| `lib/cmake/SawabonaSdk/` | `find_package(SawabonaSdk)`: targets `SawabonaSdk::sawabona`, `SawabonaSdk::proof_ffi`, `SawabonaSdk::proof_ffi_static` |
| `examples/` | `sawabona_smoke.c` and its `CMakeLists.txt` |
| `LICENSE`, `NOTICE` | Apache-2.0; the NOTICE ends with the kernel's |
| `README.md`, `RELEASE-NOTES.md`, `BUILD-INFO` | this SDK's README, these notes, the commits built |

The SDK's library is static only. The `pkg-config` file and the CMake package
link the kernel's shared library with an rpath to the archive's `lib/`;
`SAWABONA_SDK_STATIC_KERNEL=ON` links the static kernel instead.

Runtime and build dependencies taken from the system: libcurl, cJSON,
libsodium (found with `pkg-config`).

## Proof kernel

The archives carry `sawabona-proof-ffi` 0.1.0, downloaded from the release
[`sawabona-proof-ffi-v0.1.0`](https://github.com/kionowo/sawabona/releases/tag/sawabona-proof-ffi-v0.1.0)
of kionowo/sawabona and checked against the `SHA256SUMS` pinned in this
repository (`third_party/sawabona-proof-ffi-0.1.0.SHA256SUMS`). Kernel ABI
generation 2, proof protocol version 1.

## Platforms

- Linux x86_64 and arm64, glibc: built and tested on Ubuntu 24.04. The kernel
  loads on glibc 2.28 and later; the SDK's static library has not been tested
  against a glibc older than Ubuntu 24.04's.
- macOS: no archive in 0.1.0. The SDK's test suite uses GNU ld's `--wrap` and
  LeakSanitizer, which Apple's toolchain does not provide.
- Windows: no archive in 0.1.0. The SDK does not build with MSVC; it uses
  POSIX interfaces (`unistd.h`, `pthread`, `flock`, `mkstemp`, `arpa/inet.h`,
  `sys/file.h`).

## Building from a checkout

`make ffi` now fetches the released kernel by default
(`scripts/fetch-ffi.sh`, into `third_party/sawabona-proof-ffi/`) instead of
building it with cargo; `FFI_FROM=engine` keeps the cargo build from an engine
checkout, and `FFI_FROM=local` takes an archive already extracted at
`FFI_PREFIX`. New targets: `make dist` (the release archive) and
`make consumer-smoke`.

## How it was built and checked

Built by `.github/workflows/release.yml` from the tag `v0.1.0`, on GitHub's
`ubuntu-24.04` and `ubuntu-24.04-arm` runners. On each target, before
packing: `make test` and `make test-conformance`, with the conformance vectors
and the offline token KAT read from kionowo/sawabona at
`sawabona-proof-ffi-v0.1.0`. After packing, on a fresh runner of each target,
the archive is extracted in an empty directory and `examples/sawabona_smoke.c`
is built and run four ways (`pkg-config`; CMake with the shared kernel; CMake
with the static kernel; by hand with the static kernel), checking the kernel's golden GPV proof
`433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e` and the
signed-entitlement known answer.
