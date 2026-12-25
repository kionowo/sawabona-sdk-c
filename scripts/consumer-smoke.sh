#!/usr/bin/env bash
# Consumer smoke test of a sawabona-sdk-c release archive: extract it in an
# empty directory, away from this checkout, and build the example it carries
# with exactly the commands the README gives, then run it. The example checks
# the kernel's golden proof and the SDK's entitlement KAT.
#
#   1. pkg-config            cc ... $(pkg-config --cflags --libs sawabona-sdk)
#   2. CMake                 find_package(SawabonaSdk), shared kernel
#   3. CMake, static kernel  -DSAWABONA_SDK_STATIC_KERNEL=ON: no
#                            libsawabona_proof_ffi needed at run time
#   4. by hand, static kernel  the README's command naming the archives
#
# Needs a C compiler, pkg-config, cmake, and the libcurl, cJSON and libsodium
# development packages.
#
# Usage: scripts/consumer-smoke.sh <archive.tar.gz>
# The README's commands let the shell split pkg-config's output, on purpose.
# shellcheck disable=SC2046
set -euo pipefail

archive="${1:?usage: consumer-smoke.sh <archive.tar.gz>}"
[ -f "$archive" ] || { echo "error: no archive at $archive" >&2; exit 1; }
archive="$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

tar -xzf "$archive"
top="$(tar -tzf "$archive" | sed -n '1s|/.*||p')"
sdk="$work/$top"
[ -f "$sdk/include/sawabona.h" ] || { echo "error: $top/include/sawabona.h missing" >&2; exit 1; }
cp -R "$sdk/examples" "$work/app"
cd "$work/app"

needed() { readelf -d "$1" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'; }

echo "== 1. pkg-config"
export PKG_CONFIG_PATH="$sdk/lib/pkgconfig"
pkg-config --modversion sawabona-sdk
cc -std=c11 -Wall -Wextra sawabona_smoke.c $(pkg-config --cflags --libs sawabona-sdk) \
   -o smoke-pkgconfig
./smoke-pkgconfig
needed smoke-pkgconfig | grep -qx 'libsawabona_proof_ffi.so' || {
  echo "error: the pkg-config build does not load libsawabona_proof_ffi.so" >&2; exit 1; }

echo "== 2. CMake, find_package(SawabonaSdk)"
cmake -S . -B build-shared -DCMAKE_PREFIX_PATH="$sdk" >/dev/null
cmake --build build-shared
./build-shared/sawabona_smoke

echo "== 3. CMake, static kernel"
cmake -S . -B build-static -DCMAKE_PREFIX_PATH="$sdk" -DSAWABONA_SDK_STATIC_KERNEL=ON >/dev/null
cmake --build build-static
./build-static/sawabona_smoke
if needed build-static/sawabona_smoke | grep -q sawabona_proof_ffi; then
  echo "error: the static-kernel build still loads libsawabona_proof_ffi" >&2; exit 1
fi

echo "== 4. by hand, static kernel"
cc -std=c11 -Wall -Wextra sawabona_smoke.c -I"$sdk/include" "$sdk/lib/libsawabona.a" \
   "$sdk/lib/libsawabona_proof_ffi.a" $(cat "$sdk/lib/native-static-libs.txt") \
   $(pkg-config --libs libcurl libcjson libsodium) -o smoke-static-by-hand
./smoke-static-by-hand
if needed smoke-static-by-hand | grep -q sawabona_proof_ffi; then
  echo "error: the by-hand static build still loads libsawabona_proof_ffi" >&2; exit 1
fi

echo "consumer smoke OK: $(basename "$archive")"
