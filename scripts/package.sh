#!/usr/bin/env bash
# Pack the release archive of the C SDK for the target the kernel was fetched
# for:
#
#   dist/sawabona-sdk-c-<version>-<target>.tar.gz
#
# with one top-level directory, sawabona-sdk-c-<version>-<target>/:
#
#   include/sawabona.h                  this SDK
#   include/sawabona_proof.h            the kernel's header, byte for byte
#   lib/libsawabona.a                   this SDK (static)
#   lib/libsawabona_proof_ffi.{so,a}    the kernel, as released (shared + static)
#   lib/native-static-libs.txt          what the static kernel needs after it
#   lib/pkgconfig/sawabona-sdk.pc       pkg-config --cflags --libs sawabona-sdk
#   lib/cmake/SawabonaSdk/              find_package(SawabonaSdk)
#   examples/                           the program the consumer smoke test builds
#   LICENSE NOTICE README.md RELEASE-NOTES.md
#
# Run after `make ffi all` (or `make dist`, which does both). Only a kernel that
# scripts/fetch-ffi.sh fetched and checked is packed: an engine build has no
# release behind it.
#
# Usage: scripts/package.sh <version> [ffi-prefix]
# Env:   SOURCE_DATE_EPOCH  archive timestamps (default: the last commit's time)
set -euo pipefail

version="${1:?usage: package.sh <version> [ffi-prefix]}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ffi="${2:-third_party/sawabona-proof-ffi}"
case "$ffi" in /*) ;; *) ffi="$root/$ffi" ;; esac
cd "$root"

[ "$(cat VERSION)" = "$version" ] || {
  echo "error: VERSION says $(cat VERSION), asked to pack $version" >&2; exit 1; }
[ -f docs/RELEASE-NOTES-$version.md ] || {
  echo "error: no docs/RELEASE-NOTES-$version.md" >&2; exit 1; }
[ -f "$ffi/.release" ] || {
  echo "error: $ffi was not fetched by scripts/fetch-ffi.sh (no .release)" >&2; exit 1; }
read -r _ ffi_version target _ < "$ffi/.release"
case "$target" in
  *-linux-gnu) dylib=libsawabona_proof_ffi.so ;;
  *-apple-darwin) dylib=libsawabona_proof_ffi.dylib ;;
  *) echo "error: no package layout for $target" >&2; exit 1 ;;
esac
[ -f build/libsawabona.a ] || { echo "error: build/libsawabona.a missing: run make" >&2; exit 1; }
# The library was compiled against this kernel header.
cmp -s include/sawabona_proof.h "$ffi/include/sawabona_proof.h" || {
  echo "error: include/sawabona_proof.h is not the fetched kernel's: run make ffi" >&2; exit 1; }
n=$(wc -l < "$ffi/NOTICE")
tail -n "$n" NOTICE | cmp -s - "$ffi/NOTICE" || {
  echo "error: NOTICE does not end with the kernel's NOTICE" >&2; exit 1; }

name="sawabona-sdk-c-${version}-${target}"
stage="dist/stage/$name"
rm -rf "dist/stage" "dist/$name.tar.gz"
mkdir -p "$stage/include" "$stage/lib/pkgconfig" "$stage/lib/cmake/SawabonaSdk" "$stage/examples"

install -m 0644 include/sawabona.h "$ffi/include/sawabona_proof.h" "$stage/include/"
install -m 0644 build/libsawabona.a "$ffi/lib/libsawabona_proof_ffi.a" \
        "$ffi/lib/native-static-libs.txt" "$stage/lib/"
install -m 0755 "$ffi/lib/$dylib" "$stage/lib/"

native="$(tr -d '\r\n' < "$ffi/lib/native-static-libs.txt")"
[[ "$native" =~ ^[A-Za-z0-9_.:/+=\ -]+$ ]] || {
  echo "error: lib/native-static-libs.txt holds unexpected characters" >&2; exit 1; }
sed -e "s|@VERSION@|$version|g" packaging/sawabona-sdk.pc.in > "$stage/lib/pkgconfig/sawabona-sdk.pc"
install -m 0644 packaging/SawabonaSdkConfig.cmake "$stage/lib/cmake/SawabonaSdk/"
sed -e "s|@VERSION@|$version|g" packaging/SawabonaSdkConfigVersion.cmake.in \
    > "$stage/lib/cmake/SawabonaSdk/SawabonaSdkConfigVersion.cmake"

install -m 0644 examples/sawabona_smoke.c examples/CMakeLists.txt "$stage/examples/"
install -m 0644 LICENSE NOTICE README.md "$stage/"
install -m 0644 "docs/RELEASE-NOTES-$version.md" "$stage/RELEASE-NOTES.md"
{
  echo "sawabona-sdk-c $version $target"
  echo "sawabona-proof-ffi $ffi_version (release sawabona-proof-ffi-v$ffi_version)"
  echo "commit $(git rev-parse HEAD 2>/dev/null || echo unknown)"
} > "$stage/BUILD-INFO"
chmod 0644 "$stage/BUILD-INFO" "$stage/lib/pkgconfig/sawabona-sdk.pc" \
           "$stage/lib/cmake/SawabonaSdk/SawabonaSdkConfigVersion.cmake"

# Same tree, same bytes: sorted members, fixed owner, the commit's time.
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
    --format=gnu -C dist/stage -cf - "$name" | gzip -9n > "dist/$name.tar.gz"
rm -rf dist/stage
echo "dist/$name.tar.gz"
tar -tzvf "dist/$name.tar.gz"
