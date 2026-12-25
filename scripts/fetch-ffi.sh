#!/usr/bin/env bash
# Fetch the proof kernel's prebuilt C ABI (sawabona-proof-ffi) for this machine
# and extract it where the Makefile looks for it by default:
#
#   third_party/sawabona-proof-ffi/include/sawabona_proof.h
#   third_party/sawabona-proof-ffi/lib/   shared + static library,
#                                         native-static-libs.txt
#   third_party/sawabona-proof-ffi/LICENSE, NOTICE
#
# The library comes from the engine repository's release
# `sawabona-proof-ffi-v<version>` (kionowo/sawabona), never from a local build,
# so this SDK links the bytes that release's own smoke test ran.
#
# Checks, before anything is extracted:
#   1. the release's SHA256SUMS is byte-identical to the copy committed here,
#      third_party/sawabona-proof-ffi-<version>.SHA256SUMS: a release asset
#      replaced after this repository pinned it fails here;
#   2. the archive matches its line in that file;
#   3. the archive's LICENSE is the Apache License 2.0, like this SDK's, and its
#      NOTICE is the end of this repository's NOTICE: a build that ships the
#      kernel redistributes it, and the kernel's notice travels with it.
#
# Usage: scripts/fetch-ffi.sh [version] [dest]
#   version  default 0.1.0
#   dest     default third_party/sawabona-proof-ffi (relative to the repo root)
# Env:   SAWABONA_FFI_TARGET  Rust target triple to fetch (default: this machine)
#
# A second run with the same version and target is a no-op (dest/.release
# records what was extracted); delete dest to fetch again.
#
# Needs bash, curl, tar and sha256sum (or shasum).
set -euo pipefail

version="${1:-0.1.0}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="${2:-$root/third_party/sawabona-proof-ffi}"
case "$dest" in /*) ;; *) dest="$PWD/$dest" ;; esac

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "error: version must be MAJOR.MINOR.PATCH, not '$version'" >&2; exit 1; }

repo="kionowo/sawabona"
tag="sawabona-proof-ffi-v${version}"
base="https://github.com/${repo}/releases/download/${tag}"
pin="$root/third_party/sawabona-proof-ffi-${version}.SHA256SUMS"

host_target() {
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)               echo x86_64-unknown-linux-gnu ;;
    Linux-aarch64|Linux-arm64)  echo aarch64-unknown-linux-gnu ;;
    Darwin-x86_64)              echo x86_64-apple-darwin ;;
    Darwin-arm64)               echo aarch64-apple-darwin ;;
    *) echo "error: no sawabona-proof-ffi archive for $(uname -s) $(uname -m)" >&2
       return 1 ;;
  esac
}
target="${SAWABONA_FFI_TARGET:-$(host_target)}"
archive="sawabona-proof-ffi-${version}-${target}.tar.gz"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch() { # url dest
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
       -o "$2.part" "$1"
  mv "$2.part" "$2"
}

[ -s "$pin" ] || { echo "error: no pinned checksums at $pin" >&2; exit 1; }
expected="$(awk -v f="$archive" '$2 == f || $2 == "*"f { print $1 }' "$pin")"
[ -n "$expected" ] || { echo "error: $archive is not listed in $pin" >&2; exit 1; }

stamp="sawabona-proof-ffi $version $target $expected"
if [ -f "$dest/.release" ] && [ "$(cat "$dest/.release")" = "$stamp" ] \
   && [ -f "$dest/include/sawabona_proof.h" ]; then
  echo "sawabona-proof-ffi $version ($target) already in $dest"
  exit 0
fi

parent="$(dirname "$dest")"
mkdir -p "$parent"
work="$(mktemp -d "$parent/.fetch-ffi.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# 1. The release's checksums are the ones pinned here.
fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
if ! cmp -s "$work/SHA256SUMS" "$pin"; then
  echo "error: $tag's SHA256SUMS differs from the pinned $pin" >&2
  diff "$pin" "$work/SHA256SUMS" >&2 || true
  exit 1
fi

# 2. The archive is the one listed.
fetch "$base/$archive" "$work/$archive"
actual="$(sha256 "$work/$archive")"
if [ "$actual" != "$expected" ]; then
  echo "error: $archive has SHA-256 $actual, SHA256SUMS says $expected" >&2
  exit 1
fi
echo "$archive: SHA-256 matches the pinned SHA256SUMS"

# The archive is flat and holds include/, lib/, LICENSE and NOTICE only.
if tar -tzf "$work/$archive" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "error: $archive has an absolute or parent-relative member" >&2; exit 1
fi
x="$work/x"
mkdir -p "$x"
tar -xzf "$work/$archive" -C "$x" --no-same-owner
for f in include/sawabona_proof.h lib/native-static-libs.txt LICENSE NOTICE; do
  [ -f "$x/$f" ] && [ ! -L "$x/$f" ] || { echo "error: $archive has no regular file $f" >&2; exit 1; }
done

# 3. Same licence as this SDK; the kernel's notice closes this one.
grep -q '^ *Apache License$' "$x/LICENSE" && grep -q 'Version 2.0, January 2004' "$x/LICENSE" || {
  echo "error: $archive's LICENSE is not the Apache License 2.0" >&2; exit 1; }
n=$(wc -l < "$x/NOTICE")
tail -n "$n" "$root/NOTICE" | cmp -s - "$x/NOTICE" || {
  echo "error: NOTICE does not end with the kernel's NOTICE from $archive" >&2; exit 1; }

echo "$stamp" > "$x/.release"
rm -rf "$dest"
mv "$x" "$dest"
echo "sawabona-proof-ffi $version ($target) extracted to $dest"
