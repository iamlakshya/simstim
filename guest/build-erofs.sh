#!/usr/bin/env bash
# Fetch, verify and build the pinned erofs-utils (>= 1.9.3) mkfs.erofs binary
# named by guest/supply.lock (isolation spec 20.1 and 20.6).
#
# Usage: guest/build-erofs.sh [out-dir]
set -euo pipefail

cd "$(dirname "$0")/.."

out_dir="${1:-build/erofs-bin}"
lock="${GUEST_SUPPLY_LOCK:-guest/supply.lock}"

mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

if [ -x "$out_dir/mkfs.erofs" ] && go run ./cmd/supply check-erofs --mkfs-erofs "$out_dir/mkfs.erofs" >/dev/null 2>&1; then
  echo "$out_dir/mkfs.erofs"
  exit 0
fi

libtoolize_bin="libtoolize"
if [ "$(uname -s)" = "Darwin" ]; then
  libtoolize_bin="glibtoolize"
fi

for tool in tar gcc make autoconf automake "$libtoolize_bin" pkg-config; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "build-erofs: missing required build tool '$tool'." >&2
    echo "Try: install build-essential autoconf automake libtool pkg-config (on macOS: brew install autoconf automake libtool pkg-config)." >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

tarball="$(go run ./cmd/supply fetch-erofs --lock "$lock" --out "$work")"
tar -xzf "$tarball" -C "$work"
src_dir="$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'erofs-utils-*' | head -n 1)"
if [ -z "$src_dir" ] || [ ! -d "$src_dir" ]; then
  echo "build-erofs: could not locate extracted erofs-utils source directory." >&2
  echo "Try: check [erofs_utils] in $lock." >&2
  exit 1
fi

(
  cd "$src_dir"
  ./autogen.sh >/dev/null
  ./configure \
    --disable-lz4 \
    --disable-lzma \
    --without-zlib \
    --without-libdeflate \
    --without-libzstd \
    --without-xxhash \
    --without-selinux \
    --without-uuid \
    --disable-fuse >/dev/null
  make -j"$(nproc 2>/dev/null || echo 2)" -C lib >/dev/null
  make -j"$(nproc 2>/dev/null || echo 2)" -C mkfs mkfs.erofs >/dev/null
)

install -m 0755 "$src_dir/mkfs/mkfs.erofs" "$out_dir/mkfs.erofs"
go run ./cmd/supply check-erofs --mkfs-erofs "$out_dir/mkfs.erofs" >&2
echo "$out_dir/mkfs.erofs"
