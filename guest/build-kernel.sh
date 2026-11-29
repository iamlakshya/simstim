#!/usr/bin/env bash
# Reproducibly build the guest kernel from the pinned source tarball in
# guest/supply.lock using isolation spec 20.6's deterministic settings:
#
#   1. Pinned [builder] container image by @sha256 digest (when GUEST_CONTAINER=1).
#   2. Kernel tarball unpacked to fixed path /build/linux with no .git directory.
#   3. SOURCE_DATE_EPOCH from the newest commit touching guest/.
#   4. KBUILD_BUILD_TIMESTAMP (UTC from epoch), KBUILD_BUILD_USER=builder,
#      KBUILD_BUILD_HOST=guest.
#   5. Config checked with guest/kernel/check-config.sh (no modules,
#      CONFIG_RANDSTRUCT_NONE=y, CONFIG_DEBUG_INFO_NONE=y, no IKHEADERS or
#      LOCALVERSION_AUTO).
#
# Usage: guest/build-kernel.sh <amd64|arm64> <config-path> <out-dir>
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

if [ "$#" -ne 3 ]; then
  echo "build-kernel: usage: guest/build-kernel.sh <amd64|arm64> <config-path> <out-dir>" >&2
  echo "Try: pass amd64 or arm64, a checked kernel config path, and an output directory." >&2
  exit 2
fi

arch="$1"
config_path="$2"
out_dir="$3"
lock="${GUEST_SUPPLY_LOCK:-guest/supply.lock}"

case "$arch" in
  amd64) karch="x86_64"; target="vmlinux"; out_name="vmlinux-amd64" ;;
  arm64) karch="arm64";  target="Image";   out_name="Image-arm64" ;;
  *)
    echo "build-kernel: unknown arch '$arch'." >&2
    echo "Try: pass amd64 or arm64." >&2
    exit 2
    ;;
esac

if [ ! -r "$config_path" ]; then
  echo "build-kernel: cannot read kernel config '$config_path'." >&2
  echo "Try: pass a readable kernel .config file." >&2
  exit 1
fi

guest/kernel/check-config.sh "$config_path" "$arch"

epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct -- guest/ 2>/dev/null || echo 0)}"
format_utc_timestamp() {
  local ts="$1"
  if date -u -d "@$ts" >/dev/null 2>&1; then
    date -u -d "@$ts"
  else
    date -u -r "$ts"
  fi
}

export SOURCE_DATE_EPOCH="$epoch"
export KBUILD_BUILD_TIMESTAMP="${KBUILD_BUILD_TIMESTAMP:-$(format_utc_timestamp "$epoch")}"
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-builder}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-guest}"
export LC_ALL=C
export TZ=UTC

mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"
config_abs="$(cd "$(dirname "$config_path")" && pwd)/$(basename "$config_path")"

if [ "${GUEST_CONTAINER:-0}" = "1" ] && [ "${GUEST_INSIDE_CONTAINER:-0}" != "1" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "build-kernel: docker is required when GUEST_CONTAINER=1." >&2
    echo "Try: install docker or run inside the pinned [builder] container." >&2
    exit 1
  fi
  builder_image="$(go run ./cmd/supply builder-image --lock "$lock")"
  # Fetch & verify the pinned kernel source tarball on the host before entering
  # the network-disabled pinned builder container.
  go run ./cmd/supply fetch-kernel --lock "$lock" --arch "$arch" --out "$out_dir" --check-config guest/kernel/check-config.sh --mirror-source
  exec docker run --rm --network=none \
    -v "$repo_root:/src:ro" \
    -v "$config_abs:/input/config:ro" \
    -v "$out_dir:/out" \
    -e GUEST_INSIDE_CONTAINER=1 \
    -e GUEST_CONTAINER=0 \
    -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    -e KBUILD_BUILD_TIMESTAMP="$KBUILD_BUILD_TIMESTAMP" \
    -e KBUILD_BUILD_USER="$KBUILD_BUILD_USER" \
    -e KBUILD_BUILD_HOST="$KBUILD_BUILD_HOST" \
    "$builder_image" \
    bash /src/guest/build-kernel.sh "$arch" /input/config /out
fi

tarball="$(find "$out_dir" -maxdepth 1 -type f -name 'linux-*.tar.xz' | sort | head -n 1)"
if [ -z "$tarball" ]; then
  go run ./cmd/supply fetch-kernel --lock "$lock" --arch "$arch" --out "$out_dir" --check-config guest/kernel/check-config.sh --mirror-source
  tarball="$(find "$out_dir" -maxdepth 1 -type f -name 'linux-*.tar.xz' | sort | head -n 1)"
fi
if [ -z "$tarball" ]; then
  echo "build-kernel: pinned linux-*.tar.xz tarball not found in $out_dir." >&2
  echo "Try: check [kernel].source_tarball in $lock." >&2
  exit 1
fi

build_tree="${GUEST_KERNEL_BUILD_DIR:-/build/linux}"
if [ -e "$build_tree" ] && [ "${GUEST_ALLOW_CLEAN_BUILD_DIR:-1}" = "1" ]; then
  rm -rf "$build_tree"
fi
mkdir -p "$build_tree"
tar --strip-components=1 -xJf "$tarball" -C "$build_tree"
rm -rf "$build_tree/.git"

cp "$config_abs" "$build_tree/.config"
make_args=(
  -C "$build_tree"
  "ARCH=$karch"
  "KCFLAGS=-fdebug-prefix-map=${build_tree}=."
  "KAFLAGS=-fdebug-prefix-map=${build_tree}=."
)
if [ "$arch" = "arm64" ] && [ "$(uname -m)" != "aarch64" ] && [ "$(uname -m)" != "arm64" ]; then
  make_args+=("CROSS_COMPILE=${CROSS_COMPILE:-aarch64-linux-gnu-}")
fi

make "${make_args[@]}" olddefconfig
guest/kernel/check-config.sh "$build_tree/.config" "$arch"
make "${make_args[@]}" -j"$(nproc 2>/dev/null || echo 2)" "$target"

if [ "$arch" = "amd64" ]; then
  install -m 0444 "$build_tree/vmlinux" "$out_dir/$out_name"
else
  install -m 0444 "$build_tree/arch/arm64/boot/Image" "$out_dir/$out_name"
fi
install -m 0444 "$build_tree/.config" "$out_dir/config-$arch"
echo "build-kernel: built $out_dir/$out_name (epoch=$SOURCE_DATE_EPOCH, user=$KBUILD_BUILD_USER, host=$KBUILD_BUILD_HOST)"
