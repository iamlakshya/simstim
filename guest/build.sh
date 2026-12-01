#!/usr/bin/env bash
# Build and verify the microvm boot pair (guest kernel, kernel config, dm-verity
# EROFS tools image, mirrored VMM binaries and release-manifest.json) according
# to isolation spec 20.1, 20.6 and decision 0053.
#
# Usage: guest/build.sh [all|amd64|arm64]
set -euo pipefail

cd "$(dirname "$0")/.."

arch="${1:-all}"
out_dir="${GUEST_OUT_DIR:-build/guest}"
helper_dir="${GUEST_HELPER_DIR:-internal/client/hostbinaries}"
release_ver="${GUEST_RELEASE_VERSION:-0.0.0-dev}"
module="$(sed -n 's/^module //p' go.mod)"
base_url="${GUEST_RELEASE_BASE_URL:-https://${module}/releases/download/v${release_ver}}"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct -- guest/ 2>/dev/null || echo 0)}"
mirror_source="${GUEST_MIRROR_SOURCE:-0}"
kernel_build="${GUEST_KERNEL_BUILD:-kata}"
require_repro="${GUEST_REQUIRE_REPRO_EROFS:-0}"
require_launch="${GUEST_REQUIRE_LAUNCH:-0}"
mkfs_erofs="${GUEST_MKFS_EROFS:-}"
skip_vmm="${GUEST_SKIP_VMM:-0}"
skip_manifest="${GUEST_SKIP_MANIFEST:-0}"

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

case "$arch" in
  all)   arches=(amd64 arm64); arch_csv="amd64,arm64" ;;
  amd64) arches=(amd64);       arch_csv="amd64" ;;
  arm64) arches=(arm64);       arch_csv="arm64" ;;
  *)
    echo "guest/build.sh: unknown arch '$arch'." >&2
    echo "Try: guest/build.sh all (or amd64, or arm64)." >&2
    exit 2
    ;;
esac

mkdir -p "$out_dir"

go run ./cmd/supply check-lock --lock guest/supply.lock

if [ "$require_repro" = "1" ]; then
  erofs_check_args=()
  if [ -n "$mkfs_erofs" ]; then
    erofs_check_args+=(--mkfs-erofs "$mkfs_erofs")
  fi
  go run ./cmd/supply check-erofs "${erofs_check_args[@]}"
fi

case "$kernel_build" in
  kata)
    fetch_args=(--lock guest/supply.lock --arch "$arch" --out "$out_dir" --check-config guest/kernel/check-config.sh)
    if [ "$mirror_source" = "1" ]; then
      fetch_args+=(--mirror-source)
    fi
    go run ./cmd/supply fetch-kernel "${fetch_args[@]}"
    ;;
  source)
    go run ./cmd/supply fetch-kernel --lock guest/supply.lock --arch "$arch" --out "$out_dir" --check-config guest/kernel/check-config.sh --mirror-source
    for a in "${arches[@]}"; do
      cfg="${GUEST_KERNEL_CONFIG:-$out_dir/config-$a}"
      guest/build-kernel.sh "$a" "$cfg" "$out_dir"
    done
    ;;
  *)
    echo "guest/build.sh: unknown GUEST_KERNEL_BUILD '$kernel_build'." >&2
    echo "Try: set GUEST_KERNEL_BUILD=kata (default) or source." >&2
    exit 2
    ;;
esac

if [ "$skip_vmm" != "1" ]; then
  mirror_args=(--lock guest/supply.lock --arch "$arch" --out "$out_dir")
  if [ "$mirror_source" = "1" ]; then
    mirror_args+=(--source)
  fi
  go run ./cmd/supply mirror-vmm "${mirror_args[@]}"
fi

for a in "${arches[@]}"; do
  helper="${helper_dir}/host-linux-${a}"
  if [ ! -f "$helper" ]; then
    echo "guest/build.sh: missing $helper." >&2
    echo "Try: run \`just helpers\` first." >&2
    exit 1
  fi
  vt_args=()
  vt="${helper_dir}/vt-linux-${a}"
  if [ -f "$vt" ]; then
    vt_args=(--vt "$vt")
  fi
  tools_args=(
    --arch "$a"
    --helper "$helper"
    "${vt_args[@]}"
    --out "$out_dir"
    --epoch "$epoch"
  )
  if [ -n "$mkfs_erofs" ]; then
    tools_args+=(--mkfs-erofs "$mkfs_erofs")
  fi
  if [ "$require_repro" = "1" ]; then
    tools_args+=(--require-repro)
  fi
  go run ./cmd/supply build-tools "${tools_args[@]}"
done

if [ "$skip_manifest" != "1" ]; then
  manifest_args=(
    --lock guest/supply.lock
    --release "$release_ver"
    --base-url "$base_url"
    --dir "$out_dir"
    --arch "$arch_csv"
  )
  if [ "$skip_vmm" != "1" ]; then
    manifest_args+=(--require-vmm)
  fi
  if [ "$mirror_source" = "1" ]; then
    manifest_args+=(--require-source)
  fi
  if [ "$require_launch" = "1" ]; then
    manifest_args+=(--require-launch)
  fi
  go run ./cmd/supply manifest "${manifest_args[@]}"
  go run ./cmd/supply verify-manifest --manifest "$out_dir/release-manifest.json" --dir "$out_dir"
fi
