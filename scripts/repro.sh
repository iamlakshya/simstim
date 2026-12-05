#!/usr/bin/env bash
# Builds every release binary, the guest kernel and the dm-verity EROFS tools
# image twice from empty caches, and fails if any byte differs (spec 20.6).
#
# Modes:
#   scripts/repro.sh                      full release + guest boot-pair check
#   scripts/repro.sh --check-erofs        check mkfs.erofs >= 1.9.3 only
#   scripts/repro.sh --compare f1 f2      compare two SHA-256 manifest files
#
# Environment:
#   REPRO_GUEST_ONLY=1   build static helpers + guest boot pair only (no GoReleaser/Zig)
#   REPRO_GUEST_ARCH     all (default), amd64 or arm64
#   GUEST_MKFS_EROFS     explicit path to mkfs.erofs (>= 1.9.3)
#   GUEST_KERNEL_BUILD   kata (default, decision 0053) or source (spec 20.6)
set -euo pipefail

cd "$(dirname "$0")/.."

sha256_list() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

format_utc_timestamp() {
  local ts="$1"
  if date -u -d "@$ts" >/dev/null 2>&1; then
    date -u -d "@$ts"
  else
    date -u -r "$ts"
  fi
}

check_erofs() {
  local args=()
  if [ -n "${GUEST_MKFS_EROFS:-}" ]; then
    args+=(--mkfs-erofs "${GUEST_MKFS_EROFS}")
  fi
  go run ./cmd/supply check-erofs "${args[@]}"
}

compare_manifests() {
  local f1="$1"
  local f2="$2"
  local failed=0
  local all_names
  all_names="$(
    {
      awk '{print $2}' "$f1"
      awk '{print $2}' "$f2"
    } | sort -u
  )"
  local name h1 h2
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    h1="$(awk -v n="$name" '$2 == n {print $1; exit}' "$f1")"
    h2="$(awk -v n="$name" '$2 == n {print $1; exit}' "$f2")"
    if [ "$h1" != "$h2" ]; then
      echo "repro: ${name} differs between the two builds." >&2
      echo "Try: compare the two files with diffoscope, and fix the input that changed." >&2
      failed=1
    fi
  done <<< "$all_names"
  return "$failed"
}

case "${1:-}" in
  --check-erofs)
    check_erofs
    exit 0
    ;;
  --compare)
    if [ "$#" -ne 3 ]; then
      echo "repro: usage: scripts/repro.sh --compare <manifest-1> <manifest-2>" >&2
      exit 2
    fi
    compare_manifests "$2" "$3"
    exit $?
    ;;
  "")
    ;;
  *)
    echo "repro: unknown flag '$1'." >&2
    echo "Try: scripts/repro.sh (or --check-erofs, or --compare <f1> <f2>)." >&2
    exit 2
    ;;
esac

APP_NAME="$(sed -n 's/^const Name = "\(.*\)"/\1/p' internal/brand/brand.go)"
MODULE="$(sed -n 's/^module //p' go.mod)"
export APP_NAME MODULE

epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct -- guest/ 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH="$epoch"
export KBUILD_BUILD_TIMESTAMP="${KBUILD_BUILD_TIMESTAMP:-$(format_utc_timestamp "$epoch")}"
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-builder}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-guest}"

# Validate supply.lock and mkfs.erofs >= 1.9.3 before running two full builds.
go run ./cmd/supply check-lock --lock guest/supply.lock >/dev/null
check_erofs

guest_arch="${REPRO_GUEST_ARCH:-all}"
case "$guest_arch" in
  all)   arches=(amd64 arm64) ;;
  amd64) arches=(amd64) ;;
  arm64) arches=(arm64) ;;
  *)
    echo "repro: unknown REPRO_GUEST_ARCH '${guest_arch}'." >&2
    echo "Try: set REPRO_GUEST_ARCH to all, amd64 or arm64." >&2
    exit 2
    ;;
esac

out="$(mktemp -d)"
trap 'chmod -R u+w "$out" 2>/dev/null; rm -rf "$out"' EXIT

for run in 1 2; do
  manifest="$out/${run}.txt"
  : > "$manifest"
  guest_dir="$out/guest-${run}"
  mkdir -p "$guest_dir"

  if [ "${REPRO_GUEST_ONLY:-0}" = "1" ]; then
    helper_dir="$out/helpers-${run}"
    mkdir -p "$helper_dir"
    for a in "${arches[@]}"; do
      GOCACHE="$out/gocache-${run}" CGO_ENABLED=0 GOOS=linux GOARCH="$a" \
        go build -trimpath \
        -ldflags "-s -w -X ${MODULE}/internal/version.Version=0.0.0-repro" \
        -o "${helper_dir}/host-linux-${a}" ./cmd/host
    done
    (cd "$helper_dir" && sha256_list host-linux-* | awk '{print $1, $2}') >> "$manifest"
  else
    helper_dir="internal/client/hostbinaries"
    rm -rf vt/.zig-cache vt/zig-out dist
    rm -f internal/client/hostbinaries/host-linux-* internal/client/hostbinaries/vt-linux-*
    GOCACHE="$out/gocache-${run}" ZIG_GLOBAL_CACHE_DIR="$out/zigcache-${run}" \
      goreleaser build --snapshot --clean >"$out/build-${run}.log" 2>&1 ||
      { cat "$out/build-${run}.log" >&2; exit 1; }
    find dist -type f -perm -u+x ! -name '*.json' -print0 | xargs -0 -r bash -c '
      if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
    ' _ | awk '{print $1, $2}' >> "$manifest"
  fi

  GOCACHE="$out/gocache-${run}" \
    GUEST_OUT_DIR="$guest_dir" \
    GUEST_HELPER_DIR="$helper_dir" \
    GUEST_REQUIRE_REPRO_EROFS=1 \
    GUEST_SKIP_VMM=1 \
    GUEST_SKIP_MANIFEST=1 \
    guest/build.sh "$guest_arch" >"$out/guest-${run}.log" 2>&1 ||
    { cat "$out/guest-${run}.log" >&2; exit 1; }

  (
    cd "$guest_dir"
    for f in vmlinux-amd64 Image-arm64 config-amd64 config-arm64 \
             tools-amd64.erofs tools-arm64.erofs \
             tools-amd64.erofs.json tools-arm64.erofs.json; do
      if [ -f "$f" ]; then
        sha256_list "$f" | awk '{print $1, $2}'
      fi
    done
  ) >> "$manifest"

  LC_ALL=C sort -k2 "$manifest" -o "$manifest"
done

compare_manifests "$out/1.txt" "$out/2.txt"

count="$(wc -l <"$out/1.txt" | tr -d ' ')"
echo "repro: ok, ${count} artefacts are byte-identical across two builds from empty caches"
