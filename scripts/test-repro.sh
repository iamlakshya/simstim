#!/usr/bin/env bash
# Offline unit tests for scripts/repro.sh: mkfs.erofs >= 1.9.3 version checks,
# two-build manifest diff reporting, supply.lock [builder]/[erofs_utils] checks
# and deterministic tools-image builds (isolation spec 20.6).
set -euo pipefail

cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

# Build cmd/supply once into $tmp to keep the test fast.
supply_bin="$tmp/supply"
go build -o "$supply_bin" ./cmd/supply

make_stub() {
  local path="$1"
  local ver="$2"
  cat > "$path" <<EOF
#!/bin/sh
echo "mkfs.erofs (erofs-utils) ${ver}"
EOF
  chmod 0755 "$path"
}

# 1. Old mkfs.erofs (1.8.6) must fail with exact spec 20.6 message and Try: hint.
old_stub="$tmp/mkfs-1.8.6"
make_stub "$old_stub" "1.8.6"
if out="$(GUEST_MKFS_EROFS="$old_stub" scripts/repro.sh --check-erofs 2>&1)"; then
  echo "test-repro: expected mkfs.erofs 1.8.6 to fail" >&2
  exit 1
fi
echo "$out" | grep -Fq "repro: mkfs.erofs is 1.8.6, and a reproducible tools image needs 1.9.3 or later."
echo "$out" | grep -Fq "Try:"

# 2. Boundary: 1.9.2 fails, 1.9.3 and 1.9.4 pass.
stub_192="$tmp/mkfs-1.9.2"
make_stub "$stub_192" "1.9.2"
if GUEST_MKFS_EROFS="$stub_192" scripts/repro.sh --check-erofs >/dev/null 2>&1; then
  echo "test-repro: expected mkfs.erofs 1.9.2 to fail" >&2
  exit 1
fi

for good_ver in 1.9.3 1.9.4 2.0.0; do
  stub="$tmp/mkfs-${good_ver}"
  make_stub "$stub" "$good_ver"
  GUEST_MKFS_EROFS="$stub" scripts/repro.sh --check-erofs >/dev/null
done

# 3. Manifest comparison passes on identical hashes and names differing file with diffoscope hint.
cat > "$tmp/m1.txt" <<'EOF'
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa tools-amd64.erofs
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb vmlinux-amd64
EOF
cp "$tmp/m1.txt" "$tmp/m2.txt"
scripts/repro.sh --compare "$tmp/m1.txt" "$tmp/m2.txt"

cat > "$tmp/m2-diff.txt" <<'EOF'
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc tools-amd64.erofs
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb vmlinux-amd64
EOF
if out="$(scripts/repro.sh --compare "$tmp/m1.txt" "$tmp/m2-diff.txt" 2>&1)"; then
  echo "test-repro: expected differing manifest to fail" >&2
  exit 1
fi
echo "$out" | grep -Fq "repro: tools-amd64.erofs differs between the two builds."
echo "$out" | grep -Fq "diffoscope"

# 4. Supply lock [builder] digest and [erofs_utils] pin check.
"$supply_bin" check-lock --lock guest/supply.lock >/dev/null
builder_img="$("$supply_bin" builder-image --lock guest/supply.lock)"
case "$builder_img" in
  *@sha256:[0-9a-f]*) ;;
  *)
    echo "test-repro: builder-image '$builder_img' is not digest-pinned" >&2
    exit 1
    ;;
esac

# 5. Two independent tools-image builds from empty output dirs match byte-for-byte
#    (verity tree and root_hash included) when mkfs.erofs is available.
if real_mkfs="$(command -v mkfs.erofs 2>/dev/null)"; then
  # Wrap real mkfs.erofs to report 1.9.4 for --version so --require-repro is also exercised
  # on hosts where distro apt only ships 1.8.6.
  wrap_mkfs="$tmp/mkfs-wrap"
  cat > "$wrap_mkfs" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  echo "mkfs.erofs (erofs-utils) 1.9.4"
  exit 0
fi
exec "${real_mkfs}" "\$@"
EOF
  chmod 0755 "$wrap_mkfs"

  fake_helper="$tmp/fake-host"
  printf '#!/bin/sh\necho tools-repro-ok\n' > "$fake_helper"
  chmod 0755 "$fake_helper"

  mkdir -p "$tmp/b1" "$tmp/b2"
  "$supply_bin" build-tools --arch amd64 --helper "$fake_helper" --out "$tmp/b1" --epoch 1700000000 --mkfs-erofs "$wrap_mkfs" --require-repro >/dev/null
  "$supply_bin" build-tools --arch amd64 --helper "$fake_helper" --out "$tmp/b2" --epoch 1700000000 --mkfs-erofs "$wrap_mkfs" --require-repro >/dev/null

  cmp -s "$tmp/b1/tools-amd64.erofs" "$tmp/b2/tools-amd64.erofs"
  cmp -s "$tmp/b1/tools-amd64.erofs.json" "$tmp/b2/tools-amd64.erofs.json"
fi

# 6. guest/build-erofs.sh checks libtoolize (or glibtoolize on macOS), not libtool.
fake_bin="$tmp/erofs-tools-bin"
mkdir -p "$fake_bin"
for util in dirname mkdir uname mktemp rm; do
  if util_path="$(command -v "$util" 2>/dev/null)"; then
    ln -s "$util_path" "$fake_bin/$util"
  fi
done
for tool in tar gcc make autoconf automake pkg-config; do
  printf '#!/bin/sh\nexit 0\n' > "$fake_bin/$tool"
  chmod 0755 "$fake_bin/$tool"
done
printf '#!/bin/sh\necho "reached-fetch:$*" >&2\nexit 42\n' > "$fake_bin/go"
chmod 0755 "$fake_bin/go"

bash_bin="$(command -v bash)"
want_lt="libtoolize"
if [ "$(uname -s)" = "Darwin" ]; then
  want_lt="glibtoolize"
fi

# Without libtoolize/glibtoolize (even if a 'libtool' binary exists), fail with Try: hint.
printf '#!/bin/sh\nexit 0\n' > "$fake_bin/libtool"
chmod 0755 "$fake_bin/libtool"
if out="$(PATH="$fake_bin" "$bash_bin" guest/build-erofs.sh "$tmp/erofs-out" 2>&1)"; then
  echo "test-repro: expected build-erofs.sh to fail without $want_lt" >&2
  exit 1
fi
echo "$out" | grep -Fq "build-erofs: missing required build tool '${want_lt}'."
echo "$out" | grep -Fq "Try: install build-essential autoconf automake libtool pkg-config"

# With libtoolize/glibtoolize and NO 'libtool' binary, tool check passes and reaches fetch-erofs.
rm -f "$fake_bin/libtool"
printf '#!/bin/sh\nexit 0\n' > "$fake_bin/$want_lt"
chmod 0755 "$fake_bin/$want_lt"
rc=0
out="$(PATH="$fake_bin" "$bash_bin" guest/build-erofs.sh "$tmp/erofs-out" 2>&1)" || rc=$?
if [ "$rc" -ne 42 ] || ! echo "$out" | grep -Fq "reached-fetch:run ./cmd/supply fetch-erofs"; then
  echo "test-repro: expected build-erofs.sh to pass tool check with $want_lt only (rc=$rc): $out" >&2
  exit 1
fi

echo "test-repro: ok"
