#!/usr/bin/env bash
# Run a test command in a fresh, short temporary folder and fail if the
# command leaves any new entries behind after exiting cleanly.
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <command> [args...]" >&2
    exit 2
fi

# Keep the base short so Unix socket paths in tests stay under macOS's
# 104-byte limit without falling back outside TMPDIR.
base="${TMPDIR:-/tmp}"
base="${base%/}"
if [ "${#base}" -gt 20 ] || [ ! -d "$base" ]; then
    base="/tmp"
fi

tmp="$(mktemp -d "${base}/tXXXXXX")"
chmod 0700 "$tmp"
cleanup() {
    chmod -R u+rwx "$tmp" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT

status=0
TMPDIR="$tmp" "$@" || status=$?
if [ "$status" -ne 0 ]; then
    exit "$status"
fi

leftovers="$(ls -A "$tmp")"
if [ -n "$leftovers" ]; then
    echo "Error: test run left temporary entries in ${tmp}:" >&2
    ls -la "$tmp" >&2
    echo "Try: clean up temporary folders with testhome.TempDir or testhome.OnExit." >&2
    exit 1
fi
