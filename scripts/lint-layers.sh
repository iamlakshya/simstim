#!/usr/bin/env bash
# Runs the import-layer and core-package I/O lint report defined in
# .golangci-layers.yml (decision 0066, docs/research/api-architecture.md 4.2).
#
# By default this runs in report mode: it prints every finding and a per-rule
# summary and exits 0, while still failing on configuration or compile errors.
# Pass --strict to exit 1 when any layer finding is reported.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
if [ -d "${repo_root}/.tools/bin" ]; then
    export PATH="${repo_root}/.tools/bin:${PATH}"
fi

usage() {
    cat <<'EOF'
Usage: scripts/lint-layers.sh [--strict] [--config <path>] [<packages>...]

Run the import-layer depguard and forbidigo lint report (.golangci-layers.yml).

Flags:
  --strict         exit 1 if any layer finding is reported (default: report only, exit 0)
  --config <path>  path to the golangci-lint layer config (default: .golangci-layers.yml)
  -h, --help       show this help
EOF
}

strict=0
config=""
targets=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --strict)
            strict=1
            shift
            ;;
        --config)
            if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
                echo "Error: --config requires a path." >&2
                echo "Try: scripts/lint-layers.sh --config .golangci-layers.yml" >&2
                exit 2
            fi
            config="$2"
            shift 2
            ;;
        --config=*)
            config="${1#--config=}"
            if [ -z "$config" ]; then
                echo "Error: --config requires a path." >&2
                echo "Try: scripts/lint-layers.sh --config .golangci-layers.yml" >&2
                exit 2
            fi
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            targets+=("$@")
            break
            ;;
        -*)
            echo "Error: unknown flag $1." >&2
            echo "Try: scripts/lint-layers.sh --help" >&2
            exit 2
            ;;
        *)
            targets+=("$1")
            shift
            ;;
    esac
done

if [ -z "$config" ]; then
    config="${repo_root}/.golangci-layers.yml"
fi
if [ ! -f "$config" ]; then
    echo "Error: layer lint config not found at ${config}." >&2
    echo "Try: pass --config <path> or restore .golangci-layers.yml." >&2
    exit 1
fi
if ! command -v golangci-lint >/dev/null 2>&1; then
    echo "Error: golangci-lint is not installed." >&2
    echo "Try: run just setup to install the pinned developer tools." >&2
    exit 1
fi

if [ ! -f go.mod ]; then
    cd "$repo_root"
fi
module="$(sed -n 's/^module //p' go.mod)"
if [ -n "$module" ] && ! grep -Fq "${module}/" "$config"; then
    echo "Error: ${config} does not reference module ${module}." >&2
    echo "Try: update the module path in ${config} (or run scripts/rename.sh)." >&2
    exit 1
fi

if ! golangci-lint config verify -c "$config"; then
    echo "Error: ${config} failed golangci-lint schema validation." >&2
    echo "Try: fix the reported field in ${config} and run scripts/lint-layers.sh again." >&2
    exit 1
fi

if [ "${#targets[@]}" -eq 0 ]; then
    targets=("./...")
fi

tmp_out="$(mktemp)"
trap 'rm -f "$tmp_out"' EXIT

set +e
golangci-lint run -c "$config" --issues-exit-code=3 "${targets[@]}" >"$tmp_out" 2>&1
rc=$?
set -e

if [ -s "$tmp_out" ]; then
    cat "$tmp_out"
fi

if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
    echo "Error: golangci-lint failed while running layer lint (exit ${rc})." >&2
    echo "Try: inspect the error above and run go vet ./... to verify the build." >&2
    exit "$rc"
fi

if grep -Fq "(typecheck)" "$tmp_out"; then
    echo "Error: Go compile or typecheck errors stopped the layer lint report." >&2
    echo "Try: run go vet ./... to fix compile errors first." >&2
    exit 1
fi

if [ "$rc" -eq 0 ]; then
    echo "lint-layers: 0 findings."
    exit 0
fi

# Summarise findings by rule/linter so the report clearly measures remaining work.
echo
echo "lint-layers summary:"
summary_rows="$(awk '
    /\(depguard\)$/ {
        rule = "depguard"
        if (match($0, /from list '\''[^'\'']+'\''/)) {
            s = substr($0, RSTART + 11, RLENGTH - 12)
            rule = "depguard/" s
        }
        counts[rule]++
    }
    /\(forbidigo\)$/ {
        counts["forbidigo"]++
    }
    END {
        for (k in counts) {
            printf "  %-34s %d\n", k, counts[k]
        }
    }
' "$tmp_out" | LC_ALL=C sort)"
total="$(awk '
    /\((depguard|forbidigo)\)$/ { total++ }
    END { print total + 0 }
' "$tmp_out")"
if [ -n "$summary_rows" ]; then
    printf '%s\n' "$summary_rows"
fi
printf '  %-34s %d\n' "total" "$total"

if [ "$strict" -eq 1 ]; then
    echo "Error: layer lint found violations in strict mode." >&2
    echo "Try: fix the listed imports or I/O calls, or run just lint-layers for report mode." >&2
    exit 1
fi
exit 0
