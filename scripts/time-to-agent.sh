#!/usr/bin/env bash
# Measures session start, wake, stop and shell latency (goal item D12 and
# isolation spec 12).
#
# Mode 1 — Clean-machine time to agent (positional arguments, original D12):
#   scripts/time-to-agent.sh <ssh target> [ssh config] [agent]
#
# Mode 2 — Repeated wall measurements against a saved host (spec 12 / P3.8):
#   scripts/time-to-agent.sh --host <saved-host> [--client <bin>] \
#     [--wall microvm|process|gvisor|none] [--runs 20] [--memory 1G] \
#     [--stop-first] [--shell] [--output <dir>]
set -euo pipefail
cd "$(dirname "$0")/.."

APP_NAME=$(sed -n 's/^const Name = "\(.*\)"/\1/p' internal/brand/brand.go)
MODULE=$(sed -n 's/^module //p' go.mod)
export APP_NAME MODULE

if [ "${1:-}" = "" ]; then
    echo "usage: time-to-agent.sh <ssh target> [ssh config] [agent]" >&2
    echo "   or: time-to-agent.sh --host <saved-host> [--client <bin>] [--wall <wall>] [--runs 20] [--memory 1G] [--stop-first] [--shell] [--output <dir>]" >&2
    exit 2
fi

if [ "${1#-}" != "$1" ]; then
    HOST=""
    CLIENT="bin/$APP_NAME"
    WALL="microvm"
    RUNS=20
    MEMORY="1G"
    STOP_FIRST=0
    MEASURE_SHELL=0
    OUTPUT_DIR=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --host) HOST=${2:?--host requires a value}; shift 2 ;;
            --client) CLIENT=${2:?--client requires a value}; shift 2 ;;
            --wall) WALL=${2:?--wall requires a value}; shift 2 ;;
            --runs) RUNS=${2:?--runs requires a value}; shift 2 ;;
            --memory) MEMORY=${2:?--memory requires a value}; shift 2 ;;
            --stop-first) STOP_FIRST=1; shift ;;
            --shell) MEASURE_SHELL=1; shift ;;
            --output) OUTPUT_DIR=${2:?--output requires a value}; shift 2 ;;
            *) echo "unknown option: $1" >&2; exit 2 ;;
        esac
    done
    [ -n "$HOST" ] || { echo "--host is required in flag mode" >&2; exit 2; }
    exec python3 - "$CLIENT" "$HOST" "$WALL" "$RUNS" "$MEMORY" "$STOP_FIRST" "$MEASURE_SHELL" "$OUTPUT_DIR" "$APP_NAME" <<'PY'
import json, math, os, re, secrets, subprocess, sys, time

client, host, wall, runs_s, memory, stop_first_s, shell_s, out_dir, app_name = sys.argv[1:10]
runs = int(runs_s)
stop_first = stop_first_s == "1"
measure_shell = shell_s == "1"

def pct(xs, p):
    if not xs:
        return 0.0
    s = sorted(xs)
    return s[max(0, min(len(s) - 1, math.ceil((p / 100.0) * len(s)) - 1))]

def run_cli(*args, timeout=120):
    return subprocess.run([client, *args], capture_output=True, text=True, timeout=timeout)

def wait_holder_ready(sid, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = run_cli("exec", f"{host}/{sid}", "--", "true", timeout=30)
        if r.returncode == 0:
            return True
        time.sleep(0.05)
    return False

start_s, stop_s, wake_s, shell_ms = [], [], [], []
owned = []
token = secrets.token_hex(3)
has_downgrade = "--downgrade" in run_cli("new", "--help", timeout=15).stdout

try:
    for i in range(runs):
        name = f"tta-{wall}-{token}-{i}"
        extra = ["--memory", memory] if wall == "microvm" else []
        if wall != "microvm" and has_downgrade:
            extra = ["--downgrade"]
        t0 = time.monotonic()
        r = run_cli("new", host, "--wall", wall, "--name", name, "--detach", "--json", *extra, "--", "/bin/sh", "-c", "sleep 300")
        if r.returncode != 0:
            raise RuntimeError(f"run {i+1}: new failed: {r.stderr.strip() or r.stdout.strip()}")
        sid = json.loads(r.stdout)["id"]
        owned.append(sid)
        if wall != "none":
            if not wait_holder_ready(sid, 60):
                raise RuntimeError(f"run {i+1}: holder did not answer for {sid}")
        start_s.append(time.monotonic() - t0)

        if measure_shell and wall != "none":
            ts0 = time.monotonic()
            sr = run_cli("exec", f"{host}/{sid}", "--", "/bin/sh", "-c", "echo READY", timeout=30)
            if sr.returncode == 0 and "READY" in sr.stdout:
                shell_ms.append((time.monotonic() - ts0) * 1000.0)

        if stop_first:
            tp0 = time.monotonic()
            pr = run_cli("stop", f"{host}/{sid}", timeout=60)
            if pr.returncode != 0:
                raise RuntimeError(f"run {i+1}: stop failed: {pr.stderr.strip()}")
            stop_s.append(time.monotonic() - tp0)

            tw0 = time.monotonic()
            wr = run_cli("resume", f"{host}/{sid}", "--detach", timeout=90)
            if wr.returncode != 0:
                raise RuntimeError(f"run {i+1}: resume failed: {wr.stderr.strip()}")
            if wall != "none" and not wait_holder_ready(sid, 60):
                raise RuntimeError(f"run {i+1}: wake holder did not answer for {sid}")
            wake_s.append(time.monotonic() - tw0)

        run_cli("rm", f"{host}/{sid}", "-y", timeout=45)
        owned.remove(sid)
finally:
    for sid in reversed(list(owned)):
        try:
            run_cli("rm", f"{host}/{sid}", "-y", timeout=45)
        except Exception:
            pass

summary = {
    "host": host, "wall": wall, "runs": runs, "memory": memory,
    "start_s": {"samples": [round(x, 3) for x in start_s], "p50": round(pct(start_s, 50), 3), "p95": round(pct(start_s, 95), 3)},
    "stop_s": {"samples": [round(x, 3) for x in stop_s], "p50": round(pct(stop_s, 50), 3), "p95": round(pct(stop_s, 95), 3)},
    "wake_s": {"samples": [round(x, 3) for x in wake_s], "p50": round(pct(wake_s, 50), 3), "p95": round(pct(wake_s, 95), 3)},
    "shell_ms": {"samples": [round(x, 1) for x in shell_ms], "p50": round(pct(shell_ms, 50), 1), "p95": round(pct(shell_ms, 95), 1)},
}
print(f"time-to-agent ({app_name}, host={host}, wall={wall}, runs={runs}):")
print(f"  start to holder answer: p50={summary['start_s']['p50']:.3f}s  p95={summary['start_s']['p95']:.3f}s")
if stop_s:
    print(f"  stop:                   p50={summary['stop_s']['p50']:.3f}s  p95={summary['stop_s']['p95']:.3f}s")
if wake_s:
    print(f"  wake (stop-first):      p50={summary['wake_s']['p50']:.3f}s  p95={summary['wake_s']['p95']:.3f}s")
if shell_ms:
    print(f"  shell command:          p50={summary['shell_ms']['p50']:.1f}ms  p95={summary['shell_ms']['p95']:.1f}ms")
if out_dir:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, f"time-to-agent-{wall}.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
PY
fi

target=${1:?usage: time-to-agent.sh <ssh target> [ssh config] [agent]}
sshcfg=${2:-}
agent=${3:-claude}

work=$(mktemp -d)
server=""
cleanup() {
    [ -n "$server" ] && kill "$server" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

echo "time-to-agent: building a snapshot release (not timed)"
goreleaser release --snapshot --clean --skip=publish,sign,sbom >"$work/build.log" 2>&1 ||
    { cat "$work/build.log" >&2; exit 1; }
version=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' dist/metadata.json)
ssh-keygen -q -t ed25519 -N '' -C test -f "$work/key"
signers="release namespaces=\"file\" $(cut -d' ' -f1,2 "$work/key.pub")"
mkdir "$work/www"
cp dist/*.tar.gz dist/checksums.txt "$work/www/"
ssh-keygen -q -Y sign -n file -f "$work/key" "$work/www/checksums.txt"
port=$((20000 + RANDOM % 20000))
(cd "$work/www" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) &
server=$!
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/checksums.txt" >/dev/null && break; sleep 0.1; done

# A clean client: its own config, cache, state and install folder.
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" XDG_STATE_HOME="$work/state"
bin="$work/bin/$APP_NAME"
now() { python3 -c 'import time; print(time.monotonic())'; }
since() { python3 -c "print(f'{$(now) - $1:.1f}')"; }

t0=$(now)
t=$t0
INSTALL_DIR="$work/bin" VERSION="v$version" BASE_URL="http://127.0.0.1:$port" SIGNERS="$signers" sh install.sh >"$work/install.log" 2>&1 ||
    { cat "$work/install.log" >&2; exit 1; }
install_s=$(since "$t")

t=$(now)
add=("$bin" host add tta "$target" --yes)
[ -n "$sshcfg" ] && add+=(--ssh-config "$sshcfg")
"${add[@]}" >"$work/add.log" 2>&1 || { cat "$work/add.log" >&2; exit 1; }
add_s=$(since "$t")

t=$(now)
"$bin" new tta --agent "$agent" --name time-to-agent --detach >"$work/new.log" 2>&1 || { cat "$work/new.log" >&2; exit 1; }
state=""
for _ in $(seq 300); do
    state=$("$bin" ls --json 2>/dev/null | python3 -c '
import json, sys
for h in json.load(sys.stdin):
    for s in h.get("sessions") or []:
        if s["name"] == "time-to-agent" and s.get("alive"):
            print(s.get("state", ""))
' || true)
    case "$state" in working | needs_input | idle) break ;; esac
    sleep 0.1
done
agent_s=$(since "$t")
total_s=$(since "$t0")
"$bin" kill tta/time-to-agent >/dev/null 2>&1 || true

printf 'time-to-agent: %s %s, %s\n' "$APP_NAME" "$version" "$(uname -sm)"
printf '  install (install.sh, signature and checksum)  %6ss\n' "$install_s"
printf '  host add (probe, helper install, save)        %6ss\n' "$add_s"
printf '  new --agent %-8s (until the agent is %s)   %6ss\n' "$agent" "${state:-not seen}" "$agent_s"
printf '  total machine time                            %6ss\n' "$total_s"
printf 'The helper %s stays on the host, next to any others.\n' "$version"
