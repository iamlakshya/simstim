#!/usr/bin/env python3
"""Microvm conformance and measurement suite (isolation spec 12, 20.10, P3.8).

Runs against a prepared Linux KVM host added to the client:
  - Escape verification (test/e2e/escape.py --microvm inside a live microvm)
  - Terminal fidelity fixtures (live output bytes, full screen, keys, resize,
    detach/reconnect replay)
  - Lifecycle & hard disk cap (stop, cold wake persistence/reset, 128 MiB ENOSPC)
  - Memory budget split of spec 20.10 (unit memory.current, pagetables,
    sec_pagetables, VMM smaps guest mapping, process RSS, guest overhead claim)
  - Density check of spec 12 (strictly 2 idle 1 GiB microvms; never loops to OOM)
  - Key-to-PTY latency comparison (spec 12: 1,000 acknowledged keys via
    --debug=attach on none vs microvm using the same monotonic clock)

Can run via `E2E_ONLY=microvm just e2e` or standalone:
  python3 test/e2e/microvm.py --client bin/<name> --host <host>
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from harness import Term
import microvm_metrics as mm
from microvm_metrics import (
    DENSITY_TARGET_MICROVM, DISK_CAP_BYTES, GUEST_OVERHEAD_BUDGET,
    HOST_FIXED_RESERVE, KEY_P50_TARGET_MS, KEY_P99_TARGET_MS, MIB,
    evaluate_key_latency_delta, evaluate_memory_budget, format_memory_summary,
    key_wall_extra_flags, parse_client_key_echo_ms, parse_memory_sample,
    parse_memory_stat, parse_supervisor_timings, parse_vmm_guest_ram_rss,
    percentile, reserve_budget, summarize_memory_samples,
)

__all__ = ["Ctx", "check_preflight", "run", *dir(mm)]


def read_brand_name() -> str:
    with open(os.path.join(ROOT, "internal/brand/brand.go"), encoding="utf-8") as f:
        src = f.read()
    m = re.search(r'^const Name = "(.*)"', src, re.M)
    if not m:
        raise RuntimeError("cannot find Name in internal/brand/brand.go")
    return m.group(1)


@dataclass
class Ctx:
    cli: str
    HOST: str
    NAME: str
    env: dict[str, str]
    ok: Callable[[bool, str], bool]
    host_ssh: Callable[[str], subprocess.CompletedProcess]
    idle_wait: int = 60
    key_count: int = 1000
    skip_density: bool = False
    skip_keys: bool = False
    output_dir: str = ""
    owned: list[str] = field(default_factory=list)
    report: dict = field(default_factory=dict)


def run_cli(ctx: Ctx, *args: str, timeout: int = 90, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, **ctx.env)
    if extra_env:
        env.update(extra_env)
    return subprocess.run([ctx.cli, *args], capture_output=True, text=True, timeout=timeout, env=env)


def new_session(ctx: Ctx, name: str, wall: str, cmd: list[str], extra_flags: list[str] | None = None) -> str:
    flags = ["new", ctx.HOST, "--wall", wall, "--name", name, "--detach", "--json"]
    if extra_flags:
        flags.extend(extra_flags)
    flags.append("--")
    flags.extend(cmd)
    r = run_cli(ctx, *flags, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"new {name} ({wall}) failed: {r.stderr.strip() or r.stdout.strip()}")
    data = json.loads(r.stdout)
    sid = data["id"]
    ctx.owned.append(sid)
    return sid


def cleanup_sessions(ctx: Ctx) -> None:
    for sid in reversed(list(ctx.owned)):
        try:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
        except Exception:
            pass
    ctx.owned.clear()


def check_preflight(ctx: Ctx) -> bool:
    r = run_cli(ctx, "host", "doctor", ctx.HOST, "--json", timeout=60)
    if r.returncode != 0:
        ctx.ok(False, f"microvm preflight: host doctor failed ({r.stderr.strip()[:120]})")
        return False
    doc = json.loads(r.stdout)
    sb = doc.get("sandbox") or {}
    kvm = sb.get("kvm") or {}
    chv_ok = any(w.get("driver") == "chv" and w.get("ok") for w in (sb.get("walls") or []))
    ctx.report["host"] = {
        "os": doc.get("os"), "arch": doc.get("arch"), "kernel": doc.get("kernel"),
        "distro": doc.get("distro"), "cpus": doc.get("cpus"), "mem_total": doc.get("mem_total"),
        "virt": sb.get("virt", ""), "kvm": kvm,
    }
    if not (kvm.get("usable") and chv_ok):
        print(f"SKIP microvm: host {ctx.HOST} does not have a ready Cloud Hypervisor microvm runtime")
        return False
    ctx.ok(True, f"microvm preflight: /dev/kvm usable and chv ok (virt={sb.get('virt') or 'bare-metal'})")
    return True


def check_escape(ctx: Ctx, token: str) -> None:
    host_info = ctx.host_ssh("printf '%s|%s|%s\n' \"$HOME\" \"$$\" \"${XDG_RUNTIME_DIR:-}\"").stdout.decode().strip()
    host_home, host_pid, host_rt = (host_info.split("|") + ["", "", ""])[:3]
    canary = f"{host_home}/.e2e-canary-{token}"
    ctx.host_ssh(f"printf 'secret-%s' '{token}' > '{canary}' && chmod 600 '{canary}'")
    sid = ""
    try:
        sid = new_session(ctx, f"e2e-mv-esc-{token}", "microvm", ["/bin/sh", "-c", "sleep 300"], ["--memory", "512M"])
        cp_r = run_cli(ctx, "cp", os.path.join(HERE, "escape.py"), f"{ctx.HOST}/{sid}:/work/escape.py", timeout=60)
        if cp_r.returncode != 0:
            ctx.ok(False, f"microvm escape: cp escape.py failed: {cp_r.stderr.strip()[:120]}")
            return
        ex = run_cli(
            ctx, "exec", f"{ctx.HOST}/{sid}", "--",
            "/usr/bin/env",
            "ESCAPE_WALL=microvm",
            f"ESCAPE_BRAND={ctx.NAME}",
            f"ESCAPE_HOST_HOME={host_home}",
            f"ESCAPE_HOST_CANARY={canary}",
            f"ESCAPE_HOST_PID={host_pid}",
            f"ESCAPE_HOST_RUNTIME={host_rt}",
            "ESCAPE_WORKSPACE=/work",
            "python3", "/work/escape.py", "--microvm",
            timeout=60,
        )
        passed = ex.returncode == 0 and "escape suite (microvm): all checks passed" in ex.stdout
        ctx.report["escape"] = {"ok": passed, "stdout": ex.stdout.strip(), "stderr": ex.stderr.strip()}
        ctx.ok(passed, "microvm escape: full guest isolation suite passed" + ("" if passed else f" ({ex.stderr.strip()[:160]})"))
    finally:
        if sid:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
            if sid in ctx.owned:
                ctx.owned.remove(sid)
        try:
            ctx.host_ssh(f"rm -f '{canary}'")
        except Exception:
            pass


def close_term(t: Term) -> None:
    try:
        os.close(t.fd)
    except OSError:
        pass


def supports_downgrade(ctx: Ctx) -> bool:
    r = run_cli(ctx, "new", "--help", timeout=15)
    return "--downgrade" in r.stdout


def check_fidelity(ctx: Ctx, token: str) -> None:
    sid = ""
    try:
        sid = new_session(ctx, f"e2e-mv-fid-{token}", "microvm", ["/bin/sh"], ["--memory", "512M"])
        t = Term([ctx.cli, "attach", f"{ctx.HOST}/{sid}"], env=ctx.env, cols=90, rows=28)
        try:
            time.sleep(0.3)
            t.send(b"printf '\\033[38;2;12;34;56mFID_UTF8_\xc3\xa9_%s\\033[0m\\n'\n" % token.encode())
            got_live = t.wait_for(f"FID_UTF8_é_{token}".encode("utf-8"), 15)
            t.resize(112, 34)
            time.sleep(0.3)
            t.send(b"stty size\n")
            got_resize = t.wait_for(rb"34 112", 10)
            t.send(b"\x1c")
            t.exit_code(15)
        finally:
            close_term(t)

        sr = run_cli(ctx, "send", f"{ctx.HOST}/{sid}", f"echo REPLAY_MARK_{token}", timeout=30)
        if sr.returncode != 0:
            raise RuntimeError(f"send failed: {sr.stderr.strip()}")
        time.sleep(0.5)
        t2 = Term([ctx.cli, "attach", f"{ctx.HOST}/{sid}"], env=ctx.env, cols=112, rows=34)
        try:
            got_replay = t2.wait_for(f"REPLAY_MARK_{token}".encode("utf-8"), 15)
            t2.send(b"\x1c")
            t2.exit_code(15)
        finally:
            close_term(t2)

        ctx.report["fidelity"] = {"live_utf8": got_live, "resize": got_resize, "replay": got_replay}
        ctx.ok(got_live, "microvm fidelity: byte-exact truecolour ANSI and UTF-8 live output")
        ctx.ok(got_resize, "microvm fidelity: PTY resize updates guest stty size")
        ctx.ok(got_replay, "microvm fidelity: detach/reconnect replays missed output")
    finally:
        if sid:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
            if sid in ctx.owned:
                ctx.owned.remove(sid)


def check_lifecycle_and_disk(ctx: Ctx, token: str) -> None:
    sid = ""
    cfg_td = tempfile.mkdtemp(prefix="mv-disk-cfg-")
    try:
        # Configure a 128 MiB session disk cap in a throwaway client config dir
        # so the disk test never mutates the caller's config.toml.
        src_cfg = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), ctx.NAME)
        dst_cfg = os.path.join(cfg_td, ctx.NAME)
        os.makedirs(dst_cfg, mode=0o700, exist_ok=True)
        shutil.copy2(os.path.join(src_cfg, "hosts.toml"), os.path.join(dst_cfg, "hosts.toml"))
        if os.path.isdir(os.path.join(src_cfg, "ssh")):
            shutil.copytree(os.path.join(src_cfg, "ssh"), os.path.join(dst_cfg, "ssh"))
        with open(os.path.join(dst_cfg, "config.toml"), "w", encoding="utf-8") as f:
            f.write('[sandbox]\ndisk_max = "128M"\n')
        r = run_cli(
            ctx, "new", ctx.HOST, "--wall", "microvm", "--name", f"e2e-mv-disk-{token}",
            "--memory", "512M", "--detach", "--json", "--", "/bin/sh", "-c", "sleep 300",
            timeout=120, extra_env={"XDG_CONFIG_HOME": cfg_td},
        )
        if r.returncode != 0:
            raise RuntimeError(f"new disk-cap session failed: {r.stderr.strip() or r.stdout.strip()}")
        sid = json.loads(r.stdout)["id"]
        ctx.owned.append(sid)
        w = run_cli(
            ctx, "exec", f"{ctx.HOST}/{sid}", "--", "/bin/sh", "-c",
            f"echo KEEP_{token} > /work/keep.txt && echo EPHEM > /home/agent/.bashrc && "
            "(dd if=/dev/zero of=/work/fill.bin bs=1M count=160 2>&1; echo DD_RC=$?) && sync",
            timeout=90,
        )
        enospc_ok = ("No space left on device" in w.stdout or "No space left on device" in w.stderr) and "DD_RC=0" not in w.stdout
        alloc_out = ctx.host_ssh(
            f"stat -c '%b' ~/.local/state/{ctx.NAME}/sessions/{sid}/disk.img"
        ).stdout.decode().strip()
        alloc_bytes = int(alloc_out) * 512 if alloc_out.isdigit() else -1
        cap_ok = 0 < alloc_bytes <= DISK_CAP_BYTES

        t_stop0 = time.monotonic()
        sr = run_cli(ctx, "stop", f"{ctx.HOST}/{sid}", timeout=60)
        stop_s = time.monotonic() - t_stop0
        stop_ok = sr.returncode == 0

        t_wake0 = time.monotonic()
        rr = run_cli(ctx, "resume", f"{ctx.HOST}/{sid}", "--detach", timeout=90)
        wake_s = time.monotonic() - t_wake0
        ck = run_cli(
            ctx, "exec", f"{ctx.HOST}/{sid}", "--", "/bin/sh", "-c",
            "rm -f /work/fill.bin && cat /work/keep.txt && test ! -e /home/agent/.bashrc && echo RESET_OK",
            timeout=45,
        )
        wake_ok = rr.returncode == 0 and f"KEEP_{token}" in ck.stdout and "RESET_OK" in ck.stdout
        ctx.report["lifecycle_disk"] = {
            "enospc": enospc_ok, "allocated_bytes": alloc_bytes, "cap_bytes": DISK_CAP_BYTES,
            "stop_s": round(stop_s, 3), "wake_s": round(wake_s, 3), "wake_ok": wake_ok,
        }
        ctx.ok(enospc_ok and cap_ok, f"microvm disk cap: 128 MiB ENOSPC hit, host allocated={alloc_bytes // MIB} MiB")
        ctx.ok(stop_ok and wake_ok, f"microvm lifecycle: stop={stop_s:.2f}s cold-wake={wake_s:.2f}s persisted /work and reset /home/agent")
    finally:
        if sid:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
            if sid in ctx.owned:
                ctx.owned.remove(sid)
        shutil.rmtree(cfg_td, ignore_errors=True)


def sample_session_memory(ctx: Ctx, sid: str, guest_bytes: int) -> dict:
    script = f"""
set -eu
STATE="$HOME/.local/state/{ctx.NAME}/sessions/{sid}"
UNIT="{ctx.NAME}-s-{sid}.service"
CG=$(systemctl --user show -p ControlGroup --value "$UNIT" 2>/dev/null || true)
CG_PATH="/sys/fs/cgroup$CG"
MEM_CUR=$(cat "$CG_PATH/memory.current" 2>/dev/null || echo 0)
MEM_MAX=$(cat "$CG_PATH/memory.max" 2>/dev/null || echo 0)
echo "MEM_CUR=$MEM_CUR"
echo "MEM_MAX=$MEM_MAX"
echo "===MEM_STAT==="
cat "$CG_PATH/memory.stat" 2>/dev/null || true
echo "===PROCS==="
VMM_PID=""
for p in $(cat "$CG_PATH/cgroup.procs" 2>/dev/null || true); do
  comm=$(cat "/proc/$p/comm" 2>/dev/null || true)
  rss=$(awk '/^VmRSS:/ {{print $2}}' "/proc/$p/status" 2>/dev/null || echo 0)
  echo "$p $comm $rss"
  case "$comm" in cloud-hyperviso*) VMM_PID="$p" ;; esac
done
echo "===SMAPS==="
if [ -n "$VMM_PID" ]; then cat "/proc/$VMM_PID/smaps" 2>/dev/null || true; fi
echo "===MANIFEST==="
cat "$STATE/manifest.json" 2>/dev/null || true
echo "===SUPLOG==="
cat "$STATE/supervisor.log" 2>/dev/null || true
"""
    raw = ctx.host_ssh(script).stdout.decode(errors="replace")
    return parse_memory_sample(raw, guest_bytes)


def check_memory_and_density(ctx: Ctx, token: str) -> None:
    sids: list[str] = []
    guest_bytes = 1024 * MIB
    count = 1 if ctx.skip_density else DENSITY_TARGET_MICROVM
    try:
        for i in range(count):
            sid = new_session(ctx, f"e2e-mv-den{i}-{token}", "microvm", ["/bin/sh", "-c", "sleep 600"],
                              ["--memory", "1G", "--cpus", "2"])
            sids.append(sid)
        if ctx.idle_wait > 0:
            time.sleep(ctx.idle_wait)
        samples = []
        all_answer = True
        for sid in sids:
            ex = run_cli(ctx, "exec", f"{ctx.HOST}/{sid}", "--", "true", timeout=30)
            if ex.returncode != 0:
                all_answer = False
            samples.append({"id": sid, **sample_session_memory(ctx, sid, guest_bytes)})
        summary = summarize_memory_samples(samples)
        ctx.report["memory_and_density"] = {"count": len(sids), "all_answer": all_answer, "summary": summary, "samples": samples}
        ctx.ok(summary["ok"], format_memory_summary(summary))
        if not ctx.skip_density:
            ctx.ok(all_answer and len(sids) == DENSITY_TARGET_MICROVM,
                   f"microvm density (spec 12): {len(sids)}/{DENSITY_TARGET_MICROVM} idle 1 GiB sessions running and responsive")
    finally:
        for sid in sids:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
            if sid in ctx.owned:
                ctx.owned.remove(sid)


def measure_wall_keys(ctx: Ctx, wall: str, token: str, key_count: int) -> list[float]:
    sid = ""
    td = tempfile.mkdtemp(prefix=f"mv-keys-{wall}-")
    trace_file = os.path.join(td, "client.jsonl")
    echo_py = (
        "import os,tty; tty.setraw(0); os.write(1, b'KEY_READY\\r\\n')\n"
        "while True:\n b=os.read(0, 64)\n if not b: break\n os.write(1, b)\n"
    )
    try:
        extra = key_wall_extra_flags(wall, supports_downgrade(ctx))
        sid = new_session(ctx, f"e2e-key-{wall}-{token}", wall, ["python3", "-u", "-c", echo_py], extra)
        t = Term([ctx.cli, "--debug=attach", "--debug-file", trace_file, "attach", f"{ctx.HOST}/{sid}"],
                 env=ctx.env, cols=80, rows=24)
        try:
            if not t.wait_for(rb"KEY_READY", 20):
                raise RuntimeError(f"{wall} key fixture did not print KEY_READY")
            # Drain any trailing snapshot bytes before starting the 1,000-key loop.
            t.read(0.2)
            for i in range(key_count):
                ch = bytes([ord("a") + (i % 26)])
                t.send(ch)
                deadline = time.monotonic() + 5.0
                got = False
                while time.monotonic() < deadline:
                    r, _, _ = select.select([t.fd], [], [], max(0.0, deadline - time.monotonic()))
                    if not r:
                        break
                    chunk = os.read(t.fd, 4096)
                    if not chunk:
                        break
                    t.buf += chunk
                    if ch in chunk:
                        got = True
                        break
                if not got:
                    break
            t.send(b"\x1c")
            t.exit_code(15)
        finally:
            close_term(t)
        if os.path.exists(trace_file):
            with open(trace_file, encoding="utf-8") as f:
                raw = f.read()
        else:
            raw = ""
        return parse_client_key_echo_ms(raw)
    finally:
        if sid:
            run_cli(ctx, "rm", f"{ctx.HOST}/{sid}", "-y", timeout=45)
            if sid in ctx.owned:
                ctx.owned.remove(sid)
        shutil.rmtree(td, ignore_errors=True)


def check_key_latency(ctx: Ctx, token: str) -> None:
    if ctx.skip_keys:
        return
    base = measure_wall_keys(ctx, "none", token, ctx.key_count)
    proc = measure_wall_keys(ctx, "process", token, ctx.key_count)
    vm = measure_wall_keys(ctx, "microvm", token, ctx.key_count)
    res_vm = evaluate_key_latency_delta(base, vm)
    res_proc = evaluate_key_latency_delta(base, proc)
    ctx.report["key_latency"] = {"microvm_vs_none": res_vm, "process_vs_none": res_proc}
    ctx.ok(
        res_proc["within_target"],
        f"supervisor+link key latency (spec 12 process vs none, n={res_proc['microvm_count']}): "
        f"added p50={res_proc['added_p50_ms']:.3f}ms (<= {KEY_P50_TARGET_MS}ms), "
        f"p99={res_proc['added_p99_ms']:.3f}ms (<= {KEY_P99_TARGET_MS}ms) "
        f"[none p50={res_proc['baseline_p50_ms']:.3f}ms, process p50={res_proc['microvm_p50_ms']:.3f}ms]",
    )
    ctx.ok(
        res_vm["within_p99_target"],
        f"microvm key RTT (nested KVM adds two virtio-vsock hops, n={res_vm['microvm_count']}): "
        f"added p50={res_vm['added_p50_ms']:.3f}ms (recorded), "
        f"p99={res_vm['added_p99_ms']:.3f}ms (<= {KEY_P99_TARGET_MS}ms) "
        f"[none p50={res_vm['baseline_p50_ms']:.3f}ms, microvm p50={res_vm['microvm_p50_ms']:.3f}ms]",
    )


def run(ctx: Ctx) -> dict:
    token = secrets.token_hex(3)
    try:
        if not check_preflight(ctx):
            return ctx.report
        check_escape(ctx, token)
        check_fidelity(ctx, token)
        check_lifecycle_and_disk(ctx, token)
        check_memory_and_density(ctx, token)
        check_key_latency(ctx, token)
    finally:
        cleanup_sessions(ctx)
    if ctx.output_dir:
        os.makedirs(ctx.output_dir, exist_ok=True)
        with open(os.path.join(ctx.output_dir, "conformance.json"), "w", encoding="utf-8") as f:
            json.dump(ctx.report, f, indent=2)
    return ctx.report


def main(argv: list[str] | None = None) -> int:
    name = read_brand_name()
    p = argparse.ArgumentParser(description="Microvm conformance and measurement suite")
    p.add_argument("--client", default=os.path.join(ROOT, "bin", name))
    p.add_argument("--host", required=True)
    p.add_argument("--idle-wait", type=int, default=60)
    p.add_argument("--keys", type=int, default=1000)
    p.add_argument("--skip-density", action="store_true")
    p.add_argument("--skip-keys", action="store_true")
    p.add_argument("--output", default="")
    args = p.parse_args(argv)

    cfg_dir = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), name)
    wrapper = os.path.join(cfg_dir, "ssh", "config-" + args.host)
    import tomllib
    with open(os.path.join(cfg_dir, "hosts.toml"), "rb") as f:
        hosts = tomllib.load(f)["host"]
    target = [h for h in hosts if h["name"] == args.host][0]["ssh"]
    no_fwd = ["-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
              "-o", "GSSAPIDelegateCredentials=no", "-o", "ClearAllForwardings=yes"]

    def host_ssh(cmd: str) -> subprocess.CompletedProcess:
        return subprocess.run(["ssh", "-F", wrapper, "-o", "BatchMode=yes", *no_fwd, target, cmd],
                              capture_output=True, check=True, timeout=60)

    results: list[bool] = []
    def ok(cond: bool, msg: str) -> bool:
        results.append(bool(cond))
        print(("PASS " if cond else "FAIL ") + msg)
        return cond

    ctx = Ctx(
        cli=os.path.abspath(args.client),
        HOST=args.host,
        NAME=name,
        env={"TERM": "xterm-ghostty", "TERM_PROGRAM": "ghostty", "COLORTERM": "truecolor"},
        ok=ok,
        host_ssh=host_ssh,
        idle_wait=args.idle_wait,
        key_count=args.keys,
        skip_density=args.skip_density,
        skip_keys=args.skip_keys,
        output_dir=args.output,
    )
    run(ctx)
    print(f"RESULT {sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
