"""Pure parsing and budget evaluation helpers for microvm conformance (P3.8).

Kept separate from test/e2e/microvm.py so each file stays concise and easy to
test offline without a live host.
"""
from __future__ import annotations

import json
import math
import re

MIB = 1 << 20
GUEST_OVERHEAD_BUDGET = 96 * MIB
HOST_FIXED_RESERVE = 128 * MIB
DENSITY_TARGET_MICROVM = 2
DISK_CAP_BYTES = 128 * MIB
KEY_P50_TARGET_MS = 0.3
KEY_P99_TARGET_MS = 2.0


def reserve_budget(guest_bytes: int) -> int:
    """Spec 20.10 / decision 0040: 128 MiB + ceil(size / 256) rounded up to whole MiB."""
    if guest_bytes <= 0:
        return HOST_FIXED_RESERVE
    pt_bytes = (guest_bytes + 255) // 256
    pt_mib = (pt_bytes + MIB - 1) // MIB
    return HOST_FIXED_RESERVE + pt_mib * MIB


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    idx = max(0, min(len(xs) - 1, math.ceil((pct / 100.0) * len(xs)) - 1))
    return xs[idx]


def parse_memory_stat(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def parse_vmm_guest_ram_rss(smaps_text: str, min_mapping_bytes: int = 128 * MIB) -> int:
    """Extract resident bytes (Rss) of the VMM's guest RAM anonymous mapping(s)
    from /proc/<vmm>/smaps (mappings with Size >= min_mapping_bytes)."""
    total_rss = 0
    cur_size = 0
    cur_rss = 0
    in_block = False

    def flush() -> None:
        nonlocal total_rss
        if in_block and cur_size >= min_mapping_bytes:
            total_rss += cur_rss

    for line in smaps_text.splitlines():
        if "-" in line[:20] and " " in line:
            flush()
            in_block = True
            cur_size = 0
            cur_rss = 0
            continue
        if not in_block:
            continue
        if line.startswith("Size:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_size = int(parts[1]) * 1024
        elif line.startswith("Rss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_rss = int(parts[1]) * 1024
    flush()
    return total_rss


def parse_supervisor_timings(log_text: str) -> dict[str, int]:
    """Parse the latest boot and stop timing key=value pairs from supervisor.log."""
    timings: dict[str, int] = {}
    for line in log_text.splitlines():
        if "sandbox boot timings" in line or "sandbox stopped" in line:
            for key, val in re.findall(r"\b([a-z_]+_ms)=(\d+)\b", line):
                timings[key] = int(val)
    return timings


def parse_client_key_echo_ms(jsonl_text: str) -> list[float]:
    """Return per-key echo latencies in milliseconds (echo.recv - key.t) using
    the client's single monotonic clock (never subtracting across host/guest)."""
    sent: dict[tuple[str, int], int] = {}
    samples: list[float] = []
    for raw in jsonl_text.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        ev = rec.get("ev")
        tr = rec.get("trace", "")
        key = rec.get("key")
        if ev == "key" and isinstance(key, int) and rec.get("t"):
            sent[(tr, key)] = int(rec["t"])
        elif ev == "echo" and isinstance(key, int) and rec.get("recv"):
            t0 = sent.pop((tr, key), None)
            if t0 is not None and int(rec["recv"]) >= t0:
                samples.append((int(rec["recv"]) - t0) / 1e6)
    return samples


def evaluate_memory_budget(guest_bytes: int, mem_current: int, guest_ram_rss: int, guest_overhead: int) -> dict:
    reserve_limit = reserve_budget(guest_bytes)
    reserve_used = max(mem_current - guest_ram_rss, 0)
    return {
        "guest_bytes": guest_bytes,
        "memory_current": mem_current,
        "vmm_guest_ram_rss": guest_ram_rss,
        "host_reserve_used": reserve_used,
        "host_reserve_budget": reserve_limit,
        "host_reserve_ok": guest_ram_rss > 0 and reserve_used <= reserve_limit,
        "guest_overhead_used": guest_overhead,
        "guest_overhead_budget": GUEST_OVERHEAD_BUDGET,
        "guest_overhead_ok": guest_overhead <= GUEST_OVERHEAD_BUDGET,
    }


def summarize_memory_samples(samples: list[dict]) -> dict:
    """Validate every session's spec 20.10 memory budget and return worst-case totals."""
    if not samples:
        return {
            "ok": False,
            "count": 0,
            "failed_ids": [],
            "max_host_reserve_used": 0,
            "host_reserve_budget": HOST_FIXED_RESERVE,
            "max_guest_overhead_used": 0,
            "guest_overhead_budget": GUEST_OVERHEAD_BUDGET,
            "max_pagetables": 0,
        }
    failed = [
        str(s.get("id") or f"session-{idx}")
        for idx, s in enumerate(samples)
        if not (s.get("host_reserve_ok") and s.get("guest_overhead_ok"))
    ]
    return {
        "ok": len(failed) == 0,
        "count": len(samples),
        "failed_ids": failed,
        "max_host_reserve_used": max(int(s.get("host_reserve_used", 0)) for s in samples),
        "host_reserve_budget": min(int(s.get("host_reserve_budget", HOST_FIXED_RESERVE)) for s in samples),
        "max_guest_overhead_used": max(int(s.get("guest_overhead_used", 0)) for s in samples),
        "guest_overhead_budget": min(int(s.get("guest_overhead_budget", GUEST_OVERHEAD_BUDGET)) for s in samples),
        "max_pagetables": max(int(s.get("pagetables", 0)) + int(s.get("sec_pagetables", 0)) for s in samples),
    }


def format_memory_summary(summary: dict) -> str:
    msg = (
        f"microvm memory (spec 20.10, n={summary['count']}): "
        f"max reserve={summary['max_host_reserve_used'] / MIB:.1f}/{summary['host_reserve_budget'] / MIB:.0f} MiB, "
        f"max guest_overhead={summary['max_guest_overhead_used'] / MIB:.1f}/{summary['guest_overhead_budget'] / MIB:.0f} MiB, "
        f"max pagetables={summary['max_pagetables'] / MIB:.2f} MiB"
    )
    if summary["failed_ids"]:
        msg += f" (failed: {', '.join(summary['failed_ids'])})"
    return msg


def key_wall_extra_flags(wall: str, has_downgrade: bool) -> list[str]:
    """Return extra `new` flags for key-latency runs across wall levels.

    On microvm-floored hosts, weaker walls (none, process, gvisor) need
    --downgrade; ResolveWall treats --downgrade as a no-op when target >= floor.
    Walled runs pass --memory 512M so small test hosts (such as 4 GB VMs) admit
    them without hitting the 4 GiB agent default (decision 0042).
    """
    if wall == "microvm":
        return ["--memory", "512M"]
    flags = ["--downgrade"] if has_downgrade else []
    if wall in ("process", "gvisor"):
        flags.extend(["--memory", "512M"])
    return flags


def parse_memory_sample(raw: str, guest_bytes: int) -> dict:
    """Parse combined memory.current, memory.stat, process RSS, VMM smaps,
    manifest.json and supervisor.log output collected from the host."""
    sections = re.split(r"===(MEM_STAT|PROCS|SMAPS|MANIFEST|SUPLOG)===\n", raw)
    header = sections[0]
    sec_map = {sections[i]: sections[i + 1] for i in range(1, len(sections) - 1, 2)}
    m_cur = re.search(r"MEM_CUR=(\d+)", header)
    m_max = re.search(r"MEM_MAX=(\d+)", header)
    mem_cur = int(m_cur.group(1)) if m_cur else 0
    mem_max = int(m_max.group(1)) if m_max else 0
    mstat = parse_memory_stat(sec_map.get("MEM_STAT", ""))
    guest_rss = parse_vmm_guest_ram_rss(sec_map.get("SMAPS", ""))
    procs: dict[str, int] = {}
    for line in sec_map.get("PROCS", "").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2].isdigit():
            procs[f"{parts[1]}:{parts[0]}"] = int(parts[2]) * 1024
    guest_mem: dict = {}
    try:
        man = json.loads(sec_map.get("MANIFEST", "{}"))
        guest_mem = (man.get("guest") or {}).get("mem") or {}
    except json.JSONDecodeError:
        pass
    overhead = int(guest_mem.get("overhead") or guest_mem.get("used") or 0)
    ev = evaluate_memory_budget(guest_bytes, mem_cur, guest_rss, overhead)
    ev["memory_max"] = mem_max
    ev["pagetables"] = mstat.get("pagetables", 0)
    ev["sec_pagetables"] = mstat.get("sec_pagetables", 0)
    ev["procs_rss"] = procs
    ev["guest_claim"] = guest_mem
    ev["boot_timings"] = parse_supervisor_timings(sec_map.get("SUPLOG", ""))
    return ev


def evaluate_key_latency_delta(baseline_ms: list[float], microvm_ms: list[float]) -> dict:
    base_p50, base_p99 = percentile(baseline_ms, 50), percentile(baseline_ms, 99)
    vm_p50, vm_p99 = percentile(microvm_ms, 50), percentile(microvm_ms, 99)
    added_p50 = max(vm_p50 - base_p50, 0.0)
    added_p99 = max(vm_p99 - base_p99, 0.0)
    return {
        "baseline_count": len(baseline_ms),
        "microvm_count": len(microvm_ms),
        "baseline_p50_ms": round(base_p50, 3),
        "baseline_p99_ms": round(base_p99, 3),
        "microvm_p50_ms": round(vm_p50, 3),
        "microvm_p99_ms": round(vm_p99, 3),
        "added_p50_ms": round(added_p50, 3),
        "added_p99_ms": round(added_p99, 3),
        "p50_target_ms": KEY_P50_TARGET_MS,
        "p99_target_ms": KEY_P99_TARGET_MS,
        "within_p99_target": len(baseline_ms) > 0 and len(microvm_ms) > 0 and added_p99 <= KEY_P99_TARGET_MS,
        "within_target": len(baseline_ms) > 0 and len(microvm_ms) > 0 and added_p50 <= KEY_P50_TARGET_MS and added_p99 <= KEY_P99_TARGET_MS,
    }
