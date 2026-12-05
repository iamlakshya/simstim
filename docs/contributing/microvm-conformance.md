# Measure the microvm wall

This page describes how to run the microvm conformance and performance suite
and records the real measurements taken for P3.8
([isolation spec 12](isolation-spec.md#12-performance-targets-and-how-to-measure-them)
and [20.10](isolation-spec.md#2010-the-memory-of-a-microvm-p33-p38)).

## Coverage status

| Platform | Substrate | Status |
| --- | --- | --- |
| `amd64` Linux | Nested KVM (2 vCPU, 3.8 GiB RAM, Debian 13, Linux 6.12.118) | Recorded below (28 November 2026) |
| `amd64` Linux | Bare-metal KVM (8 GiB+ RAM) | Pending hardware |
| `arm64` Linux | Bare-metal KVM | Pending hardware |
| `arm64` Linux | Nested KVM (Apple M3+ Lima) | Pending hardware |

A build, fake guest or skipped check is not a hardware result. Platforms marked
**Pending hardware** remain unproved until run on those machines.

## Default for `sandbox.idle_stop`

`sandbox.idle_stop` stays **off by default** (`""` or `"never"`), so a default
setting never stops a session unexpectedly on a daily host. Question 9 stays
open: nested-KVM `amd64` wake on attach meets its spec 12 target (p50 `1.552 s`
against the `4.5 s` nested target, `-0.120 s` relative to cold start), while
bare-metal `amd64` and `arm64` measurements remain pending hardware. To turn
idle stop on for microvm sandboxes, set `idle_stop = "2h"` under `[sandbox]` in
`config.toml` or per host under `[host.sandbox]` in `hosts.toml`.

## How to run the suite

The host must have usable `/dev/kvm`, the pinned Cloud Hypervisor runtime
installed (`simstim-host wall install microvm`), and the default rootfs image
cached (`simstim image pull default <host>`).

1. **Conformance, isolation, fidelity, disk cap, memory split, density and key latency:**

```sh
python3 test/e2e/microvm.py --host <saved-host> --client ./bin/simstim \
  --idle-wait 60 --keys 1000 --output <evidence-dir>
```

You can also invoke it through the E2E runner with `E2E_ONLY=microvm`.

- **Escape:** runs `test/e2e/escape.py --microvm` inside a live microvm (34
  checks covering uid 1000, zero capabilities, no host home/canary/runtime/PID,
  no `/dev/kvm`, `/dev/fuse` or `/dev/vhost-vsock`, read-only `/dev/vda..vdc`,
  `EACCES` on `/run/simstim/sys`, `EPERM` on `ptrace` of the uid-900 holder and
  on `TUNSETIFF`, `/agent` cgroup and `oom_score_adj=500`, `lo`+`dummy0` only,
  UDP rejected, direct-IP TCP blocked, and synthetic DNS `NXDOMAIN`).
- **Fidelity:** checks byte-exact truecolour ANSI and UTF-8 live output, PTY
  resize (`stty size`), and detach/reconnect replay.
- **Disk cap and lifecycle:** sets `[sandbox] disk_max = "128M"` in a throwaway
  client config, writes until `ENOSPC`, verifies the host's allocated blocks on
  `disk.img` stay at or below 128 MiB, stops the sandbox, cold-wakes it, and
  confirms `/work` persists while `/home/agent` resets.
- **Memory split and density:** starts exactly two idle 1 GiB microvm sessions
  (never looping until failure), waits 60 seconds, checks both respond, and
  records `memory.current`, `memory.stat` (`pagetables`, `sec_pagetables`),
  each unit process's RSS, the VMM's guest-RAM `smaps` mapping, the guest's
  `mem` claim (`used`, `agent_rss`, `overhead`), and `supervisor.log` boot
  timings (`vmm_up_ms`, `guest_init_ms`, `sandbox_start_ms`, `link_ctl_ms`,
  `holder_ms`, `total_ms`).
- **Key latency:** attaches with `--debug=attach` and sends 1,000 keys to a raw
  echo fixture on `none`, `process` and `microvm`, computing `echo.recv - key.t`
  on the client's single monotonic clock (never subtracting a guest clock from
  a host clock). The suite gates `process` vs `none` on spec 12's `<= 0.3 ms`
  p50 and `<= 2.0 ms` p99 targets, and records `microvm` vs `none` full RTT
  gated on `<= 2.0 ms` p99 (noting that nested KVM adds two `virtio-vsock`
  hops per echo).

2. **20-run wall timings (`start`, `stop`, `wake` and `shell`):**

```sh
scripts/time-to-agent.sh --host <saved-host> --client ./bin/simstim \
  --wall microvm --memory 1G --runs 20 --stop-first --shell --output <evidence-dir>
scripts/time-to-agent.sh --host <saved-host> --client ./bin/simstim \
  --wall process --runs 20 --stop-first --shell --output <evidence-dir>
scripts/time-to-agent.sh --host <saved-host> --client ./bin/simstim \
  --wall none --runs 20 --output <evidence-dir>
```

3. **Single-core 1 GiB output throughput benchmarks:**

```sh
go test ./internal/link -run '^$' -bench '^BenchmarkThroughput/window=64KiB$' -benchtime 1024x -count 3 -cpu 1
go test ./internal/supervisor -run '^$' -bench '^BenchmarkOutputThroughput$' -benchtime 1024x -count 3 -cpu 1
```

## Recorded results (nested KVM `amd64`, 28 November 2026)

Environment: Debian GNU/Linux 13 (`6.12.118+deb13-cloud-amd64`), nested KVM
(`systemd-detect-virt = kvm`), 2 vCPU, 3.8 GiB RAM, Cloud Hypervisor v55.0,
Kata guest kernel 6.18.62, cached `buildpack-deps:trixie-scm`.

### Conformance checks

| Check | Result | Detail |
| --- | --- | --- |
| Preflight | Pass | `/dev/kvm` usable, `chv` driver ready (`virt=kvm`) |
| Guest escape suite (`escape.py --microvm`) | Pass | 34/34 checks passed |
| Terminal fidelity | Pass | Byte-exact truecolour ANSI + UTF-8, PTY resize (`34x112`), detach/reconnect replay |
| Hard disk cap (`128 MiB`) | Pass | `ENOSPC` hit inside guest; host allocated `109.9 MiB` (`115,228,672 B <= 128 MiB`) |
| Stop and cold wake | Pass | Stop `3.53 s`, cold wake `0.88 s`; `/work` kept, `/home/agent` reset |
| Density (4 GB host, 1 GiB guests) | Pass | 2/2 idle microvm sessions running and responsive concurrently |

### Spec 12 timings and throughput

| Metric | Target | Measured (`amd64` nested) | Status |
| --- | --- | --- | --- |
| Output throughput, `internal/link` (1 GiB, 1 core, 64 KiB window, 3 runs) | `>= 100 MiB/s` | `1,759 – 1,839 MB/s` | Pass |
| Output throughput, `internal/supervisor` (`pumpGuestToBridge`, 1 GiB, 1 core, 3 runs) | `>= 100 MiB/s` | `336.2 – 353.1 MB/s` | Pass |
| Microvm cached start to holder answer (20 runs, 1 GiB) | `<= 4.0 s` p50 nested (`<= 1.5 s` bare metal) | `p50 = 1.672 s`, `p95 = 1.857 s` (host supervisor boot `total_ms = 566 – 616 ms`: `vmm_up_ms = 0 – 1`, `guest_init_ms = 501 – 550`, `holder_ms = 45 – 47`) | Pass (bare metal pending) |
| Microvm cold wake on attach (20 runs, `--stop-first`) | `start + <= 0.5 s` p50 | `p50 = 1.552 s`, `p95 = 1.912 s` (`-0.120 s` vs start) | Pass (bare metal pending) |
| Microvm stop (20 runs) | `<= 5.0 s` p95 | `p50 = 3.553 s`, `p95 = 3.689 s` | Pass |
| Microvm `exec` shell command (20 runs) | `<= 300 ms` above attach p50 | `p50 = 607.2 ms`, `p95 = 861.1 ms` (`+169 ms` over `none` start `438 ms`) | Pass |
| Process wall start (20 runs) vs `none` (`p50 = 0.438 s`, `p95 = 0.480 s`) | `<= 700 ms` above `none` p50 | `p50 = 1.410 s`, `p95 = 2.381 s` (`+972 ms` over `none`; stop `p95 = 0.618 s`, wake `p50 = 1.058 s`, shell `p50 = 618.5 ms`) | Over target on 2-vCPU nested VM; track separately |
| Key latency, `process` vs `none` (1,000 keys, `--debug=attach` single client clock) | `<= 0.3 ms` p50, `<= 2.0 ms` p99 | Added `p50 = +0.206 ms`, `p99 = +0.694 ms` (`none 0.450/4.104 ms`, `process 0.656/4.798 ms`) | Pass |
| Key RTT, `microvm` vs `none` (1,000 keys, nested KVM adds 2 `virtio-vsock` hops) | `<= 2.0 ms` p99 (p50 recorded) | Added `p50 = +0.607 ms` (~`0.30 ms` one-way), `p99 = +0.220 ms` (`microvm 1.058/4.324 ms`) | Pass on p99 (bare metal pending) |

### Spec 20.10 memory split (60 s idle, two concurrent 1 GiB microvms)

| Part | Budget | Session 1 | Session 2 | Status |
| --- | --- | --- | --- | --- |
| Unit `MemoryMax` | `1,156 MiB` (`1,024 + 132`) | `1,156.0 MiB` | `1,156.0 MiB` | Pass |
| Unit `memory.current` | `<= 1,156 MiB` | `132.0 MiB` | `137.9 MiB` | Pass |
| VMM guest RAM RSS (`/proc/<vmm>/smaps`) | `<= 1,024 MiB` | `102.0 MiB` | `106.0 MiB` | Pass |
| Host reserve used (`memory.current - guest RAM RSS`) | `<= 132 MiB` | `30.0 MiB` | `31.9 MiB` | Pass |
| Page tables (`pagetables` + `sec_pagetables`) | `<= 4 MiB` (`size / 256`) | `0.69 MiB` (`0.64 + 0.05`) | `0.69 MiB` (`0.64 + 0.05`) | Pass |
| Supervisor RSS | `<= 24 MiB` | `22.8 MiB` | `22.8 MiB` | Pass |
| Egress RSS | `<= 40 MiB` | `19.1 MiB` | `21.3 MiB` | Pass |
| VMM RSS excluding guest RAM mapping | `<= 16 MiB` | `10.2 MiB` | `10.2 MiB` | Pass |
| Inside-guest overhead (`MemTotal - MemAvailable - agent RSS`, guest claim) | `<= 96 MiB` | `44.7 MiB` (agent `1.7 MiB`) | `44.1 MiB` (agent `1.7 MiB`) | Pass |

Every part of the spec 20.10 memory budget stayed well under its cap on nested
KVM `amd64`. The reserve in [decision 0040](decisions/0040-memory-of-microvm-guests.md)
remains unchanged until bare-metal `amd64` and `arm64` results are recorded.
