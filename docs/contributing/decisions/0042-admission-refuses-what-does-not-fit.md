---
status: proposed
date: 2026-11-30
---

# 0042 Admission refuses a sandbox that does not fit instead of making it smaller

**Status:** Proposed. Amends [0024](0024-memory-cap.md) for sandboxed sessions only (isolation spec 14.10.3, [questions 13 and 14](../isolation-spec.md#15-open-questions)). Unwalled sessions keep 0024's rule.

## Context

In [0024](0024-memory-cap.md), a session that asks for more memory than the host gives all sessions together has its cap silently lowered to the host's limit. All sessions then share one slice limit and may overcommit the host's memory until the kernel's out-of-memory killer stops a process.

Sandboxes change both assumptions:

- **Silent shrinking hides failure.** A user who asks for a `4G` sandbox for Claude Code or a microvm guest expects `4 GiB`. Lowering it to `2.8 GiB` on a 4 GB host lets the start appear to succeed and then fail mid-turn under out-of-memory kills.
- **Multiple sandboxes need a hard budget.** A microvm allocates its guest RAM plus host reserve ([0040](0040-memory-of-microvm-guests.md)), and automatic placement (`new auto`) picks hosts from their reported free room. Overcommitting sandboxes breaks placement and lets one busy session cause the kernel to stop another.
- **Parallel starts race without a host lock.** Two clients (or two terminals on one laptop) starting sandboxes at the same time must not both see the same free room and overcommit the host.

## Options

1. **Keep 0024's rule for sandboxes.** Lower oversized requests to the host's session limit and let the slice out-of-memory killer settle contention at runtime. Simple, but breaks placement's room accounting and lets concurrent starts or oversized sandboxes fail unexpectedly mid-run.
2. **Overcommit by live `memory.current`.** Admit new sandboxes based on what running sandboxes use right now rather than their declared sizes. Idle sandboxes pack tighter, but waking or busy sandboxes can still push the slice past its cap and trigger out-of-memory kills in unrelated sessions.
3. **Refuse what does not fit, counting declared memory under a host lock.** Serialise sandbox starts under `place.lock`, count each active or starting sandbox's declared memory (plus the microvm VMM reserve from [0040](0040-memory-of-microvm-guests.md)) with no overcommit, refuse starts that exceed the remaining room with `no_room` and fresh host facts, and keep 0024's lowering rule for unwalled sessions.

## Decision

Option 3.

- Every sandbox start (`new`, deferred start, `resume`, `fork` and `host restore`) runs host admission under an exclusive `flock` on `place.lock` (waiting at most 5 seconds before returning `busy`).
- A sandbox keeps any explicit size from flags or config and never lowers it to the host's session limit. When neither flags nor config name a size (unset or `auto`), the agent default (`4 GiB`) is capped at the host's session ceiling for that wall (accounting for the microvm host reserve from [0040](0040-memory-of-microvm-guests.md)), never at the host's remaining free room. `new auto` applies the same per-host cap to unset sizes when evaluating candidates.
- Admission counts declared memory (`limits.declared`, including the microvm VMM reserve of [0040](0040-memory-of-microvm-guests.md)) for every active or recently-starting primary sandbox on the current boot, plus live `memory.current` for running unwalled sessions. Secondary sessions inside an existing sandbox (`SandboxOf`) add nothing, and ended sessions or manifests from earlier boots do not count.
- When a sandbox's required memory exceeds `DefaultMemoryMax()` minus what is reserved, admission refuses with `no_room`, carries fresh `HostFacts` in the error data, and suggests a size that fits or stopping a session.
- `host restore` at boot skips the `draining` check and leaves any sandbox that does not fit `stopped` rather than `lost`, so it can wake once room frees up.
- Unwalled sessions (`--wall none`) keep [0024](0024-memory-cap.md) unchanged.

## Consequences

- Good, because explicit sandbox sizes are never silently lowered, a plain default start works on an empty 4 GB host, and parallel starts never overcommit the host's session budget.
- Good, because `no_room` carries fresh host facts, so `new auto` can retry another host at once and named `new` can suggest a size that fits.
- Good, because unwalled sessions on small hosts keep working with a single shared `config.toml` under [0024](0024-memory-cap.md).
- Bad, because idle sandboxes hold their full declared memory against the host's room until they stop or exit; on a 4 GB host (about `2.8 GiB` for sessions), a first default session uses the host's session ceiling and fits on its own, while running a second sandbox alongside it still requires explicit smaller sizes such as `--memory 1G`.
