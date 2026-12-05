# Give a session more memory

Use this guide when a session runs out of memory during a heavy build, when you want to run several sandboxes on the same host, or when you want to check how much room a host has left.

Each session has a memory cap. It covers everything the session runs: the agent, its tools, its MCP servers and language servers, and your builds. When a session reaches its cap, the kernel stops its biggest process, normally the agent, and the session shows "out of memory". A [resume](#when-the-cap-stops-an-agent) starts the agent again.

![Host RAM splits into a fixed system reserve and a session pool with no swap; every sandbox start checks admission under place.lock and either fits with its full cap or is refused with no_room.](../images/memory-admission-room.svg)

## What a host gives sessions

A host keeps a reserve of memory for its system, and its sessions share the rest. The reserve follows the one GKE keeps on its nodes: a quarter of a small host, less of a big one ([decision 0024](../contributing/decisions/0024-memory-cap.md)).

| Host memory | For sessions |
| --- | --- |
| 2 GiB | 1.4 GiB |
| 4 GiB | 2.9 GiB |
| 8 GiB | 6.1 GiB |
| 16 GiB | 13.3 GiB |
| 32 GiB | 28.3 GiB |

By default, one session may use all of it, and so may all sessions together. A VM sold as 4 GB has a little less than 4 GiB, so its sessions get about 2.8 GiB. `host add` says what a host gives sessions, and so does `host doctor`:

<!-- test: help (checks a saved host) -->
```sh
simstim host doctor my-server
```

```text
  ✓ memory caps            cgroup v2 memory controller is delegated
  ✓ memory for sessions    sessions may use 2.8 GiB together, and 1.1 GiB is kept for the system. Swap: none, and swap would not give sessions more room
  ✓ Claude Code memory     its docs ask for 4 GB of RAM: this host has 3.8 GiB, and a session may use 2.8 GiB
  ✓ Codex memory           its docs ask for 4 GB of RAM: this host has 3.8 GiB, and a session may use 2.8 GiB
```

To inspect one running session's live memory and CPU usage (updated every second from Linux cgroups), run `simstim show`:

<!-- test: help (describes a running session) -->
```sh
simstim show my-server/app
```

```text
app on my-server
  ID              k3v7qa2m
  Agent           claude
  State           idle (from quiet)
  Memory          368 of 512 MiB
  CPU             1%
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
```

The launcher shows the same live reading under the list, such as `2.1 of 2.9 GiB · CPU 40%` (and in its peek sheet). `simstim ls --json` and `simstim show --json` include `memory_current`, `memory_max` and `cpu_percent`.

## Check that the host fits the agent

Some agents' docs name the memory that a machine needs. Claude Code asks for "4 GB+ RAM" ([setup](https://code.claude.com/docs/en/setup#system-requirements)). Codex asks for a "4-GB minimum" ([install](https://github.com/openai/codex/blob/main/docs/install.md#system-requirements)). 4 GB is 3.7 GiB, so a VM sold as 4 GB, with about 3.8 GiB, has enough.

This size is for the whole machine, not for one process. So for each installed agent with such a size, `host doctor` compares it with the host's memory. The line also shows the cap that a session may use. The "memory for sessions" line shows the host's swap. On a VM sold as 4 GB with Claude Code:

```text
  ✓ memory for sessions    sessions may use 2.8 GiB together, and 1.0 GiB is kept for the system. Swap: none, and swap would not give sessions more room
  ✓ Claude Code memory     its docs ask for 4 GB of RAM: this host has 3.8 GiB, and a session may use 2.8 GiB
```

On a 2 GiB host, the line warns:

```text
  ✕ Claude Code memory     its docs ask for 4 GB of RAM: this host has only 2.0 GiB, and a session may use 1.4 GiB
    Try: give the host at least 4 GB (3.7 GiB) of memory. Swap does not count, because sessions do not use it. See docs/how-to/memory.md.
```

The warning does not stop a start. The agent still runs, but normal work can bring it to the cap. To meet the agent's need, give the host more memory ([swap](#swap) says why swap does not help). An agent whose docs name no size gets no line, and neither does a host without memory caps.

## For one session

<!-- test: help (starts a session) -->
```sh
simstim new my-server --agent claude --dir ~/src/app --memory 2G --cpus 2
```

`--memory` and `--memory-max` set the same memory cap and cannot be combined. `--cpus` caps CPU usage through systemd (`CPUQuota=`, 100% per CPU).

## For every session

In `config.toml` (`simstim config path` says where it is), set defaults under `[sandbox]` (or `[sessions] memory_max`), and override them per host under `[host.sandbox]` in `hosts.toml`:

```toml
[sandbox]
memory = "2G"
cpus = 2
```

A size is a number and a unit, in powers of 1024: `512M`, `4G`, `4GiB` or `1.5G`. The smallest is `256M`. `auto` gives the default: the host's session limit for an unwalled session, or the agent's default size (`4 GiB` and `2` CPUs) capped at the host's session ceiling for a sandbox (accounting for microvm host overhead). `--memory auto` gives that default to one session whatever the config says. For an unwalled session, a size above what the host gives all its sessions is lowered to that ([decision 0024](../contributing/decisions/0024-memory-cap.md)). For a sandbox, an explicit size that does not fit, or a default session when other sessions leave too little free room, is refused instead of lowered ([decision 0042](../contributing/decisions/0042-admission-refuses-what-does-not-fit.md)). `max` and `infinity` are not sizes here: `auto` already uses the default.

A running session keeps the cap it started with. A new cap applies to the sessions that start after the change, and to the sessions that `host restore` starts again.

## Sandbox room and admission

Each online host reports its free room for sandboxes (`host.facts`), and the launcher refreshes and shows that room on every host row (or `full` when no room remains).

Every sandbox start (`new`, `resume`, `fork` and `host restore`) passes host admission under an exclusive lock (`place.lock`) so parallel starts never overcommit the host ([decision 0042](../contributing/decisions/0042-admission-refuses-what-does-not-fit.md)):

- Admission counts each running or starting sandbox's full declared memory (including the microvm VMM reserve from [decision 0040](../contributing/decisions/0040-memory-of-microvm-guests.md)) with no overcommit, plus the live memory usage of any running unwalled sessions.
- Secondary shell sessions opened inside an existing sandbox (`--in`) add nothing, and ended or stopped sessions do not hold room.
- If a sandbox does not fit in the host's remaining room, the host refuses with `no_room` and fresh host facts instead of shrinking the sandbox, and suggests a `--memory` size that fits or stopping a session you do not need.
- On an empty 4 GB host (about `2.8 GiB` for sessions), a default session with no `--memory` caps at the host's session ceiling and starts at once. To run more than one sandbox at once on a 4 GB host, pass a smaller size such as `--memory 1G` (or set `[host.sandbox] memory = "1G"` in `hosts.toml`).
- After a host reboot, `host restore` skips the host's `draining` check and leaves any sandbox that no longer fits `stopped` so you can wake it once room frees up.

## Microvm sessions

On a `microvm` sandbox, `--memory` (or `[sandbox] memory`) sets the **guest's RAM**. The session's systemd unit adds a host reserve of `128 MiB + guest RAM / 256` above that for the VMM and its kernel page tables ([decision 0040](../contributing/decisions/0040-memory-of-microvm-guests.md)). Inside the guest, `wall-init` sends periodic memory claims from `/proc/meminfo`, while the host cgroup cap remains authoritative.

## When the cap stops an agent

The launcher shows the session as `out of memory`, and `ls` shows `errored (out of memory)`. To start the agent again in the same session, with a bigger cap:

<!-- test: help (resumes a session) -->
```sh
simstim resume my-server/app --memory 4G
```

You can also pass `--memory` and `--cpus` to `simstim attach` when waking a stopped session. Passing them to `resume` or `attach` on a running session changes nothing and prints a notice on stderr.

In the launcher, select the session and press `u`. The launcher then attaches to it, as after a start. `u` gives the agent the same cap again, and its notice says which: only the command line gives another.

A resume first stops what is left of the session: its old supervisor or holder, and any process that the agent started, with the memory they hold. Then it starts the agent in the same folder, with its own resume command. Claude Code and Codex pick up the same conversation, but not a turn that was running. The session keeps its ID, name and worktree.

Without `--memory` (or `--memory-max`), the session gets the cap it asked for before, and `--memory auto` gives it the default. The size you give stays with the session for later resumes and restores. For an unwalled session, a size above what the host gives all its sessions is lowered to that. For a sandbox, admission refuses a size that does not fit with `no_room`, so pass a smaller `--memory`, stop other sessions, or give the host more memory ([Swap](#swap)).

## After an update of the helper

The first start after an update also puts the host's limit on all sessions together. If the running sessions already use more than that limit, the helper waits, so that it stops no session. A later start sets the limit once they use less, and until then `host doctor` says that it waits. Once the limit is in place, the running sessions share it too.

## When a session comes close to its cap

Before the cap stops a process, the host warns. The session then needs you, with a reason such as "close to its memory cap (2.7 of 2.9 GiB)". The launcher shows the reason under the list, and the session sends one `memory` [alert](alerts.md#what-is-sent).

The warning comes when two things hold:

- The memory that the kernel cannot free reaches 90 % of the session's cap. Without swap, that is the memory of the session's processes and its files in a tmpfs, such as `/tmp` on Debian 13. The kernel's own memory for the session counts too, such as page tables and stacks.
- That memory still grows, or the kernel has started to work to keep the session under its cap.

At 95 % of the cap, the warning comes on its own. [Decision 0027](../contributing/decisions/0027-memory-warning-growth.md) explains these levels.

The page cache does not count. The kernel fills it up to the cap in normal work. It frees the cache when a process needs the room.

The cap can then stop a process at any time, often the agent. So:

1. Save your work, for example commit what the agent changed.
2. Stop what the session does not need, such as a dev server or a watcher, and delete large files that it wrote in a tmpfs. Or end the session.
3. If the session's cap is below what the host gives sessions, start the next session with a larger one ([for one session](#for-one-session)). Otherwise give the host more memory ([swap](#swap) says how).

The mark stays until that memory falls below 80 % of the cap. Only then can the host warn again. To clear the mark before that, attach to the session and type. While you are attached, the session's screen is the agent's own, so it never shows the warning. So keys that you type while you stay attached keep the mark, also across a reconnect after a laptop sleep or a dropped link. [The architecture](../explanation/architecture.md) explains the levels and their sources.

The warning watches each session's own cap. When sessions share the host's limit, they can reach it before any one of them comes close to its own cap. Then no warning comes.

## When sessions share the memory

When all sessions together reach the host's limit, the kernel stops the biggest process of any agent, normally the one that grew. Before that, every session slows down, as the kernel takes back the memory they cache. To keep each session in its own share, give each one a `memory_max`, so that together they stay below the limit.

## Swap

A session's memory never goes to swap, so swap does not give sessions more room. Swap on the host still helps the system and your programs outside the sessions. `host doctor` shows the host's swap, and says so. To give sessions more memory, give the host more: resize the VM, then start the sessions again.

Hosts without a systemd user manager, such as a [Docker container](create-a-host.md), run sessions without a cap. So do hosts where systemd cannot cap memory, such as hosts with cgroup v1. The "memory caps" line of `host doctor` says so.

## Next steps

- Spread sessions across several hosts with [open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md).
- Keep a host from accepting new sandboxes during maintenance in [restart a host](restart-a-host.md).
