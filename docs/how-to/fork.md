# Fork a sandboxed session

Fork a walled session when an agent reaches a useful stopping point and you want to try two or three ideas in parallel — without risking or disturbing the original session. `simstim fork` copies a walled session's workspace, kept agent state and conversation into one or more independent child sessions, each with its own ID, git branch prefix and conversation thread.

![Fork freezes writes on a walled session and copies its workspace and conversation into independent child sessions, while microVM checkpoints clone the disk for rewind.](../images/fork-and-checkpoints.svg)

## Walkthrough: fork a running session and inspect the copy

### 1. Fork the session

Create one named copy in the background (omit `--detach` to attach to the new child straight away, or pass `--count 3` to fan out several copies at once):

<!-- test: help (needs a running session) -->
```sh
simstim fork my-server/auth-fix --name auth-alt --detach
```

You can also resize the child's memory or CPU cap, or spawn multiple copies for scripts:

<!-- test: help (needs a running session) -->
```sh
simstim fork my-server/auth-fix
simstim fork my-server/auth-fix --memory 1G --cpus 2 --detach
simstim fork my-server/auth-fix --count 3 --detach --json
```

With `--count <n>`, children are named `<name>-1` through `<name>-<n>` and `fork` leaves them detached. Children inherit the parent's memory and CPU caps unless you pass `--memory <size>` (or `auto`) and `--cpus <n>` — helpful when forking on a host with limited free memory.

### 2. Confirm the fork lineage in `ls` and `show`

List sessions on the host to see the new child alongside its parent:

<!-- test: help (needs a running session) -->
```sh
simstim ls my-server
```

```text
my-server      tuxlx7wx   auth-alt             shell     microvm working          6s  /work  (forked from auth-fix, checkpoints: off, ext4 cannot clone files)
my-server      pb2fdni6   auth-fix             shell     microvm idle            15s  /work  (checkpoints: off, ext4 cannot clone files)
```

Run `show` on the child to see its `Forked from` line, fresh ID and sandbox details:

<!-- test: help (needs a running session) -->
```sh
simstim show my-server/auth-alt
```

```text
auth-alt on my-server
  ID              tuxlx7wx
  Agent           shell
  Folder          /work
  State           working (from start)
  Memory          339 of 512 MiB
  CPU             55%
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Forked from     auth-fix
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Attach          simstim attach my-server/tuxlx7wx
```

## What a fork copies

A fork copies files on disk, never live RAM. Every child cold-starts cleanly with:

- Its own session ID, fresh empty terminal screen, fresh per-session TLS certificate authority and fresh bound-secret sentinels.
- A copy of the parent's workspace (`/work` or the microVM `disk.img`), kept agent state and package caches — cloned instantaneously with a copy-on-write reflink (`FICLONE`) on XFS or Btrfs, or written as a sparse copy on other filesystems such as ext4.
- The parent's active network and push grants, plus its record of already-pulled commits.
- Its own git branch prefix: before the agent starts, guest init renames any local branches under `refs/heads/simstim/<parent id>/` to `refs/heads/simstim/<child id>/`, so [`pull`](pull.md) and the push door keep each child's commits cleanly separated from the parent's.

## How the parent stays consistent during the copy

If the parent session is running, its supervisor pauses writes briefly while copying and resumes them immediately afterwards:

- **Process and gVisor walls:** the sandbox runs inside a delegated child cgroup (`Delegate=yes`), so the supervisor freezes every process in the sandbox via `cgroup.freeze` regardless of process group (including shells and background workers).
- **MicroVM walls:** the supervisor asks guest init to freeze the session disk with `FIFREEZE` protected by a watchdog timer (`max_ms`), renewing the freeze during large copies and thawing with `FITHAW` when done. If a freeze renewal fails, any partial copies are removed and `fork` exits with an error.
- **Stopped sandboxes:** no freeze is required; the host copies the saved files or session disk directly and cold-starts each child.

Sessions running without a sandbox wall (`--wall none`) cannot be forked (`fork_unwalled`).

## How agent conversations branch

Each child starts using the agent's `Fork` command from the [agent table](../reference/agents.md) (such as `claude --resume {agent_session_id} --fork-session`, `codex --no-daemon fork -- {agent_session_id}`, or `opencode -s {agent_session_id} --fork`) so every copy continues independently from the exact same conversation point. Agents without a dedicated fork command start using their continue command.

## Memory admission and secrets

Every forked child passes through host memory admission under `place.lock`. If a child does not fit in the remaining memory budget for sessions, it fails with `no_room` rather than silently shrinking the sandbox:

- When even a single child does not fit, the `Try:` hint suggests `--memory` with the largest cap that fits (or stopping an idle session if no room remains).
- When some children fit and only `--count` is too high, the children that fit start while the rest report `no_room` and suggest a smaller count.

If the parent session started with secrets that `hosts.toml` does not grant to the host automatically, pass `--secret <NAME>` to `fork` just as you would for [`resume`](restore-after-reboot.md).

## Next steps

- [Rewind a microvm session to a checkpoint](checkpoints.md) when you want to roll one microVM back to an earlier turn instead of branching copies.
- [Pull work back from a session](pull.md) to review and bring back the winning fork's commits.
- [Memory](memory.md) to see how host memory budgets work across multiple sessions.
