# Fork a sandboxed session

Copy a walled session's workspace, agent state and conversation into one or more new independent sessions:

<!-- test: help (needs a running session) -->
```sh
simstim fork my-server/auth-fix
simstim fork my-server/auth-fix --name auth-alt --detach
simstim fork my-server/auth-fix --memory 1G --cpus 2 --detach
simstim fork my-server/auth-fix --count 3 --detach --json
```

Without `--count`, `fork` attaches to the new session unless you pass `--detach`. With `--count <n>`, it starts `<n>` copies named `<name>-1` to `<name>-<n>` without attaching. Each forked session shows `forked from <parent>` in `ls`, `show` and the launcher.

Children inherit the source session's memory and CPU limits by default. Pass `--memory <size>` (or `auto`) and `--cpus <n>` to give each forked child a different cap—for example, `--memory 1G` when forking on a smaller host.

## What is copied

A fork copies files, never memory. Each child cold-starts with:

- Its own session ID, empty terminal screen, fresh per-session CA and fresh bound-secret sentinels.
- A copy of the parent's workspace (`/work` or the microVM session disk), kept agent state and package caches, using a copy-on-write reflink (`FICLONE`) on XFS or Btrfs and a sparse copy otherwise.
- The parent's active network and push grants, plus its list of already-pulled commits.
- Its own git branch prefix: on first start, before the agent launches, guest init renames any local branches under `refs/heads/simstim/<parent id>/` to `refs/heads/simstim/<child id>/`, so [`pull`](pull.md) and the push door see each child's commits under its own prefix.

## How the parent stays consistent

If the source session is running, its supervisor pauses writes while copying and resumes them once the copy finishes:

- **Process and gVisor walls:** the sandbox runs in a delegated child cgroup (`Delegate=yes`), so the supervisor freezes every process inside the sandbox through `cgroup.freeze` regardless of process group (including shells and background writers).
- **MicroVM walls:** the supervisor asks guest init to freeze the session disk with `FIFREEZE` and a watchdog timer (`max_ms`), renewing the freeze during long copies and thawing with `FITHAW` afterwards. If a renewal fails, unfinished copies are deleted and `fork` fails.
- **Stopped sandboxes:** no freeze is needed; the host copies the kept files or session disk and cold-starts each child.

Sessions running without a sandbox wall (`--wall none`) cannot be forked (`fork_unwalled`).

## Agent conversations

Each child starts with the agent's `Fork` command from the [agent table](../reference/agents.md) (such as `claude --resume {agent_session_id} --fork-session`, `codex --no-daemon fork -- {agent_session_id}`, or `opencode -s {agent_session_id} --fork`) so each copy branches its own conversation. Agents without a dedicated fork command start with their continue command.

## Admission and secrets

Every forked child goes through host memory admission under `place.lock`. If a child does not fit in the host's remaining memory for sessions, it fails with `no_room` rather than shrinking the sandbox. When even one child does not fit, the `Try:` hint suggests `--memory` with the largest size that fits (or stopping a session when no room remains); when some copies fit and only `--count` is too high, it suggests fewer copies. With `--count`, children that fit start while any remaining copies report `no_room`.

If the source session started with secrets that `hosts.toml` does not grant automatically to the host, pass `--secret <NAME>` to `fork` just as you would for [`resume`](restore-after-reboot.md).
