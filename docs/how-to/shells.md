# Shells and commands in a sandbox

Use this guide when a coding agent is already running inside a sandbox and you want to run tests, inspect files, watch a build or start a second agent inside that **same** sandbox without stopping or restarting it.

![From your laptop, shell opens an interactive shell, exec runs one command and returns its output, and new --in starts a second agent inside the same running sandbox wall.](../images/shells-and-join.svg)

Everything you start with `shell`, `exec` or `new --in` joins the running sandbox wall. It shares the primary session's `/work` workspace, `/home/agent` files, network policy, installed tools and memory cap.

## Walk through joining a running sandbox

Suppose `auth-fix` (`hlnaoe3p`) is already running in a `microvm` sandbox on `my-server`. Here is a real sequence that checks the sandbox kernel with `exec`, opens a detached helper shell with `shell`, starts a background watcher with `new --in`, and lists the sandbox tree:

<!-- test: skip (needs a running session and --help after -- goes to the command) -->
```sh
simstim exec my-server/auth-fix -- uname -sr
simstim shell my-server/auth-fix --name debug-sh --detach --json
simstim new my-server --in auth-fix --name watcher --detach -- sh -c 'sleep 120'
simstim ls my-server
```

Real output from the current build:

```text
Linux 6.18.62
```

`ls` indents the child sessions directly under their primary session (`auth-fix`), showing that all three share the same `microvm` sandbox:

```text
my-server      hlnaoe3p   auth-fix             shell     microvm idle             9s  /work  (checkpoints: off, ext4 cannot clone files)
my-server      vp2tlp5p     watcher            custom    microvm working          0s  /work  (checkpoints: off, ext4 cannot clone files)
my-server      fnwclhd5     debug-sh           shell     microvm working          1s  /work  (checkpoints: off, ext4 cannot clone files)
```

Stopping the primary session stops every child session inside that sandbox together:

```text
Stopped sandbox on my-server (3 sessions):
  auth-fix (hlnaoe3p)
  debug-sh (fnwclhd5)
  watcher (vp2tlp5p)
Resume it with simstim resume my-server/hlnaoe3p.
```

## Open a shell

`shell` attaches your terminal to an interactive shell inside a session's sandbox:

<!-- test: help (needs a host) -->
```sh
simstim shell my-server/auth-fix
```

If a shell is already running in that sandbox, `shell` attaches to the newest one. Pass `--new` to start a second shell, and `--name` to give it a clear name:

<!-- test: help (needs a host) -->
```sh
simstim shell my-server/auth-fix --new --name tests
```

In a script, pass `--detach --json` to start or pick the shell without attaching:

<!-- test: help (needs a host) -->
```sh
simstim shell my-server/auth-fix --detach --json
```

On an unwalled session (`--wall none`), `shell` opens a normal host shell in the session's folder.

In the launcher, select a walled session and press `t` (or open the command palette with `ctrl+o` and choose `Shell in sandbox`). Child sessions appear indented directly under their primary session.

## Run one command

`exec` runs one command inside a walled session's sandbox without needing a terminal. It keeps stdout and stderr apart and exits with the command's own exit code:

<!-- test: skip (needs a host, and --help after -- goes to the command) -->
```sh
simstim exec my-server/auth-fix -- git status
simstim exec my-server/auth-fix --timeout 2m -- go test ./...
```

The default timeout is 10 minutes. Pass `--timeout 0` to turn the timeout off. Closing stdin (for example with a pipe) sends EOF to the command without stopping it. Pressing `Ctrl+C` stops the command and its process group inside the sandbox.

`exec` uses these exit codes:

| Case | Exit code |
| --- | --- |
| The command ran and exited | Its code |
| A signal `N` ended the command | `128 + N` |
| `--timeout` ran out | `124` |
| `exec` failed before the command started | `125` |
| The command was found, but could not run | `126` |
| The command was not found | `127` |

`simstim help exit-codes` and the [exit codes reference](../reference/exit-codes.md) show the full table.

`exec` needs a running walled sandbox. If the sandbox is stopped, wake it first with `simstim resume <host>/<session>`. Commands started with `exec` run inside the same sandbox cgroup (Linux resource group) and caps (memory, CPU and task limits) as the agent, and any TCP port they listen on appears in [`simstim ports`](ports.md) and auto-forwarding on attach.

## Start another agent or background command in the same sandbox

Use `new --in` to start a second coding agent or a long-running command inside a running sandbox without restarting the sandbox:

<!-- test: help (needs a host) -->
```sh
simstim new my-server --in auth-fix --agent codex
```

You can also start a detached command in the same sandbox:

<!-- test: skip (needs a host, and --help after -- goes to the command) -->
```sh
simstim new my-server --in auth-fix --name watcher --detach -- npm run watch
```

Every installed agent on the host is mounted read-only under `/opt/agents` inside walled sandboxes at start, so a second agent can join right away. Its allowed model hosts are added to the running network policy.

Because the sandbox is already running, `new --in` refuses flags that would change the sandbox itself, such as `--wall`, `--dir`, `--worktree`, `--preset`, `--image`, `--ssh-key` or `--memory-max`.

## Stopping, waking and deleting

- `simstim stop <host>/<session>` stops the whole sandbox — the primary session and every child session inside it — and keeps their state for resume or restore.
- `simstim resume <host>/<session>` (or `attach` on a stopped sandbox) wakes the sandbox and starts its primary session and non-shell child sessions again.
- `simstim rm <host>/<child-session>` ends and removes only that child session. The primary session and sandbox keep running.
- `simstim rm <host>/<primary-session>` ends and removes the primary session and every child session inside its sandbox. At a terminal, the confirmation lists the child sessions that will also be removed.

## Choose your shell and keep history

In `~/.config/simstim/config.toml`, you can set which shell `shell` starts and which small data files in `/home/agent` survive a clean stop and restart:

```toml
[sandbox]
shell = "/bin/bash"
keep = [".bash_history", ".zsh_history"]
```

Only regular files under `/home/agent` are copied back and forth without following symlinks. Shell startup and hook files (such as `.bashrc`, `.profile`, `.zshrc`, `.zshenv` and `.claude/settings.json`) are refused with `keep_refused`. Run `simstim config check` to check your configuration.

## Next steps

- Isolate parallel tasks on separate branches with [worktrees](worktrees.md).
- Expose a development server started inside a sandbox to your laptop browser with [ports](ports.md).
- Copy files in and out of a running sandbox with [copy files](copy-files.md).
