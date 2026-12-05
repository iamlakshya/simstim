# Use simstim run from a git folder

Use this tutorial when you want to type one command inside a local project folder and work with Claude Code (or Codex) on your remote host as if it ran right on your laptop. In about five minutes you will pick a default host, start Claude Code from a git folder with `simstim run claude`, detach and re-attach automatically, pass flags and exit codes through, reach a development server on `127.0.0.1`, and pull changes home on detach.

![Your laptop sends a local repository into a sandboxed session on your host; the agent commits on a branch, and pulling checks a git bundle for safety before updating a local branch without touching your working tree.](../images/run-and-pull.svg)

A few words this page uses:

- **Folder mapping:** on your laptop, `simstim run` saves `(folder, agent, host) → session` in `~/.local/state/simstim/folder-sessions.json` so running `simstim run claude` in the same folder later re-attaches straight to that session.
- **Pull on detach (`--pull`):** when you leave a `simstim run` session started in a git repository, `simstim` checks for new commits, verifies the git bundle, reviews flagged files and offers to update a local branch (`simstim/<name>`) without touching your working tree.

## What you need

- The client installed (`simstim version` works; see [getting started](getting-started.md)).
- A Linux host reachable over SSH as `my-server` — or an Apple silicon Mac (macOS 15 or later), where `simstim run claude` can set up this Mac as a local Lima host on first use ([use a Mac as a host](mac-as-a-host.md)).
- Your Claude subscription or API key configured under `[secrets]` in `config.toml` ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)). On walled hosts (`process`, `gvisor` or `microvm`), pinned agent releases download and verify automatically into `/opt/agents/` — no manual host install is needed.

## 1. Connect your host and pick a default

Connect the host if you have not added it yet, then check your hosts and configuration:

```sh
simstim host add my-server --yes
simstim host ls
simstim config path
simstim config check
```

Example output from `config check`:

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all
```

When you run `simstim run claude` without `--host`, it picks a host in this order:

1. `--host <host>` (or `--host -` for the last session's host, or `--host auto` to pick from live room);
2. `SIMSTIM_DEFAULT_HOST` in your environment;
3. the saved `default` host in `~/.config/simstim/hosts.toml`, set with `simstim host default`;
4. your only saved non-shared host;
5. on macOS with no hosts yet, an interactive prompt to run `simstim host add --local`.

Save `my-server` as your default host so you can omit `--host`:

<!-- test: help (changes local config) -->
```sh
simstim host default my-server
simstim host default
```

Shared hosts cannot be the default. Pass `--clear` (`simstim host default --clear`) to unset it, or set `SIMSTIM_DEFAULT_HOST=my-server` for one shell.

## 2. Start Claude Code from your git folder

Move into a project folder on your laptop and start Claude Code:

<!-- test: help (starts an interactive session) -->
```sh
cd ~/src/my-app
simstim run claude
```

If you have several hosts and no default host, pass `--host` (or `--host auto` to choose the host with the best live room):

<!-- test: help (starts an interactive session) -->
```sh
simstim run --host my-server claude
```

`simstim run claude` starts a walled session at the host's pinned sandbox floor (`process`, `gvisor` or `microvm`), seeds your folder into the sandbox, names the session after the folder (`my-app`), and attaches at once. Name any agent from the [agent table](../reference/agents.md) the same way, such as `simstim run codex` or `simstim run opencode`. On a small 4 GB host, if you plan to run two sessions at the same time, set `memory = "512M"` (or `"1G"`) under `[sandbox]` in `config.toml`, because `run` takes the host's session ceiling when no cap is set.

To carry an existing local Claude or Codex conversation from this folder into the new walled session and carry on from it, pass `--continue`:

<!-- test: help (starts a new interactive session with local conversation) -->
```sh
simstim run --continue claude
```

You can also start sessions visually from the launcher with `n`:

![The launcher's new-session form starting an agent inside a project folder so you can launch sessions without remembering flags.](../images/new-session.svg)

Inside the sandbox:

- your Claude subscription token (`CLAUDE_CODE_OAUTH_TOKEN`) or API key (`ANTHROPIC_API_KEY`) stays in the host's egress process memory outside the wall;
- outbound network access is open by default (`preset = "open"`, `network.lan = true`), while the host's own interfaces, loopback, link-local, cloud metadata and direct connections to model API hosts stay refused. For untrusted repositories or shared networks, narrow access in `config.toml` with `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false` ([network policy](../how-to/policy.md)).

## 3. Detach, pull on detach, and come back

While you are attached, Claude owns your terminal byte for byte:

![An attached agent session owning the whole terminal window with full colours and keyboard support.](../images/attached.svg)

**Press `Ctrl+\` to detach** (press it twice to send `Ctrl+\` to Claude). The session keeps running on the host while your laptop sleeps or changes networks.

When you detach or exit from a `simstim run` session started in a git repository, `simstim` verifies any new commits in a quarantine ref, checks for flagged files, and asks once before updating `simstim/my-app`:

```text
my-app: 2 commits, 4 files, +85 -12. Pull into simstim/my-app? [y/N]
```

Control that offer per run with `--pull=ask` (the default), `--pull=auto`, or `--pull=never` — or pass `--sync` if you prefer live two-way folder sync while attached ([bring work to your laptop](../how-to/pull.md)).

Watch attaching, typing and detaching with `Ctrl+\` in a recorded terminal:

![Recorded terminal showing attaching to an agent, typing a task and detaching while the session keeps running on your host.](../images/attach.svg)

Come back later from the same project folder:

<!-- test: help (re-attaches to the remembered session) -->
```sh
cd ~/src/my-app
simstim run claude
```

Running `simstim run claude` again in that folder re-attaches to its remembered session. If the session stopped or Claude exited, it wakes or resumes the same session before attaching.

To start a separate fresh session for the same folder instead of re-attaching, pass `--new` (optionally with `--wall` set to a level at or above the host's floor):

<!-- test: help (starts a new interactive session) -->
```sh
simstim run --new claude
simstim run --new --wall microvm claude
```

From any folder, the standard session commands inspect and control the same session:

<!-- test: help (needs a saved session named my-app) -->
```sh
simstim ls
simstim show my-server/my-app
simstim shell my-server/my-app
```

## 4. Pass Claude's flags and exit code through

Flags for `simstim` (`--host`, `--new`, `--continue`, `--pull`, `--sync`, `--wall`, plus global flags) go **before** the agent's name. Every word after `claude` passes straight to Claude Code unchanged:

<!-- test: skip (the words after the agent's name are the agent's) -->
```sh
simstim run claude -p "explain this repository"
simstim run claude --resume
simstim run --host my-server claude --help
```

So `simstim run claude --help` prints Claude Code's own help, and `simstim run --help` prints the help of `simstim run`.

When Claude exits, `simstim run claude` exits with Claude's exit code. One-shot runs that pass extra agent arguments (such as `-p "…"` or `--version`) start a fresh invocation without overwriting your folder mapping.

Because `simstim run` attaches to your terminal, it needs an interactive terminal and exits with code 2 without one. For non-interactive scripts, use `simstim new my-server --agent claude --memory 512M --detach` or `simstim exec` ([use in scripts](../how-to/scripting.md)).

## 5. Reach development servers on `127.0.0.1`

While you are attached on an SSH host, `simstim` watches for listening TCP ports inside the session and forwards each one automatically to `127.0.0.1` on your laptop, sending one desktop notification per new forward (such as `3000 → http://127.0.0.1:3000`) without drawing on the agent's terminal.

If Claude starts a development server on port `3000` inside the sandbox, open `http://127.0.0.1:3000` on your laptop right away — or run `simstim ports my-server/my-app --open 3000` to open it at its own `http://<id>.localhost:<port>` origin. On walled sessions, `simstim` routes each port over a private host Unix socket (no host TCP listener) and revokes it when the server stops or you detach. Set `[sessions] forward_ports = "off"` in `config.toml` to turn automatic forwarding off, or see [ports](../how-to/ports.md) to forward a port while detached.

## 6. Stop and clean up

Pause the session while keeping `/work`, conversation history and kept caches on disk (your next `simstim run claude` wakes it again), or delete it when finished:

<!-- test: help (needs a saved session named my-app) -->
```sh
simstim stop my-server/my-app
simstim rm my-server/my-app -y
```

Deleting a session with `simstim rm` also clears its entry in `folder-sessions.json`, so the next `simstim run claude` in that folder starts fresh. Leave out `-y` at a terminal to review what stops and what stays first.

## Next

- [Move files in and out, and pull work back](files-and-pull.md): `new --seed`, `cp`, `pull --apply` and `pull --include-dirty`.
- [Use a Mac as a host](mac-as-a-host.md): run `simstim run claude` against a pinned local Lima VM on an Apple silicon Mac.
- [Work with sessions](../how-to/sessions.md#run-an-agent-directly) and the [CLI reference for `simstim run`](../reference/cli/run.md).
- [Control a sandbox's network access](../how-to/policy.md): narrow the default open network policy for untrusted repositories.
