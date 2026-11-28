# Run Claude Code on your host as if it were local

In about five minutes you will move into a project folder on your laptop, start Claude Code on your host with `simstim claude`, detach and come back to the same session, pass Claude's own flags and exit code through, and reach a development server on `127.0.0.1`.

You need:

- the client installed (`simstim version` works; see [getting started](getting-started.md));
- a Linux host reachable over SSH (this page calls it `my-server`; use your own name) — or an Apple silicon Mac (macOS 15 or later), where `simstim claude` can set up this Mac as a local Lima host on first use;
- Claude Code installed on the host (`simstim agents install claude my-server`) and your Claude subscription or API key configured in `[secrets]` in `config.toml` ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)).

## 1. Connect your host and pick a default

Connect the host if you have not added it yet, then check your hosts and configuration:

```sh
simstim host add my-server --yes
simstim host ls
simstim config path
simstim config check
```

When you run `simstim claude` without `--on`, it chooses a host in this order:

1. `--on <host>` on the command line;
2. `default_host` at the top of `~/.config/simstim/config.toml`;
3. your only saved host, when `hosts.toml` has one entry;
4. on macOS with no hosts yet, an interactive prompt to run `simstim host add --local`.

If you keep more than one host, set `default_host` at the top of `config.toml` (outside any `[section]` table) so you do not have to pass `--on` every time:

```toml
default_host = "my-server"
```

Run `simstim config check` after editing `config.toml` to confirm the file is valid.

## 2. Start Claude Code from your project folder

Move into a project folder on your laptop and start Claude Code:

<!-- test: help (starts an interactive session) -->
```sh
cd ~/src/my-app
simstim claude
```

If you have several hosts and no `default_host`, name the host with `--on`:

<!-- test: help (starts an interactive session) -->
```sh
simstim claude --on my-server
```

`simstim claude` starts a walled session on the host at its pinned sandbox floor (`process`, `gvisor` or `microvm`), names it after your current folder (`my-app`), and attaches at once. Every other agent in the [agent table](../reference/agents.md) except `shell` has the same shortcut, such as `simstim codex` or `simstim opencode`.

Inside the sandbox:

- your Claude subscription token (`CLAUDE_CODE_OAUTH_TOKEN`) or API key (`ANTHROPIC_API_KEY`) stays in the host's egress process memory outside the wall;
- outbound network access is open by default (`preset = "open"`, `network.lan = true`, [decision 0060](../contributing/decisions/0060-full-network-by-default.md)), while the host's own interfaces, loopback, link-local, cloud metadata and direct connections to model API hosts stay refused. For untrusted repositories or shared networks, narrow access in `config.toml` with `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false` ([network policy](../how-to/policy.md)).

On your laptop, the client records the mapping from `(folder, agent, host)` to that session in `~/.local/state/simstim/folder-sessions.json`, resolving symbolic links so path aliases map to the same session.

## 3. Detach and come back

While you are attached, Claude owns your terminal byte for byte. **Press `Ctrl+\` to detach** (press it twice to send `Ctrl+\` to Claude). The session keeps running on the host while your laptop is closed or switches networks.

Come back later from the same project folder:

<!-- test: help (re-attaches to the remembered session) -->
```sh
cd ~/src/my-app
simstim claude
```

Running `simstim claude` again in that folder re-attaches to its remembered session. If the session stopped or Claude exited, it wakes or resumes the same session before attaching.

To start a separate fresh session for the same folder instead of re-attaching, pass `--new`. You can also choose a wall level for that new session with `--wall`:

<!-- test: help (starts a new interactive session) -->
```sh
simstim claude --new
simstim claude --new --wall process
```

`--new` updates the folder's mapping to the new session. Passing `--wall` when re-attaching leaves the running session's wall unchanged and prints a note that `--wall` applies only with `--new`.

From any folder, the standard session commands inspect and control the same session:

<!-- test: help (needs a saved session named my-app) -->
```sh
simstim ls
simstim show my-server/my-app
simstim shell my-server/my-app
```

## 4. Pass Claude's flags and exit code through

Flags for `simstim` (`--on`, `--new`, `--wall`, plus `--debug`, `--no-color` and `--no-input`) go **before** Claude's own arguments. The first non-flag word, `--`, or unknown flag stops `simstim` flag parsing and passes every later argument straight to Claude Code unchanged:

<!-- test: skip (agent flags stop simstim flag parsing) -->
```sh
simstim claude -p "explain this repository"
simstim claude --resume
simstim claude --on my-server -- --help
```

Pass `-- --help` when you want Claude Code's own `--help` output; `-h` or `--help` before agent arguments prints `simstim claude`'s help instead.

When Claude exits, `simstim claude` exits with Claude's exit code. One-shot runs that pass extra agent arguments (such as `-p "…"` or `--version`) start a fresh invocation without overwriting an existing folder mapping. In a folder with no mapping yet, a one-shot run is remembered only if you detach while it is still running.

Because `simstim claude` attaches to your terminal, it needs an interactive terminal and exits with code 2 without one. For non-interactive scripts, use `simstim new my-server --agent claude --detach` or `simstim exec` ([use in scripts](../how-to/scripting.md)).

## 5. Reach development servers on `127.0.0.1`

While you are attached through `simstim claude` on an SSH host, `simstim` watches for listening TCP ports inside the session and forwards each one automatically to the same port on `127.0.0.1` on your laptop, without writing anything to the agent's terminal.

If Claude starts a development server on port `3000` inside the sandbox, open `http://127.0.0.1:3000` on your laptop straight away. On walled sessions, `simstim` grants each port on a private host Unix socket and revokes it when the server stops listening or when you detach or exit. If that port is already in use on your laptop, `simstim` skips it quietly without interrupting your terminal.

To forward a port while detached, see [forward a port](../how-to/ports.md).

## 6. Stop and clean up

Stop the session when you want to pause it while keeping `/work`, conversation history and kept caches on disk (your next `simstim claude` in the same folder wakes it again), or delete it when finished:

<!-- test: help (needs a saved session named my-app) -->
```sh
simstim stop my-server/my-app
simstim rm my-server/my-app -y
```

Deleting a session with `simstim rm` also removes its entry from `folder-sessions.json`, so the next `simstim claude` in that folder starts a fresh session. Leave out `-y` at a terminal to review what stops and what stays before confirming.

## Next

- [Work with sessions](../how-to/sessions.md#run-an-agent-directly) and the [CLI reference for `simstim claude`](../reference/cli/claude.md).
- [Run a sandboxed agent on your own subscription](sandboxed-agent.md): wire `claude setup-token` or Codex ChatGPT sign-in through the model gateway and copy files with `cp`.
- [Configure sandboxes](../how-to/sandboxes.md) and [bring a session's work to your laptop](../how-to/pull.md): seed a local git repository with `new --seed .` and pull commits back as a reviewed bundle.
- [Use a Mac as a host](../how-to/a-mac-as-a-host.md): run `simstim claude` against a local Lima VM on Apple silicon.
- [Control a sandbox's network access](../how-to/policy.md): narrow the default open network policy for untrusted repositories.
