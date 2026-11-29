# Run Claude Code on your host as if it were local

In about five minutes you will move into a project folder on your laptop, start Claude Code on your host with `simstim run claude`, detach and come back to the same session, pass Claude's own flags and exit code through, and reach a development server on `127.0.0.1`.

You need:

- the client installed (`simstim version` works; see [getting started](getting-started.md));
- a Linux host reachable over SSH (this page calls it `my-server`; use your own name) — or an Apple silicon Mac (macOS 15 or later), where `simstim run claude` can set up this Mac as a local Lima host on first use;
- Claude Code installed on the host (`simstim agents install claude my-server`) and your Claude subscription or API key configured in `[secrets]` in `config.toml` ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)).

## 1. Connect your host and pick a default

Connect the host if you have not added it yet, then check your hosts and configuration:

```sh
simstim host add my-server --yes
simstim host ls
simstim config path
simstim config check
```

When you run `simstim run claude` without `--host`, it chooses a host in the same order as `simstim new`:

1. `--host <host>` (or `--host -` for the host of the last attached session) on the command line;
2. `SIMSTIM_DEFAULT_HOST` in your environment;
3. the saved `default` host in `~/.config/simstim/hosts.toml`, set with `simstim host default`;
4. your only saved non-shared host;
5. on macOS with no hosts yet, an interactive prompt to run `simstim host add --local`.

If you keep more than one host, save a default host in `hosts.toml` so you do not have to pass `--host` every time:

<!-- test: help (changes local config) -->
```sh
simstim host default my-server
simstim host default
```

Shared hosts cannot be the default. Pass `--clear` (`simstim host default --clear`) to unset it, or set `SIMSTIM_DEFAULT_HOST=my-server` for one shell.

## 2. Start Claude Code from your project folder

Move into a project folder on your laptop and start Claude Code:

<!-- test: help (starts an interactive session) -->
```sh
cd ~/src/my-app
simstim run claude
```

If you have several hosts and no default host, name the host with `--host`:

<!-- test: help (starts an interactive session) -->
```sh
simstim run --host my-server claude
```

`simstim run claude` starts a walled session on the host at its pinned sandbox floor (`process`, `gvisor` or `microvm`), names it after your current folder (`my-app`), and attaches at once. Name any other agent in the [agent table](../reference/agents.md) the same way, such as `simstim run codex` or `simstim run opencode`.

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
simstim run claude
```

Running `simstim run claude` again in that folder re-attaches to its remembered session. If the session stopped or Claude exited, it wakes or resumes the same session before attaching.

To start a separate fresh session for the same folder instead of re-attaching, pass `--new`. You can also choose a wall level for that new session with `--wall`:

<!-- test: help (starts a new interactive session) -->
```sh
simstim run --new claude
simstim run --new --wall process claude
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

Flags for `simstim` (`--host`, `--new`, `--wall`, plus `--debug`, `--no-color` and `--no-input`) go **before** the agent's name. Every word after `claude` passes straight to Claude Code unchanged:

<!-- test: skip (the words after the agent's name are the agent's) -->
```sh
simstim run claude -p "explain this repository"
simstim run claude --resume
simstim run --host my-server claude --help
```

So `simstim run claude --help` prints Claude Code's own help, and `simstim run --help` prints the help of `run`.

When Claude exits, `simstim run claude` exits with Claude's exit code. One-shot runs that pass extra agent arguments (such as `-p "…"` or `--version`) start a fresh invocation without overwriting an existing folder mapping. In a folder with no mapping yet, a one-shot run is remembered only if you detach while it is still running.

Because `simstim run claude` attaches to your terminal, it needs an interactive terminal and exits with code 2 without one. For non-interactive scripts, use `simstim new my-server --agent claude --detach` or `simstim exec` ([use in scripts](../how-to/scripting.md)).

## 5. Reach development servers on `127.0.0.1`

While you are attached on an SSH host (through `simstim run`, `simstim attach` or the launcher's Enter), `simstim` watches for listening TCP ports inside the session and forwards each one automatically to `127.0.0.1` on your laptop, sending one OSC 777 desktop notification per new forward (such as `3000 → http://127.0.0.1:3000`) without drawing on the agent's terminal.

If Claude starts a development server on port `3000` inside the sandbox, open `http://127.0.0.1:3000` on your laptop straight away — or run `simstim ports my-server/my-app --open 3000` to open it in your browser at its own `http://<id>.localhost:<port>` origin. On walled sessions, `simstim` grants each port on a private host Unix socket and revokes it when the server stops listening or when you detach or exit. If port `3000` is already in use on your laptop, `simstim` picks a free local port instead and says which one in the notification. Set `[sessions] forward_ports = "off"` in `config.toml` to turn automatic forwarding off.

To forward a port while detached, see [forward a port](../how-to/ports.md).

## 6. Stop and clean up

Stop the session when you want to pause it while keeping `/work`, conversation history and kept caches on disk (your next `simstim run claude` in the same folder wakes it again), or delete it when finished:

<!-- test: help (needs a saved session named my-app) -->
```sh
simstim stop my-server/my-app
simstim rm my-server/my-app -y
```

Deleting a session with `simstim rm` also removes its entry from `folder-sessions.json`, so the next `simstim run claude` in that folder starts a fresh session. Leave out `-y` at a terminal to review what stops and what stays before confirming.

## Next

- [Work with sessions](../how-to/sessions.md#run-an-agent-directly) and the [CLI reference for `simstim run`](../reference/cli/run.md).
- [Run a sandboxed agent on your own subscription](sandboxed-agent.md): wire `claude setup-token` or Codex ChatGPT sign-in through the model gateway and copy files with `cp`.
- [Configure sandboxes](../how-to/sandboxes.md) and [bring a session's work to your laptop](../how-to/pull.md): seed a local git repository with `new --seed .` and pull commits back as a reviewed bundle.
- [Use a Mac as a host](../how-to/a-mac-as-a-host.md): run `simstim run claude` against a local Lima VM on Apple silicon.
- [Control a sandbox's network access](../how-to/policy.md): narrow the default open network policy for untrusted repositories.
