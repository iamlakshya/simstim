# Extend simstim with laptop hooks and plugins

Automate your local workflow when you want shell commands on your laptop to react to session actions (such as logging every `pull` or alerting you when an attached session fails), or when you want to add custom subcommands of your own — all without running a daemon or opening a port:

- **Laptop hooks (`[[hooks]]` in `config.toml`)** run a shell command on this computer whenever a client-side session event occurs (`detach`, `exited`, `failed`, `pull`, `start`, `stop` or `rm`).
- **Plugins on `PATH` (`simstim-<name>`)** turn any executable script or binary on your `PATH` into a first-class subcommand.

Both run strictly on your laptop; nothing listens on a port or socket, and nothing phones home. For notifications that must fire while your laptop is shut, use [host alerts](alerts.md).

![Terminal output validating laptop hooks, inspecting a custom waiting subcommand without executing it, and then running it to list sessions waiting for input.](../images/howto-hooks-plugins.svg)

## Walkthrough: add a laptop hook and a custom `waiting` plugin

### 1. Configure a laptop hook in `config.toml`

Add one or more `[[hooks]]` tables to `~/.config/simstim/config.toml` (run `simstim config path` to locate the file):

```toml
[[hooks]]
events = ["detach", "pull"]
run = "jq -r '.summary' >> ~/.local/state/simstim/my-hooks.log"
timeout = "15s"

[[hooks]]
events = ["failed"]
run = "notify-send \"Session failed\" \"$SIMSTIM_SUMMARY\""
```

Validate your TOML syntax, event names and timeouts before relying on them:

<!-- test: run -->
```sh
simstim config check
```

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: none yet
Layers for this folder: built-in -> all
```

### 2. Create a custom plugin on `PATH`

Save a small executable script on your `PATH` — for example `~/.local/bin/simstim-waiting` to list every session waiting for input across all hosts:

<!-- test: skip (contents of a user-created plugin script) -->
```sh
#!/bin/sh
set -eu
exec "$SIMSTIM_BIN" ls --json | jq '[.[] | .sessions[]? | select(.state == "needs_input")]'
```

Make it executable, inspect it safely with `simstim help waiting` (which prints its path without executing it), and run it:

<!-- test: skip (runs a user-created plugin on PATH) -->
```sh
chmod +x ~/.local/bin/simstim-waiting
simstim help waiting
simstim waiting
```

```text
Plugin: simstim waiting
Executable: /tmp/me/bin/simstim-waiting

Usage:
  simstim waiting [args...]

Run "simstim waiting --help" for plugin-specific options.
(Plugins are executables on PATH; "help" does not execute them.)
```

## Laptop hooks reference

Each `[[hooks]]` entry accepts three keys:

| Key | Required | Meaning |
| --- | --- | --- |
| `run` | Yes | Shell command executed on this computer (`/bin/sh -c` on Linux and macOS, `cmd /c` on Windows). |
| `events` | No | Event names that trigger this hook. Omit to run on every client event. |
| `timeout` | No | Maximum duration per run, such as `"10s"` or `"30s"`. Default `"10s"`, maximum `"60s"`. |

### Client events

| Event | When it fires |
| --- | --- |
| `start` | A session starts (`new`, `run`, `shell`, `fork`, `agents install`, `agents login` or the launcher). |
| `detach` | You detach from an attached session (after your terminal returns to normal mode). |
| `exited` | An attached session exits with code `0`. |
| `failed` | An attached session exits with a non-zero code, a signal or an out-of-memory stop. |
| `pull` | `pull` finishes, or `run` pulls commits back on detach. |
| `stop` | `stop` or the launcher stops a session. |
| `rm` | `rm` (or `kill`) or the launcher removes a session. |

### What a hook receives

Event data is never interpolated into the `run` command string. Instead, every matching hook receives the event in two safe channels:

1. **Standard input:** one compact JSON line matching the stable [`alert_event`](../reference/schemas.md#alert_event) schema (`simstim api schema alert_event`), identical to host alert commands and webhooks.
2. **Environment variables:**

| Variable | Value |
| --- | --- |
| `SIMSTIM_EVENT` | Event name, such as `detach` or `pull` |
| `SIMSTIM_EVENT_VERSION` | Schema version (`1`) |
| `SIMSTIM_HOST` | Host name |
| `SIMSTIM_SESSION_ID`, `SIMSTIM_SESSION_NAME`, `SIMSTIM_SESSION_AGENT`, `SIMSTIM_SESSION_DIR` | Session identity and working folder |
| `SIMSTIM_TIME` | Event timestamp in RFC 3339, UTC |
| `SIMSTIM_SUMMARY` | One-line human summary |
| `SIMSTIM_EXIT_CODE`, `SIMSTIM_SIGNAL`, `SIMSTIM_REASON` | End status or stop/pull reason, when present |
| `SIMSTIM_BIN` | Resolved path to the running `simstim` binary |
| `SIMSTIM_API_LEVEL` | Machine contract level (`1`) |
| `SIMSTIM_IN_HOOK` | Set to `1` while a hook runs, preventing hooks that invoke `$SIMSTIM_BIN` from recursing |

### Failures, output and safety

- **Hooks never corrupt command or `--json` output.** Hook stdout and stderr are buffered up to `1 KiB` and never mixed into the CLI's stdout. If a hook exits non-zero or times out, its process group is killed and the CLI prints a warning on stderr (or emits a `hook_failed` warning line under `--json`). In the launcher, hook failures appear as a warning toast.
- **Treat session fields as untrusted data.** Session names and working folders come from hosts. Always quote variables (`"$SIMSTIM_SESSION_NAME"`) or parse JSON from stdin with `jq` rather than passing strings to `eval`.
- **Hooks never interrupt an attached terminal.** Attach hooks run only after you detach or the session finishes and your terminal has been restored.

## Plugins on `PATH` reference

Any executable file on your `PATH` named `simstim-<name>` becomes a subcommand:

- **Hyphens split words:** `simstim-review-pr` runs as `simstim review pr` (and also accepts `simstim review-pr`).
- **Underscores become literal hyphens:** `simstim-my_tool` runs as `simstim my-tool`.
- **Longest-prefix wins:** if both `simstim-foo` and `simstim-foo-bar` exist, `simstim foo bar --flag` invokes `simstim-foo-bar --flag`, while `simstim foo baz` invokes `simstim-foo baz`.
- **First on `PATH` wins:** when two directories contain the same plugin name, the earlier directory on `PATH` takes precedence.

Built-in commands, aliases, hidden commands, help topics and internal helper names (`simstim-host`, `simstim-vt` and `simstim-launch`) can never be overridden by a plugin.

### Plugin environment and flags

When `simstim` launches a plugin:

- Leading global flags (`--no-color`, `--no-input`, `--debug`, `--debug-file`) are parsed and forwarded as `NO_COLOR=1`, `SIMSTIM_NO_INPUT=1` and `SIMSTIM_DEBUG_FILE`.
- All remaining arguments and flags — including `--help` — pass straight through to the plugin unchanged.
- Standard input, standard output and standard error connect directly to your terminal or pipe.
- The plugin receives `SIMSTIM_BIN` (the running binary path) and `SIMSTIM_API_LEVEL` (`1`).
- `simstim` returns the plugin's exact exit code (or `128 + signal` if stopped by a signal on Unix).

### Help and Tab completion

- Installed plugins appear under `Plugins:` in `simstim --help` (omitted when none exist on `PATH`).
- `simstim help <plugin>` displays the plugin's executable path and usage without executing it; run `simstim <plugin> --help` to invoke the plugin's own help output.
- Shell completion (`simstim completion …`) suggests plugin names and multi-word plugin subcommands without running plugin binaries.
- Misspelled top-level commands include installed plugins in `Did you mean` suggestions.

## Next steps

- [Get alerts from your sessions](alerts.md) for host-side alerts that work while your laptop is shut.
- [Script with `--json` and exit codes](scripting.md) to build reliable shell plugins on top of `simstim`.
- [Use the Go SDK](go-sdk.md) to write compiled plugins and tools in Go.
