# Extend simstim with laptop hooks and plugins

You can automate work on this computer in two ways without running a daemon or opening any network port:

- **Laptop hooks (`[[hooks]]` in `config.toml`)** run a shell command on this computer when a client-side session event happens: `detach`, `exited`, `failed`, `pull`, `start`, `stop` or `rm`.
- **Plugins on `PATH` (`simstim-<name>`)** add subcommands of your own as plain executables on your `PATH`.

Both run on this laptop only. Nothing listens on a port or socket, and nothing phones home. For events that must fire while your laptop is shut, use [host alerts](alerts.md).

## Laptop hooks

Add one or more `[[hooks]]` tables to `~/.config/simstim/config.toml` (run `simstim config path` to locate it):

```toml
[[hooks]]
events = ["detach", "pull"]
run = "jq -r '.summary' >> ~/.local/state/simstim/my-hooks.log"
timeout = "15s"

[[hooks]]
events = ["failed"]
run = "notify-send \"Session failed\" \"$SIMSTIM_SUMMARY\""
```

Check your syntax, event names and timeouts with `simstim config check`:

<!-- test: run -->
```sh
simstim config check
```

Each `[[hooks]]` table accepts three keys:

| Key | Required | Meaning |
| --- | --- | --- |
| `run` | Yes | Shell command run on this computer (`/bin/sh -c` on Linux and macOS, `cmd /c` on Windows). |
| `events` | No | List of events that trigger this hook. Leave it out to run on every client event. |
| `timeout` | No | Maximum time one run may take, such as `"10s"` or `"30s"`. Default `"10s"`, maximum `"60s"`. |

### Client events

| Event | When it runs |
| --- | --- |
| `start` | A session starts (`new`, `run`, `shell`, `fork`, `agents install`, `agents login` or the launcher). |
| `detach` | You detach from an attached session (after your terminal is restored). |
| `exited` | An attached session ends with exit code 0. |
| `failed` | An attached session ends with a non-zero exit code, a signal or an out-of-memory stop. |
| `pull` | `pull` finishes, or `run` pulls changes back on detach. |
| `stop` | `stop` or the launcher stops a session. |
| `rm` | `rm` (or `kill`) or the launcher deletes a session. |

### What a hook receives

Each matching hook receives the event in two safe places—never interpolated into `run`:

1. **Standard input:** one compact JSON line matching the stable [`alert_event`](../reference/schemas.md#alert_event) schema (`simstim api schema alert_event`), the same shape used by host alert commands and webhooks.
2. **Environment variables:**

| Variable | Value |
| --- | --- |
| `SIMSTIM_EVENT` | Event name, such as `detach` or `pull` |
| `SIMSTIM_EVENT_VERSION` | Schema version (`1`) |
| `SIMSTIM_HOST` | Host name |
| `SIMSTIM_SESSION_ID`, `SIMSTIM_SESSION_NAME`, `SIMSTIM_SESSION_AGENT`, `SIMSTIM_SESSION_DIR` | Session identity and working folder |
| `SIMSTIM_TIME` | Event time in RFC 3339, UTC |
| `SIMSTIM_SUMMARY` | One-line human summary |
| `SIMSTIM_EXIT_CODE`, `SIMSTIM_SIGNAL`, `SIMSTIM_REASON` | End status or stop/pull reason, when set |
| `SIMSTIM_BIN` | Resolved path to the `simstim` executable |
| `SIMSTIM_API_LEVEL` | Machine contract level (`1`) |
| `SIMSTIM_IN_HOOK` | Set to `1` while a hook runs, so hooks that call `$SIMSTIM_BIN` do not trigger hooks recursively |

### Failures, output and safety

- **Hooks never break your command or `--json` output.** A hook's stdout and stderr are captured into a 1 KiB buffer and never written to the CLI's stdout. If a hook exits non-zero or times out, its process group is killed and the CLI prints a warning on stderr (or a `hook_failed` JSON warning line under `--json`). In the launcher, hook failures appear as a warning toast.
- **Treat session fields as untrusted data.** A session name or folder path comes from the host. Always quote environment variables (`"$SIMSTIM_SESSION_NAME"`) or parse JSON from stdin with `jq` rather than passing values to `eval`.
- **Hooks never run during an active attach.** Attach hooks run only after you detach or the session ends and your terminal is back in normal mode.

## Plugins on `PATH`

Any executable on your `PATH` named `simstim-<name>` becomes a subcommand:

- Hyphens in the file name split into subcommand words: `simstim-review-pr` runs as `simstim review pr` (and also accepts `simstim review-pr`).
- Underscores become literal hyphens in one word: `simstim-my_tool` runs as `simstim my-tool`.
- Longest-prefix matching picks the most specific executable: when both `simstim-foo` and `simstim-foo-bar` exist, `simstim foo bar --flag` runs `simstim-foo-bar --flag`, whilst `simstim foo baz` runs `simstim-foo baz`.
- When two directories on `PATH` define the same plugin, the first executable on `PATH` wins.

Built-in commands, aliases, hidden commands, help topics and internal helpers (`simstim-host`, `simstim-vt` and `simstim-launch`) can never be replaced by a plugin.

### Write a plugin

Save an executable script anywhere on your `PATH`, such as `~/.local/bin/simstim-waiting`:

```sh
#!/bin/sh
set -eu
exec "$SIMSTIM_BIN" ls --json | jq '[.[] | .sessions[]? | select(.state == "needs_input")]'
```

Make it executable and run it as a subcommand:

<!-- test: skip (calls a user-created plugin on PATH) -->
```sh
chmod +x ~/.local/bin/simstim-waiting
simstim waiting
```

### Plugin environment and flags

When `simstim` invokes a plugin:

- Leading global flags (`--no-color`, `--no-input`, `--debug`, `--debug-file`) are recognised and forwarded as `NO_COLOR=1`, `SIMSTIM_NO_INPUT=1` and `SIMSTIM_DEBUG_FILE`.
- All arguments and flags after the plugin's command words—including `--help`—pass straight through to the plugin verbatim.
- Standard input, standard output and standard error connect directly to your terminal or pipe.
- The plugin receives `SIMSTIM_BIN` (the running `simstim` executable) and `SIMSTIM_API_LEVEL` (`1`).
- `simstim` exits with the plugin's exact exit code (or `128 + signal` when stopped by a signal on Unix).

### Help and Tab completion

- Installed plugins appear under `Plugins:` in `simstim --help`. When none are on `PATH`, the section is omitted.
- `simstim help <plugin>` shows the plugin's executable path and usage without running it. Run `simstim <plugin> --help` when you want the plugin itself to print its options.
- Tab completion (`simstim completion ...`) suggests installed plugin names and multi-word plugin subcommands without ever executing plugin binaries.
- Misspelled top-level commands include installed plugins in `Did you mean` suggestions.
