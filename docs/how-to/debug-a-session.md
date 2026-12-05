# Debug a session

Turn on debug mode when something feels wrong — such as typing lag, unexpected disconnects or an agent hitting its memory cap — and you want concrete timing and resource records to inspect or share in a bug report. Debug mode writes private files on your laptop and on the host; nothing listens on any port and nothing is uploaded automatically.

File recording stays off by default. Even while it is off, the client keeps a small in-memory ring of recent debug records and prints the last few on unexpected (`failed`, exit code `1`) errors. For a fast, redacted bug-report snippet without creating an archive, run `simstim doctor --format markdown` (add `--host <host>` to include that host). The debug design lives in [decision 0025](../contributing/decisions/0025-debug-mode.md).

![Terminal output enabling debug recording for one command and building a redacted debug archive of six files with home paths replaced and nothing uploaded.](../images/howto-debug-bundle.svg)

## Walkthrough: capture debug records and build a redacted bundle

### 1. Turn debug on for one command

Add `--debug` before any command (or the launcher) to record every category while that command runs:

<!-- test: help (attaches to a session) -->
```sh
simstim --debug attach my-server/auth-fix
```

Before the command runs, the client prints the log path on standard error:

```text
debug on: ~/.local/state/simstim/debug/client-20261205-023013-1756088.jsonl
```

To record only specific categories, pass them with `=` (a space does not bind — `--debug net` treats `net` as a positional argument):

<!-- test: help (attaches to a session) -->
```sh
simstim --debug=attach,net attach my-server/auth-fix
```

The launcher prints no stderr line; instead, its header displays `debug` and a notice names the log file. Use `--debug-file <file>` (or `SIMSTIM_DEBUG_FILE=<file>`, with the flag taking priority) to write records to a custom file path; setting it enables all categories automatically.

### 2. Turn debug on in a session that is already running

Start recording inside a running session from a second terminal without restarting the agent:

<!-- test: help (needs a running session) -->
```sh
simstim debug start my-server/auth-fix
simstim debug stop my-server/auth-fix
```

### 3. Collect a redacted bundle

Package the laptop and host debug files, fresh profiles and doctor reports into one `mode 0600` archive in the current folder:

<!-- test: help (needs a running session) -->
```sh
simstim debug bundle my-server/auth-fix
```

A local bundle prints the exact files included and how many private values were replaced:

```text
Wrote ~/example/simstim-debug-20261205-023013.tar.gz (6.4 KiB), with 6 files:
  README.txt                                        1.5 KiB
  laptop/doctor.txt                                 235 bytes
  laptop/client-20261205-023013-1756088-cpu.pprof   222 bytes
  laptop/client-20261205-023013-1756088-heap.pprof  4.5 KiB
  laptop/client-20261205-023013-1756088.jsonl       628 bytes
  replaced.txt                                      190 bytes
In the archive, it replaced 2 home folders (replaced.txt).
Nothing was uploaded. Read the files before you attach them to an issue.
```

## Debug categories

| Category | What it records | Where |
| --- | --- | --- |
| `attach` | Each keystroke timing, echo timing, and the session holder's lock and screen model | Laptop and host |
| `net` | Timed pings, drops and reconnects, shared SSH connections, SSH errors and bridge requests | Laptop and host |
| `memory` | Session memory sampled once per second; at an out-of-memory kill, the 20 largest processes by RSS both at the warning and after the kill | Host |
| `launcher` | Each launcher frame's time in `Update` and `View` | Laptop |
| `runtime` | Go runtime metrics each second, a rolling execution trace window ("flight recorder"), and CPU and heap profiles | Laptop and host |

`runtime` has the highest overhead. Omit it when you do not need Go traces or profiles: `--debug=attach,net,memory`.

## Details of `debug start` on a running session

When you run `simstim debug start my-server/auth-fix`:

1. The session's holder process on the host enables the host categories (`attach`, `memory` and `runtime`). Limit them with `--only`, such as `--only memory`.
2. It traces keystrokes from every attached client.
3. Recording stops automatically after 30 minutes. Extend it with `--for 8h` (up to `24h`).
4. Stop it early with `simstim debug stop my-server/auth-fix`.

Running `debug start` again sets a new expiry (`debug_until` in `simstim ls --json`). After a reboot or `resume`, the new holder starts with debug off and `resume` reminds you to run `debug start` again if needed.

Host debug uses a small share of the session's memory cap:

- `runtime` keeps a rolling execution trace of roughly 8 to 12 MiB on a busy session.
- The disk-write queue adds roughly 2 MiB.

When investigating a memory problem (such as [#40](https://github.com/iamlakshya/simstim/issues/40)), leave `runtime` out: `simstim debug start my-server/auth-fix --only memory`.

Even with debug off, an out-of-memory kill writes the largest surviving processes into `holder.log`. Because the killed process is already gone by then, enabling `--only memory` also captures the top processes when the earlier memory warning triggers, so `holder.log` shows both before-kill and after-kill lists and identifies the process the kernel stopped.

No key toggles debug while you are attached; detach first (or run `debug start` from a second terminal). A client already attached without `--debug` does not start laptop-side recording retroactively — detach and reattach with `--debug` to trace keystrokes end to end.

## Debug from the launcher

Open the command palette with `Ctrl+O` for four debug actions (unbound by default; you can assign keys under `[keymap]` in `config.toml`):

| Command | What it does |
| --- | --- |
| `debug: start` | On a selected session, starts host debug for that session. On a selected host, enables debug on the launcher's connection to that host. Once active, enables the launcher's own debug across all categories as well. |
| `debug: stop` | Stops the launcher's debug and whatever `debug: start` started; if `debug: start` started nothing, stops debug on the selected session or host connection. |
| `debug: save` | Saves the rolling execution trace of the launcher and the selected session. |
| `debug: bundle` | Writes a debug bundle for the selected session or host in the folder where the launcher started (one bundle at a time). |

While launcher debug is active, the header shows `debug` and the remaining minutes (such as `debug 24m`), and every attach opened from the launcher is traced. Debug started via `debug: start` expires after 30 minutes; debug started via `--debug` lasts for the entire launcher session (while any host or session debug started from `debug: start` still expires after 30 minutes). While bundling, the header displays `bundling…`, then shows a notice with the archive path. Quitting the launcher mid-bundle cancels it cleanly and leaves no file behind.

## Save the seconds before a lag

While `runtime` is enabled, the host session holder retains the last ~10 seconds of Go's execution trace. Right after noticing a stutter, save that window from a second terminal:

<!-- test: help (needs a running session) -->
```sh
simstim debug save my-server/auth-fix
```

You can also detach and run `debug: save` in the launcher (detaching takes far less than the 10-second window).

The session holder also saves a window automatically at most once per minute when:

- a keystroke waits more than 100 ms for the holder lock; or
- the holder's status tick arrives more than 500 ms late.

On the laptop, with `runtime` enabled, the client saves its own window if a keystroke echo takes 250 ms longer than the median ping. Automatically saved traces carry `auto-` before `flight-` in their filenames; each folder keeps the two newest auto-saved traces without ever deleting traces you saved manually.

## Write a profile

<!-- test: help (needs a running session) -->
```sh
simstim debug profile my-server/auth-fix cpu --for 1m
simstim debug profile my-server/auth-fix heap
```

The session holder captures a `cpu`, `heap` or `goroutine` profile whether debug mode is on or off. A CPU profile runs for 30 seconds by default (`--for` accepts up to 5 minutes, and applies to `cpu` only); `heap` and `goroutine` finish almost immediately. Cancelling the client while a CPU profile runs still allows the host to finish writing the file. Only one profile or trace save runs per session at a time.

## Where debug files live

On your laptop, under `~/.local/state/simstim/debug/` (or `$XDG_STATE_HOME/simstim/debug/`):

| File | Contents |
| --- | --- |
| `client-<time>-<pid>.jsonl` | Debug records and log lines (unless `--debug-file` chose another path) |
| `client-<time>-<pid>-cpu.pprof`, `-heap.pprof` | Client profiles (when `runtime` is on) |
| `client-<time>-<pid>-flight-<time>.trace` | Saved trace windows (`-auto-flight-<time>.trace` when auto-saved) |

On the host, under `~/.local/state/simstim/` (or `$XDG_STATE_HOME/simstim/`):

| File | Contents |
| --- | --- |
| `sessions/<id>/debug.jsonl` | Session holder debug records |
| `sessions/<id>/holder.log` | Holder log, including process lists at each out-of-memory kill |
| `sessions/<id>/debug/` | `cpu-*.pprof`, `heap-*.pprof`, `goroutine-*.pprof`, `flight-*.trace` and `auto-flight-*.trace` |
| `debug/bridge-<time>-<pid>.jsonl` | Bridge requests and profiles while a debug-enabled client is connected |

Find any session's `<id>` with `simstim ls --json`.

## Collect the files in a bundle

`simstim debug bundle` works across every host type, including `host create docker` and `e2b`:

<!-- test: help (needs a running session) -->
```sh
simstim debug bundle my-server/auth-fix
```

- With no argument, it collects laptop files only. With `<host>`, it includes every session on that host that has debug files. With `<host>/<session>`, it includes that session alone.
- It adds fresh `heap` and `goroutine` profiles from each included session holder, plus `doctor` and `host doctor` output.
- For each session, it captures its `systemd` unit state and the kernel's out-of-memory report (the kernel journal entry needs membership in `systemd-journal`, `adm` or `wheel`; without it, the unit state still records the kill).
- Pass `--ssh` to add a fresh `ssh -v` connection trace (bypassing the shared connection and never prompting for a password).
- It writes `simstim-debug-<time>.tar.gz` with mode `0600` (and mode `0600` for every member file), keeping hostnames out of the filename. Incomplete archives use a `.part` suffix and are deleted on `Ctrl+C`.
- If the archive exceeds 25 MB (GitHub's per-file attachment cap), it warns you and names the largest files.

Nothing is uploaded automatically; inspect the archive before sharing it.

### What the bundle replaces

Before adding files to the archive, the bundle swaps known private values for consistent placeholders. `replaced.txt` summarises counts per category without recording the original values.

| Private value | Placeholder |
| --- | --- |
| Host names: each host name and SSH target in `hosts.toml`, `ssh -G` hostnames, the machine's hostname and `*.ts.net` names | `<host-1>` |
| Laptop hostname | `<laptop>` |
| All non-loopback IPv4 and IPv6 addresses | `<addr-1>` |
| Usernames on the laptop and host | `<user>` |
| Home folders on both sides, plus any `/Users/<name>` or `/home/<name>` | `~` |
| Session names and working folders | `<session-1>`, `~/<folder-1>` |
| Email addresses | `<email>` |
| SSH keys: fingerprints, identity file paths and key names in `ssh -v` | `<fingerprint>`, `<key-1>` |
| Tokens, URLs, header values, commands and HTTP error bodies from host alerts | `(hidden)` |
| Resolved `[secrets]` values on your laptop (raw, JSON-escaped and URL-escaped) | `<secret>` |
| Common credential shapes (GitHub, GitLab, npm, PyPI, crates.io, Anthropic, OpenAI, Stripe, AWS, Slack and PEM keys) | `<secret:<type>>` |

The host redacts alert secrets and well-known token shapes before files leave the host; your laptop redacts the rest and runs a second verification pass (`simstim logs` applies the same secret-value and token-shape redaction). In `ssh -v` logs, lines that could carry environment values or proxy commands are omitted, and custom SSH config or `known_hosts` paths outside `~/.ssh`, `/etc/ssh` and the client's own folder are replaced.

Whole-name and whole-path matching rules apply: a session called `api` replaces `session=api` but not `internal/api`, while hostnames, usernames and the laptop name also match inside compound names (such as `prod-my-server` or `my-server.internal`), and session folders or key paths match prefixes (such as `~/src/app-old` or `~/.ssh/work-cert`).

Generic names are intentionally left untouched so logs remain readable:

- `me`, `you`, `u`, `dev`, `user`, `admin`, `root`, `runner`, `shared`, `ubuntu`, `debian`, `vscode`, `node`, `linuxbrew` and `localhost`
- OS and CPU names used in Go paths: `linux`, `darwin`, `windows`, `freebsd`, `unix`, `amd64` and `arm64`
- Names shorter than 3 characters
- Debug record field words (`net`, `attach`, `host`, `heap`, etc.), the product name, binary names and subcommands
- OpenSSH algorithm names ending in `@openssh.com`, and `systemd` unit names containing `@`

If your real username, host or session matches one of those generic words, check the archive yourself before posting it.

In profiles, only home folders inside file paths are replaced; function names and saved traces stay unmodified. After redaction, the bundler re-scans every file (including `replaced.txt`) case-insensitively and omits any file that still leaks a known private value, telling you why — with narrow allowances for session names next to `/` or `-`, substrings inside alphanumeric words, and profile file paths where a hostname collides with a Go package folder (release binaries are built with `-trimpath`, whereas a local `go install` build without `-trimpath` embeds your home path in traces so the bundler omits those traces automatically).

Only files created by debug mode (never symlinks) are collected. An external `--debug-file` goes in as `laptop/outside/1.jsonl` (hiding any project name in its path) only if every line is a valid debug JSON record. Redaction is best-effort: always review the archive before sharing it.

### Copy files by hand

To fetch raw host debug files without redaction, copy them over SSH:

<!-- test: skip (copies files from a host) -->
```sh
scp -r 'my-server:.local/state/simstim/sessions/<id>/debug*' .
```

For Docker hosts (which use `docker exec` rather than SSH), look up the container `id` in `~/.config/simstim/hosts.toml` and use `docker cp` (sessions run as `user`, or `root` if `user` could not be created):

<!-- test: skip (copies files from a Docker container) -->
```sh
docker cp <container>:/home/user/.local/state/simstim/sessions/<id>/debug.jsonl .
```

Manual copies perform no redaction.

## Inspect the files

- Run `go run ./test/keytrace` to merge laptop and host logs into per-keystroke latency steps ([tracing typing lag](../contributing/debug-trace.md)).
- Open `.pprof` profiles with `go tool pprof` and `.trace` files with `go tool trace`.
- Open `.jsonl` files directly in any editor or pass them to `jq`.

## Storage limits and overhead

- Debug `.jsonl` files rotate at `8 MiB` to `.1`; `holder.log` rotates at `1 MiB`.
- A session's `debug/` folder caps at `32 MiB`, and each top-level debug folder caps at `64 MiB`. Oldest files are pruned first, auto-saved traces before manual ones, never touching active files.
- A busy session's execution trace can reach roughly `12 MiB` (above Go's `8 MiB` target).
- `simstim rm` deletes a session's debug files along with its folder.
- With debug off, debug hooks cost one boolean check and discard records immediately.

## What debug mode never records

- Terminal key bytes, agent output bytes, screen contents or `peek` text.
- Secret values or environment variables (yours or the session's). Transport stderr lines recorded under `--debug=net` and shadow-terminal stderr lines written to `holder.log` redact common credential shapes before writing, and transport stderr lines over 16 KiB are omitted rather than cut across a token.
- Process command lines (records keep only short process names; `holder.log` records the agent binary name and argument count).
- Raw memory dumps or core files.

Profiles and traces do contain function names, filenames, counts, sizes and timestamps (and builds made without `-trimpath` embed your home path). Every debug file is `mode 0600` and every debug folder is `mode 0700`.

## Older host helpers

If a host helper predates debug mode or bundles, `debug start` and `debug bundle` tell you and suggest `simstim host upgrade <host>`. Sessions started before the upgrade keep their older holder process until restarted.

## Next steps

- [Troubleshoot common problems](troubleshoot.md) for quick fixes with `doctor --fix` and `host doctor --fix`.
- [Memory](memory.md) when `memory` debug logs reveal out-of-memory stops.
- [Get alerts from your sessions](alerts.md) to be notified automatically when a session hits a memory warning or fails.
