# Work with sessions

Use this guide when you want to start coding agents on a host from the command line, jump back into running work, inspect what an agent is doing, pause a session to free RAM without losing files, or clean up finished sessions.

![Everyday session commands: start with run or new, interact with attach, send, wait and logs, pause with stop or --keep-memory, wake with resume or attach, and delete with rm or prune.](../images/session-commands-flow.svg)

A **session** is one agent — or one shell — running inside a persistent holder on a host so it keeps working after you detach or close your laptop. These commands find a session, attach to it, describe it, pause it and delete it. The interactive launcher does the same with keyboard shortcuts: run `simstim` with no arguments.

## Walk through a session's lifecycle

Here is a complete command-line round trip: start a detached session, pause it with `stop`, wake it with `resume`, and remove it with `rm -y`:

<!-- test: help (starts, stops, resumes and removes a session) -->
```sh
simstim new my-server --memory 512M --name app --detach
simstim stop my-server/app
simstim resume my-server/app --detach
simstim rm my-server/app -y
```

Real output from the current build:

```text
Started my-server/gu5pnpza (app, shell).
Stopped app (gu5pnpza) on my-server. Resume it with simstim resume my-server/gu5pnpza.
Resumed my-server/gu5pnpza (app, shell): continued the latest conversation in its folder.
Deleted app (gu5pnpza) on my-server.
```

## Run an agent directly

`run` starts an agent on the folder you are in, in a session on a host, and attaches to it. Name any agent from `simstim agents ls`:

<!-- test: help (starts a session) -->
```sh
simstim run claude
simstim run --continue claude
simstim run --host my-server codex
simstim run --new --wall process claude
```

Flags for `simstim` (`--host`, `--new`, `--continue`, `--wall`, `--pull`, `--sync`) go before the agent's name. Every word after the name passes to the agent unchanged, and the command exits with the agent's exit code when the agent exits. So `simstim run --help` prints this command's help, and `simstim run claude --help` prints Claude Code's:

<!-- test: skip (the words after the agent's name are the agent's) -->
```sh
simstim run claude -p "explain this repository"
simstim run claude --resume
simstim run --host my-server claude --help
```

Each `(folder, agent, host)` keeps one session on your laptop (`~/.local/state/simstim/folder-sessions.json`). Running `simstim run claude` again in the same folder re-attaches to that session (resuming it if it stopped or ended). Pass `--new` to start another session for that folder.

Pass `--continue` to copy this folder's local conversation for a supported agent (`claude` or `codex`, from the agent table) into a new walled session and carry on from it with the agent's continue command. Because a mirrored session keeps your laptop's paths, the agent picks up the local thread automatically. Before uploading, `simstim` checks conversation files with the paste guard's rules (refusing private files and skipping symbolic links), scans transcripts for pasted secrets and asks before sending if any match, and prints a note that transcripts stay on the host as session data. When you detach or exit — or run `simstim pull` — `simstim` offers to bring the updated conversation back to your laptop ([bring conversations back](pull.md#bring-a-conversation-back)).

The target host comes from `--host <host>` (or `--host -` for the host of the last attached session, or `--host auto` for automatic placement), then the narrowest matching `sandbox.host` rule (repository or organisation section for this folder), then `SIMSTIM_DEFAULT_HOST`, then the default host set with `simstim host default <host>` or `simstim host default auto` (`default` in `hosts.toml`), then your only saved non-shared host. `simstim new` without a host (as well as `simstim new auto` and `simstim new -`) and the launcher use the same order ([pick a host with rules](pick-a-host.md), [open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md)). On macOS with no hosts saved yet, `run` offers to set up this Mac with `host add --local`.

While attached on an SSH host, listening TCP ports in the session are forwarded automatically to `127.0.0.1` (picking a free local port if busy, with one OSC 777 notification per new forward) and torn down when you detach or exit. Set `[sessions] forward_ports = "off"` in `config.toml` to turn automatic forwarding off ([open a web server](ports.md)).

When you detach or the agent exits (without `--sync`), `simstim` offers in one line (`y/N`) to pull the session's commits and uncommitted changes into branch `simstim/<name>` through reviewed `pull`, leaving your laptop working tree untouched until you merge. Use `--pull=auto`, `--pull=ask` or `--pull=never` (or `[sessions] pull` in `config.toml`). Pass `--sync` instead for live two-way sync over the session's SSH path using pinned Mutagen (checked by SHA-256); it warns once that writes land in your laptop folder at once and stops when the session stops ([bring a session's work to your laptop](pull.md#pull-on-detach-or-exit)).

## Name a session

A command that acts on one session takes its address. An address has one of three forms:

| Address | Means |
| --- | --- |
| `my-server/app` | The session `app` on the host `my-server`. The part after `/` is the session's name or its ID. |
| `app` | The session `app` on whichever host has it. This works when no other host has a session of that name. |
| `-` | The session that you attached to last, by its ID. A session that has its ID as its name is never taken for it. |

A word without a `/` is always a session, also when a host has that name. So `simstim attach my-server` looks for a session named `my-server`.

A new session's ID has 8 characters, each a lower-case letter or a digit from 2 to 7, and at least one digit, such as `abcd2345`. A word of that form is always an ID, never a name. It reaches only the session with that ID. So `new --name` and `rename` refuse such a name, with exit code 2. Add a dash, as in `abcd-2345`, or use another length. A name of 8 letters, such as `frontend`, has no digit, so it is a name as any other. When a session takes its name from a folder named like an ID, such as `proj2345`, the name gets `-s` at its end: `proj2345-s`. The same happens when the folder's name is the ID of a session on the host. A name can have at most 64 characters. A session that already has a name like an ID keeps it. Reach it by its ID, or from the list of sessions.

To find the host of `app`, the client reads the sessions that it saw last. It asks a host again when its list is more than 60 seconds old. It asks every such host at once, and it never starts a stopped machine to ask. When no list has `app`, it asks the other hosts too before it gives up, so a session made a moment ago is found. A host that does not answer counts with the sessions that it had when last seen, and the command names that host on stderr.

The sessions that the client saw last only say which host to ask. The host's own list then decides which session `app` is, when the command acts. So after a rename, `app` never reaches the session that used to have that name.

When two sessions share the name, the command lists both and stops with exit code 2. Its `Try:` line names the first by its host and its ID:

```text
Error: 2 sessions are named "app": my-server/abcd2345, my-nuc/5e6f7g2h.

Try: simstim attach my-server/abcd2345
```

Every command that the client prints for you names a session by its host and its ID, as in that `Try:` line. A name can mean another session, and an ID cannot. The name is in the text around it. When a word names no session, the error suggests the sessions that you may have meant, each by its ID, and its `Try:` line lists the sessions.

`rm` is stricter, because it deletes. When a host does not answer, `rm app` stops with exit code 2. That host may have an `app` too, or its list may be out of date. The `Try:` line names the session that the client found, by its host and its ID.

## Attach

<!-- test: help (opens a session) -->
```sh
simstim attach my-server/app
simstim attach app
simstim attach -
simstim attach --next
```

Press `Ctrl+\` to detach. The session keeps running. If another session on any of your saved hosts is waiting for input, `simstim` prints a line on stderr naming it and `simstim attach --next`. While attached on an SSH host, listening TCP ports in the session forward automatically to `127.0.0.1` with one OSC 777 notice per new forward (turn off with `[sessions] forward_ports = "off"`, or open one in your browser with `simstim ports <host>/<session> --open <port>`).

`attach --next` attaches to the session that has waited longest for input across your saved hosts (without waking stopped hosts), or exits with code 3 when none waits.

At a terminal, `attach` with no session opens a short list of your sessions. Type to filter it, then press Enter, or Esc to cancel. Type to the session after its screen appears: keys typed before that can be lost.

A host with a provider script and `--wake` starts before the attach, as it does for the launcher.

When the session's agent has ended, `attach` asks to start it again:

```text
Start claude again in app on my-server? [Y/n]
```

Enter or `y` starts the agent again in the same session, as `resume` does, then attaches. `n` says why the agent ended, and exits with 130. `--restart` answers yes without the question. At a terminal with `--no-input`, `attach` fails with exit code 4 and names `--restart`. On an agent that still runs, `--restart` does nothing, and `attach` says so. When another client starts the agent first, `attach` attaches to it.

`attach` needs a terminal, and checks for one first. In a script it fails with exit code 2, before it looks for the session or wakes a host. To start an ended agent from a script, use `resume --detach`. To type into a session, use `send`:

<!-- test: help (needs a session) -->
```sh
simstim send my-server/app "run the tests and fix what fails"
```

## Stop or rename a session

`stop` stops a session's agent (and its sandbox wall) while keeping its folder, manifest, worktree and conversation on disk so you can wake it later with `attach` or `resume`:

<!-- test: help (needs a session) -->
```sh
simstim stop my-server/app
simstim stop my-server/app --keep-memory
simstim rename my-server/app auth-fix
```

On a `microvm` sandbox, `--keep-memory` pauses the virtual machine, saves its memory to disk and exits the VMM so the paused session uses no host RAM. Waking the session with `attach` or `resume` restores that snapshot with running processes, development servers and file watchers still alive, then unlinks the snapshot files once running. If the snapshot cannot be restored, the session starts fresh and prints a warning explaining why. Running `stop` without `--keep-memory` on a memory-paused session discards the saved snapshot so the next wake starts fresh.

`rename` changes a session's display name (up to 64 characters; names shaped like a session ID are refused). Its ID stays the same, so scripts that hold `<host>/<id>` keep working.

## Start an agent again

`resume` starts an ended agent again, in the same session, and attaches. On an agent that still runs, it attaches, with a note. With `--detach`, it says that the agent runs, and exits with 0. `--memory-max` and `--secret` change nothing while the agent runs, and `resume` says so: pass them again after the agent ends. On a `microvm` session paused with `--keep-memory`, `resume` restores the saved virtual machine memory; to change `--cpus` or `--memory`, discard the saved snapshot with plain `stop` first.

<!-- test: help (needs an ended session) -->
```sh
simstim resume my-server/app
simstim resume my-server/app --memory-max 6G --detach
```

## See one session

<!-- test: help (needs a session) -->
```sh
simstim show my-server/app
simstim show my-server/app --screen
simstim show app --json
```

`show` prints one line for each detail that the session has — including its sandbox wall, pinned image digest, network policy and live memory usage — and ends with the exact command that attaches to it (real output from the current build):

```text
auth-fix on my-server
  ID              hlnaoe3p
  Agent           shell
  Folder          /work
  State           working (from start)
  Since           5 Dec 2026 02:28
  Created         5 Dec 2026 02:28
  Last activity   5 Dec 2026 02:28
  Unit            simstim-s-hlnaoe3p.service
  Memory          340 of 512 MiB
  CPU             1%
  Host helper     0.1.3-0.20261204231835-9329e4696005
  Size            80×24
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Policy layers   built-in:gateway
  Policy rules    0 allow, 4 deny
  Attach          simstim attach my-server/hlnaoe3p
```

The state says where the client learnt it, and why an agent ended, such as `errored (exit code 3, from process)`. A detail that the state does not say has its own line, such as live `Memory` and `CPU` usage on hosts with systemd cgroups, the reason of a start that failed, the `Sandbox` wall level and preset (with `!` when downgraded), `Secrets`, `SSH keys` (`ssh-key: …`), and model `Usage` when present. With `--screen`, `show` prints the session's last screen as plain text, one line per row, with no escape sequences. With `--json`, `show` prints the session as one object, with `host`, `address` and every field that has a value (and a `screen` array when combined with `--screen`). [Use in scripts](scripting.md) has its keys. Without a session, at a terminal, `show` opens the list of sessions. It never starts a stopped host. When a provider script says that the host is stopped, `show` says so, and names `simstim host start`.

## Report status from shells and custom programs

Programs that are not in the agent table, and interactive shells with shell integration, can report live session status through standard terminal escape sequences. The holder observes these sequences passively while passing every byte to your terminal unchanged. Agent hooks and screen rules still take priority when present.

- **Program status (`OSC 7501`, source `osc7501`):** emit `ESC ] 7501 ; state=<state>[:kind=<kind>][:msg=<base64>] ST` (or BEL). `working` marks the session working, `idle` and `done` mark it idle right away, `blocked` (with optional `kind=permission|question|auth` and a message) maps to `needs_input`, `error` maps to `errored` while the session keeps running, and `clear` resets the sequence state. Capability queries (`OSC 7501 ; ?`) are ignored.
- **Shell prompt marks (`OSC 133`, source `osc133`):** `133;C` marks a running command `working`, `133;D;0` (or `133;A`/`133;B` at a prompt) marks it `idle`, and a non-zero `133;D;<code>` marks the running session `errored` with the exit code until you type or run the next command.

A live `errored` state from `osc7501` or `osc133` does not end the session: `attach` still connects straight to it, `show` keeps reporting live CPU and memory usage, and the launcher draws `errored` in red with its reason.

## List sessions

```sh
simstim ls
simstim ls my-server
```

In the interactive launcher, selecting a host shows the same live session list with state marks, wall badges and quick-action keys:

![The interactive launcher showing a host's sessions with live states, memory usage and shortcut hints.](../images/sessions.svg)

`ls` lists the sessions of every host, or of one. `--host my-server` still works. Each list goes to the cache that the address of a session without a host reads.

## Delete a session

<!-- test: help (needs a session) -->
```sh
simstim rm my-server/app
```

`rm` stops the session's agent and removes the session. At a terminal, it asks first:

```text
Delete app on my-server?
This stops claude on my-server and removes the session.
The folder /home/dev/src/app stays. Unsaved work in the agent is lost.
Delete it? [y/N]
```

Enter or `n` keeps the session, and exits with 130. The folder stays. A worktree that the session made with `--worktree` goes, with its branch, unless it has changes or new commits. For a folder in the helper's worktrees, the question says so. If the session is renamed while the question waits, `rm` deletes nothing, and says so. Without a session, at a terminal, `rm` opens the list of sessions, then asks. `delete` is another name for `rm`.

`-y` deletes without the question. Use it in scripts:

<!-- test: help (needs a session) -->
```sh
simstim rm my-server/app -y
```

Until v0.4.0 and 11 November 2027, whichever comes later, `rm` without a terminal and without `-y` still deletes, and prints a warning. After that, it fails with exit code 4, and names `-y`.

## Run throwaway and parallel sessions

Pass `--rm` to `new` when a session should clean itself up once its program exits:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim new my-server --seed . --rm -- make test
```

When the program finishes, the host removes the session. If the session holds commits that you have not pulled yet, the host stops the session instead of deleting it and prints how many commits remain. When attached at a terminal, `new --rm` exits with the program's exit code.

Without a terminal, such as in CI, `new <host> -- <command>` does not attach. It starts the session, runs `<command>` through `exec`, streams stdout and stderr, removes the session when `--rm` is set (unless commits are not pulled), and exits with `<command>`'s exit code. Without `-- <command>`, `new` still needs a terminal unless you pass `--detach`.

Pass `--count <n>` to start `n` sessions (up to 64 per command) with the same flags, named `<name>-1` to `<name>-<n>`:

<!-- test: help (starts sessions) -->
```sh
simstim new my-server --agent claude --name batch --count 4 --detach --json
```

`new --count` never attaches, so it accepts `--json` without `--detach`. With `--json`, it prints one array: a session object for each session that started, and `{v, name, error}` for any that failed. If every session failed, it exits as one failing command with empty stdout; if some started, it prints the array and exits with the first error's exit code.

To cap an unattended run, set `max_run` under `[sandbox]` in `config.toml` (or `[host.sandbox]` in `hosts.toml`), such as `max_run = "1h"`. When the timer expires, the supervisor stops the sandbox, keeps its work on disk and raises `sandbox_stopped` with the reason `max_run`. Changes apply at the next start.

## Clean up stopped sessions

`prune` lists stopped sessions that have no commits waiting to be pulled, and removes them after a question:

<!-- test: help (needs a host) -->
```sh
simstim prune my-server --stopped-before 7d --dry-run
simstim prune my-server -y
simstim prune --json -y
```

Sessions with unpulled commits are kept and listed with their count. `--stopped-before` takes a duration such as `7d` or `24h`, or an RFC 3339 timestamp. With `--dry-run`, nothing is removed. Without `-y` and with input off (such as `--no-input` or `--json`), `prune` fails with exit code 4 when stopped sessions would be removed. Multi-host `prune` queries hosts in parallel and exits non-zero if any host or session fails.

## Watch session and sandbox events

`events` shows recent events from one host, one session or every saved host. Add `--follow` to keep watching as events happen without polling:

<!-- test: help (needs a host) -->
```sh
simstim events my-server
simstim events my-server/app --follow
simstim events --follow --json
```

The stream carries session events (`state_changed`, `needs_input`, `turn_done`, `ended`, `oom`, `session_removed`), setup script events (`setup_done`, `setup_failed`), network events (`egress_held`, plus `classifier_allow` once classifiers are added) and sandbox lifecycle events (`sandbox_ready`, `sandbox_stopped`, `sandbox_error`). With `--follow --json`, each event prints as one compact JSON object per line.

Add `--notify` with `--follow` to show native desktop notifications (`osascript` on macOS, `notify-send` on Linux) for `needs_input`, `turn_done` (over `--min-turn`, default `1m`), `failed` and `oom` while skipping locally attached sessions and honouring a presence file. Pass `--install` or `--uninstall` with `--notify` to manage a login service (`launchd` on macOS, `systemd --user` on Linux; see [laptop notifications](alerts.md#laptop-notifications-without-an-attach)).

## Wait for a session's state

`wait` blocks until a session reaches `idle`, `needs_input`, `ended` or `running`, using the host's live event stream without polling:

<!-- test: help (needs a host) -->
```sh
simstim wait my-server/app --until idle
simstim wait my-server/app --until needs_input --timeout 10m
simstim wait my-server/app --until ended --json
simstim send my-server/app "run the tests" --wait idle --timeout 15m
```

`wait` and `send --wait` exit with `0` when the state is reached, `124` when `--timeout` runs out (default `30m`, `0` disables the limit), and `3` if the session does not exist or is removed while waiting. With `--json`, both print the final [`session`](../reference/schemas.md#session) object. `send --wait` opens the event stream before typing so it waits for a fresh post-send state change.

## Read a session's host-side logs

`logs` merges a session's `holder.log`, `supervisor.log` and `setup.log` (when present) from the host without an SSH login. It works on running, stopped and ended sessions, and it never shows the agent's own output:

<!-- test: help (needs a host) -->
```sh
simstim logs my-server/app
simstim logs my-server/app --since 1h
simstim logs my-server/app --follow --json
```

Use `--since` with a duration (such as `30m` or `1h`) or an RFC 3339 timestamp. With `--follow --json`, each log entry prints as one compact JSON object per line ([`session_log`](../reference/schemas.md#session_log)).

Both the host and the client redact logs before printing (in plain text, `--json` and `--follow`):

- **Alert destination credentials** and HTTP error bodies from the host's `alerts.toml` become `(hidden)` (alert URLs keep only their scheme and host).
- **Session and host secret values** given to the session (exposed or bound, host-held subscription logins, and any `[secrets]` values resolved for that host on your laptop) become `<secret>` in raw, JSON-escaped and URL-escaped forms. Setup script output is redacted before it is written to `setup.log`.
- **Well-known token shapes** (GitHub, GitLab, npm, PyPI, crates.io, Anthropic, OpenAI, Stripe, AWS, Slack and PEM private keys) become `<secret:<type>>`, such as `<secret:github-pat>`, using the same shared rules as [debug bundles](debug-a-session.md#what-the-bundle-replaces).

## Old names

These still work, and print a warning on stderr, until v0.4.0 and 11 November 2027, whichever comes later. Their `Try:` lines name the new form:

| Old | New |
| --- | --- |
| `simstim kill my-server/app` | `simstim rm my-server/app -y`. Like `kill`, it does not ask. |
| `simstim flip my-server/app` | `simstim attach my-server/app` |
| `simstim flip` | The launcher's list of every host's sessions, as before. `simstim attach` with no session opens a short list instead. |

## Next steps

- Open a shell, run one command or join a second agent inside a running sandbox in [shells and commands](shells.md).
- Understand sandbox walls, memory caps and image choices in [sandboxes](sandboxes.md).
- Automate sessions cleanly without prompts in [use in scripts](scripting.md).
