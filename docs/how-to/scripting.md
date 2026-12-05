# Use simstim in scripts

Use this guide when you want shell scripts, CI pipelines or automation to start, inspect, wait on or clean up `simstim` sessions safely without ever hanging on a prompt or breaking when human text changes.

![A script passes --no-input and --json to a simstim command: clean JSON with v equals 1 goes to stdout, warnings and structured JSON errors go to stderr, and typed exit codes report the outcome.](../images/scripting-streams.svg)

Every command works without a terminal. Three things make it safe in a script: `--no-input` (never ask a question), `--json` (structured machine output with a versioned schema) and typed exit codes.

## Walk through a script-safe check

Try running a valid local command and a failing command with `--json` to see how stdout, stderr and exit codes stay separate:

<!-- test: help (prints JSON version and error shapes) -->
```sh
simstim version --json
simstim host test my-servr --json
```

Real output from the current build — `version --json` writes one JSON object to stdout and exits `0`:

```json
{
  "v": 1,
  "helper": "0.1.3-0.20261205010629-974d83fb004b-33b6ce1f",
  "protocol": "1.0",
  "version": "0.1.3-0.20261205010629-974d83fb004b"
}
```

When a host name is mistyped, `host test --json` writes nothing to stdout, writes one structured error line with `suggestions` and `try` to stderr, and exits `3` (`not_found`):

```json
{"v":1,"error":{"code":"host_not_found","kind":"not_found","message":"no host named \"my-servr\"","try":"simstim host test my-server --json","exit":3,"suggestions":["my-server"]}}
```

## Ask nothing

A command asks a question only when input is on: stdin, stdout and stderr are all terminals. Any of these turns input off:

- `--no-input`, which every command takes.
- `--json`.
- The variable `SIMSTIM_NO_INPUT`, set to anything but an empty value, `0` or `false`.

With input off, a question that the command needs fails with exit code 4. Its `Try:` line is your command with the flag that answers the question, before any `--`. A question whose default changes nothing takes the default, and says so on stderr. SSH asks nothing either: it runs with `BatchMode=yes`, so a host that needs a password or a new host key fails with its SSH error.

<!-- test: help (a host with no helper yet) -->
```sh
simstim host add my-server --no-input
```

```text
Error: host add needs a yes to install the helper on my-server, and input is off.

Try: simstim host add my-server --no-input --yes
```

These are the questions, and the flag that answers each:

| Command | Question | Flag | With input off |
| --- | --- | --- | --- |
| `host add` | Install the helper? | `--yes` | Fails with exit code 4 |
| `host add` | Which agents to install, when the host lacks one | `--yes` offers none | Installs nothing |
| `new` | Make the folder that does not exist? | `--mkdir` | Fails with exit code 4. Without a terminal and without `--detach`, `--count` or `-- <command>`, `new` fails with exit code 2 first |
| `new` | Run the repository's setup script? | `--setup-script` or `--no-setup-script` | Skips the script, and says so |
| `doctor --fix`, `host doctor --fix` | Fix it? | `-y` | Fails with exit code 4. With `--json` and `-y`, the JSON holds how each fix ended |
| `host rm --destroy` | Type the host's name to delete the machine? | `--confirm <host>` | Fails with exit code 4 |
| `host set <host> trusted=true` | Type the host's name to mark it trusted? | `--confirm <host>` | Fails with exit code 4 |
| `host rekey <host>` | Type the host's name to replace the pinned host key? | `--confirm <host>` | Fails with exit code 4 |
| `host destroy` (old name) | Type the host's name to delete the machine? | `-y` | Fails with exit code 4 |
| `setup` | Each question of the guided setup | `--yes`, with `--host` or `--create`, and `--agents` | Fails with exit code 4 |
| `ssh-config` | Add `Include ~/.ssh/simstim/config` to `~/.ssh/config`? | `-y` or `--yes` | Writes `~/.ssh/simstim/config`, leaves `~/.ssh/config` unchanged, and warns (`ssh_include_skipped`) |
| `open` | Set up SSH configuration for `*.simstim` when missing? | `-y` or `--yes` | Fails with exit code 4 |
| `prune` | Remove stopped sessions with no unpulled commits? | `-y` or `--yes` | Fails with exit code 4 when stopped sessions would be removed |
| `cp`, `pull` | Accept flagged files (such as `.github/workflows/**` or `.envrc`)? | `--allow-flagged` | Refuses with exit code 5 (and keeps changes in the quarantine ref for `pull`) |
| `rm` | Delete the session? | `-y` | With `--json`, fails with exit code 4. Otherwise deletes, and warns, until v0.4.0 and 11 November 2027, whichever comes later. Then fails with exit code 4 |
| `attach`, on an agent that has ended | Start the agent again? | `--restart` | At a terminal, fails with exit code 4. Without one, `attach` fails with exit code 2 first: use `resume --detach` |

At a terminal, `attach`, `show` and `rm` with no session open a short list of your sessions to pick from. It shows the sessions that it saw last at once, then asks the hosts. Type to filter it, then press Enter, or Esc to cancel. Type to the session after its screen appears: keys typed before that can be lost. With input off, these commands need the session, and fail with exit code 2 without one. When the hosts answer with no session, they fail with exit code 3, and when no host answers, with the host's error and exit code 1.

`attach` needs a terminal. In a script it fails with exit code 2 before it looks for the session, so it opens no connection and wakes no host. `new` (unless you pass `--detach`, `--count`, or `-- <command>`) and `resume` without `--detach` attach too, so they fail in the same way, before any lookup, and start or resume nothing. Without a terminal, `new <host> -- <command>` runs `<command>` non-interactively through `exec`, streams stdout and stderr, and exits with `<command>`'s exit code ([throwaway runs](sessions.md#run-throwaway-and-parallel-sessions)). `doctor keys` and `doctor terminal` fail with exit code 2 without a terminal.

A script can leave out a session's host when no other host has a session of that name, as in `simstim send app 'text'`. `-` is the session last attached to. [Work with sessions](sessions.md) has the rules. When two hosts have a session of that name, the command fails with exit code 2, so a script that must not guess names the host.

Opening the launcher, running `flip` with no session, or running `demo` also needs input on. With input off, each fails with exit code 4 and names a command for scripts in `Try:`. Without a terminal on stdin, stdout and stderr, each fails with exit code 1 and `launcher_no_terminal`. Input off takes precedence when a stream is also redirected. Commands that need a terminal to attach or inspect it use `no_terminal` and exit code 2.

If the terminal's reader cannot restart after an editor, a shell or key creation, the launcher exits and restores the terminal. Its error says how to continue in a new terminal. Diagnostic key reads also end when cancellation claims success but the read stays blocked. A terminal check refuses a busy or failed reader before sending queries. The session picker gives a terminal recovery hint. Key creation and editor processes use the command context, so cancellation stops them. Failed key creation gives its command in the recovery hint. A check after an install uses SSH without prompts if an earlier terminal read remains blocked.

`agents install` and `agents login` with input off start the session on the host and do not attach to it. Each command says how to attach by session ID.

Esc, Ctrl+C, the end of input, or a signal at a question cancels. The command prints `Cancelled. Nothing changed.`, or what it did before the cancel, and exits with 130.

## Read JSON

JSON keeps integer sizes exact, including values above 2 to the power of 53. Use an integer type when reading them.

These commands take `--json`: `ls`, `show`, `new --detach`, `new --count`, `shell --detach`, `stop`, `resume --detach`, `rm -y`, `rename`, `send`, `wait`, `pull`, `cp`, `prune`, `events`, `logs`, `ports`, `ssh-config`, `policy ls`, `policy allow`, `policy deny`, `policy rm`, `policy refuse`, `policy check`, `policy log`, `policy apply`, `policy lockdown`, `policy learn`, `image ls`, `image pull`, `image rm`, `doctor`, `doctor terminal`, `doctor keys`, `debug start`, `debug stop`, `debug save`, `debug profile`, `debug bundle`, `host ls`, `host add`, `host create`, `host rekey`, `host rm`, `host set`, `host default`, `host show`, `host test`, `host upgrade`, `host doctor`, `host restore`, `host start`, `host stop`, `host status`, `host alerts`, `host alerts set`, `host alerts off`, `host alerts test`, `host alerts log`, `agents ls`, `agents install`, `agents login`, `secret set`, `config check`, `config keymap`, `config path`, `api schema` and `version`. `new` (without `--count`), `shell` and `resume` need `--detach` with `--json`, because an attached session owns the terminal. `doctor terminal --json` and `doctor keys --json` still need a terminal and write their control sequences away from stdout.

<!-- test: help (needs a host) -->
```sh
simstim ls --json
simstim new my-server --agent claude --detach --json
simstim ports my-server/app --json
simstim api schema session
```

Run `simstim api schema` to list every registered schema and its stability tier (covering `--json` command output as well as exec contracts such as [`provider_job`](../reference/schemas.md#provider_job) and [`alert_event`](../reference/schemas.md#alert_event)), or `simstim api schema <schema>` to print its Draft 2020-12 JSON Schema document. [Schemas](../reference/schemas.md) lists every shape and its properties, [decision 0068](../contributing/decisions/0068-api-stability-tiers.md) states the compatibility tiers, and [laptop hooks and plugins](hooks-and-plugins.md) shows how to automate client events with `[[hooks]]` or add `simstim-<name>` commands on `PATH`. CI compares every stable schema against the last release's stored baseline so breaking changes fail before release. For tools that want multiplexed calls, progress notifications and live event streams over one process without listening sockets, see the experimental [stdio JSON-RPC API](stdio-api.md) (`simstim api --stdio`). For AI assistants and MCP hosts over stdio, see the experimental [MCP server](mcp.md) (`simstim mcp`).

The JSON follows these rules, so a script keeps working from one release to the next:

- stdout gets one JSON value and nothing else, with one newline at its end.
- Each top-level object, and each object of a top-level array, has `"v": 1`.
- Keys are in `snake_case`. A map of your own data, such as a host's `labels`, keeps your keys.
- Terminal controls and hidden characters are escaped. Decoding the JSON keeps the exact original keys and values.
- A value that is not set is left out, and is never `null`. Two outputs keep their older form until the end of their old form: the sessions in `ls --json` give a zero time, `0001-01-01T00:00:00Z`, for a time that is not set, and the old keys of `host ls --json` give `null` for an empty value.
- A new release may add keys. It never renames a key or changes its type or its meaning, so ignore the keys you do not know.

A session that `new --detach --json` starts prints as one object, with its `host`, its `address` and every field that has a value. `show --json` prints a session in the same form, and so does `resume --detach --json`:

```json
{
  "v": 1,
  "address": "my-server/abcd2345",
  "agent": "claude",
  "alive": true,
  "cols": 120,
  "created_at": "2026-11-11T10:40:00Z",
  "cwd": "/home/dev/src/app",
  "host": "my-server",
  "host_version": "0.2.0",
  "id": "abcd2345",
  "name": "app",
  "rows": 36,
  "since": "2026-11-11T10:40:00Z",
  "source": "hooks",
  "state": "starting"
}
```

The `address` is always the host and the session's ID, never its name. A name can change, or come to mean another session, before your script uses it. An ID cannot. Live sessions on hosts with systemd cgroups also include `memory_current`, `memory_max` and `cpu_percent` in `ls --json` and `show --json`. Walled sessions also carry a `wall` object (`level`, `driver`, `version`, `floor`, `preset`, `package_managers`, `min_release_age`, and `downgraded_from` when downgraded) plus `ssh_keys`, `bound_secrets`, `exposed_secrets`, `profile`, `repo` and `unknown` when set.

The other commands print these shapes. Each object at the top also has `"v": 1`:

| Command | JSON |
| --- | --- |
| `ls` | An array with one object for each host: `host`, `sessions`, and `error` when the host did not answer |
| `stop` | The updated session object (`state: "stopped"`) |
| `wait`, `send` | The session object (`session`), with final state after `--until` or `--wait` |
| `rm` | `host`, `id`, `address`, `name`, `deleted`, plus `sessions` (multi-session sandbox) and kept-worktree fields when set ([`rm`](../reference/schemas.md#rm)). Requires `-y` |
| `rename` | `host`, `id`, `address`, `old_name` and `name` ([`rename`](../reference/schemas.md#rename)) |
| `pull` | `host`, `id`, `address`, `session`, `mode` (`branch`, `apply` or `conversation`), refs, `stat` and `conversation` ([`pull`](../reference/schemas.md#pull)). `apply_dirty` and `apply_conflict` errors carry `error.data` |
| `cp` | `direction` (`from_session` or `to_session`), `host`, `id`, `address`, `session`, `source`, `destination`, `files`, `size_bytes` and `skipped` ([`cp`](../reference/schemas.md#cp)) |
| `ssh-config` | `action` (`written` or `removed`), managed SSH paths and `~/.ssh/config` Include flags ([`ssh_config`](../reference/schemas.md#ssh_config)) |
| `prune` | An array with one object per host: `host`, `sessions`, `dry_run`, `removed_images` and `error` when set |
| `events` | Array of recent events, or with `--follow`, one compact JSON event object per line |
| `logs` | Array of redacted session log entries (`time`, `source`, `level`, `message`, `fields`), or with `--follow`, one compact JSON object per line ([`session_log`](../reference/schemas.md#session_log)) |
| `ports` | `host`, `session` (the name), `id`, and `ports`: each with `port`, `address`, `pid` and `process` |
| `policy ls` | `session`, `level`, `preset`, `unknown`, `hold`, `ask_open`, `rules` and `held` |
| `policy log` | Array of audit entries (or compact JSON lines with `--follow`), each with `time`, `event`, `door`, `session` and a structured `detail` object ([`policy_log`](../reference/schemas.md#policy_log)) |
| `image ls` | An array of stored microVM OCI image records (`ref`, `digest`, `platform_digest`, `arch`, `root_hash`, `size`, `converted_at`, `used_at`) |
| `doctor` | `checks`, each with `name`, `ok`, `detail` and `fix`, and `fixes`, each with `id`, `problem`, `action` and `command` |
| `doctor terminal` | `terminal`, `xtversion`, `advisories`, `term`, `colorterm`, `background` and `capabilities` ([`doctor_terminal`](../reference/schemas.md#doctor_terminal)) |
| `doctor keys` | One compact JSON object per line (NDJSON stream) with `kind`, `quoted`, `hex`, `text` and `release` ([`doctor_key`](../reference/schemas.md#doctor_key)) |
| `debug start`, `debug stop`, `debug save`, `debug profile`, `debug bundle` | Host debug state, trace or profile `path` and `size_bytes`, or bundle `path`, `size_bytes`, `files`, `replaced`, `left_out` and `notes` ([`debug_start`](../reference/schemas.md#debug_start), [`debug_stop`](../reference/schemas.md#debug_stop), [`debug_save`](../reference/schemas.md#debug_save), [`debug_profile`](../reference/schemas.md#debug_profile), [`debug_bundle`](../reference/schemas.md#debug_bundle)) |
| `host ls` | An array of hosts, with the keys of `hosts.toml`: `name`, `ssh`, `ssh_config`, `labels`, `provider`, `machine` and `secrets` |
| `host add` | Saved host details (`host`, `target`, `trusted`, `helper`, `helper_outcome`, `wall_floor`, `prepared`, `steps`, `agents`, plus `host_key`, `local`, `machine`, `root_step` and `root_step_script` when set; [`host_add`](../reference/schemas.md#host_add)) |
| `host create` | Created provider machine details (`host`, `provider`, `id`, `trusted`, `helper`, `helper_outcome`, `wall_floor`, `duration_ms`, `machine`, `steps`, `agents`, plus `root_step` and `root_step_script` when set; [`host_create`](../reference/schemas.md#host_create)) |
| `host rekey` | `host`, `replaced`, `old_fingerprints`, `new_fingerprints`, `trusted` and `reset_trusted` ([`host_rekey`](../reference/schemas.md#host_rekey)) |
| `host rm` | `host`, `action` (`forgot`, `destroyed`, `purged` or `purged_and_destroyed`), `forgot`, `destroyed`, `machine_kept`, `purged`, `removed_sessions`, `removed`, `kept`, `login_files`, `baseline_changed` and `rotate_secrets` ([`host_rm`](../reference/schemas.md#host_rm)) |
| `host set` | `host`, `changes` (`key`, `old`, `new`, `removed`), `trusted`, `wall_floor`, `idle_stop`, `drain` and `labels` ([`host_set`](../reference/schemas.md#host_set)) |
| `host show` | Host details: `reachable`, `trusted`, `wall_floor`, `session_count`, `info` (including `agent_versions`) and `sandbox` probe |
| `host test` | `host`, `connect_ms`, `round_trip_ms`, `path`, `verdict`, plus `samples` (with `--samples`) and `upload` (with `--speed`) |
| `host upgrade` | Helper and sandbox runtime install or verification status on the host |
| `host restore` | `host`, and `results`: each with `id`, `name`, `action` and `why` |
| `host start`, `host stop` | `host`, `action`, `state`, `provider` and `id` for a created machine, or `host`, `action` and `output` for a provider script ([`host_start`](../reference/schemas.md#host_start), [`host_stop`](../reference/schemas.md#host_stop)) |
| `host status` | `host`, `state`, `provider` and `id` for a host that `host create` made, or `host` and `output` with a provider script's output |
| `host alerts set` | `host`, `added` and updated `alerts` status and configuration ([`host_alerts_set`](../reference/schemas.md#host_alerts_set)) |
| `host alerts off` | `host` and `removed` ([`host_alerts_off`](../reference/schemas.md#host_alerts_off)) |
| `host alerts test` | `host`, `event`, `ok`, `failed` and per-destination `results`; exits 1 when any destination fails ([`host_alerts_test`](../reference/schemas.md#host_alerts_test)) |
| `config check` | Validation result: `ok`, `files`, `findings` (`path`, `line`, `column`, `severity`, `code`, `message`) and `layers` |
| `config path` | `dir`, `config` and `hosts` ([`config_path`](../reference/schemas.md#config_path)) |
| `agents install` | `host`, `agent`, `title`, `installed`, `started`, `reinstall`, plus `check` (already installed) or detached `session` ([`agent_install`](../reference/schemas.md#agent_install)) |
| `agents login` | A session object whose `address` is always `host/id`, plus `started` (`true` when the command started the login, `false` when one was already running) |
| `version` | `version`, `protocol` and `helper` |

The `address` is what other commands take, so a script can start a session, send a prompt, wait for the turn to finish and read the screen:

<!-- test: skip (a script that starts an agent) -->
```sh
address=$(simstim new my-server --agent claude --dir ~/src/app --detach --json | jq -r .address)
simstim send "$address" "run the tests and fix what fails" --wait idle --timeout 30m
simstim show "$address" --screen
```

## Read errors and exit codes

Every command exits with a code that says what kind of thing went wrong: 0 done, 1 failed, 2 wrong usage, 3 not found, 4 needs an answer, 5 refused, 124 timed out, and 130 cancelled. The [exit codes](../reference/exit-codes.md) page has the full table.

The error goes to stderr. With `--json`, stdout stays empty, and stderr gets the error as one JSON line, with the same exit code:

```json
{"v":1,"error":{"code":"host_not_found","kind":"not_found","message":"no host named \"my-servr\"","try":"simstim host add my-servr","exit":3}}
```

`try` is the next step, as in the `Try:` line. A mistyped command or flag also gets `suggestions`: the names that you may have meant.

When starting a session fails after the host has already saved an errored session record (for example because the command is not in the session's image), the errored record stays on the host so `simstim show <host>/<id>` explains why it failed, and `error.data` names the left session's `id` and `address` with `try` set to `simstim rm <host>/<id>`:

```json
{"v":1,"error":{"code":"start_failed","kind":"failed","message":"shell is not in the session's image docker.io/library/buildpack-deps:trixie-scm (not found on PATH). Errored session my-server/abcd2345 was left on my-server; inspect it with `simstim show my-server/abcd2345` or remove it with `simstim rm my-server/abcd2345`","try":"simstim rm my-server/abcd2345","exit":1,"data":{"id":"abcd2345","address":"my-server/abcd2345"}}}
```

<!-- test: skip (a script) -->
```sh
if ! simstim host test my-server --json >test.json 2>error.json; then
  jq -r .error.try error.json
fi
```

## Streams and colour

stdout gets data only: lists, details and JSON. Everything else goes to stderr: confirmations such as `Deleted app (abcd2345) on my-server.`, progress, warnings, questions and errors. A line that says that there is no data, such as `No hosts yet.` or `Nothing to restore on my-server.`, goes to stderr too. So `simstim ls > sessions.txt` writes only the list. To read the ID of a session that you start, use `new --detach --json`: the line `Started my-server/abcd2345` is a message, on stderr.

Colour and progress lines appear only on a terminal. Colour is also off with `--no-color`, with `NO_COLOR` set to any value, and with `TERM=dumb`. With `--json`, every line on stderr is JSON: warnings and notes, such as `debug on` or a skipped setup script, come as `{"v":1,"warning":{"code":…,"message":…}}`.

## Old names

A name or a form that changes keeps working for two releases or 12 months, whichever is longer, and prints a warning on stderr. With `--json`, the warning is one JSON line, before the result or the error:

```json
{"v":1,"warning":{"code":"old_keys","message":"\"host ls --json\" now prints its keys in snake_case too, such as \"ssh_config\" for \"SSHConfig\".","new":"snake_case keys","old":"the Go keys of \"host ls --json\"","until_date":"2027-11-11","until_version":"0.4.0"}}
```

These old forms work today:

| Old | New |
| --- | --- |
| `kill <address>` | `rm <address> -y` |
| `flip [<address>]` | `attach [<address>]` |
| `rm` with input off and without `-y`, which deletes | `rm -y`. After the end, `rm` without `-y` fails with exit code 4 |
| `host idle <host> <time>` | `host set <host> idle=<time>` |
| `host destroy <host>` | `host rm <host> --destroy` |
| `agents install --force` | `agents install --reinstall` |
| `host alerts set --token-cmd` | `host alerts set --token-command` |
| `new -d <folder>` | `new -C <folder>` (`-d` means `--detach` after the end) |
| `new --setup`, `new --no-setup` | `new --setup-script`, `new --no-setup-script` |
| `host alerts log -n <lines>` | `host alerts log --lines <lines>` |
| `-v` on the root command | `--version` |
| `host create --memory 8`, `--disk 40` (bare numbers) | `--memory 8G`, `--disk 40G` |
| The Go keys of `host ls --json` | The same keys in `snake_case` |

Each works until v0.4.0 and 11 November 2027, whichever comes later. `host ls --json` printed each host's keys as `Name`, `SSH` and `SSHConfig`. It now prints them in `snake_case` too, as `name`, `ssh` and `ssh_config`. Both forms print until v0.4.0 and 11 November 2027, whichever comes later. The 12 months start on the day of the release that adds the warning. Move your scripts to the `snake_case` keys. `host ls --json` prints the warning on every run, also when you have no hosts, so that a script learns of the change before it needs it.

## Next steps

- Stream live events and multiplexed calls over one process in [stdio JSON-RPC API](stdio-api.md).
- Inspect every JSON result shape in [schemas](../reference/schemas.md) and every exit code in [exit codes](../reference/exit-codes.md).
- React to client events on your laptop in [laptop hooks and plugins](hooks-and-plugins.md).
