# Get alerts from your sessions

Set up alerts when you leave an agent working and do not want to keep watching the terminal. Your host sends alerts directly whenever a session needs your input, finishes a long turn, hits its memory cap or fails — even with your laptop shut. Nothing leaves a host until you name a destination: an [ntfy](https://ntfy.sh) topic, a webhook (generic JSON, Slack, Discord or OpenTelemetry OTLP) or a command on the host.

![Flow from a sandboxed agent on your host through host alert delay and rate caps to ntfy, a webhook or a host command, reaching your phone so you can reply over SSH.](../images/alerts-and-phone.svg)

[Decision 0019](../contributing/decisions/0019-alerts-and-hooks.md) records the host alerts design. If you only want desktop notifications while your laptop is open (with no ntfy server or webhook), see [laptop notifications without an attach](#laptop-notifications-without-an-attach). For laptop-side shell commands triggered by client actions (`detach`, `pull`, `start`, `stop`, `rm`), see [laptop hooks and plugins](hooks-and-plugins.md).

## Walkthrough: send your first phone alert in one minute

### 1. Create a private ntfy topic

Install the [ntfy](https://ntfy.sh) app on your phone and subscribe to a topic with a long, random name. Anyone who knows the name of a public topic on `ntfy.sh` can read it, so treat the topic name like a password.

### 2. Point your host at the topic and send a test

<!-- test: help (changes host alert settings) -->
```sh
simstim host alerts set my-server --ntfy https://ntfy.sh/<your-topic>
simstim host alerts test my-server
```

Your phone receives `Test alert from my-server`. From then on, every session on `my-server` alerts you when it needs input, finishes a turn longer than one minute, nears or hits its memory cap, or fails. Programs that emit standard `OSC 7501` (`blocked`, `working`, `done`/`idle`) or `OSC 133` shell prompt marks trigger `needs_input` and `turn_done` alerts in the same way, even without a built-in agent profile.

Running sessions pick up alert changes at their next event. Any session started before your host helper supported alerts keeps its older helper and sends nothing until you restart it.

### 3. Check alert status and recent deliveries

Run `host alerts` to confirm the host's configuration and inspect the most recent deliveries:

<!-- test: help (needs a saved host) -->
```sh
simstim host alerts my-server
```

Before alerts are enabled, or after deliveries have run, `host alerts` prints the current status and recent delivery log:

```text
Alerts on my-server are off: there is no ~/.config/simstim/alerts.toml.
    Try: simstim host alerts set my-server --ntfy https://ntfy.sh/<your-topic>

Last deliveries:
  Dec 05 00:48:09  needs_input e2e-alert-ask    ✓ command, 1 ms
  Dec 05 00:48:14  failed      e2e-alert-fail   ✓ command, 2 ms
  Dec 05 01:42:48  test        alerts-test      ✓ command, 1 ms
```

## Laptop notifications without an attach

If your laptop is open and you do not want an external service, run `events --follow --notify` to turn `needs_input`, `turn_done` (for turns longer than `--min-turn`, default `1m`), `failed` and `oom` events from all saved hosts into native desktop notifications (`osascript` on macOS, `notify-send` on Linux):

<!-- test: help (starts a long-running event stream) -->
```sh
simstim events --follow --notify
simstim events my-server --follow --notify --min-turn 30s
```

It uses the same outbound SSH `events.watch` stream as `events --follow`: nothing listens on your laptop or host, and no third party sits in the middle. It reconnects automatically after network drops or sleep, picks up hosts added or removed in `hosts.toml`, and never wakes a stopped host.

Two built-in rules prevent duplicate notifications while you are already working:

- **Attached sessions are skipped automatically.** Every live `attach` or `run` process on your laptop holds a private lock file under `~/.local/state/simstim/attached/` until it detaches or exits. Notifications for that session stay quiet while you are attached, while notices about other sessions still arrive through OSC 777.
- **Presence file.** Pass `--presence-file /path/to/file`, or set `SIMSTIM_PRESENCE_FILE` or `CLAUDE_CLIENT_PRESENCE_FILE`. While that file exists, desktop notifications pause.

To start laptop notifications automatically when you log in, install the user service (a `launchd` LaunchAgent on macOS, or a `systemd --user` unit on Linux):

<!-- test: help (modifies login services) -->
```sh
simstim events --follow --notify --install
simstim events --follow --notify --uninstall
```

## Set up ntfy

- **Public `ntfy.sh` server:** use a long random topic name nobody can guess, as in the walkthrough above.
- **Self-hosted ntfy server or reserved topic:** pass `--token-command` with a local command that prints the access token (such as a keychain or password manager lookup). Your laptop runs the command, sends the token directly to the host, and never prints it:

<!-- test: help (changes host alert settings) -->
```sh
# macOS keychain
simstim host alerts set my-server --ntfy https://ntfy.example.com/agents \
  --token-command 'security find-generic-password -s ntfy-token -w'

# 1Password
simstim host alerts set my-server --ntfy https://ntfy.example.com/agents \
  --token-command 'op read op://Private/ntfy/token'
```

The token is stored only on the host in `~/.config/simstim/alerts.toml` (`mode 0600`). To keep the token in a separate file, edit `alerts.toml` by hand and set `token_file` (see [the alerts file](#the-alerts-file)); that file must also be `mode 0600`.

Alert tokens (`--token-command`) and destination URLs carrying credentials (such as Slack or Discord incoming webhooks, HTTP basic-auth userinfo or query-string tokens) are refused on untrusted hosts (`trusted = false`) before `--token-command` runs. Mark the host trusted first (`simstim host set <host> trusted=true`) only if you control `root` on it.

An ntfy alert uses the host name as its title and the event summary as its text, such as `auth-fix on my-server needs you`. Urgent or actionable events (`needs_input`, `failed`, `oom`, `memory`, `link_silent`, `model_budget`, `disk_full`, `egress_blocked`, `secret_minted`, `secret_exposed`, `secret_misuse`, `sandbox_error` and `health_degraded`) use `high` priority; other events use `default`. Set `priority` in `alerts.toml` to change this.

For SSH hosts whose `ssh -G` address is not loopback, `host alerts set --ntfy` also attaches a `click` link (such as `ssh://me@my-server`) so tapping the alert on your phone opens your SSH app straight to the host. Override it with `--click ssh://me@my-server:2222`, or pass `--click off` to omit it. See [answer from your phone](phone.md) for the phone picker and SSH app setup.

## Set up a webhook

A webhook receives an HTTP POST of the event as JSON (see [what is sent](#what-is-sent)). For Slack, Discord or an OpenTelemetry (OTLP/HTTP) log collector, select the matching format:

<!-- test: help (changes host alert settings) -->
```sh
simstim host alerts set my-server --webhook https://hooks.slack.com/services/… --format slack
simstim host alerts set my-server --webhook https://discord.com/api/webhooks/… --format discord
simstim host alerts set my-server --webhook http://127.0.0.1:4318/v1/logs --format otlp
```

With `format = "otlp"`, each alert is sent as an OTLP/HTTP JSON `ExportLogsServiceRequest` carrying the event fields as log record attributes.

A webhook URL is a secret: anyone who has it can post to your channel. It stays on the host, and `host alerts` displays only its beginning. If your webhook requires custom HTTP headers such as `Authorization`, add `headers` to `alerts.toml` by hand.

## Set up a host command

A command runs on the host with `sh -c`, in your home folder and login environment. It receives the event both as one compact JSON line on standard input and as environment variables:

| Variable | Value |
| --- | --- |
| `SIMSTIM_EVENT` | Event name, such as `needs_input` |
| `SIMSTIM_SUMMARY` | One-line human summary |
| `SIMSTIM_HOST` | Host name |
| `SIMSTIM_SESSION_ID`, `SIMSTIM_SESSION_NAME`, `SIMSTIM_SESSION_AGENT`, `SIMSTIM_SESSION_DIR` | Session details |
| `SIMSTIM_TIME` | Event time in RFC 3339, UTC |
| `SIMSTIM_EXIT_CODE`, `SIMSTIM_SIGNAL` | Exit status for `exited`, `failed` and `oom` |
| `SIMSTIM_DETAIL` | Agent's question (only when `detail = true`) |
| `SIMSTIM_DETAIL_FROM` | `guest` when `SIMSTIM_DETAIL` came from inside a walled sandbox |
| `SIMSTIM_REASON` | Why a sandbox stopped or failed, such as `max_run`, when set |
| `SIMSTIM_EVENT_VERSION` | Event format version (`1`) |

Examples:

<!-- test: help (changes host alert settings) -->
```sh
# Append every event to a file on the host.
simstim host alerts set my-server --command 'cat >> ~/agent-events.jsonl'

# Send a desktop notification on a Linux workstation.
simstim host alerts set my-server --add --command 'notify-send "$SIMSTIM_SUMMARY"'

# Post to Telegram using a bot token kept in a mode-0600 file.
simstim host alerts set my-server --add --command \
  'curl -s -d chat_id=12345 --data-urlencode "text=$SIMSTIM_SUMMARY" "https://api.telegram.org/bot$(cat ~/.telegram-token)/sendMessage"'
```

Event fields never enter the shell command line directly, so a session named `$(rm -rf ~)` stays plain text. Keep that safety in your own scripts: always double-quote variables (`"$SIMSTIM_SUMMARY"`) and never pass them to `eval` or `sh -c`. This matters most for `SIMSTIM_DETAIL`, which comes from the agent or a program inside the session: always treat it as untrusted data, never code.

Each command has 10 seconds to finish before the host stops it along with any child processes. Its truncated output goes into the delivery log.

## The alerts file

`host alerts set` writes `~/.config/simstim/alerts.toml` on the host with mode `0600`. You can also edit it directly. A file readable by other users is ignored (`chmod 600` it). Unknown keys fail validation so a typo never silences alerts silently.

```toml
events = ["needs_input", "turn_done", "failed", "oom", "memory"]  # omit for all default events
delay = "10s"               # how long needs_input waits before sending
min_turn = "60s"            # shortest turn that sends turn_done
detail = false              # include the agent's question in needs_input
quiet_when_typing = true    # drop needs_input if you typed during delay

[[destination]]
type = "ntfy"
url = "https://ntfy.example.com/agents"
token_file = "~/.config/ntfy-token"    # or token = "…"; not both
priority = "high"                      # 1 to 5, or min, low, default, high, urgent
click = "ssh://me@my-server"           # optional URI opened when tapping the alert

[[destination]]
type = "webhook"
url = "https://hooks.slack.com/services/…"
format = "slack"                       # json (default), slack, discord or otlp
events = ["failed", "oom"]             # limit this destination to specific events
headers = { X-Team = "agents" }

[[destination]]
type = "command"
run = "cat >> ~/agent-events.jsonl"
```

Destination URLs must start with `https://`; plain `http://` is allowed only for `localhost` and `127.0.0.1`. A host can hold up to 10 destinations.

The `host alerts set` flags map directly to those keys:

| Flag | Key |
| --- | --- |
| `--ntfy URL`, `--token-command CMD`, `--click URI\|auto\|off` | ntfy destination, token and optional click link |
| `--webhook URL`, `--format F` | webhook destination |
| `--command CMD` | command destination |
| `--events a,b` | `events` |
| `--delay 10s`, `--min-turn 60s` | `delay`, `min_turn` |
| `--detail` | `detail = true` (`--detail=false` turns it off) |
| `--add` | keep existing destinations and append this one |

Passing a destination flag without `--add` replaces the whole file. Omitting destination flags updates only the settings you pass.

## What is sent

| Event | When |
| --- | --- |
| `needs_input` | The agent waits for you (from its own hook or screen) longer than `delay` |
| `turn_done` | The agent finished a turn that ran longer than `min_turn` |
| `exited` | The program ended with exit code `0` |
| `failed` | The program ended with a non-zero exit code or a signal |
| `oom` | A process in the session hit its memory cap and was killed. When that process was the agent itself, `oom` replaces `failed` and carries `exit_code` and `signal`. A program that keeps running does not also emit `needs_input`. See [memory](memory.md) to raise the cap |
| `memory` | The session is approaching its memory cap, before the kernel kills anything |
| `link_silent` | Guest init inside a walled sandbox stopped sending heartbeats |
| `model_budget` | A walled session reached `network.model_budget` and its gateway began refusing model requests |
| `disk_full` | A walled session exceeded `sandbox.disk_max`, or the host dropped below 5% free disk space |
| `wall_downgraded` | A session started below its host's pinned `wall_floor` or with `--wall none --downgrade` |
| `egress_blocked` | A held outbound request is awaiting approval, or the model guard or registry gate refused a request (at most once a minute per session) |
| `secret_minted` | The egress gateway replaced a newly minted credential from a bound host with an in-memory sentinel |
| `secret_exposed` | A walled session started with one or more exposed secrets via `--expose` |
| `secret_misuse` | A sentinel went to the wrong host, a foreign credential went to a bound host, or a request used a decoy credential (`[sandbox] decoys`); bypasses the once-a-minute per-session limit |
| `sandbox_ready` | A sandbox started and its guest init responded |
| `sandbox_stopped` | A sandbox stopped via `stop`, idle stop or `sandbox.max_run` |
| `sandbox_error` | A sandbox failed to start or its wall exited unexpectedly |
| `health_degraded` | A host gained a new health problem |
| `health_recovered` | A host's last health problem cleared |
| `setup_done` | A repository setup or resume script exited with code `0` |
| `setup_failed` | A repository setup or resume script exited non-zero (`exit_code` holds the code; the agent still starts) |
| `started` | A session started, or `resume` started its agent again |
| `restored` | A session restarted automatically after a host reboot |
| `test` | `host alerts test` |

When `events` is omitted, every event above except `exited`, `started`, `restored` and `test` is enabled by default. Removing a session with `rm` or shutting down the host sends no event.

A session's end (`exited`, `failed`, or the `oom` that ended the agent itself) is never held back by the per-session once-a-minute limit ([keep the noise down](#keep-the-noise-down)). If a child process is OOM-killed and the agent itself is OOM-killed within the same minute, both `oom` alerts are sent, and only the second carries `exit_code` and `signal`. Child-process `oom` events are capped at one per minute per session.

When a session approaches its memory cap, it sends one `memory` alert — such as `api-tests on my-server is close to its memory cap (2.7 of 2.9 GiB)`. The session then waits for you without also sending `needs_input`. Another `memory` alert fires only after memory drops well below the cap. It goes out immediately even while you are typing and has its own once-a-minute cap. If you specify an `events` list in `alerts.toml`, include `memory` to receive it ([memory](memory.md#when-a-session-comes-close-to-its-cap), [decision 0026](../contributing/decisions/0026-end-and-memory-alerts.md)).

A JSON event looks like this:

```json
{
  "v": 1,
  "event": "failed",
  "host": "my-server",
  "session": {"id": "q3k7mz2a", "name": "api-tests", "agent": "codex", "dir": "/home/me/src/api"},
  "time": "2026-10-15T10:02:11Z",
  "exit_code": 2,
  "summary": "api-tests on my-server failed (exit 2)"
}
```

`exit_code` and `signal` appear only when the program ended. `detail` appears only when `detail = true` (`detail_from` is `"guest"` when it came from inside a walled sandbox), and `reason` appears when set on sandbox or health events. New fields may be added over time; `v` changes only if an existing field changes meaning or disappears. Run `simstim api schema alert_event` to inspect the Draft 2020-12 JSON Schema ([schemas reference](../reference/schemas.md#alert_event)).

## Privacy

- **Nothing leaves until you choose a destination.** There is no default service and no third-party relay.
- **The agent's question stays on the host** unless you turn on `detail`, because screen text can contain code, filenames or secrets. With `detail = true`, `needs_input` includes the agent's message or the last lines of its screen.
- **Tokens and webhook URLs stay on the host** in a mode-`0600` file. `host alerts` hides them and the delivery log prints only the start of each URL.
- **`ntfy.sh` is a public server.** Anyone who guesses your topic can read alerts. Use a long random topic, or host your own ntfy server with a token. Pass `--click off` if you do not want your host address or SSH username placed in the `Click` header.

## Keep the noise down

- `needs_input` waits `delay` (`10s` by default). If the session moves on or you type into it during that window, nothing is sent, so active keyboard sessions stay quiet. Set `quiet_when_typing = false` to change this.
- Each session sends at most one event of a given kind per minute. Session-ending events (`exited`, `failed`, or an agent-killing `oom`) and `secret_misuse` bypass this per-session limit.
- A host sends at most 20 events per minute across all sessions combined (including session endings).
- `turn_done` fires only after turns longer than `min_turn` (`60s` by default).
- Filter noise further by listing only the events you want globally in `events`, or per destination.

## When an alert does not arrive

Start with a test alert, which bypasses the delay and rate limits:

<!-- test: help (sends a test alert on a host) -->
```sh
simstim host alerts test my-server
simstim host alerts test my-server --event needs_input
```

Then inspect the delivery log, which also records why an alert was skipped:

<!-- test: help (needs a configured host) -->
```sh
simstim host alerts log my-server --lines 50
```

If a session never appears in the log at all, it may still be running an older host helper from before alerts existed; restart that session after upgrading the host.

| The log says | What to do |
| --- | --- |
| `not sent: the session moved on during the delay` | Nothing: you or the agent answered within `delay` |
| `not sent: someone typed into the session during the delay` | Nothing, or set `quiet_when_typing = false` |
| `not sent: this session sent one … in the last minute` | Nothing: the per-session rate limit applied |
| `config` with an error | Fix `alerts.toml`; `host alerts` shows the line and hint |
| `HTTP 401` or `HTTP 403` | The ntfy token or webhook URL is wrong |
| `cannot reach it` | The host has no network route to that address; use a `command` destination instead |
| `the command failed: exit status 127` | The command was not on `PATH`; pass its full path |

The log lives at `~/.local/state/simstim/alerts.log` on the host as newline-delimited JSON and keeps roughly 2 MiB of history.

## Turn alerts off

<!-- test: help (removes host alert settings) -->
```sh
simstim host alerts off my-server
```

This deletes `alerts.toml` on the host. Running sessions stop sending alerts at their next event.

## Next steps

- [Answer from your phone](phone.md) to set up one-tap SSH notifications and the phone session picker.
- [Laptop hooks and plugins](hooks-and-plugins.md) to trigger local commands on your laptop when you detach or pull.
- [Memory](memory.md) to adjust caps when `memory` or `oom` alerts fire.
