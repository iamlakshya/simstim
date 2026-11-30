---
status: accepted
date: 2026-11-30
---

# 0069 Experimental stdio JSON-RPC API

Applies [0066](0066-one-core-thin-adapters.md) (one core with thin adapters) and [0068](0068-api-stability-tiers.md) (API stability tiers). Preserves `AGENTS.md` rules 2 (byte-exact attach) and 4 (nothing listens).

## Context

Editors, scripts and orchestration tools often need to run several operations over one connection—listing hosts and sessions, starting detached sandboxes, reading plain-text screen snapshots, typing into sessions, stopping sessions and following live events—without spawning a new CLI process for every call. At the same time, the client must never open a listening TCP or Unix socket and must never intercept or proxy attached terminal bytes.

## Options

1. Add a local HTTP or Unix-socket daemon beside the CLI.
2. Require every integration to shell out to one CLI process per operation.
3. Add `simstim api --stdio`, a thin newline-delimited JSON-RPC 2.0 adapter over `internal/engine` reading stdin and writing stdout, shipped at the **Experimental** tier of [0068](0068-api-stability-tiers.md).

## Decision

Option 3. Ship `simstim api --stdio` as a thin adapter in `internal/stdioapi` over `internal/engine`:

- **Transport:** newline-delimited JSON-RPC 2.0 over stdin and stdout. Nothing listens on a network port or Unix socket. Stdout carries only JSON-RPC 2.0 messages, one compact JSON object per line with terminal-unsafe Unicode characters escaped.
- **Stability tier:** all initial methods and stdio-specific result and notification shapes are registered in `internal/schema` at the **Experimental** tier (`api_discover`, `api_progress`, `api_event`, `api_hosts`, `api_sessions`, `api_session_peek`, `api_events_watch`, `api_events_unwatch`), while reusing existing **Stable** schemas (`session`, `host_rm`, `host`, `host_sessions`, `event`, `error`) wherever they match.
- **Discovery:** `api.discover` returns client version, wire protocol version, `api_level` (`1`), `api_compatible` (`1`, the lowest level still served), `experimental: true`, every method's summary, tier, parameters, result schema name and ID, notifications, and the full schema version table.
- **Initial method set:** `api.discover`, `hosts.list`, `hosts.remove`, `sessions.list`, `sessions.show`, `sessions.peek`, `sessions.start`, `sessions.send`, `sessions.stop`, `events.watch` and `events.unwatch`, plus the `$/cancelRequest` client notification.
- **Errors and non-interactive answers:** protocol and parameter errors return standard JSON-RPC 2.0 codes (`-32700` to `-32603`), rejecting unknown parameter fields with `-32602`. Engine and host failures return `-32000` with `schema.Error` in `error.data`, preserving the same error codes, kinds, exit codes and `NeedsAnswerData` `field` metadata used by the CLI.
- **Progress and streaming:** long-running calls emit `api.progress` notifications with `request_id`. `events.watch` returns either a snapshot (`follow: false`) or a `subscription_id` (`follow: true`) that streams `events.event` notifications until cancelled by `events.unwatch` or EOF.
- **Security and resource bounds:**
  - Live terminal attach stays outside the API; `sessions.start` always starts detached and does not accept wall-downgrade parameters.
  - `hosts.remove` runs non-interactively through `internal/engine.RemoveHost`, returning `-32000` (`needs_answer`, `field: "confirm"`) when `destroy` or `purge` omits a matching host confirmation.
  - Read operations (`hosts.list`, `sessions.list`, `sessions.show`, `sessions.peek` and multi-host `events.watch`) do not wake stopped hosts.
  - `sessions.peek` marks its returned screen lines `untrusted: true`.
  - Inbound lines are bounded to 4 MiB, concurrent in-flight requests to 16 and concurrent event subscriptions to 16.

## Consequences

- Good, because editors and automation tools get a typed, self-describing, multiplexed API over one process with zero listening sockets and one shared core in `internal/engine`.
- Good, because shipping at the **Experimental** tier lets method shapes and parameters settle through real use before promotion to **Stable** under [0068](0068-api-stability-tiers.md).
- Bad, because callers that need an interactive terminal session must still launch `simstim attach` directly in a real terminal rather than tunnelling terminal bytes through JSON-RPC.
