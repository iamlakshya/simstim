# Use the stdio JSON-RPC API

Use this guide when you are building an editor extension, dashboard or orchestration tool that wants to start sessions, stream live events and receive progress updates through **one** persistent child process — without opening any network port or spawning a new CLI process for every call.

![A parent tool spawns simstim api --stdio as a child process and exchanges newline-delimited JSON-RPC 2.0 requests on stdin and replies plus notifications on stdout, with zero listening ports.](../images/stdio-api-framing.svg)

`simstim api --stdio` exposes an experimental **JSON-RPC 2.0** server (a simple request/response protocol over JSON) on standard input (`stdin`) and standard output (`stdout`). Nothing listens on a network port or Unix socket. The server reads one compact JSON object per line on stdin and writes one compact JSON object per line on stdout.

> [!NOTE]
> The stdio JSON-RPC API is **experimental** ([decision 0068](../contributing/decisions/0068-api-stability-tiers.md), [decision 0069](../contributing/decisions/0069-stdio-json-rpc-api.md)). Its methods and stdio-specific result shapes are marked `experimental` in `api.discover` and `simstim api schema`, and may change between releases until promoted to stable.

## Start the server and discover methods

Start `simstim api --stdio` as a child process and pipe newline-delimited JSON-RPC 2.0 requests into stdin. Call `api.discover` first to inspect the available methods, their parameters and the schema versions. Check for the method name you need rather than comparing version strings.

<!-- test: help (reads JSON-RPC lines from stdin) -->
```sh
printf '{"jsonrpc":"2.0","id":1,"method":"api.discover"}\n' | simstim api --stdio
```

When stdin reaches EOF, the server stops reading new requests, lets in-flight requests finish and write their replies, and then exits.

The response on stdout is one JSON line (formatted below for reading) whose `result` matches the [`api_discover`](../reference/schemas.md#api_discover) schema — real output from the current build:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "v": 1,
    "version": "0.1.3-0.20261205010629-974d83fb004b",
    "protocol": "1.0",
    "api_level": 1,
    "api_compatible": 1,
    "experimental": true,
    "methods": [
      {
        "name": "api.discover",
        "summary": "Describe client version, capability level, methods and schema versions.",
        "tier": "experimental",
        "experimental": true,
        "kind": "read",
        "result_schema": "api_discover",
        "result_schema_id": "https://simstim.dev/schemas/v1/api_discover.schema.json"
      }
    ],
    "schemas": {
      "api_discover": 1,
      "session": 1
    }
  }
}
```

Next, call `hosts.list` to list your saved hosts in canonical `snake_case` form without waking any stopped host:

<!-- test: skip (pipes a JSON-RPC line into simstim api --stdio) -->
```sh
printf '{"jsonrpc":"2.0","id":2,"method":"hosts.list"}\n' | simstim api --stdio
```

## Methods

Every method takes a single JSON object as `params` (or omits `params` when none are required). Unknown parameter fields are rejected with JSON-RPC error `-32602`.

| Method | Kind | Key parameters | Result schema |
| --- | --- | --- | --- |
| `api.discover` | `read` | none | [`api_discover`](../reference/schemas.md#api_discover) |
| `hosts.list` | `read` | none | [`api_hosts`](../reference/schemas.md#api_hosts) |
| `hosts.remove` | `mutate` | `host` (required), `destroy`, `purge`, `force`, `confirm`, `delete_logins`, `root_step` | [`host_rm`](../reference/schemas.md#host_rm) |
| `sessions.list` | `read` | `host`, `limit` | [`api_sessions`](../reference/schemas.md#api_sessions) |
| `sessions.show` | `read` | `session` (required) | [`session`](../reference/schemas.md#session) |
| `sessions.peek` | `read` | `session` (required), `max_bytes` | [`api_session_peek`](../reference/schemas.md#api_session_peek) |
| `sessions.start` | `mutate` | `host`, `agent`, `agent_args`, `argv`, `dir`, `mkdir`, `name`, `worktree`, `base`, `inline`, `task`, `remove_on_exit`, `wall`, `preset`, `profile`, `allow`, `deny`, `image`, `cpus`, `memory`, `secrets`, `ssh_keys`, `setup_script`, `cols`, `rows` | [`session`](../reference/schemas.md#session) |
| `sessions.send` | `mutate` | `session` (required), `text` (required), `no_enter`, `wait`, `timeout` | [`session`](../reference/schemas.md#session) |
| `sessions.stop` | `mutate` | `session` (required) | [`session`](../reference/schemas.md#session) |
| `events.watch` | `stream` | `host`, `session`, `follow`, `limit` | [`api_events_watch`](../reference/schemas.md#api_events_watch) |
| `events.unwatch` | `stream` | `subscription_id` (required) | [`api_events_unwatch`](../reference/schemas.md#api_events_unwatch) |

Run `simstim api schema <schema>` to print the Draft 2020-12 JSON Schema for any result or notification shape ([schemas](../reference/schemas.md)). Ignore any extra keys added in later releases.

## Progress, live events and cancellation

Long-running calls such as `sessions.start` and `hosts.remove` emit `api.progress` server notifications while they run. Each notification matches [`api_progress`](../reference/schemas.md#api_progress) and carries the `request_id` of the active call.

To read past events as a snapshot, call `events.watch` with `"follow": false`. To stream live events, call `events.watch` with `"follow": true`. The server replies with a `subscription_id` first, then emits `events.event` notifications matching [`api_event`](../reference/schemas.md#api_event) until you call `events.unwatch`, close stdin, or the upstream watch ends:

```json
{"jsonrpc":"2.0","id":2,"method":"events.watch","params":{"host":"my-vps","follow":true}}
{"jsonrpc":"2.0","id":2,"result":{"v":1,"following":true,"subscription_id":"sub-1"}}
{"jsonrpc":"2.0","method":"events.event","params":{"v":1,"subscription_id":"sub-1","event":{"v":1,"event":"state_changed","host":"my-vps","session":"abcd2345","time":"2026-11-30T12:00:00Z","state":"idle"}}}
{"jsonrpc":"2.0","id":3,"method":"events.unwatch","params":{"subscription_id":"sub-1"}}
```

If a live `events.watch` stream ends on the server without `events.unwatch` (for example after an upstream host error or clean EOF), the server emits one `events.closed` notification matching [`api_events_closed`](../reference/schemas.md#api_events_closed), carrying a structured `error` object when the watch failed.

When `host` is omitted in `sessions.start`, the server resolves profile and repository `sandbox.host` rules and fails over across candidate lists through the shared engine. In `sessions.send`, `text` must be provided as a string (pass `""` to send only Enter).

To cancel an in-flight request without closing the stream, send a `$/cancelRequest` notification naming its request ID:

```json
{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":42}}
```

Closing stdin stops live `events.watch` streams without cancelling in-flight requests. The server waits for active requests to finish and write their replies (bounded by each request's timeout and a 30-minute drain cap), then exits. Sending `SIGINT` or `SIGTERM` interrupts stdin reading, cancels active requests and subscriptions, and aborts blocked stdout writes at once.

## Errors and required confirmations

Protocol and parameter mistakes return standard JSON-RPC 2.0 error codes with a `Try:` hint: `-32700` (parse error), `-32600` (invalid request, duplicate in-flight request ID, malformed object without `id` or oversized line), `-32601` (unknown method), `-32602` (invalid or unknown parameter) and `-32603` (internal error).

Engine, host and policy failures return JSON-RPC error code `-32000` with `error.data` holding the same [`error`](../reference/schemas.md#error) object used by `--json` commands (`code`, `kind`, `message`, `try`, `exit`, `suggestions` and optional `data`). When all 16 request slots are busy, new requests fail immediately with `-32000` `server_busy` so `$/cancelRequest` never blocks. Responses that exceed the 4 MiB frame cap return `-32000` `response_too_large`.

When an action needs confirmation—for example `hosts.remove` with `"destroy": true` and no `"confirm"`—the server returns `-32000` with `kind: "needs_answer"`, `exit: 4`, and `error.data.data.field` naming the field to supply when retrying:

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "error": {
    "code": -32000,
    "message": "host rm needs the host's name to delete my-vps, and input is off",
    "data": {
      "code": "needs_answer",
      "kind": "needs_answer",
      "message": "host rm needs the host's name to delete my-vps, and input is off",
      "try": "simstim host rm --confirm my-vps",
      "exit": 4,
      "data": {
        "question_id": "host.rm.destroy",
        "command": "host rm",
        "field": "confirm",
        "flag": "--confirm",
        "answer_kind": "string",
        "target": "my-vps"
      }
    }
  }
}
```

## Security rules and limits

- **Nothing listens.** All traffic flows over stdin and stdout of the spawned process.
- **Attach stays on your terminal.** The API never carries live attached terminal bytes. Launch `simstim attach <host>/<id>` directly in a terminal when you need to interact with an agent.
- **No wall downgrades or exposed secrets.** `sessions.start` always starts detached and rejects `downgrade` and `expose` parameters. Hosts whose floor refuses unwalled sessions return `-32000` with `code: "wall_floor"` (`exit: 5`).
- **Reads do not wake stopped hosts.** `hosts.list`, `sessions.list`, `sessions.show`, `sessions.peek` and `events.watch` never start a stopped provider machine.
- **Screen snapshots are untrusted.** `sessions.peek` renders plain-text screen lines and sets `"untrusted": true` because the session or agent wrote that text.
- **Escaped stdout and bounded work.** Stdout writes only newline-delimited JSON-RPC 2.0 objects with terminal-unsafe Unicode characters escaped. Inbound and outbound lines are capped at 4 MiB (with bounded resynchronisation drain on oversized input), concurrent in-flight requests at 16, and concurrent `events.watch` subscriptions at 16.

## Next steps

- Call the same API with typed Go helpers instead of writing framing by hand in [the Go SDK](go-sdk.md).
- Connect AI assistants over MCP instead in [MCP server](mcp.md).
- Inspect every JSON result shape in [schemas](../reference/schemas.md) or run shell scripts with `--json` in [use in scripts](scripting.md).
