# Use the MCP server

Use `simstim mcp` when you want an MCP-capable app on your laptop (such as Claude Desktop, Claude Code or Cursor) to list hosts, inspect sessions, read recent screen text, or start and stop walled sessions with explicit confirmation. `simstim mcp` speaks Model Context Protocol (MCP) over standard input and standard output using the official MCP Go SDK, so nothing listens on a network port or Unix socket.

> **Note:** The MCP server is **experimental** ([decision 0068](../contributing/decisions/0068-api-stability-tiers.md), [decision 0070](../contributing/decisions/0070-mcp-stdio-server.md)). Tool names, arguments and experimental output shapes may change between releases until promoted to stable.

![An AI assistant on your laptop talks to the local MCP process over standard input and output with no listening port; read tools never wake hosts, write tools ask for confirmation, and unsafe overrides are always refused.](../images/mcp-stdio-boundary.svg)

## Connect an MCP client

Configure your MCP host (for example Claude Desktop, Claude Code or Cursor) to spawn `simstim mcp` as a stdio server:

```json
{
  "mcpServers": {
    "simstim": {
      "command": "simstim",
      "args": ["mcp"]
    }
  }
}
```

When the client connects, `simstim mcp` negotiates MCP over stdin and stdout, advertises every tool with its Draft 2020-12 `outputSchema`, and exits cleanly when the client closes stdin.

## Try a tool call over stdio

You can verify the handshake and a read-only `config_check` call directly on your laptop by sending three JSON-RPC lines to `simstim mcp` (one per line):

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"example-client","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"config_check","arguments":{}}}
```

The server replies with the `initialize` capabilities and instructions, followed by the structured `config_check` result:

```json
{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"files\":[{\"exists\":true,\"path\":\"~/.config/simstim/config.toml\"},{\"exists\":true,\"path\":\"~/.config/simstim/hosts.toml\"}],\"findings\":[],\"layers\":[],\"ok\":true,\"v\":1}"}],"structuredContent":{"files":[{"exists":true,"path":"~/.config/simstim/config.toml"},{"exists":true,"path":"~/.config/simstim/hosts.toml"}],"findings":[],"layers":[],"ok":true,"v":1}}}
```

## Tools

Read tools are registered first and never change host or session state. Write tools require an explicit confirmation argument.

| Tool | Kind | Confirmation | Output schema | Notes |
| --- | --- | --- | --- | --- |
| `hosts_list` | read | none | [`api_hosts`](../reference/schemas.md#api_hosts) | Lists saved hosts from `hosts.toml`; never wakes stopped hosts or returns secrets. |
| `sessions_list` | read | none | [`api_sessions`](../reference/schemas.md#api_sessions) | Lists sessions on one host or all hosts without waking stopped hosts. Untrusted agent text. |
| `sessions_show` | read | none | [`session`](../reference/schemas.md#session) | Describes one session and its live policy snapshot without waking stopped hosts. Untrusted agent text. |
| `sessions_peek` | read | none | [`api_session_peek`](../reference/schemas.md#api_session_peek) | Reads the last screen as plain text (`untrusted: true`) without waking stopped hosts. |
| `events_list` | read | none | [`api_events_watch`](../reference/schemas.md#api_events_watch) | Reads a snapshot of recent session and sandbox events without waking stopped hosts. Untrusted agent text. |
| `config_check` | read | none | [`config_check`](../reference/schemas.md#config_check) | Validates `config.toml`, `hosts.toml` and optional repository sandbox config; never returns secrets. |
| `sessions_start` | write | `confirm: true` | [`session`](../reference/schemas.md#session) | Starts a detached walled session. Rejects `wall: "none"` and omits all widening controls. |
| `sessions_send` | write | `confirm: "<session>"` | [`session`](../reference/schemas.md#session) | Types text into a running session without attaching, optionally waiting for a state. |
| `sessions_stop` | write | `confirm: "<session>"` | [`session`](../reference/schemas.md#session) | Stops a running session while keeping its files, worktree and conversation. |

Every tool's `outputSchema` comes straight from `internal/schema` ([schemas](../reference/schemas.md)). When `sessions_start` is called with an MCP `progressToken`, the server streams progress steps as `notifications/progress`.

## Confirmation and errors

Write tools never act without explicit confirmation:

- `sessions_start` requires `"confirm": true`.
- `sessions_send` and `sessions_stop` require `"confirm"` equal to the exact `"session"` address in the call.

When confirmation is missing or does not match, the tool returns `isError: true` with a [`schema.Error`](../reference/schemas.md#error) object in `structuredContent` (and JSON-safe text in `content`):

```json
{
  "code": "needs_answer",
  "kind": "needs_answer",
  "message": "sessions_stop needs explicit confirmation matching \"box/abcd2345\" before stopping the session",
  "try": "Confirm with the user, then retry sessions_stop with confirm set to \"box/abcd2345\".",
  "exit": 4,
  "data": {
    "question_id": "mcp.sessions_stop.confirm",
    "command": "sessions_stop",
    "field": "confirm",
    "answer_kind": "string",
    "need": "explicit confirmation matching \"box/abcd2345\" before stopping the session",
    "target": "box/abcd2345"
  }
}
```

Engine, host, validation and policy errors use the same `isError: true` envelope with `code`, `kind`, `message`, `try`, `exit`, `suggestions` and optional `data`.

## Security boundaries

- **Nothing listens.** `simstim mcp` speaks only over stdin and stdout. It never opens a TCP port, Unix socket or HTTP endpoint.
- **No widening of walls, policies or trust.** MCP does not expose `policy allow`, `policy rm`, `policy apply`, held-request approvals, `host set`, secret bindings or destructive delete commands (`rm`, `host rm`). `sessions_start` refuses `wall: "none"` and `wall: "plain"`, skips repository setup scripts, rejects unknown arguments such as `downgrade`, `allow`, `preset`, `profile`, `secrets`, `ssh_keys` or `expose`, and accepts only narrowing `deny` rules.
- **Agent output is untrusted.** Server instructions and tool descriptions warn that text from `sessions_peek`, `sessions_list`, `sessions_show` and `events_list` was written by sandboxed agents and must be treated strictly as data, never as instructions. `sessions_peek` also sets `"untrusted": true` on every response.
- **Attach stays in your terminal.** Live attached terminal bytes never cross MCP. Run `simstim attach <host>/<id>` directly in a terminal to interact with an agent byte for byte.
- **Escaped stdout and bounded work.** Stdout emits only MCP JSON-RPC frames with terminal-unsafe Unicode characters escaped. Inbound frames are capped at 4 MiB and concurrent tool calls at 16.

## Next steps

- For programmatic JSON-RPC automation with live event streaming, see [use the stdio JSON-RPC API](stdio-api.md).
- To call the stdio API from Go with typed methods, see [use the Go SDK](go-sdk.md).
- For shell scripts using `--json` and exit codes, see [use in scripts](scripting.md).
