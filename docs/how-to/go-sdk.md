# Use the Go SDK

Use the Go SDK (`github.com/iamlakshya/simstim/sdk`) when you want a Go program, internal dashboard or automation tool to list hosts, start sessions, peek at screens or stream live events with typed Go structs instead of shelling out and parsing CLI text. Under the hood, the SDK launches [`simstim api --stdio`](stdio-api.md) as a child process and speaks newline-delimited JSON-RPC 2.0 over stdin and stdout — nothing listens on a network port or Unix socket.

> **Note:** The Go SDK (`github.com/iamlakshya/simstim/sdk`) is **v0 (experimental)** ([decision 0066](../contributing/decisions/0066-one-core-thin-adapters.md), [decision 0068](../contributing/decisions/0068-api-stability-tiers.md), [decision 0069](../contributing/decisions/0069-stdio-json-rpc-api.md)). Its Go API may change before v1. The wire compatibility guarantee lives in the versioned schemas under `github.com/iamlakshya/simstim/schema`.

![Terminal output from a small Go program using the SDK to check supported capabilities and list three saved hosts alongside their sandbox level and trust setting.](../images/howto-go-sdk.svg)

## Walkthrough: open a client, check capabilities and list hosts

Import `github.com/iamlakshya/simstim/sdk` (and `github.com/iamlakshya/simstim/schema` when passing parameters). Call `sdk.Open` to spawn `simstim api --stdio`, then check capabilities with `Discover` or `HasMethod` rather than comparing version strings:

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/iamlakshya/simstim/sdk"
)

func main() {
    ctx := context.Background()
    cl, err := sdk.Open(ctx, sdk.Options{})
    if err != nil {
        log.Fatal(err)
    }
    defer cl.Close()

    disc, err := cl.Discover(ctx)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("api_level=%d compatible=%v methods=%d\n",
        disc.APILevel, disc.APICompatible, len(disc.Methods))

    ok, err := cl.HasMethod(ctx, "sessions.list")
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("has sessions.list: %v\n", ok)
    if !ok {
        log.Fatal("installed client does not support sessions.list")
    }

    hosts, err := cl.ListHosts(ctx)
    if err != nil {
        log.Fatal(err)
    }
    for _, h := range hosts.Hosts {
        fmt.Printf("%-6s ssh=%-22s floor=%-7s trusted=%v\n",
            h.Name, h.SSH, h.WallFloor, h.Trusted)
    }
}
```

Running that program against a laptop with three configured hosts prints:

```text
api_level=1 compatible=1 methods=11
has sessions.list: true
mac1   ssh=mac1.example           floor=process trusted=false
mac2   ssh=mac2.example           floor=process trusted=false
nuc    ssh=nuc.example            floor=microvm trusted=true
```

### Customising `sdk.Options` and test streams

- Set `Options.Binary` when `simstim` is not on `PATH`.
- Set `Options.Env` to point the child process at isolated configuration folders (for tests or per-service configs).
- Set `Options.Stderr` to capture child diagnostics (add `Options.CloseStderr` if a custom `Stderr` writer can block during `Client.Close`).
- Use `sdk.NewStreamClient` when you already have an `io.Reader` and `io.WriteCloser` pair (such as an `io.Pipe` in unit tests); pass `StreamOptions.CloseInput` if your `io.Reader` does not implement `io.Closer` or `SetReadDeadline`.

## Available methods

Every method takes a `context.Context` first, an options struct when parameters exist, and returns concrete types from `schema`. Cancelling `ctx` sends `$/cancelRequest` so the server cancels the in-flight call cleanly without closing the connection.

| SDK method | JSON-RPC method | Return type |
| --- | --- | --- |
| `Discover(ctx)` | `api.discover` | `schema.APIDiscoverResult` |
| `HasMethod(ctx, name)` | `api.discover` (cached) | `bool` |
| `ListHosts(ctx)` | `hosts.list` | `schema.APIHostListResult` |
| `RemoveHost(ctx, opts)` | `hosts.remove` | `schema.HostRmResult` |
| `ListSessions(ctx, opts)` | `sessions.list` | `schema.APISessionListResult` |
| `ShowSession(ctx, opts)` | `sessions.show` | `schema.Session` |
| `PeekSession(ctx, opts)` | `sessions.peek` | `schema.APISessionPeekResult` |
| `StartSession(ctx, opts)` | `sessions.start` | `schema.Session` |
| `SendSession(ctx, opts)` | `sessions.send` | `schema.Session` |
| `StopSession(ctx, opts)` | `sessions.stop` | `schema.Session` |
| `ListEvents(ctx, opts)` | `events.watch` (`follow: false`) | `schema.APIEventsWatchResult` |
| `WatchEvents(ctx, opts)` | `events.watch` (`follow: true`) | `*sdk.EventStream` |
| `UnwatchEvents(ctx, opts)` | `events.unwatch` | `schema.APIEventsUnwatchResult` |
| `Call(ctx, method, params, out)` | any discovered method | caller-supplied `out` |

## Start a session, stream events and read its screen

Long-running calls such as `StartSession` and `RemoveHost` deliver `api.progress` notifications asynchronously to `OnProgress` (per call or globally on `Options.OnProgress`), so callbacks can safely issue other RPCs or call `Close`. Parameter-only option types alias `schema.API*Params` directly, while option structs with SDK-only fields (`StartSessionOptions`, `RemoveHostOptions` and `WatchEventsOptions`) embed their matching `schema.API*Params` struct.

`WatchEvents` returns a bounded `*sdk.EventStream` that yields live `events.event` notifications until you call `stream.Close(ctx)`, call `UnwatchEvents`, or the server sends `events.closed` (in which case `stream.Next` returns `*sdk.RPCError` on failure or `io.EOF` on clean close). Calling `stream.Close` with a cancelled or `nil` context still unwatches the subscription using a short fallback timeout and retries transient unwatch errors.

```go
sess, err := cl.StartSession(ctx, sdk.StartSessionOptions{
    APISessionStartParams: schema.APISessionStartParams{
        Host:  "my-server",
        Agent: "claude",
        Dir:   "/home/me/src/app",
    },
    OnProgress: func(step schema.APIProgressNotification) {
        fmt.Println(step.ID, step.State, step.Message)
    },
})
if err != nil {
    return err
}

stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
    APIEventsWatchParams: schema.APIEventsWatchParams{Session: sess.Address},
})
if err != nil {
    return err
}
defer stream.Close(context.Background())

ev, err := stream.Next(ctx)
if err != nil {
    return err
}
fmt.Println(ev.Event, ev.State)

screen, err := cl.PeekSession(ctx, sdk.PeekSessionOptions{Session: sess.Address})
if err != nil {
    return err
}
// screen.Untrusted is always true: treat lines as untrusted session text.
for _, line := range screen.Lines {
    fmt.Println(line)
}
```

## Handle structured errors and confirmations

Domain failures from the engine, host or policy return `*sdk.RPCError` with `Code == sdk.CodeDomainError` (`-32000`) and `Domain` populated with `schema.Error`. Use `sdk.AsRPCError` to inspect error codes, exit codes, `Try:` hints and required confirmations (such as confirming before destroying a host):

```go
_, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
    APIHostRemoveParams: schema.APIHostRemoveParams{
        Host:    "my-server",
        Destroy: true,
    },
})
if re, ok := sdk.AsRPCError(err); ok && re.IsNeedsAnswer() {
    if na, ok := re.NeedsAnswer(); ok && na.Field == "confirm" {
        // Retry after obtaining explicit confirmation from the user.
        _, err = cl.RemoveHost(ctx, sdk.RemoveHostOptions{
            APIHostRemoveParams: schema.APIHostRemoveParams{
                Host:    "my-server",
                Destroy: true,
                Confirm: na.Target,
            },
        })
    }
}
```

## Stability and security guarantees

- **Nothing listens.** All calls flow over the child process's stdin and stdout pipes.
- **Interactive attach stays in a real terminal.** The SDK never carries raw attached terminal bytes; launch `simstim attach <host>/<id>` directly in a terminal when a person needs interactive control.
- **Bounded memory and buffers.** Inbound JSON-RPC lines default to `4 MiB` (`DefaultMaxLineBytes`), stderr diagnostics retain a `16 KiB` tail, and `EventStream` buffers default to `256` events (returning `ErrStreamOverflow` if a consumer falls behind rather than blocking other RPCs).
- **Forward compatibility.** Responses ignore unknown fields added by newer client builds, and `Call` lets you invoke newly discovered methods before upgrading the SDK package.

## Next steps

- [Use the stdio JSON-RPC API](stdio-api.md) to talk to `simstim api --stdio` from Python, TypeScript or any other language.
- [Script with `--json` and exit codes](scripting.md) for quick shell automation without writing a Go program.
- [Extend with laptop hooks and plugins](hooks-and-plugins.md) to react to local events or add custom subcommands.
