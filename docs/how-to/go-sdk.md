# Use the Go SDK

The `sdk` package gives Go programs a typed v0 client over [`simstim api --stdio`](stdio-api.md). It spawns `simstim api --stdio` as a child process and speaks newline-delimited JSON-RPC 2.0 over stdin and stdout. Nothing listens on a network port or Unix socket.

> [!NOTE]
> The Go SDK (`github.com/iamlakshya/simstim/sdk`) is **v0 (experimental)** ([decision 0066](../contributing/decisions/0066-one-core-thin-adapters.md), [decision 0068](../contributing/decisions/0068-api-stability-tiers.md), [decision 0069](../contributing/decisions/0069-stdio-json-rpc-api.md)). Its Go API may change before v1. The compatibility promise lives in the versioned wire schemas under `github.com/iamlakshya/simstim/schema`.

## Open a client and check capabilities

Import `github.com/iamlakshya/simstim/sdk` and `github.com/iamlakshya/simstim/schema`. Call `sdk.Open` to start `simstim api --stdio`, and check `HasMethod` for the method you need rather than comparing version strings.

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

    ok, err := cl.HasMethod(ctx, "sessions.list")
    if err != nil {
        log.Fatal(err)
    }
    if !ok {
        log.Fatal("installed client does not support sessions.list")
    }

    hosts, err := cl.ListHosts(ctx)
    if err != nil {
        log.Fatal(err)
    }
    for _, h := range hosts.Hosts {
        fmt.Println(h.Name, h.SSH)
    }
}
```

Set `Options.Binary` when the client binary is not on `PATH`, `Options.Env` to point at isolated configuration directories, and `Options.Stderr` to mirror child diagnostics (with `Options.CloseStderr` if a custom `Stderr` writer can block during `Client.Close`). Use `sdk.NewStreamClient` when you already have an `io.Reader` and `io.WriteCloser` pair (such as an `io.Pipe` in tests); pass `StreamOptions.CloseInput` if your `io.Reader` does not implement `io.Closer` or `SetReadDeadline`.

## Methods

Every method takes a `context.Context` first, an options struct when parameters exist, and returns concrete types from `schema`. Cancelling `ctx` sends `$/cancelRequest` so the server cancels the in-flight call without closing the connection.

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

## Start a session, read its screen and follow events

Long-running calls such as `StartSession` and `RemoveHost` deliver `api.progress` notifications asynchronously to `OnProgress` (per call or globally on `Options.OnProgress`), so callbacks may safely issue other RPCs or call `Close`. Parameter-only options types alias `schema.API*Params` directly, while options structs with SDK-only fields (`StartSessionOptions`, `RemoveHostOptions` and `WatchEventsOptions`) embed their matching `schema.API*Params` struct.

`WatchEvents` returns a bounded `*sdk.EventStream` that reads live `events.event` notifications until you call `stream.Close(ctx)`, call `UnwatchEvents`, or the server sends `events.closed` (in which case `stream.Next` returns `*sdk.RPCError` on failure or `io.EOF` on clean end). Calling `stream.Close` with a cancelled or `nil` context still unwatches the subscription with a short fallback timeout, and retries if a transient unwatch error occurs.

```go
sess, err := cl.StartSession(ctx, sdk.StartSessionOptions{
    APISessionStartParams: schema.APISessionStartParams{
        Host:  "my-vps",
        Agent: "claude",
        Dir:   "/home/dev/app",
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

Domain failures from the engine, host or policy return `*sdk.RPCError` with `Code == sdk.CodeDomainError` (`-32000`) and `Domain` populated with `schema.Error`. Use `sdk.AsRPCError` to inspect error codes, exit codes, `Try:` hints and required confirmations:

```go
_, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
    APIHostRemoveParams: schema.APIHostRemoveParams{
        Host:    "my-vps",
        Destroy: true,
    },
})
if re, ok := sdk.AsRPCError(err); ok && re.IsNeedsAnswer() {
    if na, ok := re.NeedsAnswer(); ok && na.Field == "confirm" {
        // Retry after obtaining explicit confirmation from the user.
        _, err = cl.RemoveHost(ctx, sdk.RemoveHostOptions{
            APIHostRemoveParams: schema.APIHostRemoveParams{
                Host:    "my-vps",
                Destroy: true,
                Confirm: na.Target,
            },
        })
    }
}
```

## Stability and security rules

- **Nothing listens.** All calls travel over the child process's stdin and stdout pipes.
- **Attach stays on your terminal.** The SDK never carries live attached terminal bytes. Start `simstim attach <host>/<id>` directly in a terminal when a person needs interactive control.
- **Bounded queues and lines.** Inbound JSON-RPC lines default to 4 MiB (`DefaultMaxLineBytes`), stderr diagnostics keep a 16 KiB tail, and `EventStream` buffers default to 256 events (`ErrStreamOverflow` if a consumer falls behind rather than blocking other RPCs).
- **Forward compatibility.** Responses ignore unknown fields added by newer client releases, and `Call` lets you invoke newly discovered methods before upgrading the SDK.
