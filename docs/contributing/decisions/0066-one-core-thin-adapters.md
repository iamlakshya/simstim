---
status: accepted
date: 2026-11-29
---

# 0066 One core with thin adapters, and a stable promise only at the edges

Builds on [0064](0064-code-design-rules.md) (design rules) and [0033](0033-one-command-grammar.md) (the grammar). Keeps principle 4: nothing listens, nothing phones home.

## Context

The owner wants the tool built so that it can grow, with its parts loosely coupled, and with an API that other tools, AI tools among them, can wrap. [The research](../../research/api-architecture.md) studied how Docker, E2B, Daytona, Coder, Kubernetes, Tailscale, git, gh, restic, rclone, Terraform and the Model Context Protocol expose themselves, and read our code for coupling. It found:

- Starting a session is built in nine places across `internal/cli` and `internal/tui`.
- The launcher removes a host by writing the whole host list without the lock that `host rm` takes.
- `--json` output is shaped by reflection from internal wire types, so internal changes reach scripts.
- 129 direct uses of `os.Std*` in `internal/cli`, providers registered in `init()`, and an import graph that no rule checks.

## Options

1. Publish the internal packages as a Go library.
2. Add a daemon with a local API, as Docker and Tailscale do.
3. Keep `internal/` free to change, and promise stability only at the edges: the `--json` shapes, the event stream, the exit codes, and an API over stdio. Build one core that every front end uses.

## Decision

Option 3. A daemon with a socket would break principle 4, and publishing `internal/` would freeze code that must keep changing.

- **One core.** `internal/engine` holds one function for each use case: start a session, add a host, remove a host, watch events, check the config, and so on. Each takes a request and an observer, which receives typed progress and the questions to answer. The engine never sees Cobra, the terminal or `os.Std*`.
- **Thin adapters.** The CLI, the launcher, a stdio JSON-RPC server (`api --stdio`) and an MCP server (`mcp`, over stdio only) each call the engine. They hold no logic of their own. Attaching never goes through the API, so the terminal's bytes stay unchanged.
- **The promise at the edges.** `internal/schema` holds one explicit type for each output shape, with a JSON Schema made from it. Changes add fields; a breaking change gets a new `"v"` and the existing window of two releases or 12 months. A CI check fails on a breaking change.
- **Later, on request.** A Go SDK, version 0, that runs the stdio API as a child process; and laptop hooks and `<tool>-<name>` plugins on `PATH`.
- **Layers, enforced.** `depguard` rules keep the import graph flat: the wire and path packages at the bottom, the engine above them, the adapters on top. One composition root wires the parts, with no work in `init()`.
- **The order** is that of the research's migration plan. The first seven steps pay off even if the API never ships: lint reports for the layers, leaf packages, one table of bridge operations, the schema package and its check, I/O seams, and then the engine.

## Consequences

- Good, because a front end, a script or an AI tool gets the same behaviour, from one implementation.
- Good, because internal code stays free to change, while scripts and integrations get a contract.
- Good, because nothing listens: the caller starts the stdio server and owns it.
- Bad, because moving session start into the engine touches nine call sites, and must wait for the plan's open items to land, so that it does not collide with them.
- Bad, because the stdio API and MCP add surface to secure: write tools need an explicit confirmation, and no tool may widen a wall, a policy or trust.
