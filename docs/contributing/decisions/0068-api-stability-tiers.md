---
status: accepted
date: 2026-11-29
---

# 0068 API stability tiers and versioned output schemas

Applies [0066](0066-one-core-thin-adapters.md) (one core with thin adapters). Extends the deprecation window of [the CLI spec](../cli-spec.md#3-old-names-and-warnings-c5-c6-c7) to every machine-readable surface.

## Context

Scripts, editors and future automation adapters depend on `--json` outputs, event streams, exit codes and exec contracts. Until now, `--json` shapes were assembled with reflection from internal wire and config types, so internal refactors could silently break callers, and there was no formal rule separating promises from internal implementation details.

## Options

1. Promise stability on every Go package and CLI output without tiers.
2. Make no compatibility promise until v1.0.0.
3. Define three explicit stability tiers—**Stable**, **Experimental** and **Internal**—backed by explicit Go types and generated Draft 2020-12 JSON Schemas in `internal/schema`.

## Decision

Option 3. Promise stability only at the edges, and classify every surface into one of three tiers:

| Tier | Surfaces | Promise |
| --- | --- | --- |
| **Stable** | `--json` output shapes, the event stream, exit codes, stable stdio JSON-RPC methods and parameters, and exec contracts (provider scripts, alert commands and future plugins) | Additive only within a schema version (`"v": 1`). A key or method never changes its name, type or meaning. Breaking changes introduce a new version (`"v": 2`) or a new method, served beside the old one for at least two releases or 12 months, whichever is longer, with a JSON warning line on stderr. |
| **Experimental** | New stdio API methods and the MCP tool set | Marked as experimental in discovery metadata and `api schema`. May change between releases. Promoted to **Stable** after two releases without incompatible changes. |
| **Internal** | All Go packages under `internal/` and the host helper bridge protocol | No external compatibility promise. The host helper bridge keeps its own hello and feature negotiation. |

Implementation rules:

- `internal/schema` is the single source of truth for public output shapes. It holds explicit Go structs mapped by hand from internal wire and client types, imports nothing of ours apart from `internal/brand`, and generates Draft 2020-12 JSON Schema documents with `github.com/google/jsonschema-go/jsonschema`.
- Every top-level object and every item of a top-level array carries `"v": <version>` (currently `1`). Unset values are omitted rather than encoded as `null`, and callers must ignore unknown properties added in later releases.
- `simstim api schema [<schema>] [--json]` prints the registered catalogue or any single Draft 2020-12 JSON Schema, and `just docs` generates [the schemas reference](../../reference/schemas.md) from the same registry.
- A follow-up CI gate stores each release's schemas and fails when a **Stable** schema drops a property, renames one, narrows or changes a type, or makes an optional property required.

## Consequences

- Good, because scripts and tool integrations can validate outputs against machine-readable Draft 2020-12 schemas and rely on a clear compatibility window.
- Good, because internal wire types and packages stay free to evolve without leaking accidental changes into `--json` output.
- Bad, because adding or changing a public `--json` field now requires updating the explicit type in `internal/schema` and its mapper in `internal/cli`, rather than exposing a wire struct automatically.
