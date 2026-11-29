# Exposing the tool as an API, and keeping its code loosely coupled

Researched on 29 November 2026. Code read at commit `16949d4c` of the `finish` worktree (the branch moved while I read, so a few line numbers may drift by a line or two).

In this note, `<tool>` stands for the client binary and `<BRAND>` for its environment prefix (`brand.Env`). The note never spells the product name.

## Summary

- **The stable contract should live at the edges, not in Go packages.** The edges are the JSON of `--json`, the event stream, the exit codes, and a new stdio API. The Go code stays `internal/` and free to change. This is what git (plumbing), restic (`internal/` on purpose) and Tailscale ("not necessarily stable") do.
- **Nothing listens.** Every outside caller starts a process and talks to it over stdin and stdout. This is how MCP servers, LSP servers, ACP agents, `nvim --embed` and varlink's `ssh-exec:` work, and how the client already talks to the host helper. Daemons with sockets (Docker, Tailscale, Mutagen, herdr) and go-plugin are ruled out.
- **One core library, thin adapters.** A new `internal/engine` holds each use case once (start a session, remove a host, add a host, watch events, check config). The CLI, the launcher, a stdio JSON-RPC server and an MCP server call it. `internal/onboard` already works this way for the guided setup.
- **The biggest coupling today** is use-case logic inside Cobra functions, repeated in the launcher. Starting a session is built in nine places, and the launcher removes a host by another path than `host rm`, without its lock. JSON output comes from marshalling internal wire types by reflection.
- **First steps are cheap.** Layer rules in `depguard`, explicit output types with JSON Schema, and an IO seam. They pay off even if the stdio API never ships.

## 1. How others expose APIs

### 1.1 A daemon with a local API, and an SDK on top

**Docker.** The Engine API is "a RESTful API" served by the daemon. The version is in the URL path, such as `/v1.57/containers/`. Client and daemon negotiate "the highest version of the API supported by both", and versions before v1.40 are no longer supported. `DOCKER_API_VERSION` forces a version ([Docker Engine API](https://docs.docker.com/reference/api/engine/)). The Go client is now its own module, `github.com/moby/moby/client`, at v0.6.3 (13 November 2026), with negotiation on by default ([pkg.go.dev](https://pkg.go.dev/github.com/moby/moby/client)). The wire types moved to a separate module, `github.com/moby/moby/api`, versioned with the API (v1.54.x) ([pkg.go.dev](https://pkg.go.dev/github.com/moby/moby/api)). Its release notes warn that clients "may require some source-level changes when migrating" ([api/v1.52.0-beta.0](https://fuchsia.googlesource.com/third_party/github.com/moby/moby/+/refs/tags/api/v1.52.0-beta.0)). Note that the client library is still v0 after more than ten years.

**Tailscale.** `tailscaled` serves the LocalAPI over a local socket. The Go client `tailscale.com/client/local` has a `Socket` field and a `Dial` hook, and methods such as `Status` and `WatchIPNBus`. Its docs say: "Its API is not necessarily stable and subject to changes between releases" ([pkg.go.dev](https://pkg.go.dev/tailscale.com@v1.98.0/client/local)).

**Mutagen.** A per-user daemon hosts the sync sessions, and the CLI sends work to it over an IPC endpoint in the data folder. The docs say the API "isn't currently stable, so the daemon needs to be restarted when upgrading Mutagen" ([Mutagen daemon](https://mutagen.io/documentation/introduction/daemon/)).

**herdr** (a peer: a terminal multiplexer for agents). It uses "newline-delimited JSON over a local socket" (a Unix socket, or a named pipe on Windows). Subscriptions keep the connection open and push events. The CLI and the socket "share the same control surface", and `herdr api schema --json` prints the JSON Schema bundled with the binary ([herdr socket API](https://herdr.dev/tui/docs/socket-api/)).

**What it costs.** A daemon to start, supervise, upgrade and restart (Mutagen's restart rule shows the pain). A listener, even if only a Unix socket. Version negotiation. Two of the four say plainly that their Go client is not stable.

### 1.2 A hosted REST API, SDKs and a Terraform provider

**Coder.** A REST API with a session-token header. Scripts read `CODER_URL` and `CODER_SESSION_TOKEN`, "the same ones the Coder CLI reads" ([Coder API](https://coder.com/docs/reference/api)). The Go SDK `codersdk` (v2.39.5, 24 November 2026) is what the CLI itself uses: `cli/root.go` builds its client with `codersdk.New` ([codersdk](https://pkg.go.dev/github.com/coder/coder/v2/codersdk), [cli/root.go](https://github.com/coder/coder/blob/main/cli/root.go)). The `coderd` Terraform provider manages users, templates, groups and organisations ([terraform-provider-coderd](https://github.com/coder/terraform-provider-coderd)).

**Daytona.** SDKs in TypeScript, Python, Ruby, Go and Java, Platform, Toolbox and Analytics APIs with OpenAPI specs, and a CLI ([Daytona docs](https://www.daytona.io/docs/en.md)).

**E2B.** JavaScript and Python SDKs (`Sandbox.create()`, with `E2B_API_KEY`) ([E2B docs](https://docs.e2b.dev/)). Inside each sandbox, `envd` serves a process API over Connect RPC, such as the server-streaming `/process.Process/Start` ([E2B API reference](https://docs.e2b.dev/api-reference/process/start)).

**What it costs.** A server, authentication, and an SDK per language. These fit products that are services. This tool is not one, and rule 4 forbids it.

### 1.3 A typed client generated from versioned API types

**Kubernetes.** `client-go` publishes a `v0.x.y` tag for each Kubernetes `v1.x.y` release. Older clients work with newer clusters because "Kubernetes is backwards compatible with clients". The repository is read-only, published from the main repository ([client-go](https://github.com/kubernetes/client-go)). The deprecation policy is strict. Rule 1: API elements "may only be removed by incrementing the version of the API group". Rule 5a: CLI elements of kubectl must keep working for 12 months or 2 releases (whichever is longer) after deprecation. Rule 6: deprecated CLI elements "must emit warnings" ([deprecation policy](https://kubernetes.io/docs/reference/using-api/deprecation-policy/)). `kubectl -o json` prints "a JSON formatted API object", so the CLI's machine output is the versioned API type itself, with `apiVersion` and `kind` ([kubectl reference](https://kubernetes.io/docs/reference/kubectl/)).

**What it costs.** Code generation, API groups and a review process. The lesson worth taking is small: machine output is a versioned type, not whatever the code happens to hold. This project's deprecation window (two releases or 12 months, whichever is longer) already matches kubectl's rule 5a.

### 1.4 Executables on PATH

**git.** "When a user runs `git <command>` that is not part of the core Git programs ..., `git-<command>` that is runnable by the user in a directory on `$PATH` is invoked" ([git](https://git-scm.com/docs/git)).

**kubectl.** A plugin is any executable named `kubectl-*` on `PATH`. Dashes map to subcommands and underscores to dashes. "It is currently not possible to create plugins that overwrite existing `kubectl` commands." Plugins can be written in any language. The Krew index is "not security-audited" ([kubectl plugins](https://kubernetes.io/docs/tasks/extend-kubectl/kubectl-plugins/)).

**gh.** An extension's repository "must start with `gh-`" and hold an executable of that name. "An extension cannot override any of the core gh commands." Extensions "are not verified, signed, or endorsed by GitHub" ([gh extension](https://cli.github.com/manual/gh_extension)). `go-gh` is "a collection of Go modules to make authoring GitHub CLI extensions easier": it shares gh's auth, terminal checks and output formatting ([go-gh](https://github.com/cli/go-gh)).

**Docker CLI plugins.** Executables named `docker-<name>` in `~/.docker/cli-plugins` and system folders ([manager source](https://sources.debian.org/src/docker.io/28.5.2%2Bdfsg3-2/cli/cli-plugins/manager/manager.go)). Each must answer a `docker-cli-plugin-metadata` subcommand with a `Metadata` object that has a `SchemaVersion`, a `Vendor` and optional `Features`. A plugin that declares hooks answers `docker-cli-plugin-hooks` ([metadata package](https://pkg.go.dev/github.com/docker/cli/cli-plugins/metadata)).

**What it costs.** Almost nothing to build: a `PATH` lookup for unknown commands. The contract is weak (argv, environment and exit code), and it runs whatever is on `PATH`. Docker's metadata subcommand is the cheapest way to add a version check.

### 1.5 Exec plugins with a JSON contract

**kubectl credential plugins.** client-go runs a command from the kubeconfig. It passes an `ExecCredential` object in `KUBERNETES_EXEC_INFO`, and the command prints an `ExecCredential` on stdout. "The API version returned by the plugin MUST match the version listed here" ([authentication](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)).

**This repository already has two.** Provider scripts get `script <action>` with a JSON job on stdin (`examples/providers/README.md`). Alert commands get one JSON line on stdin and `<BRAND>_EVENT_VERSION=1` (`docs/how-to/alerts.md`). The provider job has no version field yet.

**What it costs.** Very little. It is the right shape for small, single-purpose extension points.

### 1.6 RPC plugins over go-plugin

go-plugin launches plugins as subprocesses that talk "over RPC". It is used by Packer, Terraform, Nomad, Vault, Boundary and Waypoint, and a protocol version invalidates old plugins ([go-plugin](https://github.com/hashicorp/go-plugin)). The plugin prints one handshake line on stdout, such as `1|3|unix|/path/to/socket|grpc`. The network type is `unix` or `tcp` ([internals](https://github.com/hashicorp/go-plugin/blob/main/docs/internals.md)). In an older snapshot, Windows uses a TCP listener ([server.go, 2017](https://sources.debian.org/src/golang-github-hashicorp-go-plugin/0.0~git20170621.5ee1a665-2/server.go)). Terraform's plugin protocol uses major versions as compatibility boundaries, and "minor versions of the protocol are additive"; version 6 serves Terraform 1.0 and later ([Terraform plugin protocol](https://developer.hashicorp.com/terraform/plugin/terraform-plugin-protocol)).

**What it costs.** A listener per plugin (a Unix socket, or loopback TCP on Windows), gRPC and protobuf tooling. That breaks the spirit of rule 4 for no gain over stdio.

### 1.7 Stdio protocols

**JSON-RPC 2.0** is "transport agnostic". Notifications have no `id`. Errors have `code`, `message` and optional `data`. Codes −32000 to −32099 are "reserved for implementation-defined server-errors" ([JSON-RPC 2.0](https://www.jsonrpc.org/specification)).

**LSP** frames JSON-RPC with a `Content-Length` header, and exchanges capabilities in `initialize` ([LSP 3.17](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/)).

**MCP, revision 2026-07-28.** On stdio, the client launches the server as a subprocess. Messages are newline-delimited JSON-RPC. The server may log to stderr, and "MUST NOT write anything to its stdout that is not a valid MCP message". The client shuts down by closing stdin, and should restart a server that dies ([stdio transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)). This revision made MCP stateless. It removed the `initialize` handshake, added `server/discover`, and added "multi round-trip requests": a server returns an `InputRequiredResult` and the client retries with answers. It also adopted a deprecation policy with a minimum window of twelve months ([changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)). Tools have an `inputSchema` and an optional `outputSchema` (JSON Schema 2020-12 by default). Execution errors come back in the result with `isError: true`. The spec says "there SHOULD always be a human in the loop with the ability to deny tool invocations" ([tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)). The official Go SDK is stable since v1.0.0. v1.7.0 (28 July) brought full support for 2026-07-28, v1.8.0 (14 September) is the latest, and v1.9.0-pre.1 came on 17 November ([go-sdk releases](https://github.com/modelcontextprotocol/go-sdk/releases)).

**ACP**, the Agent Client Protocol, standardises talk between editors and coding agents: "Local agents run as sub-processes of the code editor, communicating via JSON-RPC over stdio", and it reuses MCP's JSON types where it can ([ACP](https://agentclientprotocol.com/overview/introduction)).

**Neovim** exposes its API over msgpack-rpc on stdio (`nvim --embed`) or sockets. It has a written contract: "New functions and events may be added", "Function signatures will NOT CHANGE after release", "Map/list parameters/results may be EXTENDED", "Existing fields will not be removed", and deprecated functions stay until Nvim 2.0. `nvim --api-info` returns `api_level`, `api_compatible` and `api_prerelease` ([Neovim API](https://neovim.io/doc/user/api/)).

**tmux control mode** (`tmux -C`) is "a simple text-only protocol". Replies are wrapped in `%begin`/`%end`, and pane output comes as `%output` notifications. It was built for iTerm2 ([control mode](https://github.com/tmux/tmux/wiki/Control-Mode)).

**Varlink** (systemd's IPC) sends JSON objects ended by a NUL byte. Every service offers `org.varlink.service`, which describes its interfaces ([varlink.org](https://varlink.org/)). `varlinkctl` takes `exec:` (start a local binary), `ssh-unix:` and `ssh-exec:`, where "the Varlink protocol is spoken on the standard input and output of the invoked command". It also has `introspect`, and `--more` for streams of replies ([varlinkctl](https://www.freedesktop.org/software/systemd/man/latest/varlinkctl.html)). `ssh-exec:` is exactly how the client reaches its host helper today.

**What it costs.** One process for each caller, so no state is shared between callers. A strict rule that stdout carries only protocol. Startup time for each call (the SSH ControlMaster already hides most of it). Nothing listens.

### 1.8 Machine output contracts

**gh** needs named fields: `--json` with no argument lists them, and `--jq` and `--template` need `--json` ([formatting](https://cli.github.com/manual/gh_help_formatting)). In the code, each command registers its fields with `cmdutil.AddJSONFlags` and writes through an `Exporter` ([pr list](https://github.com/cli/cli/blob/trunk/pkg/cmd/pr/list/list.go)).

**restic** prints JSON lines, each with a `message_type`. "The JSON output is intended to remain backwards compatible. However, new message types or fields may be added at any time." For exit codes: "If an unknown exit code is returned, then it MUST be treated as a command failure" ([scripting](https://restic.readthedocs.io/en/stable/075_scripting.html)).

**JSON Lines**: UTF-8, one JSON value per line, `\n` ends each line, extension `.jsonl` ([jsonlines.org](https://jsonlines.org/)).

**JSON Schema.** 2020-12 is the latest published draft, with meta-schema `https://json-schema.org/draft/2020-12/schema` ([2020-12](https://json-schema.org/draft/2020-12)). The project has said that its next release "will be a long-lived version that is stable, but evolving" ([blog](https://json-schema.org/blog/posts/stable-json-schema)), and an IETF draft is in progress in 2026 ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-jsonschema-json-schema/)). In Go, `github.com/google/jsonschema-go` builds, validates and infers schemas from Go types, and the MCP Go SDK uses it ([Google blog](https://opensource.googleblog.com/2026/01/a-json-schema-package-for-go.html)). `invopop/jsonschema` infers schemas from structs but does not validate ([invopop](https://github.com/invopop/jsonschema)).

**OpenTelemetry**: the logs data model is stable. A log record with a non-empty `EventName` is an Event, alongside `Timestamp`, `SeverityNumber`, `Body`, `Attributes` and `Resource` ([logs data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/)). The alerts here already offer an OTLP/HTTP webhook format.

### 1.9 Embedding: the CLI as a thin layer over a library

**git** divides "porcelain" from "plumbing". The plumbing interface is "meant to be a lot more stable than Porcelain level commands, because these commands are primarily for scripted use", and is enough "to support development of alternative porcelains" ([git](https://git-scm.com/docs/git)).

**restic** keeps its library code in `internal/` on purpose: "We've chosen to use the internal/ path so that the packages cannot be imported by other programs. This was done on purpose, at the moment restic is a command-line program and not a library" ([pkg.go.dev](https://pkg.go.dev/github.com/restic/restic)).

**rclone** has one table of RPC methods with two transports. `--rc` "starts an HTTP server", by default on `localhost:5572` ([rc](https://rclone.org/rc/)). `librclone` gives the same methods in process: "The shims are a thin wrapper over the rclone RPC", with JSON in and JSON out ([librclone](https://pkg.go.dev/github.com/rclone/rclone/librclone/librclone)). The lesson is one method table and many transports, and the in-process one needs no port.

**Go modules.** "Add, don't change or remove." Plan options with an options struct. Add methods to an interface by defining a new interface. A breaking change needs a new major version ([module compatibility](https://go.dev/blog/module-compatibility)). v0 "carries no backward compatibility or stability guarantees"; v1 "signals that the module is stable"; v2 and later need a new module path ([version numbers](https://go.dev/doc/modules/version-numbers)). `gorelease` compares a module's API with a base version and checks the proposed version, but it is experimental ([gorelease](https://pkg.go.dev/golang.org/x/exp/cmd/gorelease)).

### 1.10 Inside a CLI: keeping Cobra thin

gh passes a `Factory` to every command: `IOStreams`, a lazy `HttpClient`, `Config`, `BaseRepo` and a `Prompter` ([factory.go](https://github.com/cli/cli/blob/trunk/pkg/cmdutil/factory.go)). Each command is `NewCmdList(f *cmdutil.Factory, runF func(*ListOptions) error)`. `RunE` only fills an options struct and calls `runF` or `listRun`, and `--json` goes through the `Exporter` ([pr list](https://github.com/cli/cli/blob/trunk/pkg/cmd/pr/list/list.go)). The logic never sees Cobra, and tests replace `runF`.

## 2. Options for this tool

The rules that bind: nothing listens and nothing phones home (rule 4). Bytes pass unchanged while attached (rule 2). The name is spelled only in `internal/brand` (rule 1). Agents are data (rule 3). And the KISS rule of code design (`docs/contributing/code-design.md`): "No option, layer or plug-in point that no caller uses."

### (a) A public Go SDK package with a stability promise

**What.** Move the use cases (or `internal/client`) out of `internal/` into a public package, and promise compatibility.

**Pros.** Go callers get types, context and errors with no process boundary. Fastest calls.

**Cons.**

- It freezes a large surface. `internal/client` has 24,226 lines in 106 files, with process-wide paths (`internal/client/config.go:341`), a global provider registry (`internal/client/machine.go:98`) and 65 error hints that spell CLI commands. Every refactor would become a major version.
- Go only. Python and TypeScript callers, which is where the agent tools are, get nothing.
- Version skew moves into the caller's build: their binary links a copy of the client that may not match the helper on the host, so the helper's hello and feature rules must hold across many more combinations.
- Precedents are not encouraging: Docker's client is still v0, Tailscale's says it is not stable, and restic chose `internal/` on purpose.

**Fit with the rules.** Fine. Nothing listens.

**Verdict.** Not first. Offer a Go SDK later as a thin client over (b), at v0, so the promise lives in the wire and not in Go types.

### (b) A stdio server mode: JSON-RPC, and MCP

**What.** `<tool> api --stdio` speaks newline-delimited JSON-RPC 2.0 on stdin and stdout. `<tool> mcp` speaks MCP over stdio, using the official Go SDK. Both are thin adapters over the same core.

**Pros.**

- Nothing listens, and there is no daemon: the caller owns the process, as an editor owns an LSP server.
- Any language can call it. A JSON Schema per method lets callers generate types.
- It matches the design the tool already uses for its host helper (framed RPC on the stdio of `ssh -T`), and varlink's `ssh-exec:`.
- MCP's "input required" round trip maps onto the existing "needs an answer" rule (exit code 4, and the flag that answers it): the server returns the question, and the client retries with the answer.
- AI tools on the laptop could list sessions, read a screen, follow events and send text without scraping help text.

**Cons.**

- One process per caller, and no state between callers. That is fine: state lives on the hosts.
- `attach` cannot go over it. JSON-RPC framing would wrap terminal bytes, which breaks rule 2. Attach stays a terminal command; the API offers `peek`, `send`, `events` and the attach command line instead.
- MCP churns. 2026-07-28 rewrote the handshake. Using the official SDK, which keeps 2025-11-25 working, limits the cost.
- Security. A session's screen and its `needs_input` detail are written by the agent, so they are untrusted. Through MCP they reach another model. Tools that widen a wall or a policy (`policy allow`, grants, `--downgrade`, `host set trusted=true`) must not be offered, or must need a human answer through the input-required round trip. Secret values are never returned.

**Precedent.** MCP servers, LSP, ACP agents, `nvim --embed`, varlink, tmux control mode, and rclone's one method table with several transports.

**Fit with the rules.** Good, with two limits: offer only the stdio transport, never Streamable HTTP (which needs a listener), and keep attach out of the API.

**Verdict.** Yes, after the core exists. JSON-RPC first, because the CLI, an SDK and tests can all use it. MCP second, as a curated and mostly read-only tool set.

### (c) PATH plugins (`<tool>-<name>`) and hooks

**What.** An unknown command `<tool> foo bar` runs `<tool>-foo-bar` or `<tool>-foo` from `PATH`, as kubectl does. It can never replace a built-in command. The plugin gets `<BRAND>_BIN` (the path of the running client, so it calls the same version back) and `<BRAND>_API_LEVEL`. Laptop-side hooks would run commands on client events, such as a detach or a pull, with one JSON line on stdin, as host alert commands do.

**Pros.** Cheap. Any language. Users already know the pattern from git, kubectl, gh and Docker.

**Cons.**

- It runs whatever is on `PATH` when a user mistypes a command. gh and kubectl both warn that plugins are unvetted.
- The contract is only argv, environment and exit code. A version check needs something like Docker's metadata subcommand.
- Help, completion and suggestions must learn about plugins. Today a typo gets a suggestion of a built-in name.
- KISS: there is no caller today.

**Precedent.** git, kubectl (with Krew), gh (with go-gh), Docker CLI plugins (with metadata and hooks).

**Fit with the rules.** Nothing listens. The plugin prefix and the environment names must come from `internal/brand`.

**Verdict.** Later, and only when a user asks. Hooks on the laptop are more likely to have a caller than plugins. They should reuse the alert event schema.

### (d) Stable, versioned JSON schemas for every `--json` output, and NDJSON event streams

**What.** One Go type per `--json` shape, separate from the wire types, with a generated JSON Schema, golden tests, `<tool> api schema` to print them (as herdr does), and a CI check that a release only adds to them. `events --follow --json` keeps one object per line and gets its own schema.

**Pros.**

- The most value for the least work. The rules already exist (cli-spec 7.2: `"v": 1`, snake_case, additive only, no `null`).
- It stops leaks. Two shapes already carry deprecation windows because they came from reflection over internal types: `host ls --json` printed Go field names, and `ls --json` prints zero times (`docs/how-to/scripting.md`, "Old names").
- (b), MCP's `outputSchema` and any SDK reuse the same types.

**Cons.** About 30 shapes to write down. Mapping code from internal types to output types (small, and testable).

**Precedent.** kubectl (`-o json` is the API type), gh (named fields), restic (`message_type`, additive), herdr (`api schema --json`), MCP (`outputSchema`), JSON Lines.

**Fit with the rules.** Perfect. It also helps rule 8 (docs ship with the change): `just docs` can write a schema reference.

**Verdict.** Do this first.

### (e) Other options

1. **Version the exec contracts the tool already has.** Add `"v": 1` to the provider-script job, and put the alert event in the schema set. Size S. Precedent: kubectl's `ExecCredential` `apiVersion`.
2. **One typed table of bridge operations in `internal/api`.** Today op names are string literals on both sides (40 in `internal/client`, such as `internal/client/ops.go:56`, and `internal/host/bridge_ops.go:24` and `:81`). One table is the source of truth for the helper, the client, `api methods` and a schema. Size S. This follows the code-design rule "one source of truth for a fact".
3. **Rejected: expose the helper's bridge protocol as the public API.** It is versioned for one client and one helper, carries raw frames, and must stay free to change.
4. **Rejected: a laptop daemon with a Unix socket** (Docker, Tailscale, Mutagen, herdr). The architecture says there is no daemon on the laptop, and Mutagen shows the upgrade cost.
5. **Rejected: go-plugin or gRPC plugins.** A listener for each plugin, and protobuf tooling.
6. **Rejected: a C shared library like librclone.** cgo, and no caller.
7. **Watch: ACP.** It lets editors drive agents through structured messages. This tool's promise is the agent's real terminal, byte for byte, so ACP does not fit now. Note it in research, and look again if an editor asks to drive remote sessions.

## 3. Coupling in our code

What is already good, and should stay:

- `internal/tui` never imports `internal/cli`. The launcher reaches the world through `tui.Backend`, an interface defined where it is used, with a fake for tests (`internal/tui/backend.go:18-60`).
- `internal/onboard` is a shared engine: "The setup command (internal/cli) and the launcher (internal/tui) both drive it. They hold the screens and the prompts; the decisions live here" (its package comment, decision 0020). This is the pattern to copy for every use case.
- `client.Transport` is a clean seam for SSH, Docker and E2B (`internal/client/transport.go:18`).
- `cli.Main` returns an exit code, and `main.go` only calls `os.Exit` on it.
- The helper protocol has `hello` with features, and append-only message types.

What blocks wrapping:

| # | Finding | Evidence | Rule it breaks | Change |
| --- | --- | --- | --- | --- |
| 1 | **Starting a session is built in nine places.** Each builds `client.NewArgs`, resolves the wall, fetches secrets and dials, with its own steps. | CLI: `internal/cli/session_run.go:114` (`runNew`) and `:158` (`dialAndPrepareNew`, 85 lines, takes `*cobra.Command`, `ResolveWall` at `:169` and `:198`, `termSize()` at `:217`); `internal/cli/agent_session.go:74` (100 lines, `ResolveWall` at `:88` and `:114`); `agents.go:249`; `agents_login.go:226`; `setup.go:45`; `guided_agents.go:214`. Launcher: `internal/tui/actions.go:86`, `:90`, `:164`, `:314`, `:330`; `internal/tui/wizard_agents.go:240`. | One implementation of a behaviour | `engine.StartSession(ctx, StartRequest, Observer)`. Terminal size comes in the request. Every caller uses it. |
| 2 | **Removing a host has two implementations, and the launcher's skips the lock.** `host rm` takes `client.LockHost`, re-checks the machine, keeps a removal record and warns about secrets to rotate. The launcher loads the hosts, edits the list and saves it. Another command that saves a host between the read and the write can lose it, and two errors are dropped. | `internal/cli/host_rm.go:88` (`rmHost`), `:207` (`forgetOnly`, prints with `fmt.Fprintf` on `p.out`), `:322` (`destroyAndForget`). `internal/tui/actions.go:423` (`saveHosts`), `internal/tui/backend.go:102-118` (`_ = client.DeleteRemovalRecord`, `_ = client.CleanupHostFiles` at `:113-114`). No call to `LockHost` in `internal/tui`. | One implementation; shared state has one owner; handle an error once | `engine.ForgetHost` and `engine.RemoveHost`, with the lock and the result as data (what was deleted, secrets to rotate). Both adapters call them. |
| 3 | **Adding a host mixes steps with printing.** | `internal/cli/host.go:275` (`connectHostWithOptions`: pin, probe, install, save, with `fmt.Fprintf(w, …)` for each step). The launcher's wizard does its own probe and install through `Backend.Probe` and `Backend.Install` (`internal/tui/backend.go:28-30`). | One implementation | `engine.AddHost` with progress as typed steps through the `Observer`. |
| 4 | **Other use cases live in Cobra functions.** | `internal/cli/host_upgrade.go:54` (`runHostUpgrade` takes `*cobra.Command`); `internal/cli/mutagen.go:117` (`offerPullOnDetach`, 96 lines); `internal/cli/host_local.go:37` (`addLocalMacHost`, 115 lines); `internal/cli/exec.go:42` (`runExec`, 83 lines). In all, 256 of 849 functions in `internal/cli` take a `*cobra.Command` or the prompter. `internal/cli` has 22,178 lines without tests, almost as many as `internal/client`. | Single responsibility; depend on abstractions at the edges | Move each into the engine as it is touched. `RunE` fills a request and renders a result, as gh does. |
| 5 | **Config checks live in the CLI.** About 1,450 lines of validation rules sit in `internal/cli`. The launcher's settings editor checks only through `client.LoadSettingsChecked`. | `internal/cli/config_rules.go`, `config_rules_pkg.go:14` (`validatePackageSettings`, 125 lines), `config_rules_sandbox.go`, `config_rules_secrets.go`, `config_check.go`; `internal/tui/settings.go:15-24`. | One implementation | Move the rules to the config layer (a package beside `internal/client`'s config code). `config check`, the launcher and the API call them. |
| 6 | **The CLI depends on the launcher for non-launcher things.** | Keymap rules: `internal/cli/config_rules.go:249` (`tui.KeymapCommands`), `:303` (`tui.CheckKey`), `internal/cli/config.go:36`. Screen text: `internal/cli/show.go:83` (`tui.PeekBytes`), `:87` (`tui.RenderPlainScreen`). | Split a package when users need only part of it | Move the keymap table and the plain screen renderer into small neutral packages. The CLI then imports `tui` only to open the launcher. |
| 7 | **Machine output is the internal wire type, shaped by reflection.** | `internal/cli/output.go:105-160` (`printJSON` writes to `os.Stdout` at `:110`, and adds `"v"` by re-parsing bytes); `:167` (`sessionObject` marshals `client.Session`, an `api.SessionInfo`); `:176` (`valuesOf` drops empty values by matching bytes); `:195` and `:213` (`hostObject`, `tomlKeys` reflect over TOML tags). A new field in the wire type appears in `--json` without review. | One source of truth; the `--json` contract of cli-spec 7.2 | Explicit output types with JSON Schema (option d). Map from wire types by hand. |
| 8 | **The CLI writes to the process's streams directly.** | 129 uses of `os.Stdout`, `os.Stderr` or `os.Stdin` in `internal/cli`, against 15 uses of `cmd.OutOrStdout` or `ErrOrStderr`. `internal/cli/events.go:163` writes events to `os.Stdout`. `internal/cli/session_p114.go:152` passes `os.Stderr` into `client.PrepareSeeds`. | Depend on abstractions at the edges | An `IOStreams` value (in, out, err, is-terminal, size), as gh has, passed to every command. |
| 9 | **The library writes human text and owns the terminal.** | Progress as free text: `client.PrepareSeeds(…, out io.Writer)`, `client.PrepareMirrorFolder(…, out io.Writer)` (`internal/client/mirror.go:84`). Subprocesses tied to the real terminal: `internal/client/alerts.go:119-120`, `internal/client/secrets.go:95`, `internal/client/purge.go:142`. 65 error hints spell CLI commands, such as `internal/client/alerts.go:48`. | Depend on abstractions at the edges | Progress as typed steps. Subprocess streams passed in. Hints as data (`Try{Action, Args}`) that each adapter renders: a command line in the CLI, a tool name in MCP. Keep today's CLI text byte for byte. |
| 10 | **Wiring happens in `init` and in mutable globals.** | Providers registered into `client`'s global map in `internal/cli/create.go:24-30`, through `internal/client/machine.go:98`, so any other caller of `internal/client` cannot open a created machine. `internal/cli/local_hooks.go:92-96` sets `activeLocalHooks` in `init`, and its fields take a `*cobra.Command` (`:74-86`). | No work in `init`; no mutable globals apart from test hooks | Pass providers and hooks in `engine.Deps` from one composition root. |
| 11 | **Test hooks are package variables.** 31 files in `internal/cli` declare top-level variables, many of them swappable functions. | `internal/cli/session_run.go:21` (`startCountSession`), `agent_run.go:32-36`, `agent_forward.go:20-28`, `mutagen.go:112-115`, `answer.go:51`, `:56`, `:155`, `:349`, `:455`, `rm.go:158`, `:162`, `resume.go:131`. | "A last resort, and named for it" | They disappear as logic moves behind `engine.Deps`; fakes replace them. |
| 12 | **Paths are process-wide.** `ConfigDir`, `CacheDir` and `StateDir` read the environment on each call. `internal/paths` has a second copy for the host. | `internal/client/config.go:341`; `internal/paths/paths.go:27-33`. | One source of truth | A `Store` with an explicit root, made once from XDG in the composition root. Tests and an SDK can then run two in one process. |
| 13 | **The client links host-side wall drivers.** | `internal/client/runtime_manifest.go:8-10` imports `internal/wall/chv`, `firecracker` and `gvisor` for pinned versions; `internal/cli/host_sandbox.go:345` imports `internal/wall/process` for one hint string. `go list -deps .` shows all four drivers in the client binary. | Keep the import graph wide and flat | Move pins and that hint into a leaf data package that both sides import. |
| 14 | **The layers are not enforced.** `depguard` has only the `log` rule. Decision 0064 plans layer rules. | `.golangci.yml:39-46` | Decision 0064 | Add the rules of section 4 as reports, then gates. |

## 4. Recommended architecture

### 4.1 The layers

```text
  callers:  person at a terminal   scripts      AI tools          Go programs (later)
               |          |           |            |                    |
  adapters: internal/cli  internal/tui  (--json)  internal/mcp   sdk/ (v0, spawns
            (Cobra)       (Bubble Tea)            (MCP stdio)     <tool> api --stdio)
               \          |           |            |                /
                \         |     internal/stdioapi (JSON-RPC 2.0 on stdio)
                 \        |           |            |
  contract:   internal/schema  -- output and API types, JSON Schema, versions
                          |
  core:       internal/engine  -- one function per use case; Deps; Observer; Error
                          |
  mechanisms: internal/client (config store, SSH, Conn to the helper, attach pump,
              clipboard, pull, cp)   internal/provider/*   internal/onboard
                          |
  leaves:     internal/api  internal/proto  internal/brand  internal/paths  pins
```

`main.go` stays one line. `cli.Main` becomes the composition root: it builds the `Store`, the providers and `engine.New(deps)`, and hands the engine to whichever adapter runs.

### 4.2 Package boundaries

- **`internal/engine`** holds the use cases, grouped by noun in files such as `sessions.go`, `hosts.go`, `events.go`, `policy.go`, `files.go` and `config.go`. Each takes `ctx`, a request struct and an `Observer`, and returns a result struct and an error. It has at least four callers (CLI, launcher, stdio API, MCP), so its small interfaces meet the "second implementation" rule.

  ```go
  type Deps struct {
      Store     *client.Store         // config, hosts and state, with explicit roots
      Providers []provider.Provider   // no init() registration
      Clock     func() time.Time
  }

  type Observer interface {
      Step(Step)                                // typed progress
      Ask(ctx context.Context, q Question) (Answer, error)
  }
  ```

  With input off, `Ask` returns a `NeedsAnswer` error that names the question and the request field that answers it. The CLI turns it into exit code 4 and the flag. The stdio API returns it as error data. MCP returns an `InputRequiredResult`. The question table in `internal/cli/prompt.go` becomes data with both names: the field for the API and the flag for the CLI.

- **`internal/schema`** holds one type per public shape: the session object, the host object, an event, an error, a warning, and each command's top-level value from cli-spec 7.1. It imports only the standard library and `internal/brand` (for schema `$id` URIs). It owns the JSON Schema generation and the shape versions. It can move to a public `schema/` package when the SDK ships.
- **`internal/client`** keeps the mechanisms. It loses everything that prints to a person, every `os.Std*`, and its imports of wall drivers.
- **Adapters** are `internal/cli`, `internal/tui`, `internal/stdioapi` and `internal/mcp`. Each imports the engine and the schema. Adapters do not import one another, except that the CLI opens the launcher.
- **`sdk/`** (later) is a public Go package that starts `<tool> api --stdio` and offers typed methods. It imports only `schema`.

`depguard` rules, added as reports first:

1. `internal/engine`, `internal/schema`, `internal/client`, `internal/onboard` and `internal/provider/...` must not import `github.com/spf13/cobra`, `github.com/spf13/pflag`, `charm.land/...`, `internal/cli`, `internal/tui`, `internal/stdioapi` or `internal/mcp`.
2. `internal/engine` and `internal/schema` must not import `golang.org/x/term`. Only the attach pump in `internal/client` may.
3. `internal/client` and the adapters must not import `internal/wall/...`, `internal/host`, `internal/egress` or `internal/supervisor`.
4. `internal/schema` imports nothing of ours apart from `internal/brand`. `internal/api` and `internal/proto` stay leaves.
5. A `forbidigo` check in `internal/engine` and `internal/client` (outside the attach pump) for `os.Stdout`, `os.Stderr`, `os.Stdin`, `fmt.Print*` and `os.Getenv`.

### 4.3 Stability and versioning

Three tiers, written down in a decision record:

| Tier | What | Promise |
| --- | --- | --- |
| Stable | `--json` shapes, the event stream, exit codes, stdio API method names and parameters, the exec contracts (provider scripts, alert commands, later plugins) | Additive only. A key or a method never changes its name, type or meaning. A breaking change is a new shape version (`"v": 2`) or a new method, served beside the old one for two releases or 12 months, whichever is longer, with a warning line (today's rule, and kubectl's rules 5a and 6). |
| Experimental | New stdio API methods, the MCP tool set | Marked in `api.discover` (as Neovim's `api_prerelease`). May change. Become stable after two releases without change. |
| Internal | Every Go package under `internal/`, the helper bridge protocol | No promise. The bridge keeps its own hello and feature rules. |

The rules for the stdio API, borrowed from Neovim's contract and MCP:

- Methods are `noun.verb`, such as `sessions.list`, `sessions.start` and `events.watch`. Parameters are always one object, so a field can be added without breaking callers.
- `api.discover` returns the client version, `api_level` (an integer that grows with each addition), `api_compatible` (the lowest level still served), the methods with an experimental flag, and the schema versions. A caller checks for a method, not a version.
- Results may gain fields, and callers must ignore fields they do not know (cli-spec 7.2, rule 9).
- Errors are JSON-RPC errors with code −32000 and `data` holding today's error object: `code`, `kind`, `message`, `try`, `exit`, `suggestions`. One error model across CLI, API and MCP. MCP tool errors use `isError: true` with the same object as structured content.
- Streams (`events.watch`) are JSON-RPC notifications, one per line, each an event of the event schema. On the CLI the same objects go out as JSON Lines.
- Events map one to one onto OpenTelemetry log records, with `EventName` set to the event, as the OTLP alert format does.
- CI keeps the schemas of the last release and fails when a stable schema loses a property, renames one, changes a type or makes an optional one required.
- The Go SDK starts at v0. It moves to v1 after 12 months of use, with `gorelease` (or `apidiff`) in CI, options structs for every call, and concrete return types.

### 4.4 How the API stays apart from Cobra and the terminal

- The engine never sees a `*cobra.Command`, a flag or a terminal. Adapters turn flags or JSON into a request, and a result into text or JSON.
- Questions go through `Observer.Ask`, never through a prompt in the engine.
- Progress goes through `Observer.Step` as typed steps. The CLI prints them as today's lines, the launcher shows them in a sheet, the API sends them as notifications.
- Terminal size, `TERM` and colour come in the request. The engine never calls `term.GetSize`.
- Errors carry hints as data. The CLI renders `Try: <tool> host add …` with `brand.Name`, so rule 1 holds and the text stays the same.
- Attach is not an engine call that runs a terminal. The engine returns an attach plan (host, session, resume offset, settings). The CLI and the launcher run the attach pump on it. The API never carries attached bytes, so rule 2 holds.
- Paths come from a `Store` made once, not from the environment in each function.
- The palette and CLI parity test of cli-spec 15.3 grows into one list of actions. Each action names its CLI command, palette entry, API method and MCP tool, or why it has none. A test fails when one is missing. The list is data, as agents are.

## 5. Migration plan

Each step ships on its own, keeps CLI output byte for byte (golden tests), and carries its docs and a CHANGELOG line (rule 8). Sizes: **S** is a small pull request, **M** a few days, **L** a week or more, split into several pull requests.

1. **S. Layer rules as reports.** Add the `depguard` and `forbidigo` rules of 4.2 as reports. This is the check decision 0064 already plans, and it measures the work left.
2. **S. Pins in a leaf package.** Move the wall pin constants and the AppArmor hint into a leaf data package. `internal/client` and `internal/cli` stop linking host wall drivers (finding 13).
3. **S. One table of bridge operations.** Put every op name in `internal/api` as a constant, and use it on both sides (option e2).
4. **M. Output types and JSON Schema.** Add `internal/schema` with one type per shape in cli-spec 7.1, mapped by hand from the wire types. Generate the schemas with `google/jsonschema-go`. Add `<tool> api schema [--json]` and a generated reference page. Replace the reflection in `internal/cli/output.go` (finding 7). Needs a decision record for the tiers in 4.3.
5. **S. Schema compatibility gate.** Store the release's schemas and fail CI on a breaking change (4.3).
6. **S. Version the exec contracts.** Add `"v": 1` to the provider-script job, and put the alert event in the schema set (option e1).
7. **M. IO seam.** Add `IOStreams` to the CLI and pass it everywhere. Replace the 129 direct uses of `os.Std*` (finding 8). Give `PrepareSeeds` and `PrepareMirrorFolder` a progress callback, and pass subprocess streams into `internal/client` (finding 9).
8. **M. Composition root and engine skeleton.** Add `internal/engine` with `Deps`, `Observer`, `Error` and `NeedsAnswer`. Pass providers and the local hooks in; remove the two `init` functions (finding 10). Add `client.Store` with explicit roots (finding 12). Turn the prompt table into data with field and flag names.
9. **M. Move host removal into the engine.** `RemoveHost` and `ForgetHost`, with the lock, used by `host rm` and the launcher (finding 2). This fixes the launcher's unlocked write and its dropped errors.
10. **L. Move session start into the engine.** One `StartSession` for all nine call sites (finding 1). Split it into pull requests: the plain CLI path, `<tool> <agent>`, the agent install and login paths, then the launcher.
11. **M. Move host add, events and config check.** `AddHost` (finding 3), multi-host `WatchEvents` from `internal/cli/events.go:157`, and the config rules out of `internal/cli` (finding 5). Move the keymap table and the plain screen renderer out of `internal/tui` (finding 6).
12. **M. Stdio JSON-RPC API.** `<tool> api --stdio` over the engine, with `api.discover`, notifications for progress and events, and the error model of 4.3. Start with read methods (`hosts.list`, `sessions.list`, `sessions.show`, `sessions.peek`, `events.watch`), then `sessions.start --detach`, `sessions.send`, `sessions.stop`. Mark it experimental. Needs a decision record.
13. **M. MCP adapter.** `<tool> mcp` on the official Go SDK, stdio only. Read tools first, with `outputSchema` from step 4. Write tools need explicit confirmation arguments. No tools that widen walls, policies or trust. Agent-written text is marked as untrusted in tool descriptions. Needs a decision record.
14. **M, only on demand. Laptop hooks and PATH plugins.** Hooks on client events reuse the alert event schema. `<tool>-<name>` plugins never replace built-ins, get `<BRAND>_BIN` and `<BRAND>_API_LEVEL`, and appear in `help` and completion.
15. **M, after step 12 has users. Go SDK.** A public `sdk/` package at v0 that starts `<tool> api --stdio`, with types from `schema`. Move to v1 after 12 months, with `gorelease` in CI.

Steps 1 to 7 are useful on their own, even if the API never ships: they make the code easier to test and the JSON safer for scripts. Steps 8 to 11 are the core of the change. Steps 12 to 15 are the new surfaces, and each waits for a caller.
