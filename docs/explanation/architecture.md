# Architecture

How the client, the host helper, the supervisor, the egress process, the isolation walls and the shadow terminal fit together, and how a session flows from start to reboot. The decisions behind it are in [the decision records](../contributing/decisions/README.md).

## When to read this page

If you are new to simstim, start with [how it works](how-it-works.md) for the plain-English overview first. Come to this page when you want the exact processes, sockets, wire frames, systemd units, file layouts and lifecycle steps behind a session.

## 1. The picture

![Inside a host, the bridge ends when you disconnect while the supervisor outside the wall and the holder, 8 MiB output ring and shadow terminal inside the wall keep the agent alive.](../images/session-and-holder.svg)

The client runs in your local terminal. It opens one temporary bridge process on the host over SSH or a provider's exec transport (section 8). The bridge connects to sessions through private Unix sockets (`$XDG_RUNTIME_DIR/simstim/s/<id>.sock`).

- **Walled sessions (the default):** the session's systemd user unit runs a trusted **supervisor** (`simstim-host supervise <id>`) and a per-session **egress process** (`simstim-host egress <id>`) outside the wall, joined by one multiplexed link (`internal/link`) to **guest init** (`simstim-host wall-init`) inside the wall (`process`, `gvisor` or `microvm`). Inside the wall, the **holder** owns the agent's PTY (pseudo-terminal), an 8 MiB output ring, a status engine and the **shadow terminal** child (`simstim-vt`). A single sandbox can also hold child sessions (`shell`, `new --in`) sharing one supervisor, one egress process and one link, each with its own holder inside the wall and session socket outside.
- **Unwalled sessions (`--wall none --downgrade`):** every new unwalled session runs on the same supervisor, `internal/link` and guest init (`simstim-host wall-init --wall none`) path through the `none` driver (`internal/wall/none`), with no namespaces, no Landlock or seccomp filter and no egress process. Already-running unwalled sessions started by an older helper keep their direct holder until they end, and `restore` after a reboot moves them onto the supervisor path.

There is no daemon on the laptop and no central daemon on the host. Each session (or sandbox) is its own unit. The bridge lives only while a client is connected.

### Trace one real session across these layers

This real output from the current build maps the boxes in the diagram to the fields you see on screen when starting and inspecting a microVM session:

```sh
simstim new box --detach --memory 512M --name demo-walk -- sh -c 'sleep 300'
simstim show box/p5uzph3f
```

```text
demo-walk on box
  ID              p5uzph3f
  Agent           shell
  Folder          /work
  State           working (from start)
  Since           5 Dec 2026 02:23
  Created         5 Dec 2026 02:23
  Unit            simstim-s-p5uzph3f.service
  Memory          341 of 512 MiB
  CPU             48%
  Host helper     v0.1.2-1035-gfe5c82ddd
  Size            80×24
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Policy layers   built-in:gateway
  Policy rules    0 allow, 3 deny
  Attach          simstim attach box/p5uzph3f
```

- **Unit** (`simstim-s-p5uzph3f.service`) is the systemd user service hosting `simstim-host supervise p5uzph3f` and its memory cap (`512 MiB`).
- **Sandbox** (`microvm`) and **Image digest** identify the Cloud Hypervisor wall driver (`internal/wall/chv`) and the `dm-verity`-verified rootfs mounted inside the guest.
- **Policy** (`preset open`, `built-in:gateway`, `3 deny`) comes from the per-session `egress` process outside the wall.
- **Attach** opens a fresh short-lived `bridge`, dials `$XDG_RUNTIME_DIR/simstim/s/p5uzph3f.sock`, and streams bytes over the `holder` channel of `internal/link`.

## 2. Components

### 2.1 Client: `simstim`

One static Go binary.

| Part | Job |
| --- | --- |
| Screens | The launcher: the hosts, then one host's sessions (with child sessions indented under their primary sandbox, wall badges and `!` downgrade marks), one list at a time, with search across hosts, a one-line quick start, and sheets (the palette, peek, forms, the `p` policy and holds sheet, the add-host wizard, red downgrade confirmation) that rise over it. It remembers what it saw, to draw at once. It runs in the alternate screen and is built with Bubble Tea v2. While attached it draws nothing. See [UX](../contributing/ux-spec.md), [0009](../contributing/decisions/0009-light-launcher.md), [0011](../contributing/decisions/0011-instant-launcher.md) and [0012](../contributing/decisions/0012-own-look.md). |
| CLI | Session verbs (`new`, `attach`, `shell`, `exec`, `resume`, `stop`, `ls`, `show`, `rm`, `rename`, `send`, `ports`, `forward`, `pull`, `cp`, `prune`, `events`), `host …`, `agents …`, `image …`, `policy ls\|allow\|deny\|rm\|refuse`, `config check\|keymap\|path`, `ssh-config`, `ssh-proxy`, `doctor`, `debug`, `completion`. `--json` (`"v": 1`) and `--no-input` across commands, interactive picker when a session is omitted, documented exit codes ([exit codes](../reference/exit-codes.md), [0033](../contributing/decisions/0033-one-command-grammar.md)), and an injected `IOStreams` seam (`MainWithIO` / `RootWithIO`) so commands never reach for process standard streams directly. `cli.Main` acts as the composition root, wiring `client.Store`, machine providers, local hooks and `internal/engine` without `init()` side effects ([0066](../contributing/decisions/0066-one-core-thin-adapters.md)). |
| Core (`internal/engine`) | Adapter-free core (`Deps`, `Observer`, `Error`, `NeedsAnswer`, the canonical prompt table carrying both CLI flags and API field names) and the shared use cases: host add (`AddHost`, `ProbeHost`, `InstallHostHelper`, `EnsureHostRuntime`), locked host removal (`ForgetHost` and `RemoveHost`), session start (`StartSession`, `PrepareSessionStart`, `StartAgentFolderSession`, `StartUnwalledSession`, `StartAgentInstall`, `StartAgentLogin` and `OpenShellSession`), multi-host event watching (`WatchEvents`, `WatchEventsSnapshot` and `WatchEventsReconnect`) and configuration validation (`CheckConfig`, `CheckSettingsFile`, `CheckHostsFile` and `LoadSettingsChecked`), used by the CLI, the launcher, the stdio JSON-RPC adapter (`internal/stdioapi`) and the stdio MCP adapter (`internal/mcp`) ([0066](../contributing/decisions/0066-one-core-thin-adapters.md), [0069](../contributing/decisions/0069-stdio-json-rpc-api.md), [0070](../contributing/decisions/0070-mcp-stdio-server.md)). |
| Neutral UI data (`internal/keymap`, `internal/screen`) | Small Bubble Tea-free packages holding the launcher's canonical keymap command table and key syntax validator (`internal/keymap`) and the plain-text screen snapshot renderer (`internal/screen`), shared by `internal/tui`, `internal/engine`, `internal/cli` (`config keymap`, `show --screen`) and `cmd/docgen` so the CLI imports `internal/tui` only to launch interactive screens ([0066](../contributing/decisions/0066-one-core-thin-adapters.md)). |
| Contract (`schema/`, `internal/schema`) | Public Go output and stdio API types and Draft 2020-12 JSON Schemas in `schema/`, with internal forwarding aliases and release-baseline compatibility checks in `internal/schema` ([0068](../contributing/decisions/0068-api-stability-tiers.md)). |
| Stdio API and v0 Go SDK (`internal/stdioapi`, `sdk/`) | Experimental newline-delimited JSON-RPC 2.0 server (`simstim api --stdio`, [0069](../contributing/decisions/0069-stdio-json-rpc-api.md)) over `internal/engine`, and a public v0 Go SDK (`sdk/`) importing only `schema/` that spawns `api --stdio` over stdin and stdout with zero listening sockets ([Go SDK](../how-to/go-sdk.md)). |
| Config layer | `client.Store` owns `config.toml`, `hosts.toml`, host locks, pins and state under explicit roots (`Roots`), with strict `pelletier/go-toml/v2` decoding and shared validation rules in `internal/engine` (`CheckConfig` and `LoadSettingsChecked`) called by `config check`, the launcher and future API surfaces, reporting line and column positions on mistakes. |
| SSH layer | Runs the system `ssh` with a generated per-host config (`ssh/config-<host>`), pinned host keys (`ssh/known_hosts-<host>`, [0054](../contributing/decisions/0054-simple-pinned-host-keys.md)) and command-line hardening (`ForwardAgent=no`, etc., [0034](../contributing/decisions/0034-ssh-options-on-the-command-line.md)). Owns a private ControlMaster per host, retires it on `host doctor`/`host add` (`ssh -O stop`), verifies helper SHA-256 before starting the bridge ([0055](../contributing/decisions/0055-lean-release-signing.md)), and opens bridge and streaming channels. Client library functions take streams through context (`client.WithStreams`) and typed progress callbacks (`SeedProgressFunc`) instead of writing to process standard streams. |
| Client SSH server (`sshserve`) | `ssh-config` and `ssh-proxy` run a `golang.org/x/crypto/ssh` server over injected streams (`ServeStdio`) on the laptop for editors (VS Code, Cursor, Zed), `scp`, `sftp`, `rsync` and plain `ssh`, with no SSH daemon in any session. |
| Attach pump | Raw mode, an output pump with a passive mode tracker, the input filter, resize forwarding, and the ordered reset list on detach. |
| Reconnect | Heartbeat, wake detection, backoff, and resume by byte offset. |
| Clipboard | Reads images from the local clipboard. Rewrites dropped file paths. The paste guard refuses private files and paths that a session put on the clipboard; walled sessions accept images and PDFs only by default. |
| Capability probe | One batch of terminal queries at start-up, cached per terminal. It drives simstim's own screens and `doctor`. |

### 2.2 Host: `simstim-host` and `simstim-vt`

Installed by the client into `~/.local/share/simstim/bin/<version>/`, with a `current` link. After each install, the new helper removes unused versions (`simstim-host prune`, and the same rule in `host doctor --fix`): it keeps the newest three, the current one, any that a session or a process of the user runs from or a unit file names, and any installed in the last hour. `host upgrade` never prunes helpers used by newer clients.

| Subcommand | Role | Lives for |
| --- | --- | --- |
| `bridge` | Speaks framed RPC on stdin and stdout to one client. Connects to session and supervisor sockets, runs host ops from the typed operation table in `internal/api` (`api.BridgeOps`: `ls`, `new`, `stop`, `delete`, `doctor`, `image.*`, `runtime.*`, `sandbox.probe`, etc.), and switches dedicated connections into raw `internal/link` relay for streaming ops (`sftp`, `ssh.exec`, `exec`, `events.watch` and `policy.log.watch`). | One client channel |
| `new` | Resolves the environment, writes the manifest, starts a supervisor as a systemd user service (for both walled and `--wall none` sessions) | Seconds |
| `stop`, `rm` | `stop` stops the session's systemd unit cleanly (via D-Bus `coreos/go-systemd/v22/dbus` or `systemctl --user`) while keeping its folder, caches and worktree for resume; `rm` stops the unit and removes the session, its state, caches and clean worktree | Seconds |
| `supervise <id>` (internal) | Trusted supervisor of a session: owns the wall (or `none` driver), the egress process (when walled), the trusted manifest, `audit.jsonl`, alerts, unit memory and disk checks, port sockets and session sockets, and relays checked frames over `internal/link` | The sandbox |
| `egress <id>` (internal) | Per-session trusted egress process over an inherited Unix socket pair (walled sessions only): enforces the deny-wins TOML policy, DNS policy, `/gw/<route>` model gateway, selective TLS interception with ephemeral session CA, token and upload budgets, and redacted audit events | The sandbox |
| `wall-init`, `wall-sftp` (internal) | Guest init (and its SFTP worker): speaks `internal/link` on fd 3 (or `virtio-vsock` port 1024 on microVMs), applies Landlock (`process` wall), boots PID 1 mounts/networking (`microvm`) or runs directly on the host with sockets in `$XDG_RUNTIME_DIR/simstim/g/<id>/` (`--wall none`), starts guest holders, relays `holder`, `sftp`, `exec`, `bundle`, `port` and `put` streams, runs the loopback proxy/DNS stub when walled, sends heartbeats and reaps orphans | The sandbox |
| `holder <id>` (internal) | Owns one session's PTY, 8 MiB ring, socket, manifest and status (in guest mode under `wall-init` for every new session, or directly on the host for pre-upgrade unwalled sessions until they end) | The session |
| `jail-exec` (internal) | Confinement trampoline for trusted-side jails (`internal/jail`): applies Landlock (`go-landlock`, ABI 3+) and seccomp (`go-seccomp-bpf`) without calling `setgroups` when user namespaces are unavailable | Milliseconds (execs target) |
| `simstim-vt` (internal) | The shadow terminal: a static Zig program on libghostty-vt (source in `vt/`). A child of the holder (inside the wall for walled sessions), fed every output byte; it makes snapshots for new clients and answers terminal queries while no client is attached. Restarted on a crash from the ring. | The session |
| `wall probe`, `wall install` | Probes wall drivers (`process`, `gvisor`, `chv`) and downloads/verifies pinned `gvisor` or `microvm` runtimes (`guest/supply.lock`) | Seconds |
| `image <ls\|pull\|rm\|agents>` | Lists, pulls/converts (`go-containerregistry` + `tar2ext4` + `dm-verity`) and removes microVM root images, and builds the read-only EROFS/ext4 agents disk | Seconds |
| `ls [--json]`, `doctor [--json]` | Lists sessions or checks systemd, linger, cgroups, terminfo, agents, sandbox drivers and host kernel bugs (`kernel_bugs.toml`) | Seconds |
| `hook <event>` (internal) | Called by agent hooks. Forwards the event to the session's hook socket (`SIMSTIM_HOOK_SOCK`). | Milliseconds |
| `git-op`, `sftp`, `ssh-exec`, `dial-port`, `pull-bundle` (internal) | Helper endpoints for unwalled host git (with hooks and fsmonitor off, in a systemd scope), SFTP/staging, SSH exec, loopback port dial and bundle pulls (walled sessions refuse direct host `sftp`, `ssh-exec` and `dial-port`) | One operation |
| `keytest`, `idle`, `prune`, `restore [--all]` | `keytest` prints keys end to end; `idle` manages VM idle power-off; `prune` removes old helpers, unused images and old runtime files; `restore` respawns eligible sessions at boot (`<name>-restore.service`) | Seconds |

### 2.3 Session status

The process exit sets the ended state (and `stop` sets `stopped`). While the agent runs, `Holder.agentState` checks these signals in order; the first match wins:

| Priority | Source | State |
| --- | --- | --- |
| 1 | Screen rule asking for input | `needs_input` (`screen:<rule>`) |
| 2 | Hook or terminal notification asking for input | `needs_input` (`notify`) |
| 3 | Screen rule showing work | `working` (`screen:<rule>`) |
| 4 | Busy hook | `working` (`hook`) |
| 5 | An idle hook, within three seconds of the turn ending | `idle` (`hook`) |
| 6 | Program status sequence (`OSC 7501`) | `needs_input`, `working`, `idle` or `errored` (`osc7501`) |
| 7 | Shell prompt mark (`OSC 133`) | `working`, `idle` or `errored` (`osc133`) |
| 8 | Terminal progress (`OSC 9;4`) | `working` (`progress`) |
| 9 | Output within the last three seconds | `working` (`output`) |
| 10 | No match | `idle` (`quiet`) |

Screen rules are data in `internal/agents/rules/*.toml`, read from an x/vt copy of the screen. The holder's passive output reader observes `OSC 7501` (`state=idle|working|done|blocked|error|clear`, with `kind=permission|question|auth` and optional `msg`/`title`) and `OSC 133` (`A`, `B`, `C`, `D;<exit>`) without altering any byte sent to the terminal: `blocked` maps to `needs_input`, `done` maps to `idle`, and `error` or a non-zero `133;D` exit code maps to `errored` while the session keeps running (`api.StatusEnded` treats `osc7501` and `osc133` errors as live). Each session row says which source set its state. On walled sessions, guest-reported states (including `osc7501` and `osc133`), ports and guest memory readings are stored as claims (`claimed: true`), while the trusted supervisor decides exit, out-of-memory kills, disk caps and wall levels.

Two more sources can mark a session as needing you: held egress requests (`source: "network"`, firing an `egress_blocked` alert under `network.unknown = "ask"`) and the warning before the memory cap (`source: "memory"`, 3.7). The agent's own wait comes first.

### 2.4 The agent table

Agent knowledge is data in `internal/agents`, shipped with the host helper. There are no user overrides for this table.

| Field | Example for Claude Code |
| --- | --- |
| `kind`, `binaries` | `claude`, `["claude"]` |
| `launch` | `claude --session-id {session_uuid}` |
| `resume`, `continue` | `claude --resume {agent_session_id}`, `claude --continue` |
| `id_capture` | `choose` (we pick the ID), `hook`, `scan` or `none` |
| `hooks` | Extra arguments that make the agent report status and its session ID. `SessionStart` calls `simstim-host hook session-start`, because the ID changes on `/clear`. |
| `id_pattern` | The form of the agent's session IDs, a UUID. The holder keeps an ID from a hook only when it matches, and a restore or a resume checks a saved ID again. |
| `danger_flags`, `danger_text` | `--dangerously-skip-permissions`, `--permission-mode!=default\|manual\|plan`, `bypassPermissions`: arguments that turn the agent's own approvals off, some only with certain values. The text check also reads the keys and strings of a JSON or TOML value. A restore or a resume refuses a command with one, unless the session's own command holds the same argument with the same values. |
| `install_dirs`, `state_dirs`, `project_files` | Host install folders mounted read-only into sandboxes or packed into the microVM agents disk; relative conversation folders kept across starts; repository-relative files flagged on `pull`. |
| `egress`, `proxy_env`, `sandbox_env`, `ca_env` | Allowed model/login hosts under `locked`, proxy variables, no-self-update sandbox variables (`DISABLE_AUTOUPDATER=1`), and agent CA bundle variables (`CODEX_CA_CERTIFICATE` for Codex). |
| `secrets`, `model_gateway`, `subscription_gateway` | Automatic secret-to-host bindings (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY`, `CODEX_AUTH_JSON`), `/gw/<route>` gateway config and `ModelGuard` rules (including Codex `/gw/chatgpt`). |
| screen rules | A TOML file per agent in `internal/agents/rules` |

Codex's launch, resume and continue commands include `--no-daemon`, so its work stays inside the session. Its resume command puts `--` before the session ID, so the ID cannot be read as a flag. The current agent table is in [the generated reference](../reference/agents.md).

### 2.5 Walled sessions: supervisor, walls, egress and guest init

A walled session splits the helper into a trusted side outside the wall and an untrusted side inside it ([0029](../contributing/decisions/0029-a-sandbox-per-session.md), [0030](../contributing/decisions/0030-local-sockets-do-not-listen.md), [0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md)):

- **Supervisor (`simstim-host supervise <id>`):** runs outside the wall as the main process of the session's systemd unit. It owns the wall, the egress process, the trusted manifest, `audit.jsonl` (0600), alerts, unit memory warnings, out-of-memory and disk checks, `idle_stop` and `max_run` timers, port sockets and `paths.Socket(id)` (plus one socket per child session in the sandbox). It opens no network port and no listener that the guest can connect to.
- **Link (`internal/link`):** joins the supervisor and guest init over an inherited Unix socket pair (fd 3 on `process` and `gvisor` walls) or host-dialled `virtio-vsock` (`CONNECT 1024` on `microvm` walls). It carries multiplexed, flow-controlled streams: `ctl`, `holder`, `egress`, `dns`, `port`, `put`, `bundle`, `exec` and `sftp`.
- **Guest init (`simstim-host wall-init`) and holder guest mode:** guest init runs inside the wall (as PID 1 in `process`, `gvisor` and `microvm` walls), starts `simstim-host holder <id>` in guest mode, passes startup metadata and any explicitly exposed secrets in memory over stdin, relays `holder` streams byte-for-byte, serves `sftp` (`wall-sftp`), `exec`, `bundle` (`pull`), `put` (paste) and `port` streams, runs the loopback proxy (`127.0.0.1:3128`) and (on microVMs) transparent proxy (`127.0.0.1:3129`) and DNS stub (`127.0.0.53:53`), sends heartbeats every 5 s and reaps orphans. The guest holder keeps its PTY, 8 MiB ring, shadow terminal, replay by offset and screen rules unchanged inside the wall.
- **Byte-exact framing and claims:** on attached `holder` streams, the supervisor checks frame types and control-frame sizes (64 KiB cap) and closes the connection on any disallowed type. It never parses or alters `TOutput` or `TSnapshot` payloads. Guest reports on `ctl` are size-capped, rate-limited, cleaned with `CleanText` and recorded as claims (`claimed: true`).
- **Environment:** a walled session starts from a fixed base (`USER=agent`, `LOGNAME=agent`, `HOME=/home/agent`, `LANG=C.UTF-8`, terminal variables, identity variables `SIMSTIM_SESSION`/`SIMSTIM_HOST`/`SIMSTIM_AGENT`/`SIMSTIM_SANDBOX`, guest `BROWSER` helper, proxy/CA/package-manager variables and a narrow `PATH`), never from the host's login environment.

Four wall drivers are built (plus the test-only `plain` driver):

![The four sandbox wall levels stacked from none up to process, gVisor and microVM, showing what each layer isolates and stops.](../images/sandbox-levels.svg)

| Driver | Level | How it builds the wall |
| --- | --- | --- |
| `none` (`internal/wall/none`) | `none` | Runs `simstim-host wall-init --wall none` as a child of the supervisor in the session's unit over a socket pair on fd 3, with no namespaces, no Landlock or seccomp filter and no egress process. Guest sockets live in `$XDG_RUNTIME_DIR/simstim/g/<id>/` (mode `0700`), the host's login environment and exposed secrets pass unchanged, and paste, hooks, alerts and `shell` flow through the supervisor. |
| `process` (`internal/wall/process`) | `process` | Launches `bubblewrap` (`bwrap`) with unshared user, mount, PID, IPC, UTS, cgroup and network namespaces, uid/gid `1000`, zero capabilities, `NoNewPrivs=1`, filtered read-only `/etc` (`etc.toml` + synthetic `passwd`/`group`/`hosts`/`resolv.conf`), read-only `/usr` and `/opt/agents/`, fresh mode-0700 tmpfs `/home/agent` with allowlisted `StateDirs` and per-sandbox `caches`, writable `/work/<name>`, `go-seccomp-bpf` with host-ABI guard, and `go-landlock` (filesystem + ABI 6 IPC scoping) applied by `wall-init` before reading fd 3 ([0056](../contributing/decisions/0056-bubblewrap-process-wall.md)). |
| `gvisor` (`internal/wall/gvisor`) | `gvisor` | Verifies SHA-256 of pinned upstream `runsc` (`release-20261123.1`) and its four `gvisor-bin/` sidecars before every launch, writes a hook-free OCI 1.0.2 bundle with single-entry user-namespace mapping (`host -> 1000`), zero capabilities, `NoNewPrivs=1`, OCI seccomp and the same mount layout, and starts `runsc --network=none --directfs=false --ignore-cgroups --host-uds=none run --bundle … --pass-fd 3:3` ([0058](../contributing/decisions/0058-upstream-runsc-gvisor-wall.md)). |
| `chv` (`internal/wall/chv`) | `microvm` | Confines pinned Cloud Hypervisor v55.0 inside `internal/jail` with `--seccomp true --landlock`, no network device, `image_type=raw` and `backing_files=off`. Boots pinned Kata Containers 4.4.0 Linux 6.18.62 with `dm-verity` tools (`/dev/dm-0`, EROFS or pure-Go ext4 fallback) and `dm-verity` session rootfs (`/dev/dm-1`, default `buildpack-deps:trixie-scm`) with `panic_on_corruption`, read-only agents disk (`/opt/agents`) and sparse ext4 `disk.img` (hard `disk_max`). `wall-init` mounts an ephemeral (or `--keep-system`) overlay root, drops guest holders to uid `900` (`holder`) apart from uid `1000` (`agent`, with optional `sandbox.sudo`), sets up `dummy0` + `nftables` redirect to `127.0.0.1:3129` + synthetic DNS `127.0.0.53:53`, supports lazy `dockerd` (`--docker`), and powers off cleanly on `stop` / ACPI power-button (`ch-remote`). Unit memory cap adds a host reserve (`128 MiB + guest RAM / 256`, [0040](../contributing/decisions/0040-memory-of-microvm-guests.md)). |

Pinned runtime digests and Ubuntu's bubblewrap AppArmor setup hints live in the pure standard-library leaf package `internal/wallpins`, shared by the client and the host wall drivers so the client binary never links the wall drivers or `internal/jail` ([0066](../contributing/decisions/0066-one-core-thin-adapters.md)).

**Egress process (`internal/egress`):** started by the supervisor over an inherited Unix socket pair (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). Built on `elazarl/goproxy` and Go's `httputil.ReverseProxy`, it enforces the flat deny-wins policy — defaulting to `sandbox.preset = "open"` with `network.lan = true` ([0060](../contributing/decisions/0060-full-network-by-default.md)), or narrowed with `network.lan = false`, `balanced`, `locked` or explicit denies — held requests and live approvals (`internal/egress/hold.go`, up to 128 open holds per session, pausing `ask` after five refusals in ten minutes) with `internal/grant` Public Suffix List and IDN checks, `SafeDialer` single-lookup address checks (always refusing loopback, link-local, cloud metadata including `fd00:ec2::254`, synthetic DNS `198.18/15`, transition prefixes and the host's own interface addresses read via `net.Interfaces` at start and refreshed on `policy.reload`/`policy.replace` and every 60 s), SNI verification and ECH refusal, `real` and `synthetic` (`198.18.0.0/15`) DNS answers via `golang.org/x/net/dns/dnsmessage`, plain-HTTP `/gw/<route>` model gateway routes with `ModelGuard`, in-memory `SecretStore` (plus Codex ChatGPT refresh on `/gw/chatgpt`), token counting and `model_budget`, selective TLS interception with an ephemeral in-memory ECDSA P-256 `SessionCA` and canonical anti-smuggling checks for registries, object stores and method/path rules (skipping `splice.toml`), `upload_budget` (`16M`/host/hour), and redacted JSON audit events ([0031](../contributing/decisions/0031-the-egress-process-is-not-a-relay.md), [0032](../contributing/decisions/0032-secret-values-in-memory-only.md), [0038](../contributing/decisions/0038-tls-interception-on-the-trusted-side.md), [0057](../contributing/decisions/0057-model-gateway-route.md), [0059](../contributing/decisions/0059-codex-chatgpt-gateway.md)).

![Your laptop sends API keys over SSH into the egress gateway's RAM on the trusted side of the host. Inside the sandbox wall, the agent holds only a placeholder and routes traffic over the private link. The gateway adds real keys on its model route, forwards allowed internet traffic after checking the destination IP and hostname, and refuses direct model connections and host, loopback or cloud metadata addresses.](../images/gateway-and-egress.svg)

### 2.6 Jails and how they differ from walls

A **wall** (`internal/wall/*`) isolates an untrusted session: the agent, its shell, its terminal holder and guest init. Every walled session runs behind a wall with a supervisor outside it and an `internal/link` connection between them.

A **jail** (`internal/jail`) confines a single trusted-side command that handles untrusted input ([decision 0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md)). On this branch, Cloud Hypervisor VMM launches in `internal/wall/chv` run inside `internal/jail`; `egress` currently hardens itself with `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`, and unwalled host `git-op` runs in a systemd scope under `simstim.slice`.

| Aspect | Wall | Jail |
| --- | --- | --- |
| What runs inside | Guest init, holder, shadow terminal, agent and child shells | One trusted-side command (`vmm`, `converter`, `git` or `egress`; wired for `chv` VMM today) |
| Lifetime and link | Whole sandbox, joined to the supervisor by `internal/link` | One command invocation, returning a normal `*exec.Cmd` |
| Filesystem | Read-only pinned image root filesystem, fresh `/home/agent`, workspace under `/work/` and kept caches | Only system runtime paths and explicit files or folders the command needs; never `$HOME`, `$XDG_RUNTIME_DIR` or `/dev/vhost-*` |
| Network | Always empty (or guest loopback proxy over `internal/link`) | `NetNone` (empty network namespace and `AF_INET`/`AF_INET6` blocked by seccomp) by default; `NetHost` for `egress` |
| Mechanism on Linux | Process wall (bubblewrap + seccomp + Landlock), gVisor (`runsc`) or microVM (`cloud-hypervisor`) | Bubblewrap (`bwrap`) with a `go-seccomp-bpf` filter; falls back to `jail-exec` with `go-landlock` (ABI 3+) and `go-seccomp-bpf` when user namespaces are unavailable |
| Groups | Maps uid/gid `1000` inside the wall (plus uid `900` for microVM holder) | Never calls `setgroups`, so a `vmm` jail keeps host supplementary groups such as `kvm` |

When unprivileged user namespaces are unavailable (for example on Ubuntu 24.04 before loading `bwrap-userns-restrict`), `jail.Userns()` probes a real tmpfs mount inside a user namespace rather than reading a sysctl. `jail.Command` then confines the command through `simstim-host jail-exec` using `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, Landlock and seccomp, and refuses the jail if the kernel's Landlock ABI is below 3.

## 3. Flows

![A session moves from simstim new into running, pauses to stopped with zero RAM while keeping /work on disk, wakes with resume or attach, splits with fork, or ends as exited. Only simstim rm deletes /work and session state.](../images/session-lifecycle.svg)

### 3.1 Add a host

1. The user picks a host from `~/.ssh/config` (resolved with `ssh -G`), types `user@host` (with optional `--ssh-config` or `--host-key`), or runs `host add --local` on an Apple silicon Mac (macOS 15+) to create a pinned Lima 2.3.0 `vz` VM with `limactl autostart`.
2. For SSH hosts, the client pins the host's public keys in `~/.config/simstim/ssh/known_hosts-<host>` ([0054](../contributing/decisions/0054-simple-pinned-host-keys.md)) and writes a per-host wrapper config (`~/.config/simstim/ssh/config-<host>`). It never edits `~/.ssh/config`.
3. It retires any stale persisted ControlMaster (`ssh -O stop`), probes `uname -sm` and checks whether the matching helper is installed with the right SHA-256.
4. If there is no helper, or the digest or version differs, it asks first (unless `--yes`), then uploads the static helper and `simstim-vt` over an exec channel, checks the SHA-256 and installs into a versioned folder.
5. A `hello` handshake exchanges the protocol version and features.
6. `simstim-host doctor` runs:
   - Turn on linger, or warn that sessions die at logout, and install the boot restore unit.
   - Install Ghostty's terminfo (`infocmp -x xterm-ghostty | tic -x -`).
   - Find installed agents and their versions through the login shell.
7. Unless `--no-sandbox` is passed, `host add` prepares sandboxes in order:
   - **`sandbox.probe`** checks cgroup delegation, wall drivers (`process`, `gvisor`, `chv`, `firecracker`) and host kernel root bugs (`kernel_bugs.toml`).
   - **Runtime delivery** fetches any needed release runtime files according to `[images] fetch` (`auto`, `host` or `laptop`, [0039](../contributing/decisions/0039-runtime-delivery.md)) and re-probes when new files land.
   - **Optional root step** (`--root-step run|print|skip`): built strictly on the client from probe booleans and the checked username. The helper never runs `sudo` for it. In `run` mode, the client prints every step, its undo command and the script's SHA-256, runs `ssh -t … /usr/bin/sudo /bin/sh -c '<script>'` so the user types their password straight into `sudo`, writes `root-steps.json` on the laptop, retires the SSH ControlMaster and re-probes. In `print` mode (the default on untrusted hosts), the client writes `./simstim-root-<host>.sh` with mode `0600`.
   - **Test boot (`sandbox.prepare`)** starts one 512 MiB, 1-CPU sandbox with the `locked` preset, no secrets and no seed running `true`, measures its boot time, and destroys the sandbox and its folder on exit, failure, 60-second timeout or lost client without incrementing `sandboxes-started`. On success, `host add` pins `wall_floor` (unless `--floor` asks for a lower level) and writes `[host.prepared]` in `hosts.toml`. On failure, it prints the error (`sandbox_boot`) and saves the host without a wall floor.
8. At a terminal, `host add` offers the agent install checklist.

### 3.2 Start a session

1. The user runs `simstim new <host>` (or presses `n` in the launcher) with an agent, folder, optional `--wall`, `--cpus`, `--memory`, `--env`/`--env-file`, `--copy`, `--seed`/`--seed-dirty`, `--secret`/`--expose`, `--rm` or `--count`, or `--in <session>` to join a running sandbox.
2. The client resolves the wall level (`sandbox.wall = "auto"` uses the host's pinned `wall_floor`; running below the floor or at `none` fails with exit code `5` without `--downgrade`, and `shared` hosts refuse `process` without `--downgrade`), fetches bound/exposed secrets on the laptop, and uploads any `--copy` files or `--seed` git bundles over SFTP into the session's staging folder.
3. `simstim-host new` writes the manifest, sets `simstim.slice`'s `MemoryMax=` (host memory minus system reserve) when needed, and starts the session's systemd user unit:

   ```text
   systemctl --user set-property simstim.slice MemoryMax=…
   systemd-run --user --unit=simstim-s-<id> --slice=simstim.slice \
     -p MemoryMax=… -p MemorySwapMax=0 -p OOMPolicy=continue \
     simstim-host supervise <id>   # every new session (walled or --wall none)
   ```

   With `--cpus` or `sandbox.cpus`, `CPUQuota=` is set too. On a microVM session, the unit's `MemoryMax=` adds the host reserve (`128 MiB + guest RAM / 256`) above guest RAM ([0024](../contributing/decisions/0024-memory-cap.md), [0040](../contributing/decisions/0040-memory-of-microvm-guests.md)).

4. For a walled session, the supervisor starts the egress process, arms bound secrets (or host Codex ChatGPT login) in egress memory, launches the wall driver, sends `start` over the `ctl` link stream (fixed base env, placeholders, CA cert PEM, proxy and package-manager settings, terminal size), and publishes the started manifest after accepting on its session socket. For a `--wall none` session, the supervisor starts no egress process, launches `wall-init --wall none` in the session's own namespaces, and sends the host's resolved environment and exposed secrets in `start`. In both cases, guest init starts the holder and agent.
5. Without `--detach` (and without `-- <command>` off a terminal), the client attaches at once (3.3). Without a terminal, `new <host> -- <command>` runs `<command>` via `exec`, removes the session if `--rm` is set and no unpulled commits remain, and exits with `<command>`'s code.

### 3.3 Attach

![While attached, raw bytes pass both ways. Detaching or dropping the link leaves the session running; reconnecting replays missed bytes from the 8 MiB ring or redraws the screen from the shadow terminal.](../images/attach-detach-reconnect.svg)

1. If the host or session is `stopped`, `attach` wakes it on demand. If the agent has ended, `attach` asks whether to restart it (`--restart` answers yes).
2. The client sends `attach{cols, rows, xpx, ypx, client_id, caps, last_offset}`. It sends no offset (−1) when the session was on the alternate screen at the last detach: detach left that screen (3.4), and the terminal threw its cells away ([0028](../contributing/decisions/0028-redraw-the-alternate-screen.md)). A reconnect inside one attach (3.5) never leaves it, and keeps its offset.
3. The bridge connects to the supervisor socket, which opens a `holder` stream over `internal/link` to the guest holder (already-running pre-upgrade unwalled sessions connect directly to their running holder until they end). The holder decides how to catch the client up:
   - **Same client, offset still in the ring:** it sends the bytes from `last_offset`, with historical terminal queries removed. Local scrollback continues with no duplicate output bytes; notifications in the replay may be repeated.
   - **New client, no offset, or offset too old:** the vt child makes a snapshot at the client's size. The client pushes what the terminal shows into its scrollback with blank lines, then the snapshot redraws the screen, including the kitty keyboard flags and other modes.
4. The holder resizes the PTY and sends SIGWINCH to the foreground process group, even if the size is unchanged, so the agent repaints.
5. Then it is pure pass-through, and the session owns every row and column ([0009](../contributing/decisions/0009-light-launcher.md)):
   - Output frames go straight to stdout (the supervisor checks frame types without touching `TOutput` or `TSnapshot` payloads). The client draws nothing of its own: no frame, no status line and no window title. The one exception is the reconnect notice (3.5). Alerts about other sessions, and a failed upload, go out as OSC 777 notifications, which draw nothing on the screen.
   - The passive mode tracker finds the next ESC in bulk. Text before it stays one token; an incomplete or overlong sequence keeps the same buffering and size limits.
   - Input bytes go straight to the PTY, except the two filtered keys.
   - Live output, including terminal queries, goes to every attached client. Input from every attached client reaches the PTY, including terminal replies and mouse events. Replies are not restricted to the leader, so several terminals may answer the same query.

### 3.4 Detach

Triggers: the detach key, closing the tab, `simstim rm` or `simstim stop` from elsewhere, or SIGTERM.

1. The client closes its attach stream, while the session keeps running.
2. The client writes the ordered reset list in one write, and never sends RIS (`ESC c`), which wipes Ghostty's scrollback. The list:
   - pop the kitty keyboard flags the session pushed;
   - turn off mouse modes (1000, 1002, 1003, 1006), focus (1004) and bracketed paste (2004);
   - end synchronized output;
   - show the cursor and reset its shape;
   - reset colours (OSC 110, 111, 112) and the pointer (OSC 22);
   - leave the alternate screen if the session entered it;
   - reset SGR, and pop the title stack.

   The full 19-step list is in [the client stack note](../research/client-stack.md#22-what-to-reset-on-detach-in-order).
3. While no client is attached, the vt child answers the agent's terminal queries. Its XTVERSION answer uses the session's `TERM_PROGRAM` and `TERM_PROGRAM_VERSION` when set; the holder does not cache the last client's terminal replies. Detach does not send focus-out to the agent.

### 3.5 Sleep and reconnect

1. A heartbeat runs over the bridge: a ping every 5 s, with a 15 s deadline.
2. On wake, the client probes at once. A timer gap much longer than the interval means the laptop slept; on macOS the client also listens for the wake event.
3. While disconnected:
   - the title shows "reconnecting";
   - an OSC 9;4 progress mark appears in Ghostty;
   - after 3 s, one banner line is drawn;
   - keystrokes are dropped, never replayed.
4. Reconnect tries in the background with `BatchMode`, backing off from 1 s to 30 s. If a person is needed, for example a password or FIDO touch, it says "press Enter".
5. On success the client re-attaches with `last_offset` (3.3). The replay or snapshot redraws over the banner.

### 3.6 Image paste and dropped files

1. The input filter sees Ctrl+V in any encoding: legacy `0x16`, kitty CSI u (with lock bits masked and event types), or modifyOtherKeys.
2. The client reads the local clipboard. On macOS this takes about 20 µs warm.
   - If it holds no image, the key is passed through unchanged.
3. If it holds an image (16 MiB at most), the client uploads it over the bridge. On `--wall none` sessions, the supervisor streams it over a `put` link stream to guest init, which writes it into the session's `paste/` folder (mode 0700, deleted after 24 hours; pre-upgrade direct holders write directly). On walled sessions, the supervisor checks the file content against `sandbox.paste` (`images-and-pdf` by default: PNG, JPEG, GIF, WebP and PDF only; or `any`), streams it over a `put` link stream into `/run/simstim/paste/` inside the wall, and records an audit entry. An upload whose end never comes leaves nothing: the bridge removes its part when the connection closes, when a bridge ends idle, when another upload begins, and after two minutes with no frame.
4. The client sends the remote (or guest) path as one bracketed paste. Claude Code, Codex, Gemini CLI, opencode and Amp all attach an image when you paste its path.
5. **Dropped files:** a bracketed paste is rewritten only when every token in it is an existing local file. Each file is uploaded, and its path replaced with the remote path.
6. **The paste guard:** before a drop uploads, the client checks each file ([image paste](../how-to/image-paste.md#files-that-stay-on-your-laptop)):
   - A paste that equals the text on the local clipboard, or on the primary selection, is a paste, not a drag, and uploads nothing.
   - It refuses a file in a private folder, such as `~/.ssh`, or with a secret's name, such as `*.pem`. It compares the identity of each folder above the path as given and above the resolved path, opens through folder handles without following links (`O_NOFOLLOW`), verifies it opened the file it checked, and uploads from that handle.
   - It refuses a file whose path a session put on the clipboard in the last 24 hours. Two passive readers (pinned Ghostty's parse table, and xterm's with C1 controls on) observe every byte to the terminal without changing any, recording SHA-256 hashes of the last 256 writes per reading in `paste-guard.json` (mode 0600, shared across client processes via a journal and file lock). A full 256-entry list, unreadable state, backward clock jump or lost transfer refuses every drop for a day.
   - If it refuses one file, nothing is uploaded, and the paste goes to the agent as the terminal sent it. An OSC 777 notice names each upload or refusal between terminal sequences.

### 3.7 A session stops or ends

- **Stopped (`simstim stop`, `idle_stop` or `max_run`):** stops the session (including every child session in a sandbox), runs any verified `.simstim/stop` hook, triggers ACPI power-button shutdown on microVMs via `ch-remote`, stops the systemd user unit cleanly via D-Bus or `systemctl --user`, and leaves `/work`, agent `StateDirs`, kept caches and `disk.img` on disk with zero running processes or RAM. `attach` or `resume` cold-wakes it later. When `sandbox.max_run` expires, the supervisor stops the sandbox and raises `sandbox_stopped` (`reason = "max_run"`).
- **Disk cap:** on process walls, `sandbox.disk_max` enforces a soft folder check every minute; on microVMs, it sets a hard size cap on sparse `disk.img`. On every walled session, if host free space drops below 5 %, the supervisor stops the sandbox with `disk_full`.
- **The agent exits:** the holder records the exit code and signal, keeps the final screen, and marks the session `exited`. The session stays in the list until removed or resumed (`new --rm` deletes automatically when no unpulled commits remain).
- **Close to the memory cap:** the supervisor (or a pre-upgrade direct holder) warns before the cap stops a process. Because the cap has no swap (`MemorySwapMax=0`), the kernel can free only page cache and reclaimable slab ([cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files), [PSI](https://docs.kernel.org/accounting/psi.html)).
  - Each second, it reads `memory.events`, `memory.max` and `memory.current` (reading `memory.stat` at 80 % and `memory.pressure` near 90 %), computing non-reclaimable memory: `memory.current - (file - shmem) - slab_reclaimable`.
  - It warns at 90 % of the cap when `memory.events`'s `max` rises, `memory.pressure` `some avg10` reaches 10 %, or non-reclaimable memory grew by 1 % of the cap in the last 5 seconds; and warns unconditionally at 95 % ([0008](../contributing/decisions/0008-memory-max-only.md), [0027](../contributing/decisions/0027-memory-warning-growth.md)).
  - The session enters `needs_input` (`source: "memory"`) and fires one `memory` alert ([0026](../contributing/decisions/0026-end-and-memory-alerts.md)). The warning clears below 80 % of the cap, on OOM kill, or when a new attach types. It watches the session's own cap, not the slice's shared limit ([memory](../how-to/memory.md#when-a-session-comes-close-to-its-cap)).
  - On microVMs, `wall-init` also sends periodic `mem` claims from guest `/proc/meminfo`, while the host cgroup cap remains authoritative.
- **Out of memory:** `memory.events` counts kills at the cap. If the kill stopped the agent, the session becomes `errored: oom`; if it stopped a child process (such as a build), the session gets an OOM mark and one `oom` alert. The host stays unharmed.

### 3.8 Upgrade

- The client and helper upgrade independently. New sessions use the new helper; running holders and supervisors keep their own binary until stopped or resumed.
- Before starting every bridge, a client with embedded or verified-cache helpers checks the host helper's SHA-256 (`sha256sum -c` / `shasum -a 256 -c`) and refuses with `digest_mismatch` if it differs ([0055](../contributing/decisions/0055-lean-release-signing.md)).
- `host upgrade` installs the client's matching helper and any missing runtime files without pruning helpers used by newer clients.
- Small sandbox runtime files (`microvm` VMM/kernel and `gvisor` `runsc`) also upgrade on use when a host lacks a file named by the client's embedded release manifest: on own and throwaway hosts the client installs missing files with one progress line, and on shared hosts it asks first (failing with `needs_answer` when input is off). The check looks only for missing or mismatched files—never a minimum version or expiry—and keeps newer clients' files alongside older ones in `artefacts/sha256/` so two laptops on different releases share a host without fighting.
- Running sandboxes keep their runtime until stopped or restarted. `ls`, `show` and the launcher mark them `outdated` when behind the client's manifest, and `exposed` when the older runtime matches a known advisory.
- A crashed vt child restarts from the ring, using the same executable path beside its holder. There is no live vt upgrade or holder re-exec.

### 3.9 Host reboot and respawn

1. A user unit `simstim-restore.service` (`WantedBy=default.target`, with linger on) runs `simstim-host restore` at boot.
2. For each manifest whose `boot_id` differs from the current boot and whose unit is gone, restore skips ended sessions, explicitly `stopped` sessions, sessions without the `resume` restart policy and sessions at their retry limit (3 tries). Idle microVM sandboxes transition to `stopped` (lazy restore) until attached or `host restore --all` runs.
3. For eligible sessions, restore starts a new supervisor in `cwd` (moving any pre-upgrade unwalled session onto the `none` driver) and runs `resume_argv` with the stored `agent_session_id` (checked against `id_pattern` or host-chosen), falling back to the session's own command or `continue_argv`. Restore refuses any command carrying an argument from `danger_flags` or `danger_text` that the session's own command did not hold.
4. The old screen and output ring are not saved across a reboot. Bound secrets and laptop `--copy` files are not stored on the host; sessions come back without them (`(copies not sent)` / missing secrets) until a client attaches or re-arms them.

### 3.10 Worktrees, files, pull, hooks, ports, editors and providers

- **Worktree:** `new --worktree` runs `git worktree add -b <name>/<slug>-<id>` into `~/.local/share/<name>/worktrees/<repo>/`, locks it, and copies `.worktreeinclude` regular files through `os.Root`. `rm` deletes the worktree and branch only when clean with no new commits.
- **Host git (unwalled):** each git command starts with `-c core.fsmonitor=false -c core.hooksPath=/dev/null` and disables every githooks(5) event and every repository-configured hook, running in `<name>-host git-op <step>` under a systemd scope in `<name>.slice` with a deadline ([worktrees](../how-to/worktrees.md#how-the-host-runs-git)).
- **Pull:** packs a git bundle under `sandbox.pull_max` (default `512M`), verifies it with `git bundle verify`, fetches into a quarantine ref (`refs/simstim/sessions/<host>/<id>/<branch>`) with `fsckObjects=true` and `--no-tags`, and scans the diff for flagged files, hidden Unicode, leaked secrets/sentinels and `.gitmodules` CRs before moving the local branch. On walled sessions, guest init packs the bundle strictly inside the sandbox over a `bundle` link stream (starting a short-lived bundle-only sandbox with no agent, network or secrets if stopped); the host never runs git in a sandbox-writable folder ([pull](../how-to/pull.md)).
- **Copy files (`cp`):** streams files and folders over SFTP (`github.com/pkg/sftp`), running inside the sandbox as `agent` on walled sessions, with `os.Root` laptop writes, symlink and `.git` guards, size/entry caps, sensitive-upload refusal and flagged-download review ([copy files](../how-to/copy-files.md)).
- **Editors over SSH:** `ssh-config` and `ssh-proxy` end SSH on the laptop (`golang.org/x/crypto/ssh`) and bridge `shell`, `exec`, `sftp` and loopback `direct-tcpip` over the host transport and `internal/link`, with no SSH daemon in the session ([editors](../how-to/editors.md)).
- **Setup, resume and stop hooks:** executable `.<name>/setup`, `resume` or `stop` in the repository (or `~/.config/<name>/hooks/` on the host) run only after per-host trust tied to the SHA-256 of the script bytes ([setup hooks](../how-to/setup-hooks.md)).
- **Ports:** unwalled `ports` lists TCP listeners in the session's cgroup and `forward` runs `ssh -N -L 127.0.0.1:…`. On walled sessions, `ports` distinguishes `[claimed]` and `[granted]` ports, and `forward` grants named ports on private mode-0600 host Unix sockets (`$XDG_RUNTIME_DIR/simstim/p/<id>/<port>.sock`) relayed over `port` link streams, with no host TCP listener, revoking grants on exit ([ports](../how-to/ports.md)).
- **Providers:** built-in providers (`lima`, `docker`, `e2b`) and custom provider scripts (`examples/providers`) manage machine lifecycle; `--wake` starts a stopped host before connecting.

## 4. Protocol

- **Framing:** `u32` little-endian length, `u8` type, payload. Control payloads are JSON; `input` and `output` payloads are raw bytes. Every frame has a size limit. Writers reject an oversized payload before adding type or header sizes and write no partial frame.
- **Hello first, both ways:** `{magic, protocol: "1.0", features: […], version}`.
- **Compatibility:** message types are append-only. A peer ignores unknown types. A missing feature degrades with a clear message.
- **Bridge to client:**
  - `hello`, `ping`/`pong` (timed pong carries the host's monotonic clock);
  - `ls`, `new`, `stop`, `delete`, `resume`, `rename`, `peek`, `send`, `ports`, `folders`, `restore`, `prune`, `doctor`, `doctor.fix`, `setup`, `agents.check`, `alerts.*`, `image.*`, `sandbox.probe`, `arm`, `runtime.status`, `runtime.fetch`, `runtime.install`, `spawn`, `port.grant`, `port.revoke`, `policy.ls`, `policy.add`, `policy.rm`, `policy.refuse`, `hold.answer`, `repo.info`, `host.drain`, `host.purge`, `pulled`, `session.start`, `session.finish`, `copy.apply`;
  - `upload.begin`/`upload.chunk`/`upload.end`;
  - `attach`, `detach`, `input`, `resize`, `output{offset}`, `snapshot` (VT bytes that redraw the screen; output from `Attached.From` follows);
  - Streaming ops (`sftp`, `ssh.exec`, `exec`, `events.watch`): after an OK `TResponse`, the dedicated bridge connection switches into raw `internal/link` frame relay between client and supervisor (or host event log).
- **Session / supervisor socket:** `attach` family, `info`, `subscribe`, `set_meta`, `kill`, `stop`, `arm`, `spawn`, `port.grant`/`port.revoke`, `usage`, `policy.reload`, `policy.ls`, `policy.add`, `policy.rm`, `policy.refuse`, `hold.answer`, `pull.bundle`, `pulled`, `put`, and streaming `sftp`/`ssh.exec`/`exec`. With a systemd user manager, any peer inside a session unit gets only `hello` and `ping`, and `forbidden` for the rest ([security model](security.md#the-caller-check-and-session-sockets)).
- **Hook socket:** one per session (`SIMSTIM_HOOK_SOCK`). Accepts only role `hook` and op `hook` from that session's own unit.
- **Debug** ([0025](../contributing/decisions/0025-debug-mode.md)), behind feature `debug`: `debug.start`, `debug.stop`, `debug.profile`, `debug.save`, `debug.collect` and `debug.read` (1 MiB chunks by listed name, never by path).
- **Back-pressure:** each client's output queue holds at most 4096 frames. When full, the holder closes that connection; reconnect catches up by offset or snapshot without blocking the PTY reader.
- **Streams (`internal/link`):** carries multiplexed streams both between a sandbox's supervisor and its guest init (`ctl`, `holder`, `egress`, `dns`, `port`, `put`, `bundle`, `exec`, `sftp`) and between client/bridge and supervisor for streaming ops (`sftp`, `ssh.exec`, `exec`, `events.watch`).
  - Four frames (`TStreamOpen` `0x50`, `TStreamData` `0x51`, `TStreamClose` `0x52`, `TStreamWindow` `0x53`), each prefixed with a `u32` stream ID.
  - Starts with a hello each way (`supervisor` or `guest`) within 10 s; supervisor refuses a guest of another helper version.
  - Supervisor opens odd stream IDs, guest opens even ones; each stream kind has one permitted opener side.
  - Per-stream 64 KiB flow-control credit each way (`holder` and `ctl` scheduled first); frames capped at 64 KiB; stream limits of 96 guest / 32 supervisor bound link memory to at most 16 MiB per link. Protocol violations close the link; invalid opens are refused alone. Close flushes queued bytes with a 5 s reset deadline.
- **Leader rule:** the newest attach becomes leader. Any `input` frame from an attached client (including terminal replies and mouse events) makes that client leader. Only the leader's resize frames change the PTY size (capped at 4096 × 2048).

## 5. Terminal fidelity contract

The contract has its own page: [the fidelity contract](fidelity.md).

## 6. Files and paths

**Laptop:**

| Path | Contents |
| --- | --- |
| `~/.config/simstim/config.toml` | Settings, `[sandbox]`, `[network]`, `[images]`, `[secrets]` and `[keymap]` overrides |
| `~/.config/simstim/hosts.toml` | Saved hosts: name, SSH target, `wall_floor`, `trusted`, labels, `[sandbox]`, `[host.prepared]` cache, optional `[provider]` or `[machine]` |
| `~/.config/simstim/images.lock` | Pinned OCI image digests and per-architecture `dm-verity` root hashes |
| `~/.config/simstim/ssh/config-<host>` | Generated per-host SSH wrapper configs with hardening at the top (`default` for unadded targets) |
| `~/.config/simstim/ssh/known_hosts-<host>` | Pinned SSH host keys (0600) under alias `simstim-<host>` |
| `~/.ssh/simstim/` | `config` and `known_hosts` (holding the laptop's public host key) written by `ssh-config` for editors |
| `~/.cache/simstim/cm/nf-%C` | ControlMaster sockets (falling back to `$XDG_RUNTIME_DIR/simstim/cm` or private `/tmp/simstim-<uid>` when the cache path exceeds the socket length limit, [0034](../contributing/decisions/0034-ssh-options-on-the-command-line.md)) |
| `~/.cache/simstim/helpers/<version>/` | Verified host helpers fetched from the release for `go install` builds |
| `~/.cache/simstim/runtime/sha256/` | Verified sandbox runtime files cached on the laptop for `--images laptop` delivery |
| `~/.local/share/simstim/lima/2.3.0/` | Pinned SHA-256-verified Lima binary installed by `host add --local` on macOS |
| `~/.local/state/simstim/` | `launcher.json`, `last.json`, `paste-guard.json` (0600), `ssh-host-key` (0600, per-laptop Ed25519 host key for `ssh-proxy`), `setup-trust.json`, `copy-in.json`, logs and byte offsets |
| `~/.local/state/simstim/hosts/<name>/root-steps.json` | Recorded root steps and undo scripts written by `host add` for `host rm --purge` (0600) |
| `~/.local/state/simstim/debug/` | Client debug files while `--debug` is on (0700; [debug a session](../how-to/debug-a-session.md)) |
| `./simstim-debug-<time>.tar.gz` | Redacted archive written by `debug bundle` (0600) |

**Host:**

| Path | Contents |
| --- | --- |
| `~/.local/share/simstim/bin/<version>/` and `current` | `simstim-host` and `simstim-vt` |
| `~/.local/share/simstim/artefacts/sha256/`, `runtime/` and `tools/` | Verified content-addressed sandbox runtime files (`cloud-hypervisor`, `ch-remote`, Kata kernel, `runsc` + `gvisor-bin/`), runtime receipts, and per-helper `dm-verity` microVM tools images (`tools-<helper-sha256>.erofs`, built on demand and cleaned up by `prune`) |
| `~/.local/share/simstim/images/` | Converted `dm-verity` ext4 session root images and the read-only EROFS/ext4 `agents/` disk |
| `~/.local/share/simstim/worktrees/<repo>/<slug>-<id>` | Worktrees per task |
| `~/.local/state/simstim/sessions/<id>/` | `manifest.json`, `work/`, `stage/`, `state/` (kept `StateDirs`), `caches/` (private per-sandbox caches), `disk.img` (microVM sparse ext4 disk), `paste/` (0700), `holder.log`, `supervisor.log`, `audit.jsonl` (0600), and debug files when enabled |
| `~/.local/state/simstim/walls.json`, `events.jsonl`, `alerts.log` | Cached wall probes, host event stream (for `events --follow`) and alert delivery log |
| `~/.local/state/simstim/debug/` | Bridge debug files while a client with `--debug` is connected (0700) |
| `$XDG_RUNTIME_DIR/simstim/s/<id>.sock` | Session / supervisor sockets (0600; falls back to private `/tmp/simstim-<uid>` without linger) |
| `$XDG_RUNTIME_DIR/simstim/g/<id>/` | Guest init runtime folder for `--wall none` sessions (0700): holds `holder.sock` and `hook.sock` (0600, named by `SIMSTIM_HOOK_SOCK`) |
| `$XDG_RUNTIME_DIR/simstim/h/<id>.sock` | Legacy per-session hook sockets for pre-upgrade unwalled direct holders (0600) |
| `$XDG_RUNTIME_DIR/simstim/p/<id>/<port>.sock` | Private host Unix sockets for walled session `forward` port grants (0600) |
| `$XDG_RUNTIME_DIR/simstim/v/<id>.vsock`, `<id>.vmm` | MicroVM `virtio-vsock` and Cloud Hypervisor API Unix sockets (0600) |
| `~/.config/simstim/alerts.toml` | Alert destinations and settings (0600; [alerts](../how-to/alerts.md)) |
| `/var/lib/simstim/root-steps/<user>/` | Root-owned `applied.json` (0644) and `undo.sh` (0700) written when an optional root step runs |

## 7. Security model

The security model has its own page: [security model](security.md).

## 8. Providers

A host is anything simstim can run one command on and talk to over its stdin and stdout. Most hosts are SSH hosts you add yourself. `host add --local` turns an Apple silicon Mac into a host through pinned Lima, and `host create` makes a host with a provider ([0013](../contributing/decisions/0013-host-providers.md); [create a host](../how-to/create-a-host.md), [use a Mac as a host](../how-to/a-mac-as-a-host.md)).

![Your laptop connects over your own SSH with pinned host keys to three kinds of host: a Linux server, a remote Mac with a pinned Lima Linux VM, or this Apple silicon Mac set up with host add --local.](../images/kinds-of-host.svg)

### 8.1 The transport seam

The helper's protocol needs only a two-way, binary-safe byte stream to one process. The client gets one from a `Transport` (`internal/client/transport.go`): start a remote command, then a stdin writer, a stdout reader and a wait. Bootstrap, SHA-256 verification, `hello`, `pull` bundles and `internal/link` streaming run over any transport unchanged.

| Transport | Used by | How |
| --- | --- | --- |
| SSH | Hosts you add, `host add --local` and `host create lima` | The system `ssh -T`, with the per-host wrapper config and pinned host keys (Lima's `ssh.config` is included) |
| Docker | `host create docker` | `docker exec -i <container> sh -c …`. The daemon kills the command when the client goes. |
| E2B | `host create e2b` | envd's process API over Connect: `Start` streams stdout; ordered `SendInput` calls, or one `StreamInput`, carry stdin. No `Connect-Timeout-Ms` header, so envd sets no deadline. |

Each command started over envd has a tag of its own. A dropped request does not end it there, so the client pings the bridge every 10 s and the bridge exits when the pings stop for 30 s (`bridge --idle-exit 30`). Closing a connection closes stdin and then kills the old bridge. `forward` needs an SSH master, so it stays SSH-only.

### 8.2 Lifecycle

Each provider is a package under `internal/provider` (`lima`, `docker`, `e2b`). It creates a machine, and gives status, start or resume, stop or pause, destroy and a transport. `hosts.toml` records the provider and machine ID in `[host.machine]`.

- **Create / local Mac:** make the machine (`--plain` on Lima, with `networkOpts.hostLoopback: false` on macOS `vz` so the VM cannot reach the Mac's loopback services, nested virtualisation on M3+ macOS 15+, and a `mode: system` provisioning script that installs `bubblewrap`, loads Ubuntu's `bwrap-userns-restrict` AppArmor profile and adds the login user to the `kvm` group when present), register `limactl autostart` (`boot`, `login` or `off`) when requested, save the host, then probe, install the helper, set up linger and terminfo, pin `wall_floor` and connect.
- **Wake on attach:** before dialling, the client checks machine state and starts or resumes a stopped/paused machine (`limactl start`, `docker start`, `POST /v2/sandboxes/{id}/connect`). The launcher does not wake stopped hosts on open; attaching does. Provider scripts keep working as before.
- **Idle stop, VMs:** a systemd user timer runs `simstim-host idle check` every few minutes (30 minutes by default on `host create lima`; disabled by default on `host add --local`), powering off via `sudo -n systemctl poweroff` when no bridge is running and no session is working.
- **Idle stop, sandboxes:** a lease renewed every minute while a client is connected (60 minutes while working, 15 when idle); pauses with memory when unrenewed.
- **Destroy:** `host rm <host> --destroy` requires typing the host name (or `--confirm <host>`), refuses while a session is working unless `--force`, unregisters `limactl autostart` if set, deletes the machine, and removes the host, generated SSH config and pin.
- **Credentials:** read in memory when needed and never written, logged or sent to a host.

### 8.3 SSH recipes

For a host you add yourself, if OpenSSH can reach it, simstim can. simstim runs no tunnel and no relay ([0031](../contributing/decisions/0031-the-egress-process-is-not-a-relay.md)). [Reach a host behind NAT](../how-to/reach-a-host-behind-nat.md) covers the four supported paths — direct with a firewall, Tailscale or Headscale, `ProxyJump`, and a hardened reverse SSH tunnel on a machine you own — and [the connectivity note](../research/connectivity-and-providers.md#4-provider-recipes) has cloud provider recipes. `host doctor` and the launcher's details line show the resolved SSH route (`direct`, `jump via <alias>`, `proxy command` or `tailnet`) read from `ssh -G`.

| Recipe | Notes |
| --- | --- |
| Tailscale + plain OpenSSH | The recommended default for a VPS or a homelab. It roams best. |
| Homelab behind a jump host | `ProxyJump` through a host on Tailscale. The guests need no Tailscale of their own. |
| Plain SSH (Hetzner, DigitalOcean, Linode, Vultr) | Simple. TCP dies when the laptop's IP changes, so reconnect handles it. |
| GCP IAP | A `gcloud` ProxyCommand. It drops after 1 hour idle, and the heartbeat keeps traffic flowing. |
| AWS SSM, EC2 Instance Connect Endpoint | SSM is slow (about 0.6 MB/s). EICE ends every connection at 1 hour, and simstim reconnects. |
| Azure Bastion, Cloudflare Access | Weak fits. Bastion has no ProxyCommand mode, and Cloudflare does not reconnect. |

**Host size:** at least 2 vCPU and 4 GB. Comfortable: 4 vCPU, 8 GB and 80 GB of disk. The host keeps a reserve for the system, and its sessions share the rest: 2.9 GiB of 4 GiB, and 6.1 GiB of 8 GiB ([0024](../contributing/decisions/0024-memory-cap.md)). Swap does not add to that, because session memory never swaps. One VM with many sessions beats one VM per session.

## 9. What we borrow, and from where

Under [decision 0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md), simstim builds on maintained open-source tools and libraries wherever they meet the requirement:

| Source | Licence | What |
| --- | --- | --- |
| bubblewrap, `go-seccomp-bpf`, `go-landlock` | LGPL-2.0 / Apache-2.0 / MIT | The process wall (`internal/wall/process`) and trusted-side jails (`internal/jail`) |
| Cloud Hypervisor, Kata Containers kernel, gVisor `runsc` | Apache-2.0 / GPL-2.0 | Pinned microVM VMM, guest Linux kernel and user-space kernel wall drivers |
| `elazarl/goproxy`, `golang.org/x/net/dns/dnsmessage` | BSD-3-Clause | Per-session egress proxy, selective TLS interception and DNS policy handler |
| `github.com/pkg/sftp`, `golang.org/x/crypto/ssh` | BSD-2-Clause / BSD-3-Clause | SFTP file transfer (`cp`, `wall-sftp`), client-side SSH server (`ssh-proxy`) and `known_hosts` parsing |
| `pelletier/go-toml/v2`, `coreos/go-systemd`, `google/go-containerregistry`, `hcsshim` `tar2ext4`, Lima | MIT / Apache-2.0 | Strict TOML config checks, systemd D-Bus stop control, OCI image pulling and ext4 conversion, and local Mac VMs |
| zmx | MIT | One process per session. Restore rules. The leader rule. Its bug list as a checklist. Restore code adapted for `simstim-vt`. |
| Herdr | Apache-2.0 | The managed SSH config and banner skipping. Remote install with consent. The reconnect ladder and wake detection. The image paste bridge. The resume table and hooks. The agent detection manifests. Safe file writes. The pane environment clean-up. Exact files are listed in [the Herdr note](../research/herdr.md#83-modules-worth-borrowing). |
| Amp | Proprietary | **Patterns only, clean-room.** No code, prompts or assets. See [UX](../contributing/ux-spec.md). |
| VS Code Remote, Zed | — | The login-shell environment resolution. Uploading a versioned server over SSH. |

## Next steps

- Read the plain-English overview first if you want a lighter introduction: [how it works](how-it-works.md).
- Inspect the threat model and wall guarantees in detail: [security model](security.md).
- Check what byte-for-byte terminal pass-through guarantees: [the fidelity contract](fidelity.md).
- Browse the recorded architectural decisions: [decision records](../contributing/decisions/README.md).
