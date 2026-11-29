# Roadmap

What is built and what is left, grouped by area. The task-by-task ledger of the isolation and CLI plans lives in [plan progress](contributing/progress.md), the reasoning for each choice lives in [the decision records](contributing/decisions/README.md), and the original scope is kept in [history](contributing/history.md).

Candidate features are grounded in the research notes: [developer needs](research/developer-needs.md), [competitors](research/competitors.md), [sandboxes and hosts](research/sandboxes.md), [isolated sessions](research/isolation.md), [the CLI study](research/cli-dx.md) and [reuse](research/reuse.md).

## Built and what is left, by area

### Sandboxes and walls

- **Built:**
  - Walls on by default (`sandbox.wall = "auto"`), using each host's pinned `wall_floor`; running weaker than the floor or at `--wall none` fails closed with exit code `5` unless `--downgrade` (or the launcher's red confirmation sheet) is used, recording `downgraded_from`, showing `!` and firing `wall_downgraded`.
  - Three wall levels on Linux: `process` (`bubblewrap`, `go-seccomp-bpf` with host-ABI guard and `go-landlock`, [0056](contributing/decisions/0056-bubblewrap-process-wall.md)), `gvisor` (pinned upstream `runsc` with single-entry OCI user namespaces and SHA-256 checks, [0058](contributing/decisions/0058-upstream-runsc-gvisor-wall.md)), and `microvm` (pinned Cloud Hypervisor v55.0 or Firecracker for Linux 5.10, 6.1 and 6.18 confined in `internal/jail`, Kata Containers Linux 6.18.62 guest kernel, `dm-verity` tools and OCI root images, read-only agents disk, stop/wake lifecycle, `--keep-system`, `sandbox.sudo` and `--docker`, [0040](contributing/decisions/0040-memory-of-microvm-guests.md)).
  - Microvm conformance, boot and stop timing, and memory measurements ([microvm conformance](contributing/microvm-conformance.md), measured on nested-KVM amd64; bare-metal amd64 and arm64 pending hardware).
  - Host kernel advisory checks (`kernel_bugs.toml` in `host doctor`), per-sandbox kept package caches, `--cpus`, `--memory`, `disk_max`, `idle_stop`, `max_run`, `--env`/`--env-file`, `--copy`, `--seed`, throwaway (`new --rm`) and parallel (`new --count`) runs, `prune` and `events --follow`.
- **What is left:**
  - Self-contained sessions where `process` and `gvisor` walls boot from the session's own pinned image and pinned, SHA-256-verified agent releases instead of the host's `/usr` and home installs ([0061](contributing/decisions/0061-one-command-local-feel-sessions.md)).
  - EC2 Nitro (`P6.4`) driver, unwalled sessions on the supervisor path (`P6.3`), session fork (`P5.1`), checkpoints (`P5.4`), saved images (`P5.5`), verified-bytes execution (`P4.2`), reproducible kernel and tools builds (`P4.3`), image policy (`P4.5`), known-bad version checks (`P4.6`), and optional root-owned launcher and slot accounts (`H17`, `H18`).

### Network policy, secrets and the model gateway

- **Built:**
  - Per-session trusted egress process (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, no host network listener) with flat deny-wins TOML policy (`open` default with private LAN ranges allowed via `network.lan = true`, or narrowed with `network.lan = false`, `balanced` or `locked`; [0060](contributing/decisions/0060-full-network-by-default.md)), single-lookup `SafeDialer` always refusing loopback, link-local, cloud metadata, synthetic DNS and the host's own refreshed interface addresses, SNI verification and ECH refusal, and `real` or `synthetic` DNS policy.
  - Plain-HTTP `/gw/<route>` model gateway with `ModelGuard`, token usage and `model_budget`, non-model `upload_budget`, and direct `CONNECT` to model hosts always refused ([0057](contributing/decisions/0057-model-gateway-route.md)).
  - Bound secrets held in egress memory only (`[secrets.NAME]`, API keys, Claude `setup-token` via `CLAUDE_CODE_OAUTH_TOKEN`, and Codex ChatGPT sign-in through `/gw/chatgpt`, [0032](contributing/decisions/0032-secret-values-in-memory-only.md), [0059](contributing/decisions/0059-codex-chatgpt-gateway.md)), plus memory-only sandbox SSH keys (`kind = "ssh-key"`) checked against host trust (`trusted = true` or `on_hosts`) and served by the supervisor over `internal/link` at `/run/simstim/ssh-agent.sock` with per-signature `ssh_sign` audit lines ([SSH keys](how-to/ssh-keys.md)).
  - Selective TLS interception with an ephemeral per-session in-memory ECDSA P-256 CA for read-only package registries, object stores and explicit method/path rules, skipping `splice.toml` ([0038](contributing/decisions/0038-tls-interception-on-the-trusted-side.md)), plus defensive guest package-manager settings.
  - Held unknown network requests and live approvals (`network.unknown = "ask"`, `policy ls|allow|deny|rm|refuse`, launcher `p` policy sheet, refusal pause and `egress_blocked` alerts).
- **What is left:**
  - Per-service rules (`P2.5`), repository policy files (`P2.9`), live policy reload across running sessions (`P2.14`), automatic destination classifiers and model judges (`P2.11`, `P2.12`), stricter budgets (`P2.7`), registry gates (`P7.1`), decoys (`P7.2`) and terminal output observation (`P7.3`).

### Hosts and providers

- **Built:**
  - Three host kinds: Linux servers over your own OpenSSH config (`host add my-vps`), this Apple silicon Mac in a pinned Lima 2.3.0 `vz` VM (`host add --local` with `networkOpts.hostLoopback: false`, bubblewrap/AppArmor/`kvm` provisioning and `limactl autostart`), and another Mac on the network over SSH `ProxyJump` or Tailscale.
  - Pinned per-host SSH keys (`host rekey`), SSH forwarding turned off on every connection, per-host trust (`trusted = true|false` in `hosts.toml`) with a unified client secret/alert grant gate (`on_hosts`, interactive trust prompt, untrusted SSH `SendEnv -*` / `SetEnv` refusal and config-based `host rm` rotate list; [0062](contributing/decisions/0062-simple-host-trust.md)), `host create` for Lima, Docker (experimental) and E2B, custom provider scripts, `host doctor` with manual `sudo` hints, verified runtime delivery (`--images auto|host|laptop`, `host upgrade`), `host show`, `host set`, `host test --reconnect`, `host restore` and `host rm`.
- **What is left:**
  - Opt-in laptop SSH agent forwarding for unwalled sessions on trusted hosts (`new --ssh-agent`; sandboxes use the supervisor's memory-only SSH agent), preparing sandbox runtimes inside `host add` (`H10`), host facts, admission, named placement and `new auto` (`H11` to `H13`), health/drain (`H14`), leave and wipe (`H15`), reaching hosts behind NAT (`H16`), host rules (`H19`), machines that join (`H20`) and a machine per session (`P7.4`).

### Sessions, files, editors and agents

- **Built:**
  - Byte-exact attach and detach (`Ctrl+\`, `Ctrl+V` image paste with paste guard), 8 MiB ring replay, Ghostty-based shadow terminal (`simstim-vt`), worktrees and hash-trusted setup/resume/stop hooks.
  - Interactive `shell`, one-shot `exec` and `new --in` inside running sandboxes, SFTP file copying (`cp`), verified git-bundle `pull` packed inside the sandbox with review checks, editors over client-side SSH (`ssh-config` and `ssh-proxy` for VS Code, Cursor, Zed, `scp`, `sftp` and `rsync`), `ports` and private-socket `forward`, host-side alerts (ntfy with `ssh://` `Click` links, webhooks, OTLP, commands), the phone SSH session picker (`simstim-host pick`, `N4`, [phone](how-to/phone.md)) and debug mode (`debug bundle`).
  - Built-in agent table with Claude Code and Codex first-class, opencode, Antigravity CLI and Shell supported, and Gemini CLI, Amp, Cursor CLI, Aider and Goose best-effort, plus `agents install` and `agents login`.
- **What is left:**
  - One-command local-feel sessions (`simstim <agent>` in a laptop folder: mirroring the folder at its laptop path with agent settings and git identity, forwarding ports while attached, offering `pull` on detach, and optional live two-way sync via `--sync`, accepted in [0061](contributing/decisions/0061-one-command-local-feel-sessions.md)).
  - Additional editor and file-copy polish (`P2.15`, `P5.2`) and more agent rows (`P2.17`).

### Command line, launcher and docs

- **Built:**
  - Consistent verb-noun CLI (`policy`, `host`, `agents`, `image`, `config`), `--json` (`"v": 1`) and `--no-input` across commands, interactive pickers, stable exit codes (including `exec`), `config check` with strict TOML decoding, shell completion (`bash`, `zsh`, `fish`, PowerShell), Bubble Tea v2 launcher aligned with CLI commands, `llms.txt` and Markdown page copies on the docs site, and signed-tag releases (`install.sh` and `go install`).
- **What is left:**
  - Layered policy profiles and locks polish in the client and launcher (`P1.8`, `P1.12`), the CLI grammar record (`C1`), and publishing the Homebrew tap (`install.sh` and `go install` work today).

## Asked for by the owner

Work prioritised directly by the owner alongside the scored backlog:

| # | Work | Status | Notes |
| --- | --- | --- | --- |
| O1 | **Debug mode** ([#44](https://github.com/iamlakshya/simstim/issues/44)) | Built | `--debug`, `debug start\|stop\|save\|profile\|bundle`, flight recorder and redacted local archive ([0025](contributing/decisions/0025-debug-mode.md), [#50](https://github.com/iamlakshya/simstim/pull/50), [#62](https://github.com/iamlakshya/simstim/pull/62), [#66](https://github.com/iamlakshya/simstim/pull/66)). |
| O2 | **Isolated sessions** ([#100](https://github.com/iamlakshya/simstim/issues/100)) | In progress | Widens X6 ([0029](contributing/decisions/0029-a-sandbox-per-session.md), [0053](contributing/decisions/0053-rebuild-with-open-source-parts.md), [spec](contributing/isolation-spec.md)). Walls by default, egress, model gateway, bound secrets, holds, SFTP, bundle pull, microVMs, gVisor and Lima Mac hosts are built; remaining tasks are tracked in [progress](contributing/progress.md). |
| O3 | **Consistent command line** ([CLI study](research/cli-dx.md)) | Nearly done | Grammar, errors, exit codes, pickers, `--json`, `--no-input`, session and host verbs, `agents login`, `config check`, completion, launcher parity and `llms.txt` are built ([0033](contributing/decisions/0033-one-command-grammar.md)); `C1` remains in [progress](contributing/progress.md). |
| O4 | **Full network by default and one-command local-feel sessions** | In progress | Full network by default is built ([0060](contributing/decisions/0060-full-network-by-default.md)); `simstim <agent>` on pinned self-contained images and agents is in progress ([0061](contributing/decisions/0061-one-command-local-feel-sessions.md)). |

## Next and later

Candidate features beyond the active isolation and CLI plans, scored by **demand × impact ÷ effort** (demand 0 to 5 from source counts and GitHub reactions; impact 1 to 3; effort S = 1, M = 2, L = 3) and tracked as GitHub issues with `horizon: next` or `horizon: later`:

| # | Horizon | Feature | Need (sources / reactions) | Score | Issue |
| --- | --- | --- | --- | --- | --- |
| X1 | Next | More agent rows: Pi, GitHub Copilot CLI | lock-in/any-agent [16 / 1,470](research/developer-needs.md#needs-ranked) | 5.0 | [#6](https://github.com/iamlakshya/simstim/issues/6), [#8](https://github.com/iamlakshya/simstim/issues/8) |
| X2 | Next | Continue when a usage limit resets: `send --at <time>` or "after the reset" | cost; [Claude Code #13354](https://github.com/anthropics/claude-code/issues/13354) and [Codex #21073](https://github.com/openai/codex/issues/21073) | 3.0 | [#9](https://github.com/iamlakshya/simstim/issues/9) |
| X3 | Next | Show the link state and the replayed bytes after a reconnect | reliable-reconnect 14 / 242 | 3.0 | [#10](https://github.com/iamlakshya/simstim/issues/10) |
| X4 | Next | Choose the worktree's base branch in the new-session form | worktrees 10 / 216; [Claude Code #23622](https://github.com/anthropics/claude-code/issues/23622) | 3.0 | [#11](https://github.com/iamlakshya/simstim/issues/11) |
| X5 | Next | Tests of OSC 52 copy in each agent's full-screen mode | clipboard 10 / 502 | 3.0 | [#12](https://github.com/iamlakshya/simstim/issues/12) |
| X7 | Next | Laptop and phone attached together, as a tested case | multi-device-attach 4 / 51 | 2.0 | [#14](https://github.com/iamlakshya/simstim/issues/14) |
| X8 | Next | Sessions inside the repo's devcontainer on the host | own-environment 7 / 1,235 | 2.0 | [#15](https://github.com/iamlakshya/simstim/issues/15) |
| X9 | Next | Background runs with a result: start an agent with a prompt, get its exit and summary when it ends | parallel-agents | 2.0 | [#16](https://github.com/iamlakshya/simstim/issues/16) |
| X10 | Next | A cost hint per cloud host | cost 21 / 2,318 | 2.0 | [#17](https://github.com/iamlakshya/simstim/issues/17) |
| L1 | Later | Read-only watch: an attach that drops input, for a second screen or a colleague with SSH access | sharing | 1.0 | [#18](https://github.com/iamlakshya/simstim/issues/18) |
| L2 | Later | Opt-in recording of a session's output to a file, and replay | session recording | 1.0 | [#19](https://github.com/iamlakshya/simstim/issues/19) |
| L3 | Later | Port preview: notice a new listening port and offer to forward it | port-preview 5 / 14 (`ports` and `forward` exist) | 1.0 | [#20](https://github.com/iamlakshya/simstim/issues/20) |
| L4 | Later | Snapshots and hibernation: save a host and create from it | snapshots | 0.7 | [#21](https://github.com/iamlakshya/simstim/issues/21) |

## Not planned

| Feature | Why |
| --- | --- |
| A web or phone UI | A [non-goal](explanation/design.md#non-goals). The evidence warns against running a web server on the host too ([needs](research/developer-needs.md#what-this-means-for-simstim)). N4 reaches phones through SSH apps instead. |
| Storing secrets on disk or a central secrets vault | simstim stores no secret values. Bound secrets are fetched from your own store at session start and held only in egress memory outside the sandbox ([0032](contributing/decisions/0032-secret-values-in-memory-only.md), [0057](contributing/decisions/0057-model-gateway-route.md)). |
| A relay, accounts or telemetry | Project rule: nothing listens and nothing phones home. |
| Hiding sessions from a host's root | Needs confidential VMs and is out of scope ([0061](contributing/decisions/0061-one-command-local-feel-sessions.md), [security model](explanation/security.md#what-a-hosts-root-can-always-see)). |

## Good first issues

Small, well-bounded open changes for new contributors, each a GitHub issue with the label [`good first issue`](https://github.com/iamlakshya/simstim/labels/good%20first%20issue): X1 (one issue per agent), X3, X4, X5, and these:

- Recipes in the docs for scheduled runs with `new --detach` and `send` from cron or CI ([#24](https://github.com/iamlakshya/simstim/issues/24)).
- A key in the launcher that copies the selected session's folder ([#25](https://github.com/iamlakshya/simstim/issues/25)).
