# simstim

**Your coding agents, in sandboxes on your own hosts, in your own terminal.**

Run Claude Code, Codex, opencode or any terminal program in isolated sessions on Linux servers or Apple silicon Macs you own, and see the agent's real terminal UI byte for byte. Detach, close your laptop or change networks without stopping the session.

[Get started](docs/tutorials/getting-started.md) · [Documentation](https://simstim.astrel.sh) · [Releases](https://github.com/iamlakshya/simstim/releases) · [Get help](SUPPORT.md) · [Contribute](CONTRIBUTING.md)

[![CI](https://github.com/iamlakshya/simstim/actions/workflows/ci.yml/badge.svg)](https://github.com/iamlakshya/simstim/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/iamlakshya/simstim/badge)](https://scorecard.dev/viewer/?uri=github.com/iamlakshya/simstim)

> **Early release.** Before 1.0, minor versions may change the CLI, configuration or protocol. Read the [changelog](CHANGELOG.md) and [version policy](docs/contributing/releasing.md#versioning) before upgrading. See [testing](docs/contributing/testing.md) for the checks and their limits.

## Install

Release binaries support **macOS and Linux, on amd64 and arm64**. You need OpenSSH and `curl`. Agent accounts and provider charges are your own.

```sh
curl -fsSL https://raw.githubusercontent.com/iamlakshya/simstim/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
simstim version
```

The installer checks the release's SSH signature and SHA-256 checksum, puts the client in `~/.local/bin`, and prints the exact `PATH` line for your shell if needed. Update later with `simstim upgrade` (which also checks your saved hosts and offers `simstim host upgrade`). Prefer to inspect the script first? [Read the installer](install.sh), or download an archive from [Releases](https://github.com/iamlakshya/simstim/releases) and [verify it by hand](docs/contributing/releasing.md#checking-a-release).

With Go installed, you can install from source instead:

```sh
go install github.com/iamlakshya/simstim@latest
```

A client built with Go downloads and verifies its matching host helpers on first connection. See [installation, updates and mirrors](docs/how-to/install.md). The Homebrew tap is not published yet.

To try the launcher without a host or network connection:

```sh
simstim demo
```

## Pick a host

Sessions run on Linux, with no account, relay or new network listener. You can use three kinds of host:

| Host | Setup | How it works |
| --- | --- | --- |
| **A Linux server** | `simstim host add my-vps` | Connects over your OpenSSH config (`ProxyJump`, Tailscale, IAP, SSM), pins the SSH host key, installs `simstim-host`, enables systemd linger and pins the strongest sandbox wall the host supports ([add a host](docs/how-to/add-a-host.md)). |
| **This Mac** | `simstim host add --local` | On Apple silicon with macOS 15 or later, downloads and verifies pinned Lima 2.3.0, creates a plain `vz` Ubuntu LTS VM with `networkOpts.hostLoopback: false`, provisions `bubblewrap`, its AppArmor profile and `kvm` group access so process walls work out of the box, and turns on `limactl autostart`. M3 or later supports nested virtualisation for microVMs; M1 and M2 run process walls ([use a Mac as a host](docs/how-to/a-mac-as-a-host.md)). |
| **A Mac on the network** | `simstim host add --local` on that Mac, then `simstim host add my-mac` from your laptop | Starts the pinned Lima VM on the second Mac, then reaches it over SSH through `ProxyJump` over the Mac's `sshd` or Tailscale inside the VM ([reach another Mac over SSH](docs/how-to/a-mac-as-a-host.md#reach-another-mac-over-ssh)). |

Prefer a step-by-step wizard? Run `simstim setup` to pick an SSH host, rent a server, or create a host with Lima, Docker (experimental) or E2B ([create a host](docs/how-to/create-a-host.md)).

Check a host's sandbox support, kernel advisories and agents with:

```sh
simstim host doctor my-vps
```

If a Linux host needs a one-time root step (such as installing `bubblewrap`, loading Ubuntu's AppArmor profile or joining the `kvm` group), `host doctor` prints the exact `sudo` command to run yourself. The helper never runs `sudo`.

## Your first walled session

Every new session starts inside an isolation wall by default, at the host's pinned floor (`process`, `gvisor` or `microvm`), with defensive package-manager settings and full network access through the host's egress process (`preset = "open"`, `network.lan = true`). The session can reach the public internet and your LAN, while the host's own interfaces, loopback, link-local, cloud metadata and direct connections to model API hosts stay refused. For untrusted repositories or shared LANs, narrow access with `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false` ([network policy](docs/how-to/policy.md)).

### 1. Install an agent on the host

```sh
simstim agents install claude my-vps   # or: simstim agents install codex my-vps
```

Installers and logins change files on the host, so they run unwalled and are marked with `!` as recorded downgrades.

### 2. Connect your own subscription (outside the sandbox)

In a walled session, model credentials never enter the sandbox. The host's egress process holds them in memory and injects them on its local model gateway route (`/gw/<route>`), while direct `CONNECT` to model hosts is refused.

- **Claude Code (Claude subscription):** sign in once on your laptop in one step (runs `claude setup-token`, hides the token from your terminal, saves it in your OS keychain and wires `[secrets]` in `config.toml`):

  ```sh
  simstim agents login claude --token
  ```

  To store an API key or another secret in your OS keychain the same way, run `simstim secret set ANTHROPIC_API_KEY`. You can also configure any password manager command under `[secrets]` in `~/.config/simstim/config.toml` (`simstim config path` prints the path) and verify it with `simstim config check` ([pass secrets](docs/how-to/secrets.md#store-a-secret-in-your-os-keychain)).

- **Codex (ChatGPT subscription):** sign in once on the host with Codex's device-code flow:

  ```sh
  simstim agents login codex my-vps
  ```

  Walled Codex sessions arm `/gw/chatgpt` from `~/.codex/auth.json` on the host and refresh tokens outside the sandbox, giving the sandbox only a non-secret placeholder. You can instead push `CODEX_AUTH_JSON` or `OPENAI_API_KEY` from `[secrets]` ([pass secrets](docs/how-to/secrets.md#bound-secrets-in-a-sandbox)).

### 3. Start, detach and come back

From a project folder on your laptop, start Claude Code on your host with one command:

```sh
cd ~/src/app
simstim run --host my-vps claude
```

Set a default host with `simstim host default my-vps` (or keep a single non-shared saved host) and run `simstim run claude` with no host flag. Replace `claude` with `codex`, `opencode` or any other agent in the agent table. simstim's own flags (`--host`, `--new`, `--wall`) go before the agent's name, and every word after it passes straight to the agent, as does its exit code. Listening TCP ports in the session forward automatically to the same ports on `127.0.0.1` while you are attached.

**Press `Ctrl+\` to detach** (press it twice to send it to the agent). **`Ctrl+V`** uploads a clipboard image and pastes its guest path; without an image, the key passes through.

Run `simstim run claude` again in the same folder to re-attach (or resume if stopped), or pass `--new` to start another session for that folder. For explicit session names, host folders, `--seed .` or shell-only sessions, use `simstim new my-vps --agent claude --name coding --dir ~/src/app`.

Inspect a session, work inside the same sandbox, bring commits home, or clean up:

```sh
simstim attach app                      # host optional when the name is unique
simstim show app                        # state, wall, token usage and attach command
simstim shell app                       # interactive shell inside the same sandbox
simstim exec app -- git status          # run one command without a terminal
simstim pull my-vps/app                 # fetch the branch as a reviewed git bundle
simstim stop app                        # stop the sandbox and keep its work
simstim rm app                          # asks before deleting
```

Run `simstim` with no arguments to open the launcher. **Enter** opens the selected row, **`n`** starts a session, **`t`** opens a shell inside a walled session, **`/`** searches across hosts, and **`?`** shows every key.

Follow [Run Claude Code on your host as if it were local](docs/tutorials/claude-as-local.md) for the step-by-step guide. The [getting-started tutorial](docs/tutorials/getting-started.md) walks through initial setup, [run a sandboxed agent](docs/tutorials/sandboxed-agent.md) covers Claude and Codex subscriptions, and [your first cloud host](docs/tutorials/first-cloud-host.md) starts with renting a server.

## What you get

| Capability | How it works |
| --- | --- |
| **Sandboxed by default** | New sessions run behind the host's wall floor: `process` (`bubblewrap`, Landlock and seccomp), `gvisor` (pinned upstream `runsc`), or `microvm` (pinned Cloud Hypervisor or Firecracker on KVM with `dm-verity` root images). Pass `--wall none --downgrade` for an unwalled session (recorded as a downgrade). |
| **Egress proxy, network policy and DNS** | Walled sessions have no direct outbound route. A per-session egress process gives full internet and LAN access by default (`preset = "open"`, `network.lan = true`) while refusing the host's own interfaces, loopback, link-local, cloud metadata and direct model API hosts, keeping package registries and object stores read-only, enforcing git push and GitHub service rules, and capping tokens and uploads. Narrow any host, repository or session with `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false`. |
| **Model gateway and bound secrets** | Model API keys, Claude `setup-token` tokens, Codex ChatGPT logins and custom `[secrets.NAME]` bindings stay in egress memory outside the sandbox. Unbound secrets fail closed unless passed with `--expose`. |
| **The agent's real terminal** | Live output passes through unchanged: kitty keyboard sequences, truecolour, links, clipboard operations and notifications. No panes, prefix layer or replacement agent UI. |
| **Sessions that outlive the connection** | A host-side holder owns each agent's terminal. The client reconnects after a dropped link and catches up by byte offset within its 8 MiB ring, or restores the screen from its Ghostty-based shadow terminal. |
| **Files, editors, shells and bundles** | Copy files over SFTP (`cp`), open sessions in VS Code, Cursor, Zed, `scp`, `sftp` or `rsync` (`ssh-config`), open sandbox shells (`shell`), run commands (`exec`), join a second agent (`new --in`), or pull branches as verified, reviewed git bundles (`pull`). |
| **Sizes, seeds, worktrees and kept caches** | Cap resources with `--cpus`, `--memory` and `disk_max`, isolate branches with `--worktree`, send laptop files or repos with `--copy` and `--seed`, and keep per-sandbox package caches across `stop` and `resume`. |
| **Batch runs, ports and alerts** | Run throwaway (`new --rm`) and parallel (`new --count`) sessions, clean up stopped ones (`prune`), stream live events (`events --follow`), forward dev ports over private Unix sockets (`ports`, `forward`), and send host-side alerts (ntfy, webhooks, OTLP or commands) with the laptop shut. |
| **Your hosts and pinned SSH keys** | Connect Linux servers over OpenSSH with pinned host keys (`host rekey` to rotate), run on this Mac with `host add --local`, or create Lima, Docker (experimental) or E2B hosts. Nothing new listens on a host; no relay or telemetry. |

### Know the limits

- **Trust the host.** Live escape sequences are not sanitised. Clipboard and link behaviour depends on your terminal's policy. There is no untrusted-host filter or read-only attach mode. See the [security model](docs/explanation/security.md).
- **Sessions have full network access by default.** A default walled session can reach the public internet and other hosts on your LAN (not the host itself, loopback, cloud metadata or direct model hosts). A prompt-injected agent can send workspace files out (up to `network.upload_budget`, `16M` per host per hour) or reach LAN services. Keep credentials bound outside the wall, and narrow untrusted work with `sandbox.preset = "balanced"` or `"locked"` and `network.lan = false` ([network policy](docs/how-to/policy.md)).
- **Replay is bounded.** Each holder keeps 8 MiB of raw output. Outside that window, the shadow terminal restores its screen and retained scrollback, not an unlimited transcript. Kitty graphics and sixel images are not restored. See the [fidelity contract](docs/explanation/fidelity.md).
- **Scrollback depends on the agent.** A full-screen agent uses its own alternate screen. Use `new --inline` where the agent supports it to keep your terminal's native scrollback and search.
- **Some isolation features are still in progress.** See [plan progress](docs/contributing/progress.md) and the [roadmap](docs/roadmap.md) for what is built and what remains.
- **A reboot ends running processes.** Restore starts eligible sessions again with the agent's resume command where possible; idle microVMs stay stopped until you attach or run `host restore --all`, and sessions started with laptop-fetched secrets need those secrets again. See [restore after a reboot](docs/how-to/restore-after-reboot.md).
- **Memory and CPU caps need systemd.** Without a systemd user manager (such as in experimental Docker hosts), holders run detached without systemd resource caps or boot-time restore. Multiple attached terminals can answer the same query; multi-device attach is not a read-only sharing feature.

## How it works

![The local client connects over SSH or provider exec to a bridge on the Linux host. A persistent holder owns the agent's PTY, output ring and shadow terminal independently of the connection.](docs/images/architecture.svg)

The bridge lives for the connection; the holder lives for the session. On walled sessions, a host-side supervisor and egress process sit outside the wall and carry terminal frames, SFTP, `exec`, git bundles, DNS and outbound HTTP over one private link, with no listening network port on the host. While attached, your local terminal renders the agent's live bytes; on a fresh attach, a Ghostty-based shadow terminal reconstructs the screen.

[How it works, in plain words](docs/explanation/how-it-works.md) · [Architecture and protocol](docs/explanation/architecture.md) · [Full-size diagram](docs/images/architecture.svg) · [Editable Mermaid source](docs/images/architecture.mmd)

## Agents

Any terminal program runs unmodified in a session (`simstim new my-vps -- <command>`). The built-in [agent table](docs/reference/agents.md) adds launch and resume commands, setup instructions, hooks, model gateway routes and screen rules:

| Support | Agents | Promise |
| --- | --- | --- |
| First-class | Claude Code, Codex | Tested end to end on releases, with status hooks, conversation resume, model gateway support and installation support. |
| Supported | opencode, Antigravity CLI, Shell | In the table; tested when available on the test host. Status uses the signals and rules available for that agent. |
| Best effort | Gemini CLI, Amp, Cursor CLI, Aider, Goose | In the table; contributors keep them working. |

simstim does not provide model access or bypass agent permissions. [Install and log in to agents](docs/how-to/install-agents.md) · [Pass secrets](docs/how-to/secrets.md).

## Daily use

| Task | Start here |
| --- | --- |
| Run an agent from a folder, or attach, stop and delete sessions | [Run Claude Code as if it were local](docs/tutorials/claude-as-local.md), [Sessions](docs/how-to/sessions.md), `simstim run claude`, `simstim attach app`, `simstim show app`, `simstim stop app`, `simstim rm app` |
| Configure walls, floors, sizes, seeds and kept caches | [Sandboxes](docs/how-to/sandboxes.md), `simstim host set my-vps floor=process`, `simstim new my-vps --wall none --downgrade` |
| Narrow network presets, LAN access, DNS policy and budgets | [Network policy](docs/how-to/policy.md) |
| Bind API keys and subscription logins outside the sandbox | [Pass secrets](docs/how-to/secrets.md) |
| Open a shell, run a command or join a second agent in a sandbox | [Shells and commands](docs/how-to/shells.md), `simstim shell coding`, `simstim exec coding -- git status`, `simstim new my-vps --in coding --agent codex` |
| Copy files over SFTP or open a session in VS Code, Cursor or Zed | [Copy files](docs/how-to/copy-files.md), [Editors over SSH](docs/how-to/editors.md), `simstim cp`, `simstim ssh-config` |
| Work on a separate branch and pull it home as a reviewed bundle | [Worktrees](docs/how-to/worktrees.md), [Pull a session's branch](docs/how-to/pull.md) |
| Run throwaway or parallel sessions, prune and watch events | [Sessions](docs/how-to/sessions.md#run-throwaway-and-parallel-sessions), `simstim prune`, `simstim events --follow` |
| Manage microVM OCI images and the read-only agents disk | [Manage session images](docs/how-to/images.md), `simstim image pull default my-vps` |
| Forward a development port or get alerts with the laptop shut | [Ports](docs/how-to/ports.md), [Alerts](docs/how-to/alerts.md) |
| Check configuration, turn on Tab completion or script with JSON | [Shell completion](docs/how-to/shell-completion.md), [Scripts](docs/how-to/scripting.md), `simstim config check`, `simstim ls --json` |
| Diagnose a host or share a debug bundle | [Troubleshooting](docs/how-to/troubleshoot.md), [Debug a session](docs/how-to/debug-a-session.md), `simstim doctor`, `simstim host doctor my-vps` |

### A closer look

![A host's sessions show their state, agent, folder and recent activity, with the selected session's reason below](docs/images/sessions.svg)

<details>
<summary>More launcher screens</summary>

**Start a session:** `n` opens one line with agent and remote-folder completion; `Ctrl+F` opens the full form, including the wall picker.

![The quick-start line completes a remote folder and offers the host's installed agents](docs/images/new-session.svg)

**Search all hosts:** `/` finds sessions by name, agent, folder or host.

![Cross-host session search with matching text highlighted](docs/images/search.svg)

**Discover commands:** `Ctrl+O` opens the command palette.

![The command palette lists actions and their keyboard shortcuts](docs/images/commands.svg)

**Attach:** the agent gets the whole terminal, without a frame or status bar.

![An attached agent fills the terminal, without a frame or status bar](docs/images/attached.svg)

</details>

The screens use your terminal's colours. These images come from the offline demo; [the tapes and screenshot tool](docs/contributing/docs.md#images) make them reproducible. Watch the [launcher recording](docs/images/launcher.svg) or the [attach recording](docs/images/attach.svg) for the full interaction.

## Documentation and help

- **Learn:** [Docs index](docs/README.md), [getting started](docs/tutorials/getting-started.md), [how-to guides](docs/how-to/README.md), [common questions](docs/faq.md).
- **Look up:** [commands, configuration, keys, agents and exit codes](docs/reference/_index.md), generated from the code.
- **For coding agents:** [use with coding agents](docs/how-to/use-with-agents.md) (the site also publishes `llms.txt` and Markdown copies of every page).
- **Understand:** [design principles](docs/explanation/design.md), [comparison with other tools](docs/explanation/comparison.md), [security model](docs/explanation/security.md).
- **Get help:** [Support](SUPPORT.md) explains questions, bug reports and scope. Maintainers respond as time allows; there is no support contract.
- **Report a vulnerability privately:** use the route in [SECURITY.md](SECURITY.md), not a public issue. Security fixes go to the latest minor release.

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites, local setup and pull requests. On macOS or Linux, the setup installs the pinned tools and builds and tests once:

```sh
git clone https://github.com/iamlakshya/simstim
cd simstim
scripts/setup.sh
export PATH="$PWD/.tools/bin:$PATH"
just test lint
```

Useful starting points: [good first issues](https://github.com/iamlakshya/simstim/labels/good%20first%20issue), [agent support](internal/agents), [contributor docs](docs/contributing/README.md), and the [roadmap](docs/roadmap.md). The work on isolated sessions is tracked task by task in [progress](docs/contributing/progress.md). Please discuss large changes before implementing them.

Read the [Code of Conduct](CODE_OF_CONDUCT.md), [governance](GOVERNANCE.md) and [maintainer list](MAINTAINERS.md). Contributions use the same licence as the project; no CLA or sign-off trailer is required.

## Licence

[Apache-2.0](LICENSE). Third-party attributions are in [NOTICE](NOTICE).

The working name comes from William Gibson's *Neuromancer*. The code keeps it in [one place](internal/brand), so it can change without renaming the architecture.
