# Why it exists, and its design rules

What the project is for, what it will not do, and the rules that settle trade-offs. [The architecture](architecture.md) says how it works; [the roadmap](../roadmap.md) says what comes next.

## When to read this page

Read this page when you want to understand why simstim deliberately leaves out split panes, cloud relays and web apps — or when you are contributing a feature and need the ranked rules that settle design trade-offs.

![The simstim launcher showing a host's sessions with agent names, live states, wall badges and keyboard-first controls.](../images/sessions.svg)

## In one paragraph

simstim lets you run any coding agent in an isolated session on a host you own, on any provider or on your own Mac through Lima, and use it from your laptop as if it ran there. The agent can be Claude Code, Codex, opencode, Antigravity CLI or any other terminal program. Each new session runs behind a sandbox wall by default — keeping the session apart from the host and other sessions, with full network access by default (narrowable with `network.lan = false`, `balanced` or `locked`) and bound secrets held outside the sandbox. Close your laptop, change networks or switch devices: the session keeps running on the host. When you come back, you flip straight back in. Your own terminal draws the agent's real screen, byte for byte, so keys, colours, scrollback, clipboard and notifications work as they do locally.

The name comes from William Gibson's *Neuromancer* (1984). Simstim lets Case flip into Molly's senses, live, from far away, as if he were there.

![Your laptop connects over your own SSH with pinned host keys to three kinds of host: a Linux server, a remote Mac with a pinned Lima Linux VM, or this Apple silicon Mac set up with host add --local.](../images/kinds-of-host.svg)

## Why build it

Today all work is tied to one laptop, and running autonomous agents directly in a home folder gives every dependency and prompt-injected tool access to SSH keys, cloud credentials and the open internet. If the lid closes or the owner travels, the agent stops.

Research in October 2026 found no tool that meets the whole brief:

| Tool | What breaks the brief |
| --- | --- |
| tmux, Zellij, screen | Their own scrollback replaces the terminal's (no Cmd+F). Their prefix keys clash with agent keys. tmux has no kitty keyboard protocol (still none in 3.8). Zellij passes OSC 9 and 777 notifications on since 0.45, but redraws the screen. None of them isolates agents or holds keys outside the session. |
| mosh | No kitty keyboard protocol (Shift+Enter becomes Enter), no scrollback, no OSC 9/777 notifications. |
| Herdr | A full multiplexer. It redraws panes from its own terminal model, direct attach uses the alternate screen, and it drops OSC 52 and OSC 9/777. Pull requests from outside are closed automatically. |
| Web and phone UIs (CloudCLI, Happy, Paseo) | They replace the agent's real interface. Several had critical security bugs in 2026. |
| Amp Orbs, Claude Remote Control, Codex remote | One vendor's cloud and one agent each. |
| Coder, DevPod, Daytona | Coder's agent features now need its own agent and API keys. DevPod has stalled, and Daytona went closed source in June 2026 ([competitors](../research/competitors.md)). |

[How simstim compares](comparison.md) goes through each kind of tool, and says when to choose one instead.

The gap: **any agent, in its own sandbox with policy-enforced egress and bound secrets, on any host you own, with the agent's bytes passed through untouched, sessions that survive sleep, and image paste that works remotely.**

## The design rules in practice

Three short commands from the current build show Principles 3, 5 and 6 working together:

```sh
simstim config check
simstim host ls
```

```text
~/.config/simstim/config.toml: none yet
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all

box              my-vps                   trusted  (+ ~/.ssh/config)
```

Settings live in plain TOML files with strict validation instead of a database or cloud account, and hosts reuse your existing OpenSSH setup (`~/.ssh/config`) with pinned host keys.

When a command refuses an unsafe request — such as weakening a host's pinned sandbox wall without passing `--downgrade` — every error follows the same format: a plain explanation, a documented exit code (`5` for refused) and one actionable `Try:` line:

```sh
simstim new box --wall process --memory 512M --detach -- sh -c 'sleep 10'
```

```text
Error: box runs sessions at microvm or stronger, and process is weaker.

Try: simstim new box --wall process --downgrade (records a downgrade), or simstim host set box floor=process
```

## Goals

The brief the project started from:

1. Install the CLI on any device.
2. At setup, connect a host: a VM on any provider (GCP, AWS, a homelab, a VPS) or a local Lima VM on macOS.
3. Browse connected hosts.
4. Select a host and press Enter to start a session.
5. View running sessions, stop or delete them, select one and interact with it.
6. After exit, the session keeps running.
7. Run Codex, Claude Code or any other agent, with full access to its session runtime, as if it ran on the device.
8. See the actual colours and TUI, as if it ran natively.

Added along the way:

9. The client reconnects by itself after sleep or a network change, and shows the output that was missed.
10. `Ctrl+V` pastes a screenshot from the laptop's clipboard into a remote agent.
11. The session list shows which sessions are working, which need input and which have finished.
12. One command attaches straight to a session, for scripts and terminal keybindings.
13. One agent cannot take down the host: each session has a memory cap, and all sessions together leave a reserve free for the system.
14. simstim's own screens feel calm, fast and keyboard first.
15. New sessions run inside an isolation wall by default, at the strongest level the host supports (`process`, `gvisor` or `microvm`), with the session as the boundary ([0060](../contributing/decisions/0060-full-network-by-default.md)): full network access by default while host interfaces, loopback, metadata and direct model APIs stay refused, bound secrets outside the sandbox, `network.lan = false` and `balanced`/`locked` presets one setting away, and an explicit recorded downgrade (`--downgrade`) whenever a session runs below the host's floor or without a sandbox.

## Non-goals

- **Not a terminal multiplexer.** No panes, splits or tabs. Your terminal does that. Amp removed its TUI sidebar in August 2026 for the same reason.
- **Not an agent or an agent wrapper.** simstim never redraws an agent, sends prompts for it or changes its permissions.
- **No cloud service.** No account, no relay and no telemetry.
- **No phone app or web client.** A phone can reach a session through an ordinary SSH app (scaffolded, not launched yet: [0019](../contributing/decisions/0019-alerts-and-hooks.md)).
- **Hosts are yours.** `host create` and `host add --local` make machines on providers you choose or on your own Mac, with your own account; simstim runs no machines of its own.
- **No promise that a process survives a host reboot.** Restore can bring an eligible conversation back, not the turn that was running.

## Principles

Ranked. Use them to settle trade-offs.

1. **Byte-exact while attached.** simstim adds no modes, colours or key handling. It watches for two keys only: detach, and `Ctrl+V` when the clipboard holds an image.
2. **The session outlives the client.** A closed tab, a crash, sleep or a network change never stops a session.
3. **Use existing authenticated transports.** SSH hosts use your OpenSSH with pinned host keys. Created Docker containers and E2B sandboxes use their provider's exec API. No new network listener.
4. **Any agent.** What simstim knows about each agent is data in a table, not code paths.
5. **Nothing listens and nothing phones home.** No open ports on hosts, no relay, no telemetry, no stored secrets. A private Unix socket or a VM socket is not an open port, and the trusted side never listens for a guest ([0030](../contributing/decisions/0030-local-sockets-do-not-listen.md)). A sandbox's egress process and pinned release downloads are not a relay or telemetry ([0031](../contributing/decisions/0031-the-egress-process-is-not-a-relay.md)), and bound secrets stay in memory only ([0032](../contributing/decisions/0032-secret-values-in-memory-only.md)), with one narrow host-sign-in exception for Codex ChatGPT refresh ([0059](../contributing/decisions/0059-codex-chatgpt-gateway.md)).
6. **Calm, keyboard-first screens.** Colours come from the terminal's own palette. Keyboard first. Every error carries a code, an exit code and a `Try:` hint.
7. **Reuse maintained open-source parts, and keep our own code small and boring.** One static Go binary on each side, files instead of databases, and versioned everything. For sandboxes, reuse maintained open-source tools — bubblewrap, systemd units, goproxy, SFTP, go-toml/v2, go-containerregistry, pinned upstream `runsc`, pinned Cloud Hypervisor and Lima — checked by SHA-256 against pins in the repository ([0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md)).

## Risks

| Risk | Mitigation |
| --- | --- |
| libghostty-vt is young: its first release, 1.0.0, came in November 2026 | Pin one release tag. Keep the interface tiny (bytes in, resize, snapshot, events out). Run it in its own process, inside the wall for walled sessions. Replay tests on every bump. |
| Agents change their signals, flags and API shapes often | Keep agent knowledge, model routes and guard rules as data in `internal/agents`. Show the source of each status in the UI. Test against recorded fixtures and live smoke runs. |
| A terminal or agent update breaks fidelity | The fixture suite and `doctor keys` catch it. Pin and test before release. |
| Kernel, gVisor or VMM vulnerabilities weaken a wall | Pin exact SHA-256 digests (`guest/supply.lock`), run a daily advisory watch (`pins-watch`), confine Cloud Hypervisor in `internal/jail`, and warn about known host kernel root bugs in `host doctor`. |
| The egress process parses hostile traffic on the trusted side | Run one egress process per session with `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`, keep model APIs on plain HTTP without TLS interception, enforce canonical anti-smuggling checks on intercepted hosts, and fuzz frame and protocol readers. |
| Under default full network (`preset = "open"`, `network.lan = true`), a tricked agent can send workspace data out or reach other devices on your LAN | The host's own interfaces, loopback, link-local, cloud metadata and direct model APIs stay refused in every preset ([0060](../contributing/decisions/0060-full-network-by-default.md)). Narrow any layer or session with `network.lan = false`, `sandbox.preset = "balanced"` or `"locked"`, or `network.deny` ([network policy](../how-to/policy.md)). |
| Provider tunnels drop sessions (IAP after 1 hour idle, EICE at 1 hour, Cloudflare on edge restart) | Auto-reconnect with replay. Warn about each recipe's limit in the host details view. |
| Scope creep towards a multiplexer or an agent UI | Principles 1 and 4, and the non-goals. |
| Clean-room and licence mistakes | No code or assets from closed tools, ever. Attribution in NOTICE for anything taken from open projects. A review before going public ([going public](../contributing/going-public.md)). |
| Bus factor of one | Small code base, reuse-first open-source dependencies, data-driven agent table, thorough tests, plain docs. |
| A compromised host or sandbox attacks the client through escape sequences | Attach only to hosts you trust, and use your terminal's clipboard and link controls. There is no untrusted-host output filter. SSH agent forwarding is always off, whatever your SSH config says. See the [security model](security.md). |

## Next steps

- Meet every concept in plain words: [how it works](how-it-works.md).
- Compare simstim with multiplexers, hosted agents and cloud IDEs: [how it compares](comparison.md).
- Inspect the implementation details: [the architecture](architecture.md).
- See what comes next: [the roadmap](../roadmap.md).
