# Common questions

Short answers, each with a link to the page that says more.

## Does my laptop need to stay on?

No. The agent runs in a session on your host, not on your laptop. Close the lid, and it keeps working. When you come back, simstim reconnects and replays what you missed ([how it works](explanation/how-it-works.md#reconnect-and-replay)).

## Do sessions run in a sandbox by default?

Yes. New sessions run inside a sandbox wall at the host's pinned floor: `process` (bubblewrap, seccomp and Landlock), `gvisor` (pinned upstream `runsc`) or `microvm` (pinned Cloud Hypervisor or Firecracker on KVM). Each sandbox has its own `/work` folder, a fresh `/home/agent` on every start, no host logins and its own egress process outside the wall. Pass `--wall none --downgrade` when you want an unwalled session on purpose ([sandboxes](how-to/sandboxes.md), [security model](explanation/security.md)).

## Can a sandbox reach the internet and my local network?

Yes, by default. The session, not the network, is the boundary ([decision 0060](contributing/decisions/0060-full-network-by-default.md)): new walled sessions start with `sandbox.preset = "open"` and `network.lan = true`, allowing public hosts and private LAN ranges so ordinary work runs without per-host grants. Every connection still passes through the egress process, which always refuses the host's own interface addresses (refreshed on reloads and every 60 seconds), loopback, link-local, cloud metadata (`169.254/16`, `fe80::/10`, `fd00:ec2::254`) and direct model API hosts. Because a tricked agent can send workspace data to public hosts or reach other devices on your LAN under `open`, set `network.lan = false` in `config.toml` to refuse private LAN ranges, or set `sandbox.preset = "balanced"` or `"locked"` (or pass `--preset balanced`) to restrict destinations ([network policy](how-to/policy.md), [security model](explanation/security.md#egress-and-dns-policy)).

## Can a sandboxed agent read my API keys or host logins?

No. Your host home folder, `~/.ssh` and host login files are never mounted into a sandbox. Bound API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, custom `[secrets.NAME]`) and subscription logins (Claude's `CLAUDE_CODE_OAUTH_TOKEN` via `claude setup-token`, and Codex's ChatGPT sign-in) stay outside the sandbox in the egress process on a plain-HTTP model gateway route. The agent sees only a non-secret placeholder ([pass secrets](how-to/secrets.md#bound-secrets-in-a-sandbox), [network policy](how-to/policy.md#model-gateway-and-guard)).

## Is anything sent to you, or to anyone else?

No. There is no account, no relay and no telemetry. The client talks only to your hosts, over your own SSH or your provider's exec API, and nothing new listens on a host. A sandbox's egress process connects straight to the destinations your policy allows (public hosts and local-network peers by default, never the host's own interfaces or cloud metadata). When a host fetches pinned sandbox runtime files from GitHub or gVisor releases, it sends no identifier or user data, and setting `images.fetch = "laptop"` keeps every download on your laptop ([security model](explanation/security.md), [add a host](how-to/add-a-host.md#how-sandbox-runtime-files-reach-a-host)).

## Which agents work?

Any program that runs in a terminal (`simstim new my-vps -- <command>`). Claude Code and Codex are first-class and tested end to end on every release. opencode and Antigravity CLI are supported, and Gemini CLI, Amp, Cursor CLI, Aider and Goose are in [the agent table](reference/agents.md) too, so simstim knows how to start them, resume them and tell when they need you.

## What do I need?

A Mac or a Linux machine with OpenSSH, and a Linux host that `ssh` reaches: a VPS, a cloud VM, a machine at home, or a Linux VM on your Mac. The [guided setup](tutorials/getting-started.md) helps you connect or create one.

## Can I run sessions on my Mac without a separate server?

Yes. On an Apple silicon Mac running macOS 15 or later, run `simstim host add --local`. It downloads pinned Lima 2.3.0 (checked by SHA-256), creates a plain Ubuntu LTS `vz` VM with your Mac's loopback closed (`networkOpts.hostLoopback: false`), and sets up `limactl autostart`. M3 and newer Macs support nested virtualisation for `microvm` walls; M1 and M2 Macs run `process` walls ([use a Mac as a host](how-to/a-mac-as-a-host.md)).

## What does it put on my host?

A small helper (`simstim-host`) and shadow terminal (`simstim-vt`) in `~/.local/share/simstim/bin/`, checked by SHA-256 before install and before every bridge starts. On systemd hosts, it turns on linger for your user and installs a restore unit. When you install optional `gvisor` or `microvm` walls or pull OCI images, those verified files live in `~/.local/share/simstim/artefacts/` and `~/.local/share/simstim/images/` ([add a host](how-to/add-a-host.md#what-host-add-does)).

## How do I move files in and out, or open a session in an editor?

- `simstim cp` copies files and folders in and out over SFTP ([copy files](how-to/copy-files.md)).
- `simstim new --seed` seeds a session from a local git repository, and `simstim pull` brings commits back as a verified git bundle with a review check ([pull](how-to/pull.md)).
- `simstim shell` opens an interactive shell and `simstim exec` runs one command inside a running sandbox ([shells](how-to/shells.md)).
- `simstim ssh-config` connects VS Code, Cursor, Zed, `scp`, `sftp`, `rsync` and plain `ssh` through a client-side SSH server with no SSH daemon in the session ([editors](how-to/editors.md)).

## Why not tmux?

tmux keeps its own copy of the screen and draws that, so its scrollback replaces your terminal's, and some keys, such as Shift+Enter, do not get through. It knows nothing about agents and does not isolate sessions or credentials. simstim passes the agent's own bytes to your terminal, isolates sessions in sandboxes by default, and tracks each agent's state ([how it compares](explanation/comparison.md)).

## What happens when the host restarts?

The host starts eligible sessions again at boot with each agent's resume command. Explicitly stopped sessions (`simstim stop`) stay stopped, and idle microVM sandboxes wait in `stopped` until you attach or run `simstim host restore my-vps --all`. A turn that was running when the host went down is not resumed. Bound secrets and laptop `--copy` files are never saved on the host, so those sessions come back without them until you attach again ([restore after a reboot](how-to/restore-after-reboot.md)).

## Can I attach from two computers?

Yes. Each computer attaches to the same session. The last one to type sets the size of the agent's terminal. Both attached clients receive live output and can type ([architecture](explanation/architecture.md)).

## What does it cost?

Nothing. It is open source, under the Apache License 2.0. You pay only for your host, if you rent one, and for your own model provider or subscription.

## Something is wrong. Where do I start?

Run `simstim config check`, `simstim doctor` and `simstim host doctor my-vps`. [Troubleshoot](how-to/troubleshoot.md) goes through the common problems, [debug a session](how-to/debug-a-session.md) builds a redacted debug bundle, and [getting help](../SUPPORT.md) says where to ask.
