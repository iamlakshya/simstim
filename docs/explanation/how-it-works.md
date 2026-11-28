# How it works

The ideas behind simstim, in plain words, in the order you meet them. Each one links to the guide that uses it. [The architecture](architecture.md) has the technical details.

![Your terminal connects through SSH or provider exec to a bridge on your Linux host. The session's holder owns the agent, output ring and shadow terminal, and keeps running when the connection ends.](../images/architecture.svg)

## Host

A host is a Linux machine where agents run: a VPS, a cloud VM, a machine at home, or a Linux VM on your Mac. For SSH hosts, simstim uses your own OpenSSH and reads your `~/.ssh/config`, so jump hosts, keys, certificates and Tailscale work as they do for `ssh`. Adding a host never edits `~/.ssh/config`, and pins the host's SSH public key in a private file that your SSH config cannot undo. Created Docker containers and E2B sandboxes use their provider's exec API instead.

[Add a host](../how-to/add-a-host.md) connects one you already have. [Use a Mac as a host](../how-to/a-mac-as-a-host.md) sets up an Apple silicon Mac in a pinned Lima VM with `simstim host add --local`. [Create a host](../how-to/create-a-host.md) makes a Lima VM, a Docker test container or an E2B sandbox for you.

## The helper

When you add a host, the client copies a small program to it: the helper, `simstim-host`, in `~/.local/share/simstim/bin/`. The client checks its SHA-256 against the release before installing it, and checks it again before every bridge starts. The helper checks the host, starts and stops sessions, runs sandboxes, and carries your bytes while you are connected.

The helper opens no network port. Each time the client connects, it starts a bridge through SSH or the provider's exec API. That bridge ends when the connection ends; the sessions keep running.

## Session

A session is one program, an agent or a shell, running on a host in a terminal of its own. It does not belong to your SSH connection. It keeps running when you leave, when your laptop sleeps, and when the network drops.

Each session has a name, a folder and an agent. This starts one and puts you in it:

```sh
simstim new my-vps --agent claude
```

`simstim stop` shuts a session down while keeping its workspace, caches and conversation on disk so `attach` or `resume` can wake it later. `simstim rm` deletes a session after asking. You can also run throwaway commands with `new --rm`, start parallel batches with `new --count`, open an interactive terminal inside a running sandbox with `simstim shell`, run a single command with `simstim exec`, or start a second agent inside the same sandbox with `simstim new --in` ([sessions](../how-to/sessions.md), [shells](../how-to/shells.md)).

## Sandbox and wall

New sessions run inside a sandbox wall by default, at the strongest level the host supports ([sandboxes](../how-to/sandboxes.md)):

- **`process`** uses [bubblewrap](https://github.com/containers/bubblewrap), seccomp-bpf and Landlock on the host Linux kernel.
- **`gvisor`** puts pinned upstream [gVisor](https://gvisor.dev/) `runsc` between the agent and the host kernel without needing KVM.
- **`microvm`** boots a separate Linux guest kernel in pinned [Cloud Hypervisor](https://www.cloudhypervisor.org/) on KVM, with `dm-verity`-verified tools and root images and a read-only agents disk.
- **`none`** runs directly on the host with no wall.

`host add` probes the host and pins its strongest working level as its **floor** (`wall_floor` in `hosts.toml`). Starting a session below the floor, or at `none`, is refused unless you pass `--downgrade` (or confirm in the launcher's red downgrade sheet). Every downgrade is recorded in the manifest, marked with `!` and reported as a `wall_downgraded` alert.

Inside a sandbox, the agent sees only its workspace under `/work/`, a fresh `/home/agent` on every start, read-only system and agent trees, and its own private package caches ([kept caches](../how-to/sandboxes.md#kept-caches)). Your host home folder, SSH keys, host logins and other sessions stay hidden. Guest init also sets defensive package-manager rules (no dependency install scripts and a 7-day minimum release age by default) as defence in depth.

## Supervisor and holder

In a walled session, the helper splits across the wall:

- **The supervisor** (`simstim-host supervise`) runs outside the wall as the main process of the session's systemd user unit. It owns the wall, the trusted manifest, the append-only audit log, alerts, memory and disk caps, and the egress process.
- **Guest init** (`simstim-host wall-init`) and **the holder** (`simstim-host holder`) run inside the wall, joined to the supervisor over one multiplexed link (`internal/link`). The holder owns the agent's PTY, the 8 MiB output ring, the shadow terminal and the status engine.

An unwalled session (`--wall none --downgrade`) runs the holder directly on the host. With a systemd user manager, each session unit gets its memory cap (`--memory` / `sessions.memory_max`) and CPU quota (`--cpus`), and all sessions together leave a reserve free for the system ([memory](../how-to/memory.md)). After a host reboot, `restore` can bring eligible sessions back with each agent's resume command. It does not save a running process or the old screen ([restore after a reboot](../how-to/restore-after-reboot.md)).

## Network policy and the model gateway

The session, not the network, is the boundary ([decision 0060](../contributing/decisions/0060-full-network-by-default.md)). A sandbox has no network card and no route to the host or the internet. Every outbound connection and DNS query crosses the private link to a per-session **egress process** on the trusted side of the host ([network policy](../how-to/policy.md)).

- **Full network by default, with host boundaries closed:** new walled sessions start with `sandbox.preset = "open"` and `network.lan = true`, allowing public hosts and private LAN ranges so ordinary work runs without per-host grants. Loopback (`127/8`, `::1`), link-local and cloud metadata (`169.254/16`, `fe80::/10`, `fd00:ec2::254`), synthetic DNS (`198.18/15`), direct model API hosts and every address of the host's own interfaces (refreshed on reloads and every 60 seconds) stay refused in every preset after a single DNS lookup. Because a tricked agent can send workspace data to public hosts or reach other devices on your local network under `open`, set `network.lan = false` to refuse private LAN ranges, or narrow to `sandbox.preset = "balanced"` or `"locked"` (and set `network.unknown = "ask"` to pause unmatched requests for your approval through `simstim policy` or the launcher's `p` sheet). Disallowed DNS names never leave the host.
- **Model gateway and bound secrets:** model API calls go over plain HTTP inside the sandbox to `/gw/<route>` on the egress process, which forwards them over verified TLS to the provider. Direct `CONNECT` to model hosts is always refused. API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`), Claude subscription tokens (`CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`), Codex ChatGPT sign-in (`/gw/chatgpt`) and custom `[secrets.NAME]` tokens stay outside the sandbox in the egress process; the sandbox sees only a non-secret placeholder ([pass secrets](../how-to/secrets.md)). The gateway also blocks unlisted provider-side tools and counts tokens against `network.model_budget`.
- **Selective TLS interception:** package registries and object stores allow `GET` and `HEAD` only by default, blocking writes such as `npm publish` with HTTP 403. For those hosts and any explicit method or path rule, the egress process uses an ephemeral per-session ECDSA P-256 CA held only in memory. All other allowed HTTPS hosts are spliced after the SNI check.

[Security model](security.md) explains what each layer stops and what it does not stop.

## Files, pull and editors

Several doors move code and files cleanly without weakening the wall:

- **Seeds and laptop copies:** `new --seed` bundles a local git repository without changing your laptop refs, and `new --copy` copies fixtures or skills in over SFTP ([sandboxes](../how-to/sandboxes.md#seed-repositories-from-your-laptop)).
- **Copy files:** `simstim cp` copies files and folders between your laptop and a session's workspace over SFTP, confining laptop writes with `os.Root` and checking private and flagged files ([copy files](../how-to/copy-files.md)).
- **Pull:** `simstim pull` packs the session's branch as a git bundle inside the sandbox (never running host git in a sandbox-writable folder), verifies it into a quarantine ref with `fsckObjects`, and reviews flagged files, hidden Unicode and leaked secrets or sentinels before moving your local branch ([pull](../how-to/pull.md)).
- **Editors over SSH:** `simstim ssh-config` connects VS Code, Cursor, Zed, `scp`, `sftp`, `rsync` and plain `ssh` to `<session>.<host>.simstim` through a client-side SSH server on your laptop, with no SSH daemon in the session ([editors](../how-to/editors.md)).
- **Ports:** `simstim ports` lists listeners in the session, and `simstim forward` exposes named ports to `127.0.0.1` on your laptop through private host Unix sockets with no host TCP listener ([ports](../how-to/ports.md)).

## Attach and detach

To attach is to connect your terminal to a session. From then on the session owns your whole terminal. simstim draws nothing of its own, and passes bytes both ways without changing them.

Only two keys belong to simstim while you are attached:

- `Ctrl+\` detaches. The session keeps running. Press it twice to send it to the agent.
- `Ctrl+V` with an image on your clipboard [pastes the image](../how-to/image-paste.md) into the agent. Walled sessions accept PNG, JPEG, GIF, WebP and PDF files by default.

You can [change both keys](../how-to/rebind-keys.md).

## Byte for byte

A terminal multiplexer such as tmux keeps its own copy of the screen, and draws that copy on your terminal. Some features do not survive the copy: tmux 3.8 has no kitty keyboard protocol, so the agent cannot tell Shift+Enter from Enter.

simstim draws no copy. Your terminal gets the agent's own bytes, even through a sandbox supervisor. Shift+Enter, truecolour, links, the clipboard, notifications and your terminal's own scrollback and search all work as they do on your laptop. [The fidelity contract](fidelity.md) lists what this covers, and the test behind each part.

## Reconnect and replay

If the connection drops, because the laptop slept or the network changed, the client reconnects by itself. It tells the holder the last byte it saw. While that byte is still in the holder's 8 MiB ring, the holder sends the later bytes without duplicating output. Keys typed while disconnected are dropped, not replayed.

If you come back from another machine, or after so long that the holder no longer has that byte, the screen is drawn again from the shadow terminal. The same happens for a full-screen agent, such as Claude Code in its fullscreen mode, when you attach again after a detach: your terminal does not keep a full-screen program's screen once you leave it.

## Shadow terminal

Next to each holder runs a small terminal of its own, `simstim-vt`, which reads everything the agent writes and remembers the screen. In a walled session it runs inside the wall beside the guest holder. It draws the current screen for a client that attaches fresh, and answers the agent's questions to the terminal while nobody is attached. A build without it replays the raw output instead.

## The launcher

Run `simstim` with no arguments for the launcher. It lists your hosts and their sessions, with child sessions indented under their primary sandbox, wall badges and `!` downgrade marks. Each session shows its agent, its folder, its state, and a braille trace of its output over the last half minute. `/` searches every host, `t` opens a shell inside a walled session, and Enter attaches. [The keys](../reference/keymap.md) lists the rest.

## State, events and alerts

The launcher and `ls` show what each agent is doing: working, needs input, idle, stopped, exited or errored. The holder reads the state from the agent's own hooks, from rules that read the agent's screen, and from the process itself. On walled sessions, guest-reported state and ports are recorded as claims, while the trusted supervisor decides exit, out-of-memory kills, disk caps and wall levels.

`simstim events --follow` streams session and sandbox events live without polling. When another session needs you, your laptop shows a notification. With the laptop shut, the host can send an [alert](../how-to/alerts.md) to ntfy, a webhook (Slack, Discord, plain JSON or OTLP/HTTP) or a command on the host.

## Agents

An agent is any program that runs in a terminal. Some agents get more: simstim knows how to start them, how to resume them after a reboot, how to read their state, which folders hold their conversation state, and which model hosts they use. That knowledge is data, in [the agent table](../reference/agents.md), not code, so adding an agent is one row. [Install agents](../how-to/install-agents.md) installs and logs them in on a host, and microVM sandboxes mount them read-only from an automatically built agents disk.
