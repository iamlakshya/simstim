# How it works

The ideas behind simstim, in plain words, in the order you meet them. Each section explains the terms the first time they appear and links to the guide that uses them. [The architecture](architecture.md) has the technical details.

## When to read this page

Read this page first if you are new to simstim and want to understand how the pieces fit together before adding a host or starting an agent. You do not need to know Linux containers, systemd or terminal protocols to follow along.

In short: your laptop runs the lightweight `simstim` client, while your coding agents run inside isolated **sessions** on a **host** you own. Close your laptop, switch Wi-Fi or detach at any time — the agent keeps working on the host, and when you come back your terminal shows its real screen, byte for byte.

## Host

A **host** is the Linux machine where your agents actually run. It can be a cloud VM, a VPS, a box in your homelab, or a Linux VM running on a Mac.

![Your laptop connects over your own SSH with pinned host keys to three kinds of host: a Linux server, a remote Mac with a pinned Lima Linux VM, or this Apple silicon Mac set up with host add --local.](../images/kinds-of-host.svg)

For SSH hosts, simstim uses your existing OpenSSH binary and reads `~/.ssh/config`, so jump hosts, SSH keys, certificates and Tailscale work just as they do for `ssh`. Adding a host never edits `~/.ssh/config`. Instead, simstim saves the host's public SSH key in its own private file (a **host key pin**) that `~/.ssh/config` cannot override. Created Docker containers and E2B sandboxes use their provider's exec API instead of SSH.

- [Add a host](../how-to/add-a-host.md) connects a Linux server you already have.
- [Use a Mac as a host](../how-to/a-mac-as-a-host.md) turns an Apple silicon Mac into a host using a pinned Lima Linux VM (`simstim host add --local`).
- [Create a host](../how-to/create-a-host.md) creates a Lima VM, a Docker test container or an E2B sandbox for you.

## The helper

When you add a host, the client copies a small companion binary to it: the **helper**, `simstim-host`, stored in `~/.local/share/simstim/bin/`. The client checks the helper's SHA-256 digest against the release before installing it, and verifies that digest again before every connection starts. The helper inspects the host, creates and stops sessions, runs sandboxes, and forwards terminal bytes while you are attached.

The helper opens no network port on the host. Each time your laptop connects, SSH (or the provider's exec API) starts a short-lived **bridge** process (`simstim-host bridge`). That bridge exits when your connection ends, while your sessions keep running untouched.

## Session

A **session** is one running program — usually a coding agent such as Claude Code or Codex, or a shell — inside its own terminal on a host. Because the session lives on the host rather than inside your SSH connection, it keeps working when you detach, close your laptop lid or lose Wi-Fi.

![A session moves from simstim new into running, pauses to stopped with zero RAM while keeping /work on disk, wakes with resume or attach, splits with fork, or ends as exited. Only simstim rm deletes /work and session state.](../images/session-lifecycle.svg)

Every session has a short ID (such as `p5uzph3f`), an optional name (such as `demo-walk`), a workspace folder (`/work` inside a sandbox) and an agent. Starting one puts you straight into its terminal:

```sh
simstim new my-vps --agent claude
```

Here is how a session moves through its life:

- **`simstim stop`** shuts the session down cleanly (freeing all RAM) while keeping `/work`, kept caches and conversation state on disk. `simstim attach` or `simstim resume` wakes it later.
- **`simstim fork`** copies a walled session into a second, independent session so you can test two approaches side by side.
- **`simstim rm`** asks for confirmation, then deletes the session, its `/work` folder and its saved state.
- You can also run throwaway commands with `new --rm`, launch parallel copies with `new --count`, open an interactive shell inside a running sandbox with `simstim shell`, run a single command with `simstim exec`, or start a second agent inside the same sandbox with `simstim new --in` ([sessions](../how-to/sessions.md), [shells](../how-to/shells.md)).

## Sandbox and wall

A **sandbox** (also called a **wall**) isolates an agent from the rest of your host and from other sessions. New sessions run behind a wall by default, at the strongest level the host supports ([sandboxes](../how-to/sandboxes.md)):

- **`microvm`** boots a separate Linux guest kernel in pinned [Cloud Hypervisor](https://www.cloudhypervisor.org/) on KVM, with `dm-verity`-verified tools and root images and a read-only agents disk.
- **`gvisor`** puts pinned upstream [gVisor](https://gvisor.dev/) `runsc` (a user-space kernel) between the agent and the host kernel without needing KVM.
- **`process`** uses [bubblewrap](https://github.com/containers/bubblewrap), seccomp-bpf and Landlock on the host Linux kernel to isolate files, processes and networking.
- **`none`** runs directly on the host with no wall.

When you run `host add`, simstim tests what the host supports and saves the strongest working level as its **wall floor** (`wall_floor` in `hosts.toml`). Asking for a weaker level, or `none`, fails closed with exit code `5` unless you pass `--downgrade` (or confirm in the launcher's red downgrade sheet). Every downgrade is recorded on the session, marked with `!` and reported as a `wall_downgraded` alert.

Inside a sandbox, the agent sees only its workspace under `/work/`, a fresh `/home/agent` folder on every start, read-only system and agent binaries, and its own private package caches ([kept caches](../how-to/sandboxes.md#kept-caches)). Your host home folder, `~/.ssh`, host logins and other sessions stay hidden. Guest init also enables defensive package-manager settings (disabling dependency install scripts and setting a 7-day minimum release age by default) as defence in depth.

## Supervisor and holder

Inside the host, a walled session splits cleanly across the sandbox boundary so that trusted bookkeeping never shares memory with untrusted agent code:

![Inside a host, the bridge ends when you disconnect while the supervisor outside the wall and the holder, 8 MiB output ring and shadow terminal inside the wall keep the agent alive.](../images/session-and-holder.svg)

- **The bridge** (`simstim-host bridge`) handles one SSH connection from your laptop and exits as soon as you disconnect.
- **The supervisor** (`simstim-host supervise`) runs outside the wall as the main process of the session's **systemd user unit** (a background service owned by your Linux login user). It owns the wall, the trusted session manifest, the append-only audit log, alerts, memory and disk caps, and the network egress process.
- **Guest init** (`simstim-host wall-init`) and **the holder** (`simstim-host holder`) run inside the wall, talking to the supervisor over one multiplexed link (`internal/link`). The holder owns the agent's **PTY** (the pseudo-terminal that feeds keystrokes to the agent and reads its output), an **8 MiB output ring** (a rolling buffer of recent output bytes), a **shadow terminal** (`simstim-vt`) and the status engine.

With a systemd user manager, each session unit enforces its own memory cap (`--memory` / `sessions.memory_max`) and CPU quota (`--cpus`), while all sessions together leave a memory reserve free for the host operating system ([memory](../how-to/memory.md)). With systemd **linger** enabled, sessions survive SSH logouts; after a full host reboot, `restore` can bring eligible sessions back using each agent's resume command. Restore starts a fresh terminal process and does not save the old screen or in-memory process state ([restore after a reboot](../how-to/restore-after-reboot.md)).

## Network policy and the model gateway

The session — not the network — is the security boundary ([decision 0060](../contributing/decisions/0060-full-network-by-default.md)). A sandbox has no network card and no direct route to your host or the internet. Every outbound connection and DNS lookup crosses the private link to a per-session **egress process** on the trusted side of the host ([network policy](../how-to/policy.md)).

- **Full network by default, with host boundaries closed:** new walled sessions start with `sandbox.preset = "open"` and `network.lan = true`, so package installs and normal coding work without per-host prompts. Loopback (`127/8`, `::1`), link-local and cloud metadata (`169.254/16`, `fe80::/10`, `fd00:ec2::254`), synthetic DNS (`198.18/15`), direct model API hosts and every IP address assigned to the host's own network interfaces (refreshed on reloads and every 60 seconds) stay refused in every preset after a single DNS lookup. Because a tricked agent can send workspace data to public hosts or reach other devices on your local network under `open`, set `network.lan = false` to block private LAN ranges, or switch to `sandbox.preset = "balanced"` or `"locked"` (and set `network.unknown = "ask"` to pause unmatched requests for approval through `simstim policy` or the launcher's `p` sheet). Disallowed DNS names never leave the host.
- **Model gateway and bound secrets:** model API calls go over plain HTTP inside the sandbox to `/gw/<route>` on the egress process, which adds your real credential in memory and forwards the request over verified TLS to the provider. Direct `CONNECT` tunnels to model API hosts are always refused with HTTP 403. API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`), Claude subscription tokens (`CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`), Codex ChatGPT sign-in (`/gw/chatgpt`) and custom `[secrets.NAME]` tokens stay outside the sandbox in the egress process's RAM; inside the wall, the agent sees only a non-secret placeholder ([pass secrets](../how-to/secrets.md)). The gateway also blocks unlisted provider-side tools and counts tokens against `network.model_budget`.
- **Selective TLS interception:** package registries and object stores allow `GET` and `HEAD` only by default, blocking accidental or malicious publishes such as `npm publish` with HTTP 403. For those hosts and any explicit method or path rule, the egress process uses an ephemeral per-session ECDSA P-256 certificate authority held only in memory. Every other allowed HTTPS destination is spliced untouched after verifying its SNI hostname.

[Security model](security.md) explains what each wall and gateway check stops, with diagrams and real examples.

## Files, pull and editors

Several dedicated doors move code and files cleanly across the sandbox wall without weakening isolation:

- **Seeds and laptop copies:** `new --seed` bundles a local git repository without touching your laptop's branches, and `new --copy` sends fixtures or skills in over SFTP ([sandboxes](../how-to/sandboxes.md#seed-repositories-from-your-laptop)).
- **Copy files:** `simstim cp` copies files and folders between your laptop and `/work` over SFTP, confining laptop writes with `os.Root` and checking private and flagged files ([copy files](../how-to/copy-files.md)).
- **Pull:** `simstim pull` packs the session's branch as a git bundle inside the sandbox (never running host `git` inside a sandbox-writable folder), verifies it into a quarantine ref with `fsckObjects`, and scans for flagged files, hidden Unicode and leaked secrets or sentinels before moving your local branch ([pull](../how-to/pull.md)).
- **Editors over SSH:** `simstim ssh-config` connects VS Code, Cursor, Zed, `scp`, `sftp`, `rsync` and plain `ssh` to `<session>.<host>.simstim` through a local SSH server on your laptop, with no SSH daemon inside the session ([editors](../how-to/editors.md)).
- **Ports:** `simstim ports` lists listeners inside the session, and `simstim forward` exposes named ports to `127.0.0.1` on your laptop through private host Unix sockets with no host TCP listener ([ports](../how-to/ports.md)).

## Attach and detach

To **attach** is to connect your local terminal straight to a running session. Once attached, the session owns every row and column of your terminal. simstim draws no status bar or frame of its own, and passes bytes both ways without altering them.

Only two keys belong to simstim while you are attached:

- `Ctrl+\` detaches cleanly. The session keeps running on the host. Press `Ctrl+\` twice to send a literal `Ctrl+\` to the agent.
- `Ctrl+V` when your clipboard holds an image [pastes the image](../how-to/image-paste.md) into the remote agent. Walled sessions accept PNG, JPEG, GIF, WebP and PDF files by default.

You can [change both keys](../how-to/rebind-keys.md).

## Byte for byte

A terminal multiplexer such as tmux maintains its own internal model of the screen and redraws that model onto your terminal. Features the multiplexer does not understand are lost in translation: tmux 3.8 has no kitty keyboard protocol, so an agent inside tmux cannot tell `Shift+Enter` from `Enter`, and tmux's scrollback replaces your terminal's native search (`Cmd+F`).

simstim draws no copy. Your terminal receives the agent's own output bytes, even across a sandbox supervisor. `Shift+Enter`, truecolour, clickable links, OSC 52 clipboard, desktop notifications and your terminal's own scrollback and search all work as they do locally. [The fidelity contract](fidelity.md) lists every feature covered and the test behind it.

## Reconnect and replay

![While attached, raw bytes pass both ways. Pressing Ctrl+backslash or dropping the network leaves the session running on the host. Reconnecting with your last byte offset replays missed bytes from the 8 MiB ring if still present on a normal screen, or redraws the screen from the shadow terminal otherwise.](../images/attach-detach-reconnect.svg)

If your connection drops — because you closed your laptop or switched Wi-Fi — the client reconnects by itself and sends the holder the last byte offset it received. While that offset is still in the holder's 8 MiB output ring, the holder replays only the missed bytes so your scrollback continues with zero duplicates. Keystrokes typed while disconnected are dropped, never replayed blindly.

If you connect from a second laptop, or after so much output that the old offset has aged out of the 8 MiB ring, the shadow terminal draws a clean snapshot of the current screen. The same happens when you reattach to a full-screen agent (such as Claude Code in fullscreen mode) after a detach, because your local terminal discards full-screen cells when leaving the alternate screen.

## Shadow terminal

Beside every holder runs a compact terminal emulator, `simstim-vt`, which reads every byte the agent prints and keeps track of the current screen. In a walled session, `simstim-vt` runs inside the wall next to the guest holder. It performs two jobs: drawing a fresh screen snapshot when a new client attaches, and answering the agent's terminal queries while nobody is attached. Builds without `simstim-vt` fall back to replaying raw bytes from the ring.

## The launcher

Run `simstim` with no arguments to open the interactive launcher. It lists your hosts and their sessions — with child sessions indented under their primary sandbox, wall badges and `!` downgrade marks. Each row shows the agent, folder, live state and a braille sparkline of output over the last 30 seconds. Press `/` to search across hosts, `t` to open a shell inside a walled session, and `Enter` to attach. [The keys](../reference/keymap.md) lists every shortcut.

## State, events and alerts

The launcher and `simstim ls` show what every agent is doing: `working`, `needs_input`, `idle`, `stopped`, `exited` or `errored`. The holder derives state from the agent's own hooks, screen rules, terminal status sequences (`OSC 7501` / `OSC 133`) and output activity. On walled sessions, guest-reported states and ports are recorded as claims, while the trusted supervisor decides exit status, out-of-memory kills, disk caps and wall levels.

`simstim events --follow` streams session and sandbox events live without polling. When another session needs you, your laptop shows a desktop notification. With your laptop closed, the host can send an [alert](../how-to/alerts.md) to ntfy, a webhook (Slack, Discord, plain JSON or OTLP/HTTP) or a command on the host.

## Agents

An agent is any program that runs in a terminal. Built-in agents get extra integration: simstim knows how to launch them, resume them after a reboot, detect when they need input, preserve their conversation folders across restarts, and route their model API hosts through the gateway. All of that knowledge lives as data in [the agent table](../reference/agents.md), not branching code, so adding an agent is one table entry. [Install agents](../how-to/install-agents.md) installs and logs them in on a host, and microVM sandboxes mount them read-only from an automatically built agents disk.

## Walk through a session from start to finish

This full example uses real output from the current build against a Linux host named `box` whose pinned floor is `microvm`.

First, check your saved hosts:

```sh
simstim host ls
```

```text
box              my-vps                   trusted  (+ ~/.ssh/config)
```

Start a detached walled session with a 512 MiB memory cap and list it:

```sh
simstim new box --detach --memory 512M --name demo-walk -- sh -c 'sleep 300'
simstim ls box
```

```text
box            p5uzph3f   demo-walk            shell     microvm working          2s  /work  (checkpoints: off, ext4 cannot clone files)
```

Inspect the session to see the supervisor's systemd unit, wall level, pinned root image and egress policy:

```sh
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

Stop the session to free host RAM while keeping `/work` intact, then verify its stopped state:

```sh
simstim stop box/p5uzph3f
simstim show box/p5uzph3f
```

```text
Stopped demo-walk (p5uzph3f) on box. Resume it with simstim resume box/p5uzph3f.

demo-walk on box
  ID              p5uzph3f
  Agent           shell
  Folder          /work
  State           stopped (from user)
  Since           5 Dec 2026 02:24
  Reason          stopped by request
  Created         5 Dec 2026 02:24
  Memory cap      512.0 MiB
  Host helper     v0.1.2-1035-gfe5c82ddd
  Size            80×24
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Attach          simstim attach box/p5uzph3f
```

Wake the session back up with `resume` (or `attach`), and delete it when you are done:

```sh
simstim resume box/p5uzph3f --detach
simstim rm box/p5uzph3f -y
```

```text
Resumed box/p5uzph3f (demo-walk, shell): started its own command again.
Deleted demo-walk (p5uzph3f) on box.
```

## Next steps

- Try it yourself in five minutes: [getting started](../tutorials/getting-started.md).
- Understand what each sandbox wall and the model gateway protect: [security model](security.md).
- See what "byte for byte" guarantees for keys, colours and scrollback: [the fidelity contract](fidelity.md).
- Dive into wire frames, systemd units and file paths: [the architecture](architecture.md).
