# Getting started

Use this tutorial when you want to go from a fresh install to your first working session on a Linux host. In about five minutes you will install the client, connect a host, start a sandboxed session, detach while it keeps running, come back to the same screen, run a command inside it, stop it and clean up.

![Your laptop connects over SSH to a temporary bridge on your host, which reaches a persistent session and agent inside a sandbox wall so work keeps running after you detach.](../images/laptop-host-session.svg)

A few words this page uses:

- **Host:** a Linux machine you own where agents run (a VPS, a cloud VM, a machine at home, or a Linux VM on an Apple silicon Mac).
- **Helper (`simstim-host`):** a small program the client installs in your home folder on the host. It opens no network port.
- **Session:** one terminal program (an agent or a shell) running on a host. It keeps running when you close your laptop or lose Wi-Fi.
- **Sandbox wall:** isolation around a session (`process`, `gvisor` or `microvm`) so the agent sees only its workspace (`/work`) and a pinned OCI image (a standard Linux container filesystem), never your host home folder or SSH keys.
- **Linger:** a Linux systemd setting (`loginctl enable-linger`) that keeps your user's background services alive after you log out of SSH. `simstim host add` turns it on for you.

## What you need

- A Mac or Linux computer with OpenSSH and `curl`.
- Somewhere for agents to run:
  - a Linux server you can reach with `ssh` without a password prompt (`ssh my-server echo ok` prints `ok`). This page calls it `my-server`; use your own host name.
  - or this Apple silicon Mac (macOS 15 or later), using `simstim host add --local` — see [use a Mac as a host](mac-as-a-host.md).
  - or a local VM with [Lima](https://lima-vm.io), an experimental Docker container for testing, an E2B sandbox, or a cloud server you rent (`simstim setup` walks through each).

## 1. Install the client

Install the client on your laptop. The installer checks the release's SSH signature and SHA-256 checksum, then puts `simstim` in `~/.local/bin`:

<!-- test: skip (needs a published release; scripts/test-install.sh tests the installer) -->
```sh
curl -fsSL https://raw.githubusercontent.com/iamlakshya/simstim/main/install.sh | sh
```

Add `~/.local/bin` to your `PATH` if the installer prints a `PATH` line, then check that the client runs:

```sh
simstim version
```

Example output:

```text
simstim 0.1.3 (protocol 1.0, host helper 0.1.3)
```

To explore the interactive launcher offline with sample hosts before connecting a real server, run:

<!-- test: help (opens the interactive launcher) -->
```sh
simstim demo
```

![The interactive launcher listing sample hosts, their sandbox isolation levels and active sessions so you can explore the screen before connecting a server.](../images/hosts.svg)

## 2. Run the guided setup

The fastest way to connect your first host is the guided setup:

<!-- test: help (it asks questions) -->
```sh
simstim setup
```

It asks one question at a time:

1. **Where will agents run?** Pick a host from `~/.ssh/config`, a local Lima VM, a Docker test container, an E2B sandbox, or a server you will rent.
2. **Connect.** It pins the host's SSH public key, checks that the host answers, asks before installing `simstim-host` in your home folder, turns on systemd linger so sessions survive logout, and probes which sandbox walls the host supports.
3. **Agents.** On a walled host (`process`, `gvisor` or `microvm`), it lists the pinned agent releases that download and verify automatically on first use — no host install needed. On an unwalled host (`floor = none`), it offers a checklist to install agents with their vendors' installers.
4. **Log in.** For agents that need a sign-in, it offers the login flow. For Claude Code or Codex subscriptions inside a sandbox wall, see [run a sandboxed agent](sandboxed-agent.md).
5. **Done.** It prints a summary and your first session command.

Press **Ctrl+C** at any step to stop; running `simstim setup` again picks up where you stopped. To skip the questions in a script, pass flags:

<!-- test: help (it changes the host) -->
```sh
simstim setup --host my-server --agents claude,codex --yes --no-login
```

### Or connect a Linux host step by step

If you already have an SSH host named `my-server`, you can connect and check it directly:

```sh
simstim host add my-server --yes
simstim host test my-server
simstim host doctor my-server
```

`--yes` agrees to installing the helper and pins an unknown host key on first use; leave it out to inspect the fingerprint first. `host add` also pins the host's strongest working sandbox level as its **floor** (`wall_floor` in `hosts.toml`).

Example output from `host test`:

```text
my-server answers: connect 903ms, round trip 1ms
Path: direct
Verdict: steady link.
```

In `host doctor my-server`, check the **Sandboxes** block near the bottom:

```text
Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✓ Cloud Hypervisor 55.0
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  ✓ 32.7 GiB free in ~/.local/share/simstim, ext4
  – checkpoints: off, ext4 cannot clone files (use XFS with reflinks or Btrfs)
  Level now: microvm (floor: microvm).
```

If `host doctor` reports a missing one-time root step (such as installing `bubblewrap`, loading Ubuntu's AppArmor profile or joining the `kvm` group), it prints the exact `sudo` command to run on the host yourself.

## 3. Start a walled session

Start a detached shell session named `first`, list it, and inspect its details. Passing `--memory 512M` sets a small cap so even a 4 GB server has room for several sessions side by side:

```sh
simstim new my-server --name first --memory 512M --detach
simstim ls
simstim show first
```

Example output:

```text
Started my-server/w2haqxby (first, shell).

my-server      w2haqxby   first                shell     microvm working          3s  /work  (checkpoints: off, ext4 cannot clone files)

first on my-server
  ID              w2haqxby
  Agent           shell
  Folder          /work
  State           working (from start)
  Memory          336 of 512 MiB
  CPU             50%
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Policy          preset open, unknown deny
  Policy rules    0 allow, 3 deny
  Attach          simstim attach my-server/w2haqxby
```

New sessions start inside the host's pinned sandbox wall by default (`process`, `gvisor` or `microvm`), with defensive package-manager settings and private kept caches. On a host that supports only `none`, or when you want an unwalled session on purpose, pass `--wall none --downgrade` ([sandboxes](../how-to/sandboxes.md)).

By default, a walled session has full outbound internet and LAN access through the host's egress process (`preset = "open"`, `network.lan = true`), while the host's own interfaces, loopback, link-local, cloud metadata and direct connections to model API hosts stay refused. For untrusted repositories or shared networks, narrow access with `--preset balanced`, `--preset locked`, or `network.lan = false` ([network policy](../how-to/policy.md)).

Once you have wired your Claude subscription or API key ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)), you can start Claude Code directly and attach straight away (use `--seed .` from a local git folder, or `--dir ~/src/app --mkdir` on a `process` or `gvisor` host):

<!-- test: help (opens the session) -->
```sh
simstim new my-server --agent claude --memory 512M --seed .
```

## 4. Attach, detach and come back

Attach your terminal to the running session (you can omit `my-server/` when the session name is unique):

<!-- test: help (opens the session) -->
```sh
simstim attach first
```

While you are attached, the session owns your whole terminal byte for byte: Shift+Enter, colours, links and scrollback work just like a local terminal. Only two keys belong to `simstim`:

- **`Ctrl+\`** detaches and returns you to your laptop shell while the session keeps running. Press `Ctrl+\` twice to send it to the program inside.
- **`Ctrl+V`** uploads a clipboard image and pastes its path inside the session.

Watch attaching, typing and detaching with `Ctrl+\` in a recorded terminal:

![Recorded terminal showing attaching to a remote session, typing to an agent and detaching while the agent keeps running on the host.](../images/attach.svg)

You can also open the launcher with `simstim` (no arguments): press **Enter** to attach, **`n`** to start a session, **`t`** to open a shell inside a walled session, **`/`** to search across hosts, and **`?`** for every key.

## 5. Run a command, stop and resume

Run one command inside the running sandbox without attaching a terminal:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec my-server/first -- id
```

Example output:

```text
uid=1000(agent) gid=1000(agent) groups=1000(agent)
```

Notice the user is `agent` (`uid=1000`) inside the wall, isolated from your host user account.

When you want to pause the session while keeping `/work`, conversation history and kept caches on disk, stop it and wake it again with `resume`:

```sh
simstim stop my-server/first
simstim ls
simstim resume my-server/first --detach
```

Example output:

```text
Stopped first (w2haqxby) on my-server. Resume it with simstim resume my-server/w2haqxby.
my-server      w2haqxby   first                shell     microvm stopped          9s  /work  (checkpoints: off, ext4 cannot clone files)
Resumed my-server/w2haqxby (first, shell): continued the latest conversation in its folder.
```

On a microVM host, a stopped sandbox uses no memory and wakes cleanly on your next `attach` or `resume`.

## 6. Clean up

Remove the session, its sandbox state and its caches when you are finished:

```sh
simstim rm my-server/first -y
```

Example output:

```text
Deleted first (w2haqxby) on my-server.
```

Leave out `-y` at a terminal so `rm` lists what stops and what stays and asks `Delete it? [y/N]` first.

Here is the whole lifecycle (`new`, `ls`, `exec`, `stop`, `resume` and `rm`) captured live in one terminal:

![Terminal output showing a full session lifecycle from starting and checking a sandboxed session to running a command inside it, pausing, resuming and deleting it cleanly.](../images/tutorial-first-session.svg)

## Next

- [Run a sandboxed agent with keys through the gateway](sandboxed-agent.md): connect your Claude or ChatGPT subscription without placing credentials inside the sandbox.
- [Move files in and out, and pull work back](files-and-pull.md): seed a local git repository, copy files with `cp` and pull commits home as a verified bundle.
- [Use `simstim run` from a git folder](claude-as-local.md): start Claude Code from a project folder as if it were local, with automatic re-attach and local port forwarding.
- [Use a Mac as a host](mac-as-a-host.md): set up an Apple silicon Mac as a local Linux host in one command.
- [How it works](../explanation/how-it-works.md): understand hosts, holders, sandboxes and the fidelity contract.
