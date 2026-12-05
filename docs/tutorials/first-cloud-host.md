# Your first cloud host

Use this tutorial when you want agents to run on a dedicated Linux server in the cloud so they keep working overnight with your laptop shut, and ping your phone whenever they wait for an answer. In about twenty minutes you will rent a small Linux server, create a regular user, connect it, check its sandbox wall, leave an agent working with phone alerts turned on, pull its commits home and tear the server down.

![Your laptop connects over SSH to a temporary bridge on your cloud Linux server, where sessions and agents keep running inside a sandbox wall after you close your laptop.](../images/laptop-host-session.svg)

A few words this page uses:

- **VPS (virtual private server):** a Linux machine rented by the hour from a cloud provider. You control it over SSH, and `simstim` opens no public port on it.
- **Alerts (`ntfy`):** a small host-side delivery rule that sends a push notification to your phone when a session needs input, finishes or fails — even while your laptop is closed.

## What you need

- The client installed (`simstim version` works; see [getting started](getting-started.md)).
- An account with any cloud provider that rents Linux servers by the hour (such as Hetzner Cloud, DigitalOcean, Vultr, Linode or AWS Lightsail). The server costs money while it exists; step 7 removes it.
- A login for your agent: a Claude or ChatGPT subscription, or an API key.

This page calls the server `my-server`. Use your own name for it.

> **Shortcut:** `simstim setup` walks through steps 1 to 5 interactively — pick "A server I will rent". It checks each step, shows the lines for `~/.ssh/config` before editing anything, and connects the host. This tutorial explains each step by hand so you see how every piece fits together.

## 1. Make an SSH key

If you already have an SSH public key in `~/.ssh` (such as `~/.ssh/id_ed25519.pub`), skip to step 2. Otherwise create one on your laptop:

<!-- test: skip (makes a key) -->
```sh
ssh-keygen -t ed25519 -C "my laptop"
```

Press Enter to accept the default path and set a passphrase. macOS stores the passphrase in Keychain so you rarely type it again.

## 2. Rent the server

In your provider's console, create a Linux server:

- **Image:** Debian 13 or Ubuntu 24.04 LTS (any recent Linux with systemd works).
- **Size:** at least **2 vCPUs and 4 GB of RAM**, which leaves about 2.8 GiB for sessions after the system reserve. **4 vCPUs and 8 GB of RAM** is comfortable for several busy agents at once ([memory](../how-to/memory.md)). Swap does not increase session room.
- **SSH key:** paste the contents of `~/.ssh/id_ed25519.pub` and turn password login off.

Note the server's public IP address.

## 3. Create a regular user for your sessions

Do not run agent sessions as `root`. Log in once as `root` and create a regular user `dev` with your SSH key (replace `203.0.113.10` with your server's IP address):

<!-- test: skip (runs on a new server) -->
```sh
ssh root@203.0.113.10
adduser --disabled-password --gecos "" dev
usermod -aG sudo dev
install -d -m 700 -o dev -g dev /home/dev/.ssh
install -m 600 -o dev -g dev ~/.ssh/authorized_keys /home/dev/.ssh/
exit
```

The `sudo` group is only for your own one-time host setup (such as installing `bubblewrap`). Walled agent sessions run as `uid=1000(agent)` inside the sandbox and never have host `sudo`.

## 4. Give the server a short SSH name

Add a block to `~/.ssh/config` on your laptop so `ssh my-server` connects as `dev`:

```text
Host my-server
    HostName 203.0.113.10
    User dev
```

Confirm it prints `ok` without asking for a password:

<!-- test: skip (needs the new server) -->
```sh
ssh my-server echo ok
```

## 5. Connect the server and check its sandbox wall

Connect the host and check its setup:

```sh
simstim host add my-server --yes
simstim host test my-server
simstim host doctor my-server
```

`host add` pins the server's SSH host key, installs `simstim-host` in `/home/dev/.local/share/simstim/bin/`, turns on systemd linger and restore, probes sandbox support and pins `wall_floor`. Nothing listens on the network.

Example output from `host test` and the **Sandboxes** block of `host doctor`:

```text
my-server answers: connect 903ms, round trip 1ms
Path: direct
Verdict: steady link.

Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  Level now: process (floor: process).
```

On a brand-new cloud VM, `bubblewrap` is not always installed yet. If `host doctor` prints a one-time `sudo` command (to install `bubblewrap` and, on Ubuntu 24.04, load its AppArmor profile), run it on the server, check `host doctor my-server` again, and raise the floor if `host add` pinned `none`:

<!-- test: help (updates a saved host's floor) -->
```sh
simstim host set my-server floor=process
```

Walled sessions download and SHA-256-verify pinned Claude Code and Codex releases automatically on first use under `/opt/agents/` — no manual agent install is needed. Connect your subscription so model credentials stay outside the sandbox ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)):

- **Claude Code:** run `claude setup-token` on your laptop, store it in your Keychain or password manager, and add `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]` in `config.toml` (then run `simstim config check`).
- **Codex:** run `simstim agents install codex my-server` and `simstim agents login codex my-server` to sign in with ChatGPT on the host.

Open the launcher (`simstim`) to see your new cloud host ready for work:

![The launcher showing a connected cloud host ready to run sandboxed sessions.](../images/hosts.svg)

## 6. Start a task, set up phone alerts and pull the work home

From a local git repository on your laptop, seed the repo into a walled session on your cloud server (or pass `--dir ~/src/app --worktree` if the repo is already cloned on the server):

<!-- test: help (opens the session) -->
```sh
simstim new my-server --agent claude --seed . --memory 512M --name first-task
```

By default, the walled session has full outbound internet and LAN access through the host's egress process, while the host's own addresses, loopback, link-local, cloud metadata (`169.254.169.254`) and direct model API hosts stay refused. On a cloud VPC with internal services, narrow access with `--preset balanced` or `--preset locked`, or set `network.lan = false` in `config.toml` ([network policy](../how-to/policy.md)).

Give the agent a task, then **press `Ctrl+\` to detach**. The agent keeps working on the server.

To hear on your phone whenever the agent needs input or finishes while your laptop is shut, install the [ntfy](https://ntfy.sh) app, subscribe to a private topic name that only you know, and point your host at it:

<!-- test: help (changes the host's alerts) -->
```sh
simstim host alerts set my-server --ntfy https://ntfy.sh/your-secret-topic
simstim host alerts test my-server
```

Now close your laptop. When the agent waits for an answer, your phone alerts you. Open your laptop (or answer straight from a phone SSH app — see [answer from your phone](../how-to/phone.md)), run `simstim`, and press `w` to jump directly to the session that needs you:

![The launcher listing sessions on your host with live working and waiting-for-input states so you can jump straight to the one that needs an answer.](../images/sessions.svg)

Watch browsing hosts, checking session states and starting work in a recorded terminal:

![Recorded terminal showing navigating hosts, checking active sessions and searching from the launcher.](../images/launcher.svg)

When the agent commits its work, fetch the branch into your own local clone as a verified, reviewed git bundle:

<!-- test: help (needs a session in a repository) -->
```sh
simstim pull my-server/first-task
```

Example output:

```text
Fetched fix/greeting from first-task on my-server into fix/greeting: 1 commits that your current branch does not have.
Changes: 1 file, +1 -0.
Next: git diff HEAD...fix/greeting
```

Or copy individual files out with `simstim cp` ([move files in and out, and pull work back](files-and-pull.md)).

## 7. Clean up

Remove the session and forget the host, then destroy the server in your cloud provider's console so billing stops:

<!-- test: help (removes the session and forgets the host) -->
```sh
simstim rm my-server/first-task -y
simstim host rm my-server
```

## Next

- [Run a sandboxed agent with keys through the gateway](sandboxed-agent.md): full Claude `setup-token` and Codex ChatGPT setup.
- [Move files in and out, and pull work back](files-and-pull.md): `--seed`, `cp`, `pull --apply` and `pull --include-dirty`.
- [Sandboxes](../how-to/sandboxes.md): gVisor, Cloud Hypervisor microVMs, sizes and kept caches.
- [Answer from your phone](../how-to/phone.md): jump straight into a running session from an ntfy alert.
- [How it compares](../explanation/comparison.md): how this differs from tmux, hosted cloud agents and dev containers.
