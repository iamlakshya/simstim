# Getting started

In about five minutes you will install the client, connect a host, start a walled session, detach from it, and come back to the same screen.

![Your laptop connects over SSH to a bridge on your host, which reaches a persistent session and agent inside a sandbox wall.](../images/laptop-host-session.svg)

You need:

- a Mac or a Linux machine with OpenSSH and `curl`;
- somewhere for agents to run:
  - a Linux server you can reach with `ssh` (a VPS, a cloud VM or a machine at home). If `ssh my-server` logs you in without a password prompt, you are ready. This page calls the host `my-server`; use your own name for it.
  - this Mac, if it has Apple silicon and macOS 15 or later (`simstim host add --local` sets up a pinned Lima VM — see [use a Mac as a host](../how-to/a-mac-as-a-host.md));
  - a local VM with [Lima](https://lima-vm.io), an experimental Docker container for testing, an E2B sandbox, or a cloud server you will rent (`simstim setup` walks through each).

## 1. Install the client

<!-- test: skip (needs a published release; scripts/test-install.sh tests the installer) -->
```sh
curl -fsSL https://raw.githubusercontent.com/iamlakshya/simstim/main/install.sh | sh
```

The installer checks the release's SSH signature and SHA-256 checksum, then puts the client in `~/.local/bin`. Add `~/.local/bin` to your `PATH` if needed, then check the build:

```sh
simstim version
```

To try the launcher offline with sample data first:

<!-- test: help (opens the interactive launcher) -->
```sh
simstim demo
```

## 2. Run the guided setup

<!-- test: help (it asks questions) -->
```sh
simstim setup
```

It asks one thing at a time:

1. **Where will agents run?** Pick a host in your SSH config, a local VM with Lima, a Docker container for testing, an E2B sandbox, or "a server I will rent". Each option says whether this computer can use it now. If not, it shows the steps to make it ready and checks again when you press Enter.
2. **Connect.** It pins the host's SSH key, checks that the host answers, asks before installing a small helper (`simstim-host`) in your home folder, turns on systemd linger and restore, and probes which sandbox walls the host supports. Nothing listens on the network. A host it makes for you, such as a Lima VM, counts as your yes.
3. **Agents.** On a host with a walled floor (`process`, `gvisor` or `microvm`), it lists the pinned agent releases ready to run automatically (`cached` or `fetched on first use`) with no host install needed. On an unwalled host (`floor = none`), it shows a checklist of the agents it can install: type the numbers of the ones you want, such as `1 2`, and each runs its vendor's own installer in an unwalled session (`!` in `ls`).
4. **Log in.** For each agent that is not logged in, it offers the agent's own login in a session. For walled Claude Code or Codex sessions on your own subscription, see [run a sandboxed agent](sandboxed-agent.md).
5. **Done.** A summary of each agent and the command that starts a session.

Press **Ctrl+C** at any step to stop. The setup says what it did, and running it again picks up from there. The launcher offers the same setup: run `simstim` with no hosts and press Enter.

For a script, or to skip the questions, pass flags:

<!-- test: help (it changes the host) -->
```sh
simstim setup --host my-server --agents claude,codex --yes --no-login
```

### Or step by step

On an Apple silicon Mac (macOS 15 or later), one command sets up this Mac inside a pinned Lima VM:

<!-- test: help (macOS only; downloads Lima and makes a VM) -->
```sh
simstim host add --local
```

For an existing Linux SSH host, connect and check it directly:

```sh
simstim host add my-server --yes
simstim host test my-server
simstim host doctor my-server
```

`--yes` agrees to installing the helper and pins an unknown host key on first use; leave it out to inspect both first. `host add` also pins the strongest sandbox wall the host supports (`wall_floor` in `hosts.toml`). If `host doctor` reports that a one-time root step is missing (such as installing `bubblewrap`, loading Ubuntu's AppArmor profile or joining the `kvm` group), it prints the exact `sudo` command to run yourself.

[Install an agent](../how-to/install-agents.md) covers `agents install` and `agents login`.

## 3. Start a walled session

Start a detached shell session, list it and inspect its details:

```sh
simstim new my-server --name first --detach
simstim ls
simstim show first
```

New sessions run inside a sandbox wall by default, at the floor `host add` pinned for the host (`process`, `gvisor` or `microvm`), with defensive package-manager settings and per-sandbox kept caches. On a host that can run only `none` (such as an experimental Docker container), or when you want an unwalled session on purpose, pass `--wall none --downgrade` — or confirm the downgrade in the launcher's red confirmation sheet ([sandboxes](../how-to/sandboxes.md)).

By default, a walled session has full outbound network access through the host's egress process (`preset = "open"`, `network.lan = true`): it can reach the public internet and other machines on the host's LAN, while the host's own interfaces, loopback, link-local, cloud metadata and direct connections to model API hosts stay refused. Because an agent in a default session can reach public and LAN services (within upload and service limits), narrow untrusted repositories or sensitive networks with `--preset balanced`, `--preset locked`, or `sandbox.preset` and `network.lan = false` in `config.toml` ([network policy](../how-to/policy.md)).

To start an installed agent in your terminal straight away:

<!-- test: help (opens the session) -->
```sh
simstim new my-server --agent claude --dir ~/src/app
```

Pass `--mkdir` to create a missing folder without asking, or `--seed .` to bundle a local git repository into the sandbox. In a script, `new` cannot ask and fails with exit code 4 unless you pass `--mkdir`.

While you are attached, the agent owns your terminal byte for byte: its keys, colours and scrollback are its own. **Press `Ctrl+\` to detach** (press it twice to send it to the agent). **`Ctrl+V`** uploads a clipboard image and pastes its guest path; without an image, the key passes through.

## 4. Come back, run a command and stop

Close your laptop, change networks, and come back later. You can leave out the host when the session's name is unique:

<!-- test: help (opens the session) -->
```sh
simstim attach first
```

Or run `simstim` with no arguments to open the launcher: **Enter** opens the selected row, **`n`** starts a session, **`t`** opens a shell inside a walled session, **`/`** searches across hosts, and **`?`** shows every key.

You can also run a single command inside the running sandbox without opening a terminal:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec my-server/first -- id
```

When you want to pause a session while keeping `/work`, conversation history and kept caches on disk, stop it:

```sh
simstim stop my-server/first
```

On a microVM host, a stopped sandbox uses no memory and wakes on your next `attach` or `resume`.

## 5. Clean up

Remove the session, its sandbox state and its caches:

```sh
simstim rm my-server/first -y
```

Leave out `-y` at a terminal so `rm` lists what stops and what stays and asks `Delete it? [y/N]` first. The folder stays on the host.

## Next

- [Run Claude Code on your host as if it were local](claude-as-local.md): start Claude from a project folder with `simstim run claude`, re-attach automatically, pass flags through and reach dev servers on `127.0.0.1`.
- [Run a sandboxed agent](sandboxed-agent.md): use Claude Code (`claude setup-token`) or Codex (ChatGPT sign-in) through the model gateway, copy files with `cp`, stop and clean up.
- [Your first cloud host](first-cloud-host.md): rent a Linux server, set up sandboxes and alerts, and pull commits home.
- [Use a Mac as a host](../how-to/a-mac-as-a-host.md): run sessions on this Mac or another Mac on your network.
- [Add a host](../how-to/add-a-host.md) behind a jump host, or with a repository's own SSH config.
- Read [how it works](../explanation/how-it-works.md) and [sandboxes](../how-to/sandboxes.md).
