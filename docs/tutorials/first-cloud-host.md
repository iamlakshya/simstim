# Your first cloud host

In about twenty minutes you will rent a small Linux server, connect it, prepare sandboxes and an agent there, give the agent a task that keeps running after you close your laptop, and pull its branch home. When it needs you, your phone tells you.

You need:

- the client, installed as in [getting started](getting-started.md);
- an account with a cloud provider that rents Linux servers by the hour, such as Hetzner Cloud, DigitalOcean, Vultr, Linode or AWS Lightsail. The server costs money while it exists; step 7 removes it.
- a login for your agent: a Claude or ChatGPT subscription, or an API key.

This page calls the server `my-server`. Use your own name for it.

`simstim setup` walks you through steps 1 to 5: pick "A server I will rent". It checks each step it can, shows the lines for `~/.ssh/config` and adds them only if you say yes, then connects the server and offers to install and log in to your agents. This page explains each step by hand.

## 1. Make an SSH key

If you already have a key in `~/.ssh` (a file such as `id_ed25519.pub`), skip this step. Otherwise make one on your laptop:

<!-- test: skip (makes a key) -->
```sh
ssh-keygen -t ed25519 -C "my laptop"
```

Press Enter to keep the default file, and give the key a passphrase. Your Mac keeps the passphrase in its Keychain, so you type it rarely.

## 2. Rent the server

In your provider's console, create a server:

- **Image:** Debian 13 or Ubuntu 24.04 LTS. Any recent Linux with systemd works.
- **Size:** at least 2 vCPUs and 4 GB of memory, which gives your sessions about 2.8 GiB. A host with 4 vCPUs and 8 GB is comfortable, with room for about five busy agents at once ([memory](../how-to/memory.md)). Swap does not give sessions more room. Claude Code and Codex ask for 4 GB each, and `host doctor` warns on a server with less.
- **SSH key:** paste the contents of `~/.ssh/id_ed25519.pub`. Turn password login off if the console asks.

Note the server's IP address.

## 3. Make a user for your agents

Do not run sessions as `root`. Log in once as `root` and create a regular user with your SSH key. Replace `203.0.113.10` with your server's address:

<!-- test: skip (runs on a new server) -->
```sh
ssh root@203.0.113.10
adduser --disabled-password --gecos "" dev
usermod -aG sudo dev
install -d -m 700 -o dev -g dev /home/dev/.ssh
install -m 600 -o dev -g dev ~/.ssh/authorized_keys /home/dev/.ssh/
exit
```

The `sudo` group is for your own one-time host setup steps (such as installing `bubblewrap` or adding `dev` to `kvm` if the server exposes `/dev/kvm`). Walled agent sessions never have host `sudo`.

## 4. Give the server a name

Add the server to `~/.ssh/config` on your laptop so `ssh my-server` reaches it:

```text
Host my-server
    HostName 203.0.113.10
    User dev
```

Check that it prints `ok` with no password prompt:

<!-- test: skip (needs the new server) -->
```sh
ssh my-server echo ok
```

## 5. Connect it, prepare sandboxes and install an agent

Connect the host and check its setup:

```sh
simstim host add my-server --yes
simstim host doctor my-server
```

`host add` pins the server's SSH host key, installs `simstim-host` in your home folder, turns on systemd linger and restore, probes what sandbox walls the host supports, and pins `wall_floor`. Nothing listens on the network.

Check the **Sandboxes** section of `host doctor`. On a fresh cloud server, `bubblewrap` is not always installed yet. If `host doctor` prints a one-time `sudo` command (to install `bubblewrap` and, on Ubuntu 24.04, load its AppArmor profile), run it on the server, check `host doctor my-server` again, and pin the floor if `host add` pinned `none`:

<!-- test: help (updates a saved host's floor) -->
```sh
simstim host set my-server floor=process
```

Now install an agent with its vendor's own installer, in a session you watch:

<!-- test: help (runs the vendor's installer) -->
```sh
simstim agents install claude my-server
```

Connect your subscription so model credentials stay outside the sandbox:

- **Claude Code:** run `claude setup-token` on your laptop, store the token in your Keychain or password manager, and add `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]` in `config.toml` (then run `simstim config check`).
- **Codex:** install with `simstim agents install codex my-server`, then run `simstim agents login codex my-server` to sign in with ChatGPT on the host.

See [run a sandboxed agent](sandboxed-agent.md) for the exact steps for both agents. Installers and logins run unwalled so they can write host files (recorded as a downgrade with `!`, without needing `--downgrade`).

## 6. Give the agent a task, and walk away

Start the agent inside the host's sandbox wall on a repository you cloned on the server (with `--worktree` for its own branch) — or pass `--seed .` from a local clone on your laptop so you do not need to clone on the server first:

<!-- test: help (opens the session) -->
```sh
simstim new my-server --agent claude --dir ~/src/app --worktree --name first-task
```

By default, the walled session has full outbound internet and LAN access through the host's egress process, while the host's own addresses, loopback, link-local, cloud metadata (`169.254.169.254`) and direct model API hosts stay refused. For untrusted repositories or a server on a private VPC, narrow access with `--preset balanced` or `--preset locked`, or set `network.lan = false` in `config.toml` ([network policy](../how-to/policy.md)).

Give the agent a task. Then **press `Ctrl+\` to detach**. The agent keeps working.

To hear when it needs you, send alerts to your phone. Install the [ntfy](https://ntfy.sh) app, subscribe to a topic name that only you know, and tell the host about it:

<!-- test: help (changes the host's alerts) -->
```sh
simstim host alerts set my-server --ntfy https://ntfy.sh/your-secret-topic
simstim host alerts test my-server
```

Now close your laptop. When the agent waits for an answer or finishes, your phone shows it. Open your laptop, run `simstim`, and press `w` to jump to the session that needs you. When the work is done, fetch the agent's branch into your own clone as a verified, reviewed git bundle:

<!-- test: help (needs a session in a repository) -->
```sh
simstim pull my-server/first-task
```

Or copy individual files out with `simstim cp` ([copy files](../how-to/copy-files.md)).

## 7. Clean up

Delete the session and forget the host, then delete the server in your provider's console so it costs nothing more:

<!-- test: help (removes the session and forgets the host) -->
```sh
simstim rm my-server/first-task
simstim host rm my-server
```

## Next

- [Run a sandboxed agent](sandboxed-agent.md): step-by-step setup for Claude `setup-token`, Codex ChatGPT sign-in, `cp`, `stop` and `rm`.
- [Sandboxes](../how-to/sandboxes.md): gVisor, Cloud Hypervisor microVMs, sizes, seeds and kept caches.
- [Open the agent's dev server](../how-to/ports.md) in your browser.
- [Create a host in one step](../how-to/create-a-host.md): a local VM with Lima, or an E2B sandbox.
- Read [how simstim compares](../explanation/comparison.md) with other ways to run agents.
