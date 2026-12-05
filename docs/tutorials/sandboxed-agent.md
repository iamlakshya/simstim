# Run a sandboxed agent on your own subscription

Use this tutorial when you want Claude Code or Codex to run inside a Linux sandbox without ever placing your API key or subscription token inside the sandbox. In about ten minutes you will connect a host, check its sandbox wall, bind your subscription on the host's model gateway, verify that no credential enters the sandbox, run the agent, copy files with `cp`, stop the session and clean up.

A few words this page uses:

- **Sandbox wall (`process`, `gvisor` or `microvm`):** isolates the agent as user `agent` (`uid=1000`) with a fresh `/home/agent` on every start, read-only agent binaries under `/opt/agents`, and no access to your host home folder or SSH keys.
- **Egress process and model gateway:** every outbound network request from a walled session crosses a private link to a per-session egress process on the trusted side of the host. Your model credentials live only in that egress process's memory; inside the sandbox, the agent talks to `/gw/anthropic` or `/gw/chatgpt` using a non-secret placeholder token, while direct `CONNECT` to model API hosts is refused.

By default, outbound traffic uses `preset = "open"` and `network.lan = true` so package installs and ordinary tools work without per-host prompts, while the host's own interfaces, loopback, link-local, cloud metadata and direct model API hosts stay refused. Because a default session can still reach public and LAN endpoints, keeping model credentials outside the wall ensures a prompt-injected agent cannot read or leak your token. For untrusted repositories, narrow outbound hosts with `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false` ([network policy](../how-to/policy.md)).

## What you need

- The client installed (`simstim version` works; see [getting started](getting-started.md)).
- A Linux host reachable over SSH as `my-server` (Debian 13 or Ubuntu 24.04+ with `bubblewrap`, or a host set up for gVisor or Cloud Hypervisor microVMs; use your own host name).
- Either a **Claude Pro or Max subscription** (with `claude` available on your laptop to run `claude setup-token`) or a **ChatGPT subscription** (for Codex).

## 1. Connect the host and check its sandbox wall

Connect the host, inspect its settings, and run `host doctor`:

```sh
simstim host add my-server --yes
simstim host show my-server
simstim host doctor my-server
```

`host add` pins the host's SSH key, installs `simstim-host`, enables systemd linger, probes sandbox support, and pins `wall_floor` in `hosts.toml` (`process`, `gvisor` or `microvm`).

Check the **Sandboxes** and **Agents** blocks at the bottom of `host doctor`:

```text
Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✓ Cloud Hypervisor 55.0
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  Level now: microvm (floor: microvm).
Agents:
  ✓ Claude Code        2.1.326, cached
  ✓ Codex              0.172.0, cached
  ✓ opencode           1.19.6, fetched on first use
```

If `bubblewrap` is missing, Ubuntu's AppArmor profile is not loaded, or your user is not in the `kvm` group, `host doctor` prints the one-time `sudo` command to run on the host. Run it, then check `simstim host doctor my-server` again (if `host add` pinned `none` earlier, raise the floor with `simstim host set my-server floor=process`). For gVisor or microVMs, see [sandboxes](../how-to/sandboxes.md).

## 2. Agent binaries come from pinned releases

Walled sessions (`process`, `gvisor` and `microvm`) download and SHA-256-verify each agent's pinned release into `~/.local/share/simstim/artefacts/sha256/` automatically on first use and mount it read-only under `/opt/agents/`. You do not need to install Claude Code or Codex on the host first.

If you also want to run unwalled sessions (`--wall none`) or sign in with Codex on the host (`agents login codex`), install the agent with its vendor's installer:

<!-- test: help (runs the vendor's installer on the host) -->
```sh
simstim agents install claude my-server
simstim agents install codex my-server
```

Installers write host binaries, so they run unwalled without `--downgrade` and carry a `!` downgrade mark in `ls`.

## 3. Wire your subscription outside the sandbox

Choose the option for your agent. Neither option puts real credentials inside the sandbox environment or `/home/agent`.

### Option A: Claude Code with a Claude subscription (`claude setup-token`)

The fastest path on macOS or Linux runs `claude setup-token`, stores the token in your OS keychain, writes `CLAUDE_CODE_OAUTH_TOKEN` to `config.toml` and checks the config in one command:

<!-- test: help (runs claude setup-token locally and writes to the user's keychain) -->
```sh
simstim agents login claude --token
```

If you prefer a password manager such as 1Password, `pass` or Bitwarden (or want to wire the keychain command yourself), follow these four steps instead:

1. On your laptop, generate a long-lived OAuth token with Claude Code's official flow:

<!-- test: skip (interactive vendor command on your laptop) -->
```sh
claude setup-token
```

2. Store the token in your macOS Keychain (never paste a token into `config.toml` or onto the host):

<!-- test: skip (macOS Keychain command) -->
```sh
security add-generic-password -a "$USER" -s simstim-claude-oauth -w
```

On Linux, store it with `secret-tool`, `pass`, 1Password (`op read`) or Bitwarden instead ([pass secrets](../how-to/secrets.md#name-each-secret-and-its-command)).

3. Find your `config.toml` path:

```sh
simstim config path
```

Add `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]` in `config.toml`:

```toml
[secrets]
CLAUDE_CODE_OAUTH_TOKEN = "security find-generic-password -s simstim-claude-oauth -w"
```

4. Check your configuration for mistakes:

```sh
simstim config check
```

Example output once `config.toml` is saved (before creating `config.toml`, the first line prints `none yet`):

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all
```

When you start a walled Claude session, the client fetches the token from your Keychain on your laptop, sends it over SSH straight into the host's egress process memory (never written to disk), sets `ANTHROPIC_BASE_URL=http://127.0.0.1:3128/gw/anthropic`, and passes only a non-secret placeholder to Claude inside the sandbox.

### Option B: Codex with a ChatGPT sign-in (`codex login --device-auth`)

Sign in once on the host with Codex's device-code flow:

<!-- test: help (starts an interactive login on the host) -->
```sh
simstim agents login codex my-server
```

This runs `codex login --device-auth` in an unwalled `login-codex` session on the host and saves `~/.codex/auth.json` there. Follow the link and code it prints (turn on device-code sign-in in your ChatGPT security settings if Codex asks).

When you start a walled Codex session with no API key configured, the supervisor arms the host's egress gateway (`/gw/chatgpt`) from `~/.codex/auth.json`, refreshes expiring tokens outside the sandbox under an advisory lock, and puts only a non-secret placeholder `.codex/auth.json` and a gateway `.codex/config.toml` inside the sandbox. If you prefer not to keep `auth.json` on the host disk, store it in your Keychain and name `CODEX_AUTH_JSON` under `[secrets]` instead ([bound secrets in a sandbox](../how-to/secrets.md#bound-secrets-in-a-sandbox)).

## 4. Start the walled session and check the gateway policy

To verify the sandbox boundary right away (even before connecting a real subscription), start a small detached session with `--memory 512M` and inspect its user, environment and live network policy:

```sh
simstim new my-server --name sub-check --memory 512M --detach
simstim show my-server/sub-check
```

Run `exec` and `policy ls` inside `sub-check`:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec my-server/sub-check -- id
simstim policy ls --in my-server/sub-check
```

Example output:

```text
uid=1000(agent) gid=1000(agent) groups=1000(agent)

wall: microvm (host-floor)  preset: open (built-in)  unknown: deny (built-in)

Rules (net):
  gkfmarx  deny   api.anthropic.com                built-in:gateway
  gozz7sb  deny   api.openai.com                   built-in:gateway
  g3mticp  deny   chatgpt.com                      built-in:gateway
```

Those three `built-in:gateway` deny rules block direct `CONNECT` to model hosts so every model call must travel through the egress gateway, where credentials stay outside the wall.

![Terminal output confirming the configuration has no problems, the sandbox runs as an isolated agent user, and direct connections to model providers are blocked so requests go through the host gateway.](../images/tutorial-gateway-policy.svg)

Now start a walled session with your chosen agent (pass `--mkdir` if `~/src/app` does not exist yet, or `--seed .` from a local git repository to send a clone from your laptop):

<!-- test: help (opens an interactive session) -->
```sh
simstim new my-server --agent claude --name sub-demo --memory 512M --dir ~/src/app --mkdir
simstim new my-server --agent codex --name sub-demo --memory 512M --dir ~/src/app --mkdir
```

Ask the agent a short question and confirm it answers through the gateway. Your real token never appears in `env` or `/home/agent` inside the sandbox.

**Press `Ctrl+\` to detach.** The agent keeps working inside its sandbox. You can watch every walled session's state, wall badge and live activity in the launcher (`simstim`):

![The launcher listing a host's sessions with their sandbox levels, live states and recent activity so you can spot which agent needs attention.](../images/sessions.svg)

Reattach whenever you want:

<!-- test: help (opens an interactive session) -->
```sh
simstim attach my-server/sub-demo
```

Watch browsing hosts, peeking at a session and searching in the launcher:

![Recorded terminal showing browsing hosts, peeking at a running session's screen, searching across sessions and starting a new one.](../images/launcher.svg)

## 5. Copy files in and out with `cp`

Copy a file or folder into the sandbox's workspace and copy results back out over SFTP:

<!-- test: help (copies example files for a running session) -->
```sh
simstim cp ./brief.md my-server/sub-demo:brief.md
simstim cp my-server/sub-demo:summary.md .
```

Relative remote paths start in `/work`. On walled sessions, SFTP runs inside the sandbox as `agent` over the private link, never directly on the host. Private laptop files (`~/.ssh`, `.env`, `*.key`) are refused on upload, and files that can run code on your laptop stop for review on download ([move files in and out, and pull work back](files-and-pull.md)).

## 6. Stop, resume and remove

Stop the sandbox when you are done for now. Stopping ends the sandbox processes while keeping `/work`, the agent's conversation history and kept package caches on disk. On a microVM host, a stopped sandbox uses no memory:

```sh
simstim stop my-server/sub-check
simstim resume my-server/sub-check --detach
```

Example output:

```text
Stopped sub-check (w2haqxby) on my-server. Resume it with simstim resume my-server/w2haqxby.
Resumed my-server/w2haqxby (sub-check, shell): continued the latest conversation in its folder.
```

When you resume a Claude session started with a laptop-fetched `[secrets]` token, list `CLAUDE_CODE_OAUTH_TOKEN` under `secrets` for the host in `hosts.toml` or pass `--secret CLAUDE_CODE_OAUTH_TOKEN` on `resume` ([after a resume](../how-to/secrets.md#after-a-resume)).

Delete the session, its sandbox state and its caches when the work is finished:

```sh
simstim rm my-server/sub-check -y
```

Leave out `-y` at a terminal so `rm` says what stops and what stays and asks `Delete it? [y/N]` first.

## Next

- [Move files in and out, and pull work back](files-and-pull.md): seed a local git repository, exchange files with `cp` and pull commits home as a verified git bundle.
- [Use `simstim run` from a git folder](claude-as-local.md): start Claude Code directly from a project folder with automatic re-attach, argument pass-through and local `127.0.0.1` port forwarding.
- [Pass secrets to a session](../how-to/secrets.md): custom `[secrets.NAME]` host bindings, `--expose` and password-manager commands.
- [Control a sandbox's network access](../how-to/policy.md): presets, `policy allow`, `policy deny`, DNS policy and token budgets.
