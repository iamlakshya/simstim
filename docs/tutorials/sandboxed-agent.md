# Run a sandboxed agent on your own subscription

In about ten minutes you will connect a Linux host, wire your Claude or ChatGPT subscription through the host's model gateway so credentials stay outside the sandbox, run an agent, copy files in and out with `cp`, stop the session, and remove it.

Inside a walled session (`process`, `gvisor` or `microvm`), the agent runs as uid `1000` (`agent`) with a fresh `/home/agent` on every start, read-only agent binaries under `/opt/agents`, and no access to your host home folder or login files. Outbound traffic travels through the host's egress process with full internet and LAN access by default (`preset = "open"`, `network.lan = true`), while the host's own interfaces, loopback, link-local, cloud metadata and direct `CONNECT` to model API hosts stay refused. Because a default session can still reach public and LAN endpoints, keeping model credentials outside the sandbox on the model gateway (`/gw/anthropic` or `/gw/chatgpt`) ensures a prompt-injected agent cannot read or send your token. To restrict outbound hosts for untrusted repositories, set `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false` ([network policy](../how-to/policy.md)).

You need:

- the client installed (`simstim version` works; see [getting started](getting-started.md));
- a Linux host reachable over SSH as `my-server` (Debian 13 or Ubuntu 24.04+ with `bubblewrap`, or a host set up for gVisor or Cloud Hypervisor microVMs; use your own SSH alias);
- either a **Claude Pro or Max subscription** (with `claude` available on your laptop to run `claude setup-token`) or a **ChatGPT subscription** (for Codex).

## 1. Connect the host and check its sandbox wall

Connect the host, inspect its settings, and run `host doctor`:

```sh
simstim host add my-server --yes
simstim host show my-server
simstim host doctor my-server
```

`host add` pins the host's SSH key, installs `simstim-host`, enables systemd linger, probes sandbox support, and pins `wall_floor` in `hosts.toml` (`process`, `gvisor` or `microvm`).

Check the **Sandboxes** block in `host doctor`. If `bubblewrap` is missing, Ubuntu's AppArmor profile is not loaded, or your user is not in the `kvm` group, `host doctor` prints the one-time `sudo` command to run on the host. Run that command yourself, then run `simstim host doctor my-server` again (if `host add` pinned `none` earlier, raise the floor with `simstim host set my-server floor=process`). For gVisor or Cloud Hypervisor microVMs, see [sandboxes](../how-to/sandboxes.md).

## 2. Agent binaries come from pinned releases

Walled sessions (`process`, `gvisor` and `microvm`) download and verify each agent's pinned release into `~/.local/share/simstim/artefacts/sha256/` automatically on first use and mount it read-only under `/opt/agents/`, so you do not need to install Claude Code or Codex on the host first.

If you also want to run unwalled sessions (`--wall none`) or sign in with Codex on the host (`agents login codex`), install the agent with its vendor's installer:

<!-- test: help (runs the vendor's installer on the host) -->
```sh
simstim agents install claude my-server
simstim agents install codex my-server
```

Installers write binaries on the host for unwalled sessions, so they run unwalled without `--downgrade` and are marked with `!` as recorded downgrades.

## 3. Wire your subscription outside the sandbox

Choose the option for your agent. Neither option puts real credentials inside the sandbox environment or `/home/agent`.

### Option A: Claude Code with a Claude subscription (`claude setup-token`)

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

When you start a walled Claude session, the client fetches the token from your Keychain on your laptop, sends it over SSH straight into the host's egress process memory (never written to disk), sets `ANTHROPIC_BASE_URL=http://127.0.0.1:3128/gw/anthropic`, and passes only a non-secret placeholder to Claude inside the sandbox.

### Option B: Codex with a ChatGPT sign-in (`codex login --device-auth`)

Sign in once on the host with Codex's device-code flow:

<!-- test: help (starts an interactive login on the host) -->
```sh
simstim agents login codex my-server
```

This runs `codex login --device-auth` in an unwalled `login-codex` session on the host and saves `~/.codex/auth.json` there. Follow the link and code it prints (turn on device-code sign-in in your ChatGPT security settings if Codex asks).

When you start a walled Codex session with no API key configured, the supervisor arms the host's egress gateway (`/gw/chatgpt`) from `~/.codex/auth.json`, refreshes expiring tokens outside the sandbox under an advisory lock, and puts only a non-secret placeholder `.codex/auth.json` and a gateway `.codex/config.toml` (`supports_websockets = false`, `sandbox_mode = "danger-full-access"`, so Codex runs commands inside simstim's wall without nesting its own sandbox or touching your host `~/.codex/config.toml`) inside the sandbox. If you prefer not to keep `auth.json` on the host disk, store it in your Keychain and name `CODEX_AUTH_JSON` under `[secrets]` instead ([bound secrets in a sandbox](../how-to/secrets.md#bound-secrets-in-a-sandbox)).

## 4. Start the walled session, attach and detach

Start a walled session with your chosen agent (pass `--mkdir` if `~/src/app` does not exist yet, or `--seed .` from a local git repository to send a clone from your laptop):

<!-- test: help (opens an interactive session) -->
```sh
simstim new my-server --agent claude --name sub-demo --dir ~/src/app --mkdir
simstim new my-server --agent codex --name sub-demo --dir ~/src/app --mkdir
```

Ask the agent a short question and confirm it answers through the gateway. Your real token never appears in `env` or `/home/agent` inside the sandbox.

**Press `Ctrl+\` to detach.** The agent keeps working inside its sandbox. Reattach whenever you want:

<!-- test: help (opens an interactive session) -->
```sh
simstim attach my-server/sub-demo
```

To try the detached lifecycle right away without opening an agent UI:

```sh
simstim new my-server --name sub-check --detach
simstim show my-server/sub-check
```

`show` displays the session's wall level, folder, memory cap, token usage (for agent sessions) and attach command. To run a single command inside the running sandbox:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec my-server/sub-check -- id
```

## 5. Copy files in and out with `cp`

Copy a file or folder into the sandbox's workspace and copy results back out over SFTP:

<!-- test: help (copies example files for a running session) -->
```sh
simstim cp ./brief.md my-server/sub-demo:brief.md
simstim cp my-server/sub-demo:summary.md .
```

Relative remote paths start in the session's workspace (`/work/...`). On walled sessions, SFTP runs inside the sandbox as `agent` over `internal/link`, never directly on the host. Private laptop files (such as `~/.ssh` or `.env`) are refused on upload, and files that can run code on your laptop (such as `.github/workflows/**` or `.envrc`) stop for review on download ([copy files](../how-to/copy-files.md)).

To inspect the session's active network policy or add a deny rule while it runs (or narrow a new session at start with `--preset balanced` or `--preset locked`):

<!-- test: help (needs a running session) -->
```sh
simstim policy ls --in my-server/sub-demo
```

## 6. Stop, resume and remove

Stop the sandbox when you are done for now. Stopping ends the sandbox processes while keeping `/work`, the agent's conversation history and kept package caches on disk. On a microVM host, a stopped sandbox uses no memory.

```sh
simstim stop my-server/sub-check
simstim resume my-server/sub-check --detach
```

When you resume a Claude session started with a laptop-fetched `[secrets]` token, list `CLAUDE_CODE_OAUTH_TOKEN` under `secrets` for the host in `hosts.toml` or pass `--secret CLAUDE_CODE_OAUTH_TOKEN` on `resume` ([after a resume](../how-to/secrets.md#after-a-resume)).

Delete the session, its sandbox state and its caches when the work is finished:

```sh
simstim rm my-server/sub-check -y
```

Leave out `-y` at a terminal so `rm` says what stops and what stays and asks `Delete it? [y/N]` first.

## Next

- [Run Claude Code on your host as if it were local](claude-as-local.md): run `simstim run claude` directly from a project folder with automatic re-attach, argument pass-through and local `127.0.0.1` port forwarding.
- [Pass secrets to a session](../how-to/secrets.md): custom `[secrets.NAME]` host bindings, `--expose` and password-manager commands.
- [Control a sandbox's network access](../how-to/policy.md): presets, `policy allow`, `policy deny`, DNS policy and token budgets.
- [Shells and commands in a sandbox](../how-to/shells.md): open an interactive shell (`shell`), run `exec` or join a second agent (`new --in`).
- [Bring a session's work to your laptop](../how-to/pull.md): fetch commits back as a verified git bundle.
