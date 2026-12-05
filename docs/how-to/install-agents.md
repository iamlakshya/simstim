# Install an agent on a host

Use this guide when you want to see which coding agents are ready on a host, install an agent for unwalled sessions, or sign into Claude Code or Codex.

Walled sessions (`process`, `gvisor` and `microvm`, the default) do **not** need `agents install`: the host downloads each agent's pinned release, checks its SHA-256 digest and mounts it read-only under `/opt/agents/` ([agents in walled sandboxes](#agents-in-walled-sandboxes)). For unwalled sessions (`--wall none`) or host-side sign-in (`agents login`), `simstim` runs the vendor's own installer or login command in a session you watch. `simstim` never logs in for you and stores no credentials of its own.

![Sandboxed sessions mount verified, pinned agent releases read-only inside the sandbox with no host install needed, while unwalled hosts run the vendor installer directly on the host.](../images/agents-walled-vs-host.svg)

## See every supported agent

List all known agents, their support tier and their vendor install commands without touching any host:

```sh
simstim agents ls
```

```text
claude       Claude Code        first-class  curl -fsSL https://claude.ai/install.sh | bash
codex        Codex              first-class  curl -fsSL https://chatgpt.com/codex/install.sh | sh
opencode     opencode           supported    curl -fsSL https://opencode.ai/install | bash
antigravity  Antigravity CLI    supported    curl -fsSL https://antigravity.google/cli/install.sh | bash
gemini       Gemini CLI         best-effort  npm install -g @google/gemini-cli
amp          Amp                best-effort  curl -fsSL https://ampcode.com/install.sh | bash
cursor       Cursor CLI         best-effort  curl https://cursor.com/install -fsS | bash
aider        Aider              best-effort  curl -LsSf https://aider.chat/install.sh | sh
goose        Goose              best-effort  curl -fsSL https://github.com/aaif-goose/goose/releases/download/stable/download_cli.sh | bash
copilot      GitHub Copilot CLI best-effort  curl -fsSL https://gh.io/copilot-install | bash
kiro         Kiro CLI           best-effort  curl -fsSL https://cli.kiro.dev/install | bash
droid        Factory Droid      best-effort  curl -fsSL https://app.factory.ai/cli | sh
pi           pi                 best-effort  curl -fsSL https://pi.dev/install.sh | sh
kimi         Kimi Code          best-effort  curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash
vibe         Mistral Vibe       best-effort  curl -LsSf https://mistral.ai/vibe/install.sh | bash
shell        Shell              supported    —
```

## Pick them from a checklist

On hosts with a walled floor (`process`, `gvisor` or `microvm`), `simstim setup` and `host add` skip the host-install checklist and list the pinned releases ready to run (`cached` or `fetched on first use`).

For unwalled hosts (`--floor none` or `--no-sandbox`), `simstim setup` ends with a checklist of every agent it can install. First-class and supported agents come first; best-effort ones follow, marked as such. The agents the host has are ticked already, with their state: installed, logged in, or not.

```text
   1  [x] Claude Code      installed, logged in
   2  [ ] Codex            not installed
   3  [ ] opencode         not installed
   4  [ ] Antigravity CLI  not installed
  Best effort, kept working by contributors:
   5  [ ] Gemini CLI       not installed
```

Type the numbers of the agents to install, such as `2 3`. The setup installs them one after another, each in its own session that you watch, as `agents install` does below. Then, for each agent that is not logged in, it offers the agent's own login in a session. When you leave a session, by detaching or when it ends, the setup checks the host again and says how it went.

- On a host you have already set up, run `simstim setup --host my-server`.
- `host add` shows the same checklist, in a terminal, when a first-class or supported agent is missing.
- In the launcher, the add-host wizard shows it after "ready", and `s` opens the whole setup.
- For a script, name the agents: `simstim setup --host my-server --agents claude,codex --yes`. Without a terminal, the setup waits for each installer to end, and leaves the logins to you.

## Install one agent

<!-- test: help (it runs an installer on the host) -->
```sh
simstim agents install claude my-server
```

The client:

1. Checks the host. If the agent is already installed, it says where and stops. `--reinstall` runs the installer again, for example to update the agent (`--force` still works for now, and warns).
2. Prints the install command and the vendor page it comes from.
3. Starts a session named `install-claude` that runs the command directly on the host (`--wall none`, without needing `--downgrade`, since it installs host binaries; the session still records `!` in `ls`), and attaches to it. Answer the installer's questions there. Detach with `ctrl+\` at any time (or the key set in `attach.detach_key`); the installer keeps running, and `simstim attach my-server/install-claude` brings you back.
4. When the installer ends, checks the host again and prints the command to log in: `Next, log in: simstim agents login claude my-server`.

With one host, you can leave out the host. With more than one, the command names them and fails. `--host my-server` works too, in place of the second word. [The agent reference](../reference/agents.md#install-and-log-in) lists each command's source.

## Log in

Each agent logs in its own way. `agents login` starts the agent's own login in a session on the host, and attaches to it:

<!-- test: help (it starts a login on the host) -->
```sh
simstim agents login claude my-server
```

Follow the agent's prompts in the session. Most print a link to open in your browser, and ask for the code it shows. The client:

1. Checks the host. The agent must be installed, and a login shell must find it.
2. When a `login-claude` session already runs on the host, attaches to it, and says so.
3. Otherwise, starts a session named `login-claude` that runs the agent's login (`claude auth login` or `codex login --device-auth`) directly on the host (`--wall none`, without needing `--downgrade`, recording `!` in `ls`), and attaches to it. An agent whose first start is its login, such as Antigravity CLI, starts as itself. The session gets no secret.
4. When you leave the session, checks the login again and prints the agent's line, as `host doctor` does. If you detached and the login still runs, the client says how to attach to it again.

Detach with `ctrl+\` (or `attach.detach_key` in `config.toml`). The client names the session by its ID, such as `my-server/k3v7qa2m`, because two logins that start at the same moment share the name `login-claude`.

The login runs again also when the agent is logged in, for example to change the account. The agent writes its credentials on the host; simstim never stores them or mounts them into a sandbox, with the single narrow exception of walled Codex ChatGPT sessions reading and atomically refreshing the host's pre-existing `~/.codex/auth.json` outside the wall ([decision 0059](../contributing/decisions/0059-codex-chatgpt-gateway.md)).

- **Codex on a headless host (and in walled sessions):** `simstim agents login codex my-server` runs `codex login --device-auth` and writes `~/.codex/auth.json` on the host. Turn on device-code sign-in in your ChatGPT security settings if Codex asks for it. When you start a walled Codex session with no `OPENAI_API_KEY`, `CODEX_API_KEY` or `CODEX_AUTH_JSON`, the supervisor arms `/gw/chatgpt` from that host file outside the wall and gives the sandbox only a non-secret placeholder ([pass secrets](secrets.md#bound-secrets-in-a-sandbox)).
- **Claude Code on a headless host or in a walled session:** run `simstim agents login claude --token` on your laptop to run `claude setup-token`, capture the token without showing it, store it in your OS keychain and wire `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]` in `config.toml` (or run `claude setup-token` yourself and configure `[secrets]` with your password manager; [pass secrets](secrets.md#store-a-secret-in-your-os-keychain)). When `ANTHROPIC_API_KEY` is not set, `new --agent claude` binds it automatically on `/gw/anthropic` (or pass `--secret CLAUDE_CODE_OAUTH_TOKEN`). Walled sessions never mount host login files inside the sandbox, so `agents login` prints a reminder when a host's sandbox floor is above `none`.
- **Agents without a login of their own:** an agent that takes an API key instead, such as Aider, fails with the variable names it reads. Add the key under `[secrets]` in `config.toml` and pass it with `--secret` (or `--expose` in a walled session if it has no bound route).

Without a terminal, or with `--no-input`, the command starts the login and does not attach. It prints `Started my-server/k3v7qa2m. Attach to finish the login: simstim attach my-server/k3v7qa2m` on stderr and exits with 0. With `--json`, it prints the session as JSON instead, with `"started": true`, or `false` when the login already ran ([scripting](scripting.md#read-json)).

## Check the agents

`host add`, `host doctor` and `setup` share one rule for reporting agents:

- **Walled hosts (`process`, `gvisor` or `microvm` floor):** each agent in the pinned release table (`internal/agents/releases.toml`) is reported as ready (`✓`) with its pinned version and whether it is `cached` on the host or `fetched on first use`. Host installs are not checked and no `agents install` hint is printed.
- **Unwalled hosts (`floor = none` or `--no-sandbox`):** the host checks each first-class and supported agent, and any other installed one, and prints `Try: simstim agents install …` when an agent is missing:

<!-- test: help (needs a host) -->
```sh
simstim host doctor my-server
```

```text
Agents:
  ✓ Claude Code        2.1.326, cached
  ✓ Codex              0.172.0, cached
  ✓ opencode           1.19.6, fetched on first use
  ✓ Gemini CLI         0.71.1, fetched on first use
  ✓ Amp                0.0.1795881634-gdb9f00, fetched on first use
  ✓ Goose              1.61.1, fetched on first use
  ✓ GitHub Copilot CLI 1.0.117, fetched on first use
  ✓ Factory Droid      1.23.0, fetched on first use
  ✓ Kimi Code          2.8.1, fetched on first use
```

The agent names sit in one column, as wide as the longest name.

On an unwalled host (`floor = none`), the same block shows host paths, login status and `Try:` hints instead:

```text
Agents:
  ✓ Claude Code      /home/me/.local/bin/claude, logged in (`claude auth status` says so)
  ! Codex            /home/me/.local/bin/codex, not logged in (`codex login status` says not)
    Try: simstim agents login codex my-server
  ✕ opencode         /home/me/.opencode/bin/opencode is not on PATH in a login shell
    Try: on the host, add it to PATH: echo 'export PATH="/home/me/.opencode/bin:$PATH"' >> ~/.profile
  ? Antigravity CLI  /home/me/.local/bin/agy, login unknown (the agent has no status command or credentials file to read)
    Try: if it asks you to log in: simstim agents login antigravity my-server
```

| Mark | Meaning |
| --- | --- |
| ✓ | Ready: pinned release on a walled host, or installed, on `PATH` and logged in on an unwalled host |
| ! | Installed on an unwalled host, but not logged in |
| ? | Installed on an unwalled host; the host cannot tell whether it is logged in |
| ✕ | Not installed on an unwalled host, or not on `PATH` in a login shell |

Sessions find agents through your login shell, the way `ssh my-server` does. An agent the installer put in a folder that is not on `PATH` there, such as `~/.local/bin` on some systems, is installed but cannot start: add the folder to `PATH` in `~/.profile` on the host.

The host decides "logged in" from the agent's own signs, kept as data in the agent table: a variable such as `ANTHROPIC_API_KEY` set in the login shell, the agent's own status command (`claude auth status`, `codex login status`), or its credentials file. It reads no file's content and shows no command's output.

## Agents in walled sandboxes

Every walled session (`process`, `gvisor` and `microvm`) runs agents from verified, pinned upstream releases listed in `internal/agents/releases.toml`, never from `~/.local` or the host `PATH` ([the agent reference](../reference/agents.md#pinned-releases-for-walled-sessions)):

- **Verified cache:** on first use, the host downloads the pinned release into `~/.local/share/simstim/artefacts/sha256/<sha256>`, checks its exact byte size and SHA-256 (plus SRI `sha512` integrity for npm tarballs), and re-verifies before every mount. Tampered downloads or files fail closed with `digest_mismatch`.
- **Read-only mounts:** process and gVisor walls bind-mount the verified cached binary or extracted package read-only under `/opt/agents/` (with `/opt/agents/bin` first on `PATH`). Microvm sandboxes pack cached pinned agents into one read-only disk image (`images/agents/<sha256>.erofs` with `mkfs.erofs`, or a pure-Go `.img` ext4 fallback when `erofs-utils` is absent) mounted at `/opt/agents`.
- **No self-updates inside a sandbox:** `/opt/agents` is mounted read-only (`EROFS` on any write), walled sessions disable agent self-updaters (`DISABLE_AUTOUPDATER=1` for Claude Code and `NO_UPDATE_NOTIFIER=1` for Codex), and under `balanced` or `locked` presets updater hosts such as `downloads.claude.ai` stay blocked. Agent pins are checked daily by `scripts/pins-watch.py` and updated with helper releases; running sandboxes keep their current binary or disk until their next start.
- **Cleanup:** `prune` retains active pinned agent artefacts, the newest agents disk and any disk still named in a non-deleted session's manifest, and deletes older unused ones.

## Next steps

- Bind API keys or your Claude subscription outside the sandbox in [pass secrets](secrets.md).
- Start a session and attach to it in [work with sessions](sessions.md).
