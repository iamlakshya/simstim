# Developer experience: how we compare with 12 tools

Researched on 29 November 2026.

This note compares the daily developer experience of this tool with the tools that a developer would otherwise use to run coding agents away from the laptop. It covers 12 dimensions, from install to docs. It builds on the command-line study in `docs/research/cli-dx.md`, which covered the command grammar: verb and noun shapes, flag names, prompts, confirmation, exit-code kinds and help. This note does not repeat those findings.

Rules for the note:

- Facts about this repository come from its docs and code on 29 November 2026. Paths are relative to the repository root.
- Facts about other tools come from their public docs, references, changelogs and repositories, read on 29 November 2026. Each fact links its source.
- **UNVERIFIED** marks a claim that no primary page confirmed. "(search excerpt)" marks a fact seen only in a search result summary.
- No account was made, and nothing was installed. Web searches named only the other tools.

## Summary

1. **We are strongest where the others are weakest:** the agent's real terminal bytes, sessions that survive anything, nothing listening, any agent on any host, secrets outside the wall, and a scripting contract with exit codes by kind.
2. **The others are better at the edges of the daily loop:** showing what came back and applying it, preparing a repository in the sandbox, telling you on the laptop or phone that an agent waits, opening the editor, and forwarding ports on every attach.
3. **Most of the gaps are small.** Of the 18 proposals below, 13 start at size S, 4 are M and 1 is L. Five touch a project rule (4, 5, 7, 10 and 16), and each has a form that keeps the rule.
4. **Some features of other tools should not be copied:** public preview URLs, predictive local echo, switching sessions while attached, a web client or relay, and telemetry. Each one breaks a rule ([Seen, but not proposed](#seen-but-not-proposed)).

## The tools

| Tool | Version or date checked | What it is |
| --- | --- | --- |
| Docker Sandboxes (`sbx`) | 0.54.1, 24 Nov 2026 ([release notes](https://docs.docker.com/ai/sandboxes/release-notes.md)) | Local microVM sandboxes for coding agents, with a credential and network-policy proxy on the host, and an optional cloud mode |
| E2B | CLI 2.26.0, SDKs 2.66.0, 26 Nov ([releases](https://github.com/e2b-dev/E2B/releases)) | Hosted sandboxes for agents, driven by SDKs and a CLI |
| Daytona | v2 CLI, docs read 29 Nov 2026. The v2 changelog's only entry is dated 1 Dec 2026, and the v0 line is at 0.231.0 ([v2 changelog](https://www.daytona.com/changelog.md), [v0 changelog](https://www.daytona.io/changelog)) | Hosted sandboxes with a CLI, previews and snapshots |
| Coder (with Coder Desktop and Connect) | v2.39.5 mainline, 24 Nov 2026 ([releases](https://coder.com/docs/install/releases)) | Self-hosted cloud development environments built from Terraform templates, with a CLI, a desktop app and Coder Agents |
| GitHub Codespaces (`gh codespace`) | Docs read 29 Nov 2026; no version shown ([gh codespace](https://cli.github.com/manual/gh_codespace)) | Hosted dev containers, with a CLI in `gh` |
| Claude Code: on the web, `--cloud`, teleport, Remote Control | Docs refer to versions up to v2.1.328 ([web](https://code.claude.com/docs/en/claude-code-on-the-web)) | Anthropic's agent, with cloud VMs, moving sessions between cloud and terminal, and phone control of local sessions |
| OpenAI Codex: cloud, CLI, app | Docs at learn.chatgpt.com; latest "What's new" entry 2–6 Nov 2026 ([manual](https://learn.chatgpt.com/docs/codex-manual.md)) | OpenAI's agent: cloud tasks, a CLI, a desktop app, remote hosts and phone control |
| Cursor Cloud Agents | Cursor 3.x; changelog 3.7 of 17 Jun 2026; docs read 29 Nov 2026 ([cloud agents](https://cursor.com/docs/cloud-agent)) | Cloud agents (formerly Background Agents), the `agent` CLI, and self-hosted "My Machines" |
| Zellij, with tmux | Zellij 0.46.1, 24 Nov 2026 ([releases](https://github.com/zellij-org/zellij/releases)); tmux 3.8 ([releases](https://github.com/tmux/tmux/releases)) | Terminal multiplexers with session managers; Zellij adds an attention inbox and a web client |
| mosh and Eternal Terminal | mosh 1.4.0, Oct 2022 ([mosh.org](https://mosh.org/)); ET 7.1.1 ([releases](https://github.com/MisterTea/EternalTerminal/releases)) | Remote shells that survive roaming and sleep |
| VS Code Remote-SSH | Docs dated 25 Nov 2026; Remote 1.107 notes ([Remote-SSH](https://code.visualstudio.com/docs/remote/ssh)) | An editor server installed and run over SSH |
| Tailscale SSH and the `tailscale` CLI | Client 1.104.7, 12 Nov 2026 ([changelog](https://tailscale.com/changelog)) | A mesh VPN with SSH, `serve`, and network diagnostics |

### Left out, and why

| Tool | Why |
| --- | --- |
| Modal Sandboxes (client 1.6.4, 11 Nov 2026, [changelog](https://modal.com/docs/reference/changelog)) | SDK-first: sandboxes are made from Python, JS or Go code ([sandboxes](https://modal.com/docs/guide/sandboxes.md)). The command line offers `modal shell`, with no documented detach and resume loop for an interactive agent ([shell](https://modal.com/docs/cli/latest/shell.md)). Cited where an idea is useful. |
| Ona (formerly Gitpod) | Closed to new customers: "New customer signup is closed" ([quickstart](https://ona.com/docs/ona/quickstart.md)). An acquisition by OpenAI was announced on 11 June 2026 ([announcement](https://openai.com/index/openai-to-acquire-ona/)). Cited for two ideas. |
| DevPod | Upstream has only pre-releases since v0.6.15 (March 2025, by a secondary source) ([releases](https://github.com/loft-sh/devpod/releases), [Homebrew](https://formulae.brew.sh/cask/devpod)). Cited once. |
| Dev Containers CLI | A runner for a spec, with no session loop of its own ([repository](https://github.com/devcontainers/cli)). Its lifecycle hooks are cited under extensibility. |

## 1. Install and first run

How the leaders do it:

- **Docker Sandboxes:** one package manager command (`brew install docker/tap/sbx`, `winget install -h Docker.sbx`, or `apt install docker-sbx`), then `sbx login`. Docker Desktop is not needed ([install](https://docs.docker.com/get-docker/sandboxes.md)). The first session is `cd ~/my-project && sbx run --name my-sandbox claude`; the first run asks for a network preset, and `sbx policy init balanced` skips the question ([get started](https://docs.docker.com/ai/sandboxes/get-started/)).
- **Coder:** the quickstart says "under 10 minutes": `curl -fsSL https://coder.com/install.sh | sh`, then `coder server`. A workspace "typically starts in 10-15 seconds" ([get started](https://coder.com/docs/get-started)).
- **Daytona:** `brew install daytonaio/cli/daytona`, or an install script that checks the release checksum. `daytona login` uses the browser, and switches to a device code by itself over SSH or without a terminal ([CLI](https://www.daytona.com/docs/cli), [login](https://www.daytona.com/docs/cli/login-and-context.md)).
- **E2B:** `brew install e2b` or `npm i -g @e2b/cli`, then `e2b auth login`, then `e2b sbx create claude` ([CLI](https://docs.e2b.dev/cli), [Claude Code guide](https://docs.e2b.dev/agents/claude-code.md)).
- **Claude Code on the web:** sign in with GitHub; Pro, Max and Ultra plans get a Default environment with Limited network access. From a terminal, `/web-setup` sends the local `gh auth token` ([web quickstart](https://code.claude.com/docs/en/web-quickstart)).
- **Zellij:** `bash <(curl -L https://zellij.dev/launch)` runs the latest release from a temporary folder without installing it ([installation](https://zellij.dev/documentation/installation.html)).
- **VS Code Remote-SSH:** the server installs with a progress notification. It downloads on the host first, and falls back to a download on the laptop and a copy (`remote.SSH.localServerDownload`) ([Remote-SSH](https://code.visualstudio.com/docs/remote/ssh), [FAQ](https://code.visualstudio.com/docs/remote/faq)).
- **Ona** (left out above) installs with SLSA provenance checks and updates itself with `ona version update --verify-slsa` ([CLI](https://ona.com/docs/ona/integrations/cli.md)).

Our state:

- One `curl | sh` line checks the release's SSH signature and SHA-256, and installs into `~/.local/bin`. The user then adds `~/.local/bin` to `PATH` by hand. `go install` also works. The Homebrew cask is built, but the tap is not published (`README.md`, `docs/how-to/install.md`).
- `demo` shows the launcher offline. `setup` asks one thing at a time: where agents run, connecting (pin the key, install the helper, linger, probe the walls), agents, logins (`docs/tutorials/getting-started.md`). The tutorials promise "about five minutes".
- A Linux host may need one-time root steps (bubblewrap, Ubuntu 24.04's AppArmor profile, the `kvm` group). `host doctor` prints the exact `sudo` command; the helper never runs `sudo` (`docs/how-to/sandboxes.md#install-bubblewrap`).
- A Claude subscription in a walled session needs `claude setup-token` on the laptop, the token in a password manager, and a `[secrets]` line written by hand in `config.toml` (`README.md`, step 2; `docs/how-to/secrets.md`). Codex has `agents login codex <host>`.

## 2. The daily loop: start, attach, detach, resume

How the leaders do it:

- **Docker Sandboxes:** running `sbx run` again in the same workspace re-attaches; `--name` re-attaches from any folder. `Ctrl-\` detaches and the agent keeps running ([usage](https://docs.docker.com/ai/sandboxes/usage.md), [run](https://docs.docker.com/reference/cli/sbx/run/)). Since 0.53.0, stalled outbound connections close after about 30 s, so clients reconnect after a network change ([release notes](https://docs.docker.com/ai/sandboxes/release-notes.md)). Laptop sleep is not documented.
- **E2B:** pause keeps the filesystem and memory. It takes about 4 s per GiB of RAM, resume about 1 s, and a paused sandbox is kept until it is killed. `onTimeout` can be set to `pause` ([persistence](https://docs.e2b.dev/sandbox/persistence.md)).
- **Coder:** `coder ssh --wait yes|no|auto` waits for the startup script, and connecting starts a stopped workspace unless `--disable-autostart` is given ([ssh](https://coder.com/docs/reference/cli/ssh)).
- **Claude Code:** `claude --cloud "task"` starts a cloud session; `claude --teleport [id]` pulls it into the terminal after checking that git is clean, the repository matches and the branch is pushed ([web](https://code.claude.com/docs/en/claude-code-on-the-web)). Remote Control "reconnects automatically when your machine comes back online" after sleep or a network drop ([Remote Control](https://code.claude.com/docs/en/remote-control)).
- **mosh:** roams across address changes and survives sleep. Predictive local echo shows typing at once and underlines predictions not yet confirmed ([mosh.org](https://mosh.org/)).
- **Eternal Terminal:** after a reconnect, the reader reports its byte count and the writer resends what is missing ([how it works](https://eternalterminal.dev/howitworks/)). Named sessions: `et --list` works without contacting servers, and `et --attach work` works after a client restart ([README](https://raw.githubusercontent.com/MisterTea/EternalTerminal/master/README.md)).
- **VS Code Remote-SSH:** the server waits 3 hours for a reconnect by default, set per host with `remote.SSH.reconnectionGraceTime` ([Remote 1.107](https://github.com/microsoft/vscode-docs/blob/main/remote-release-notes/v1_107.md)).
- **tmux:** `new-session -A -s name` creates or attaches in one step ([tmux(1)](https://man7.org/linux/man-pages/man1/tmux.1.html)).

Our state:

- `run claude` in a laptop folder starts a session, or re-attaches to the folder's session; `--new` makes another. `Ctrl+\` detaches. `attach -` returns to the last session. A stopped session wakes on attach, and an ended agent is offered a restart (`docs/how-to/sessions.md`).
- Reconnect: a ping every 5 s with a 15 s deadline, wake detection, backoff from 1 s to 30 s, then a replay by byte offset from the 8 MiB ring, or a snapshot from the shadow terminal. Keys typed while disconnected are dropped, never replayed (`docs/explanation/architecture.md`, 3.3 to 3.5).
- No predictive echo. The launcher shows the round trip, such as `31/100ms` (`docs/how-to/troubleshoot.md`).

## 3. Files: in, edit, out, sync

How the leaders do it:

- **Docker Sandboxes:** mounts the host folder at the same absolute path, as a passthrough with virtiofs caching. `sbx cp ./f my-sandbox:/abs/path` copies ([architecture](https://docs.docker.com/ai/sandboxes/architecture/), [usage](https://docs.docker.com/ai/sandboxes/usage.md)). `--clone` gives the agent a private clone, and `git fetch sandbox-<name>` brings its work out ([git workflow](https://docs.docker.com/ai/sandboxes/workflows/git/)).
- **Claude Code on the web:** without a GitHub remote, the CLI uploads a git bundle. Untracked files stay behind. Uncommitted changes to secret-like files (`.env`, `*.pem`, `id_rsa`) stay behind too, and a `Left on this machine:` notice names them ([web](https://code.claude.com/docs/en/claude-code-on-the-web)). Changes come back as a branch, with a Changes card that shows line counts (such as `+42 -18`), a diff view with inline comments, and Create PR ([web quickstart](https://code.claude.com/docs/en/web-quickstart)).
- **Codex:** `codex apply TASK_ID` applies a cloud task's latest diff with `git apply`, and exits non-zero on a conflict ([manual](https://learn.chatgpt.com/docs/codex-manual.md)).
- **Coder Desktop:** two-way file sync through a bundled Mutagen daemon, with offline edits synced on reconnect ([Desktop](https://coder.com/docs/user-guides/desktop)).
- **Codespaces:** `gh cs cp [-r] [-e] remote:path local`, with scp flags after `--` ([cp](https://cli.github.com/manual/gh_codespace_cp)).
- **Cursor:** work lands on a `cursor/...` branch, and pull requests open by default ([API](https://cursor.com/docs/cloud-agent/api/endpoints), [release notes](https://cursor.com/docs/release-notes/cloud-agents)).

Our state:

- `run` mirrors the laptop folder into the session at the same path: a git bundle of `HEAD`, a binary patch of uncommitted changes, and non-ignored untracked files. It copies agent settings and the git identity, never credentials (`docs/how-to/sandboxes.md#mirror-a-laptop-folder`). An untracked or newly staged file with a private name stops the start with `copy_sensitive` (`internal/client/mirror.go`).
- On detach, one `y/N` line offers to pull commits and uncommitted changes into the branch `simstim/<name>`; `--pull=auto|ask|never` sets the default. `--sync` keeps a live two-way Mutagen sync while attached (`docs/how-to/pull.md`).
- `pull` brings a branch home as a verified git bundle, reviewed for flagged files, hidden Unicode and leaked secrets. It never touches the working tree (`docs/how-to/pull.md`). `cp` copies over SFTP with caps and guards (`docs/how-to/copy-files.md`). `ssh-config` makes `scp`, `sftp` and `rsync` work (`docs/how-to/editors.md`).

## 4. Ports and previews

How the leaders do it:

- **VS Code Remote-SSH:** `remote.autoForwardPortsSource` forwards ports found in terminal output (`output`, the SSH default since 1.54), and `hybrid` (1.78) stops forwarding when the process exits ([1.54](https://github.com/microsoft/vscode-docs/blob/main/remote-release-notes/v1_54.md), [1.78](https://github.com/microsoft/vscode-docs/blob/main/remote-release-notes/v1_78.md)). Hovering a forwarded address offers copy, open in browser or an in-editor preview ([port forwarding](https://code.visualstudio.com/docs/debugtest/port-forwarding)).
- **Codespaces:** ports forward by themselves when a localhost URL appears in the terminal. `gh cs ports --json browseUrl,label,sourcePort,visibility` lists them, and `gh cs ports visibility 3000:private 8000:public` sets several at once ([forwarding](https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace), [ports](https://cli.github.com/manual/gh_codespace_ports), [visibility](https://cli.github.com/manual/gh_codespace_ports_visibility)).
- **Coder:** `coder port-forward <ws> --tcp 8080,9000:3000,9090-9092` takes lists and ranges; Coder Connect makes every listening port reachable at `workspace.coder:PORT` ([port-forward](https://coder.com/docs/reference/cli/port-forward), [Desktop](https://coder.com/docs/user-guides/desktop)).
- **Docker Sandboxes:** `sbx port publish|ls|unpublish` (0.54.0); publishing on a stopped sandbox starts it ([release notes](https://docs.docker.com/ai/sandboxes/release-notes.md), [usage](https://docs.docker.com/ai/sandboxes/usage.md)).
- **Hosted previews:** Daytona previews are private by default, with signed URLs that last from 1 s to 7 days ([preview](https://www.daytona.com/docs/preview.md)). E2B's public URL is public by default: "treat the URL like a credential" ([public URL](https://docs.e2b.dev/network/public-url.md)). Codex gives a private HTTPS link per port ([cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environments)). `tailscale serve 3000` serves `https://<device>.<tailnet>.ts.net` ([serve](https://tailscale.com/kb/1312/serve)).

Our state:

- `run` forwards listening TCP ports to the same port on `127.0.0.1` while attached, and skips a busy local port quietly (`docs/tutorials/claude-as-local.md`, section 5). `attach` and the launcher do not: the forwarder starts only in `internal/cli/agent_session.go`.
- `ports` lists listeners (`[claimed]` and `[granted]` on walled sessions). `forward` forwards all or named ports (`8080:3000`) through private mode-0600 Unix sockets, with no TCP listener on the host. It suggests `http://<id>.localhost:<port>` for a separate browser origin (`docs/how-to/ports.md`).
- No share URLs, by design.

## 5. Secrets and agent logins

How the leaders do it:

- **Docker Sandboxes:** for Claude Code, "use the `/login` command inside the sandbox to sign in with OAuth. The session token stays on your host and is never stored inside the sandbox" ([get started](https://docs.docker.com/ai/sandboxes/get-started/)). `sbx secret set` stores values in the OS keychain; `--command 'gh auth token'` runs a host command; a host proxy overwrites the auth header, so the sandbox sees only a sentinel ([credentials](https://docs.docker.com/ai/sandboxes/configuration/credentials/)).
- **E2B, Daytona, Claude Code on the web, Codex:** each swaps a placeholder for the real secret in a proxy outside the sandbox, for listed hosts ([E2B](https://docs.e2b.dev/secrets.md), [Daytona](https://www.daytona.com/docs/secrets.md), [Claude](https://code.claude.com/docs/en/cloud-environments), [Codex](https://learn.chatgpt.com/docs/environments/cloud-environments)).
- **Cursor:** Runtime Secrets are redacted to `[REDACTED]` in tool results, transcripts and commits ([security](https://cursor.com/docs/cloud-agent/security-network)).
- **Coder:** user secrets are plaintext unless database encryption is on ([user secrets](https://coder.com/docs/user-guides/user-secrets)). Its Claude Code module takes an API key or a `claude setup-token` token ([module](https://github.com/coder/registry/tree/main/registry/coder/modules/claude-code)).
- **Codespaces** exports user secrets as environment variables at runtime ([secrets](https://docs.github.com/en/codespaces/managing-your-codespaces/managing-your-account-specific-secrets-for-github-codespaces)). **Modal**'s Claude example passes the key as an environment variable; an outbound header-replacement policy is in beta ([example](https://modal.com/docs/examples/sandbox_agent), [secret injection](https://modal.com/docs/guide/sandbox-secret-injection.md)).

Our state:

- `[secrets]` holds names and the commands that fetch them on the laptop (`op read`, `security`, `pass`, `bw`, `secret-tool`). No value is stored. In walled sessions, bound secrets stay in the egress process's memory outside the wall; model keys bind on their own; `--expose` puts one inside on purpose; SSH keys are served by the supervisor's agent (`docs/how-to/secrets.md`, `docs/how-to/ssh-keys.md`).
- Codex: `agents login codex <host>` signs in on the host; egress refreshes tokens outside the sandbox (`docs/how-to/secrets.md`; decision 0059).
- Claude subscription: `claude setup-token`, then a hand-written `[secrets]` line (`README.md`). There is no in-sandbox `/login`.

## 6. Errors, recovery and self-diagnosis

How the leaders do it:

- **Docker Sandboxes:** `sbx diagnose --format table|json|yaml|github-issue`, and `--upload` sends it to support ([diagnose](https://docs.docker.com/reference/cli/sbx/diagnose/)). Since 0.53.0, bundles redact account names, home paths and usernames; since 0.54.0, JSON checks have a stable `id` ([release notes](https://docs.docker.com/ai/sandboxes/release-notes.md)). The troubleshooting page maps error strings to fixes ([troubleshooting](https://docs.docker.com/ai/sandboxes/troubleshooting/)).
- **Coder:** `coder ping` says whether the path is direct or relayed, and `-o json` prints it; `coder netcheck` and `coder speedtest` test the network ([ping](https://coder.com/docs/reference/cli/ping), [troubleshooting](https://coder.com/docs/admin/networking/troubleshooting)). `coder support bundle` writes a zip and infers the workspace ([support bundle](https://coder.com/docs/reference/cli/support_bundle)). The global `--flight-recorder-size` (default 10) keeps log entries below the current level in memory "and emit[s them] on errors" ([CLI](https://coder.com/docs/reference/cli)).
- **Tailscale:** `tailscale bugreport` prints an ID to give support, and `--record` brackets a reproduction; `tailscale netcheck --format json --every` checks UDP, NAT and the nearest relay ([CLI](https://tailscale.com/kb/1080/cli)).
- **Codex:** `codex doctor` checks the install, config, auth, runtime, Git, terminal and app server, with `--json` (redacted), `--network-only` and `--summary` ([manual](https://learn.chatgpt.com/docs/codex-manual.md)). My own search found only third-party pages about these flags.
- **Codespaces:** when the dev container fails, the codespace boots a recovery container instead ([troubleshooting](https://docs.github.com/en/codespaces/troubleshooting/troubleshooting-creation-and-deletion-of-codespaces)).
- **mosh:** the FAQ maps each error to its cause, such as "Nothing received from the server on UDP port" ([mosh.org](https://mosh.org/)).

Our state:

- Every error has a code, an exit code by kind and a `Try:` line (`docs/reference/exit-codes.md`).
- `doctor` checks the laptop, and `doctor terminal` and `doctor keys` check the terminal. `host doctor` checks the helper, systemd and linger, sockets, walls, kernel advisories, agents and memory. Both take `--fix`, show each fix first, and never run `sudo` (`docs/how-to/troubleshoot.md`).
- `host test` says whether the host answers and how fast (`docs/reference/cli/host_test.md`).
- Debug mode: `--debug[=attach,net,memory,launcher,runtime]`, `debug start|stop|save|profile` on a running session, and `debug bundle`, a redacted archive (`docs/how-to/debug-a-session.md`).
- The session logs (`holder.log`, `supervisor.log`) stay on the host, with no command to read them (`docs/how-to/troubleshoot.md#logs`).

## 7. Seeing what is going on

How the leaders do it:

- **Zellij 0.46:** an attention inbox gives each pane one of six states: Needs you, Failed, Done, Working, Gone quiet, New output. Programs report state with OSC 7501 (`state=idle|working|done|blocked|error|clear`, `kind=permission|question|auth`). Zellij also reads OSC 9, 99 and 777, the bell, and OSC 133 or 633 prompt marks. `Ctrl o n` jumps to the next pane that needs you in any session. Desktop notifications for Needs you, Failed and Done are on by default ([inbox](https://zellij.dev/documentation/inbox.html)). `zellij events` prints one JSON object per line, and documents its exit codes ([events](https://zellij.dev/documentation/zellij-events.html)).
- **Claude Code:** Remote Control pushes to the phone when a task finishes or needs a decision. It skips pushes while you type in or focus the terminal, and while the file named by `CLAUDE_CLIENT_PRESENCE_FILE` exists ([Remote Control](https://code.claude.com/docs/en/remote-control)). The Desktop app sends an OS notification when a session finishes and you are not looking ([Desktop](https://code.claude.com/docs/en/desktop)).
- **Codex:** `notify = ["prog", ...]` runs a program on `agent-turn-complete`; `tui.notification_condition = "unfocused"` notifies only when the terminal is not in focus ([manual](https://learn.chatgpt.com/docs/codex-manual.md)). The web sends push, email or SMS ([notifications](https://learn.chatgpt.com/docs/notifications.md)).
- **Cursor:** Slack reactions show ⏳ running, ✅ done and ❌ failed ([Slack](https://cursor.com/docs/integrations/slack)); iOS Live Activities track up to 8 agents ([mobile](https://cursor.com/docs/cloud-agent/mobile)).
- **Coder:** `coder logs <ws> -f` ([logs](https://coder.com/docs/reference/cli/logs)); notifications go by email, webhook or the dashboard inbox ([notifications](https://coder.com/docs/admin/monitoring/notifications)). **E2B** sends signed lifecycle webhooks ([webhooks](https://docs.e2b.dev/sandbox/lifecycle-events-webhooks.md)).
- **Docker Sandboxes:** no notifications found. The CLI sends usage telemetry (command, success, duration, username) ([FAQ](https://docs.docker.com/ai/sandboxes/faq.md)).

Our state:

- The launcher marks each session working, needs input or idle, and says where the state came from: screen rules, hooks, terminal notifications, progress or output (`docs/explanation/architecture.md`, 2.3). `show` prints the state and its source; `show --screen` prints the last screen as text (`docs/how-to/sessions.md#see-one-session`).
- `events --follow --json` streams session, network and sandbox events (`docs/how-to/sessions.md#watch-session-and-sandbox-events`).
- The host sends alerts with the laptop shut, to ntfy, webhooks (JSON, Slack, Discord, OTLP) or a host command, with `delay` and `quiet_when_typing` (`docs/how-to/alerts.md`).
- On the laptop, the client shows OSC 777 alerts about other sessions only while it runs (`docs/explanation/architecture.md`, 3.3; decision 0019). There is no phone or web client; a phone SSH picker is scaffolded but not launched (decision 0019, `docs/roadmap.md`).

## 8. Many sessions at once

How the leaders do it:

- **Zellij:** the session manager (`Ctrl o w`) lists running sessions and keeps exited ones in their own group to bring back. Session previews (0.46) show another session's panes and send it a quick command without switching ([resurrection](https://zellij.dev/documentation/session-resurrection.html), [0.46 news](https://zellij.dev/news/terminal-inbox-session-previews/)).
- **tmux:** `choose-tree` with a live preview (`v`), tags and search ([tmux(1)](https://man7.org/linux/man-pages/man1/tmux.1.html)).
- **Docker Sandboxes:** `sbx tui` (or bare `sbx`) shows cards with live status, CPU and memory (search excerpt of [usage](https://docs.docker.com/ai/sandboxes/usage/); the [TUI reference](https://docs.docker.com/reference/cli/sbx/tui/) lists no keys). `sbx ls` shows each sandbox's ports ([ls](https://docs.docker.com/reference/cli/sbx/ls/)).
- **Daytona:** up to 100 labels, and `sandbox search` by label, status, name prefix and last activity ([sandboxes](https://www.daytona.com/docs/linux-sandboxes.md), [CLI](https://www.daytona.com/docs/cli/sandboxes-and-resources.md)). **E2B:** `list` and `kill -a` filter by metadata ([CLI](https://docs.e2b.dev/sdk-reference/cli/v2.25.0/sandbox.md)).
- **Best of N:** `codex cloud exec --attempts 1-4` ([manual](https://learn.chatgpt.com/docs/codex-manual.md)), Cursor's `/best-of-n` ([3.0](https://cursor.com/changelog/3-0)), E2B's `sandbox fork -n 20` ([CLI](https://docs.e2b.dev/sdk-reference/cli/v2.25.0/sandbox.md)).

Our state:

- The launcher shows hosts, then one host's sessions. `/` searches across hosts, `w` goes to the next session that needs you, `space` peeks at the screen, `y` copies the attach command, and `ctrl+o` opens the palette (`docs/reference/keymap.md`).
- `ls` lists every host. Names and IDs follow one rule; `rename` and `--task` notes exist. `new --count` starts parallel sessions (`docs/how-to/sessions.md`).
- Switching sessions while attached needs a detach, because only two keys are intercepted (rule 2).

## 9. Editors and IDEs

How the leaders do it:

- **Coder:** `coder config-ssh` writes a wildcard block with a `ProxyCommand`, and `--dry-run` shows the diff first ([config-ssh](https://coder.com/docs/reference/cli/config-ssh)). `coder open vscode` opens the workspace in the editor ([open](https://coder.com/docs/reference/cli/open)).
- **Codespaces:** `gh cs code [--insiders]` opens VS Code; `gh cs ssh --config` writes one OpenSSH entry per codespace ([code](https://cli.github.com/manual/gh_codespace_code), [ssh](https://cli.github.com/manual/gh_codespace_ssh)).
- **Docker Sandboxes:** `sbx setup ssh` writes a managed `Include` with `ProxyCommand "sbx" ssh proxy '%n'` and `KnownHostsCommand`, so each sandbox is `<name>.sbx`. There is no network port and no key, and connecting starts a stopped sandbox. Host pickers do not list these names ([integrations](https://docs.docker.com/ai/sandboxes/integrations/)).
- **VS Code:** `code --remote ssh-remote+<host> <path>` opens a remote folder from a shell ([troubleshooting](https://code.visualstudio.com/docs/remote/troubleshooting)).
- **DevPod** (left out above): `devpod ide use <name>` sets a default editor among 22 ([connect](https://devpod.sh/docs/developing-in-workspaces/connect-to-a-workspace)).

Our state:

- `ssh-config` writes `~/.ssh/simstim/config` with hosts named `<session>.<host>.simstim`, and asks before adding an `Include`. SSH ends in the client on the laptop, so no SSH daemon runs in the session. VS Code and Cursor need `remote.SSH.localServerDownload`, and Zed needs `upload_binary_over_ssh` (`docs/how-to/editors.md`). This matches Docker's design.
- There is no command that opens the editor.

## 10. Scripting and automation

How the leaders do it:

- **gh:** `--json`, `--jq` and `--template` on every command; exit codes 0, 1, 2 (cancelled) and 4 (auth) ([list](https://cli.github.com/manual/gh_codespace_list), [exit codes](https://cli.github.com/manual/gh_help_exit-codes)). REST versions are dated, and each is supported for 24 months after its successor ([API versions](https://docs.github.com/en/rest/about-the-rest-api/api-versions)).
- **Daytona:** `--output` defaults to "table at a terminal, json otherwise", and `--yes` is "required off a terminal" ([CLI](https://www.daytona.com/docs/cli)). `sandbox exec` returns the command's code, 127 when it cannot start and 8 on a client timeout; `sandbox wait --for running` waits ([CLI](https://www.daytona.com/docs/cli/sandboxes-and-resources.md), [sandboxes](https://www.daytona.com/docs/linux-sandboxes.md)).
- **Claude Code:** `claude -p "msg" --cloud <id>` queues a message from any machine, and `--output-format json` returns `{ok, session_id, url}` ([web](https://code.claude.com/docs/en/claude-code-on-the-web)). Headless `-p` takes `--output-format text|json|stream-json` and `--json-schema` ([headless](https://code.claude.com/docs/en/headless)).
- **Codex:** `codex exec --json` streams JSONL events ([non-interactive](https://learn.chatgpt.com/docs/non-interactive-mode.md)); `codex cloud list --json` has a documented field list ([manual](https://learn.chatgpt.com/docs/codex-manual.md)).
- **Modal:** breaking changes only in `1.Y.0` releases, so users pin `modal~=1.N.0` ([changelog](https://modal.com/docs/reference/changelog)). **Tailscale** warns that the format of `status --json` may change ([CLI](https://tailscale.com/kb/1080/cli)).
- **Cursor:** `agent -p` exit codes are only zero or non-zero ([headless](https://cursor.com/docs/cli/headless)).

Our state:

- `--json` on more than 30 commands, with `"v": 1`, one value on stdout, `snake_case`, no `null`, and keys that are only ever added (`docs/how-to/scripting.md`).
- Exit codes by kind (0, 1, 2, 3, 4, 5, 130), with a table of their own for `exec` (124 to 127) (`docs/reference/exit-codes.md`).
- `--no-input` makes a needed answer fail with code 4 and name the flag. `send` types into a session, `new <host> -- <command>` runs a command in CI, and `events --follow --json` streams events (`docs/how-to/scripting.md`, `docs/how-to/sessions.md`).
- There is no command that waits for a session to reach a state.

## 11. Extensibility: hooks, templates, images

How the leaders do it:

- **Cursor:** `.cursor/environment.json` has an idempotent `install` that runs at each Build, a `start` that runs after boot, and `terminals` in a shared tmux session. A failed Build does not replace the active one ([setup](https://cursor.com/docs/cloud-agent/setup)).
- **Claude Code on the web:** a setup script is snapshotted when it finishes. The snapshot is rebuilt when the script or the allowed hosts change, or after about 7 days. SessionStart hooks can check `CLAUDE_CODE_REMOTE=true` ([cloud environments](https://code.claude.com/docs/en/cloud-environments)).
- **Dev containers and Codespaces:** lifecycle hooks `onCreate`, `updateContent`, `postCreate`, `postStart` and `postAttach`, with `waitFor` ([JSON reference](https://containers.dev/implementors/json_reference/)); prebuilds made by an Actions workflow ([prebuilds](https://docs.github.com/en/codespaces/prebuilding-your-codespaces/about-github-codespaces-prebuilds)).
- **Images and templates:** `sbx template save|load` and kits ([template](https://docs.docker.com/reference/cli/sbx/template/), [customise](https://docs.docker.com/ai/sandboxes/customize/)); E2B templates from a Dockerfile with `--ready-cmd` ([template](https://docs.e2b.dev/sdk-reference/cli/v2.25.0/template.md)); Daytona `image capture` and memory-plus-disk snapshots ([persistence](https://www.daytona.com/docs/persistence.md)).
- **Zellij:** Wasm plugins and KDL layouts ([plugins](https://zellij.dev/documentation/plugin-loading.html)). **tmux:** hooks such as `client-detached` and `pane-exited` ([tmux(1)](https://man7.org/linux/man-pages/man1/tmux.1.html)).

Our state:

- The agent table is data in `internal/agents`, with no user overrides (`docs/explanation/architecture.md`, 2.4). Provider scripts (`examples/providers`), pinned OCI images (`docs/how-to/images.md`), alert commands (`docs/how-to/alerts.md`), and `.simstim/sandbox.toml` to narrow policy (`docs/how-to/policy.md`).
- Repository hooks (`.simstim/setup`, `resume` and `stop`) with per-host SHA-256 trust run **only on unwalled sessions**. Walled sessions, the default, do not run them; the docs point to `--copy`, `--seed`, `sandbox.env` or a custom image instead (`docs/how-to/setup-hooks.md`).
- Kept per-sandbox package caches make reinstalls fast (`docs/how-to/sandboxes.md#kept-caches`). Dev container support is on the roadmap as X8 (`docs/roadmap.md`).

## 12. Docs and onboarding

How the leaders do it:

- `llms.txt` and Markdown copies of pages: Claude Code, Codex, E2B, Modal, Daytona, Docker and Ona all publish them ([Claude](https://code.claude.com/docs/llms.txt), [E2B](https://docs.e2b.dev/llms.txt), [Modal](https://modal.com/llms.txt), [Daytona](https://www.daytona.com/llms.txt), [Docker](https://docs.docker.com/llms.txt), [Ona](https://ona.com/docs/llms.txt)).
- Daytona's `daytona docs --full` prints the CLI reference as Markdown from the binary ([other commands](https://www.daytona.com/docs/cli/other.md)).
- Tailscale shows a "Last validated" date on each page ([CLI](https://tailscale.com/kb/1080/cli)). Docker's troubleshooting page maps error strings to fixes ([troubleshooting](https://docs.docker.com/ai/sandboxes/troubleshooting/)).
- Codex's docs are split between Legacy and current cloud environments ([manual](https://learn.chatgpt.com/docs/codex-manual.md)), and Cursor's docs and forum often disagree, for example on push notifications ([mobile](https://cursor.com/docs/cloud-agent/mobile), [release notes](https://cursor.com/docs/release-notes/cloud-agents)).

Our state:

- Tutorials, how-to guides, reference and explanation (`docs/README.md`). The reference is generated from the code (`docs/reference/cli/_index.md`), with help topics for concepts and exit codes. The site publishes `llms.txt` and Markdown copies, and `docs/how-to/use-with-agents.md` gives an `AGENTS.md` snippet. `demo` and recordings show the launcher (`README.md`).
- On a par with the best. The docs cannot be read from the binary when offline.

## Where others are better

Ordered by dimension, not by value; the ranking is at the end. Sizes: S is days, M is one to two weeks, L is more.

### 1. Show what came back, and apply it in place

- **Who:** Claude Code on the web, Codex, Docker Sandboxes.
- **What they do:** Claude shows a Changes card with line counts (`+42 -18`), a diff with inline comments, and Create PR ([web quickstart](https://code.claude.com/docs/en/web-quickstart)). `codex apply TASK_ID` applies the latest diff with `git apply`, and exits non-zero on a conflict ([manual](https://learn.chatgpt.com/docs/codex-manual.md)). Docker's `--clone` mode adds a `sandbox-<name>` git remote, so `git fetch sandbox-<name>` brings work home ([git workflow](https://docs.docker.com/ai/sandboxes/workflows/git/)).
- **Why it matters daily:** every session ends with "what did it change, and do I want it?". A `y/N` with no numbers makes the user answer blind, or run another command first. Many users want the changes in their working tree, not on a branch.
- **Our state:** detach offers one `y/N` line to pull into `simstim/<name>` (`docs/how-to/pull.md#pull-on-detach-or-exit`). The docs do not say that it shows a diffstat. `pull` moves a branch, never the working tree (`docs/how-to/pull.md`).
- **Proposed change:**
  1. Put a diffstat in the line: `auth-fix: 3 commits, 12 files, +240 −31, 1 flagged. Pull into simstim/auth-fix? [y/N]`. After a pull, print the next step: `git diff HEAD...simstim/auth-fix`.
  2. `pull --apply`: after the same review, apply the session's changes to the working tree as uncommitted changes, with a three-way merge. On a conflict, stop with exit code 1 and list the files.
  3. Later, a git remote helper, so that `git fetch <host>/<session>` works through the same reviewed bundle path.
- **Size:** S for 1, M for 2, M for 3.
- **Rule conflicts:** none. Everything stays on the reviewed bundle path.

### 2. Prepare the repository in walled sessions

- **Who:** Cursor, Claude Code on the web, Codespaces and dev containers, Docker Sandboxes.
- **What they do:** Cursor's `environment.json` has an idempotent `install`, a `start` and `terminals` ([setup](https://cursor.com/docs/cloud-agent/setup)). Claude snapshots a setup script and rebuilds the snapshot when the script or the allowed hosts change ([cloud environments](https://code.claude.com/docs/en/cloud-environments)). Dev containers have `onCreate` to `postAttach` hooks and `waitFor` ([JSON reference](https://containers.dev/implementors/json_reference/)). Docker saves templates with `sbx template save` ([template](https://docs.docker.com/reference/cli/sbx/template/)).
- **Why it matters daily:** a new session of a real project needs its dependencies before the agent can build or test. Without a setup step, the agent spends its first turn installing, or the user does it by hand each time.
- **Our state:** `.simstim/setup` runs only on unwalled sessions. Walled sessions, the default, do not run it (`docs/how-to/setup-hooks.md`). Kept caches exist (`docs/how-to/sandboxes.md#kept-caches`).
- **Proposed change:** run `.simstim/setup` inside the wall, as the user `agent`, under the session's egress policy, after the workspace is ready and before the agent starts. Keep the per-host SHA-256 trust and the `--setup-script` and `--no-setup-script` flags. Show its output in the session's terminal, and raise `setup_done` or `setup_failed` events. Ask for an idempotent script, as Cursor does, so that `resume` can run it again cheaply; kept caches make that fast. Later, saved images (roadmap P5.5) serve as prebuilds.
- **Size:** M; L for saved images.
- **Rule conflicts:** none. It is safer than today's hooks, because the script runs behind the wall instead of on the host.

### 3. Laptop notifications without an attach

- **Who:** Claude Code Desktop and Remote Control, Codex CLI, Zellij.
- **What they do:** Claude Desktop sends an OS notification when a session finishes and you are not looking ([Desktop](https://code.claude.com/docs/en/desktop)). Remote Control skips pushes while you type in or focus the terminal, and while a presence file exists ([Remote Control](https://code.claude.com/docs/en/remote-control)). Codex runs a `notify` program, and `notification_condition = "unfocused"` notifies only out of focus ([manual](https://learn.chatgpt.com/docs/codex-manual.md)). Zellij shows desktop notifications for Needs you, Failed and Done across sessions ([inbox](https://zellij.dev/documentation/inbox.html)).
- **Why it matters daily:** the common case is the laptop open, the user in an editor or a browser, and three agents running. They need a native notice on the laptop when one waits, and none for the session they are in.
- **Our state:** host alerts reach ntfy, webhooks or a host command (`docs/how-to/alerts.md`). The client shows OSC 777 alerts only while it runs (`docs/explanation/architecture.md`, 3.3). `events --follow --json` streams the events (`docs/how-to/sessions.md`).
- **Proposed change:** `events --follow --notify` on the laptop, or a `notify` command. It turns `needs_input`, `turn_done` (over `min_turn`), `failed` and `oom` into native notifications (`osascript` on macOS, `notify-send` on Linux). It skips sessions that this laptop is attached to, and honours a presence file, as Claude does. `--install` adds a launchd or systemd user unit that starts it at login.
- **Size:** S for the command, M for the login unit and reconnects across hosts.
- **Rule conflicts:** none. It uses the existing SSH event stream. Nothing listens, and no third party is involved.

### 4. Answer from the phone

- **Who:** Claude Code Remote Control, Codex, Cursor, Zellij.
- **What they do:** `claude remote-control` shows a QR code, makes outbound HTTPS requests only, and reconnects after sleep ([Remote Control](https://code.claude.com/docs/en/remote-control)). Codex lets a phone control a Mac or PC through a QR code and "a secure relay layer", and send prompts and approvals ([remote connections](https://learn.chatgpt.com/docs/remote-connections.md)). Cursor's iOS app tracks agents in Live Activities ([mobile](https://cursor.com/docs/cloud-agent/mobile)). Zellij's web client has a mobile layout since 0.45 and installs as a PWA ([web client](https://zellij.dev/documentation/web-client.html), [releases](https://github.com/zellij-org/zellij/releases)).
- **Why it matters daily:** alerts arrive when the user is away. Today they can read "auth-fix needs you", but cannot answer until they reach a laptop.
- **Our state:** no phone or web client, by design (`docs/explanation/design.md`, non-goals). Alerts reach a phone through ntfy (`docs/how-to/alerts.md`). A phone SSH picker (N4) is scaffolded but hidden (decision 0019; `docs/roadmap.md`). `send` types text without attaching (`docs/how-to/sessions.md`).
- **Proposed change:**
  1. Launch N4: any phone SSH app logs in to the host and gets a session picker that attaches through the same holder and replay. Test and list the apps that work.
  2. Put a link in each alert that opens the phone's SSH app at the host, if the alert destination supports click links. ntfy's support for this was not checked here.
  3. Test whether an agent's own phone feature (Claude's `/remote-control`, Codex remote connections) works from inside a walled session, and document the egress rules it needs.
- **Size:** M.
- **Rule conflicts:** 1 and 2 use SSH only, so none. 3 passes through the agent vendor's relay, which the user chooses as a feature of their agent; it is not a relay of ours. It needs explicit allow rules and a warning in the docs.

### 5. Forward ports on every attach, and say which

- **Who:** VS Code Remote-SSH, Codespaces, Docker Sandboxes.
- **What they do:** VS Code forwards ports found in terminal output, stops when the process exits (`hybrid`), and offers "open in browser" on the address ([1.54](https://github.com/microsoft/vscode-docs/blob/main/remote-release-notes/v1_54.md), [1.78](https://github.com/microsoft/vscode-docs/blob/main/remote-release-notes/v1_78.md), [port forwarding](https://code.visualstudio.com/docs/debugtest/port-forwarding)). Codespaces forwards when a localhost URL appears in the terminal ([forwarding](https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace)). Docker starts a stopped sandbox when a port is published on it ([usage](https://docs.docker.com/ai/sandboxes/usage.md)).
- **Why it matters daily:** the agent starts a dev server, and the user wants to open it. Today that works only if they came in through `run`.
- **Our state:** automatic forwarding runs only under `run` (`docs/how-to/sessions.md#run-an-agent-directly`; the forwarder starts only in `internal/cli/agent_session.go`). A busy local port is skipped quietly (`docs/tutorials/claude-as-local.md`, section 5).
- **Proposed change:** run the same forwarder on `attach` and on the launcher's Enter, with a setting (`[sessions] forward_ports = "attached"` or `"off"`). Send one OSC 777 notice per new forward, such as "3000 → http://127.0.0.1:3000". When the local port is busy, pick a free one and say which. Add `ports --open <port>` to open the laptop's browser at the forwarded URL, using the `<id>.localhost` origin.
- **Size:** S.
- **Rule conflicts:** none for the forwarding: private sockets, loopback only. The notice must stay an OSC 777 notification and draw nothing, as alerts about other sessions already do while attached (`docs/explanation/architecture.md`, 3.3).

### 6. Open a session in the editor with one command

- **Who:** Coder, Codespaces, VS Code, DevPod.
- **What they do:** `coder open vscode` ([open](https://coder.com/docs/reference/cli/open)); `gh cs code` ([code](https://cli.github.com/manual/gh_codespace_code)); `code --remote ssh-remote+<host> <path>` ([troubleshooting](https://code.visualstudio.com/docs/remote/troubleshooting)); `devpod ide use <name>` ([connect](https://devpod.sh/docs/developing-in-workspaces/connect-to-a-workspace)).
- **Why it matters daily:** reviewing the agent's work, or running a debugger beside it. Today it takes three steps and a typed host name.
- **Our state:** `ssh-config` writes the host blocks, then the user opens Remote-SSH, types `<session>.<host>.simstim`, and sets an editor setting (`docs/how-to/editors.md`).
- **Proposed change:** `open <session> [--editor code|cursor|zed]`, with a default in `config.toml`. It runs `ssh-config` if it is missing (after a question), then `code --remote ssh-remote+<session>.<host>.simstim <workspace>`, or the matching form for Cursor and Zed (to be checked). It shows the editor warning for untrusted repositories once. Add a launcher key, such as `o`.
- **Size:** S.
- **Rule conflicts:** none.

### 7. Go to the next session that needs you, from the command line

- **Who:** Zellij, tmux.
- **What they do:** Zellij's `Ctrl o n` (`zellij action go-to-next-attention`) goes to the next pane that needs you in any session ([inbox](https://zellij.dev/documentation/inbox.html)). tmux's `choose-tree` has a live preview ([tmux(1)](https://man7.org/linux/man-pages/man1/tmux.1.html)).
- **Why it matters daily:** with several agents, the loop is detach, find the one that waits, attach. Each step costs a command.
- **Our state:** the launcher's `w` goes to the next waiting session on any host (`docs/reference/keymap.md`), and `attach -` goes to the last one (`docs/how-to/sessions.md`). The command line has no form of `w`, and a detach does not say that another session waits.
- **Proposed change:** `attach --next` attaches to the session that has waited longest, across hosts, or exits with code 3 when none waits. After a detach, print one line on stderr when another session waits: `api-tests on my-vps needs you: simstim attach --next`.
- **Size:** S.
- **Rule conflicts:** none, because it adds no key while attached. Switching inside an attach, as Zellij does, would need a third intercepted key, which rule 2 forbids.

### 8. Carry a local conversation into a session, and back

- **Who:** Claude Code, Codex, Cursor, Docker Sandboxes.
- **What they do:** `claude --teleport` pulls a cloud session into the terminal, and the Desktop app's "Continue in cloud" pushes one out with a summary ([web](https://code.claude.com/docs/en/claude-code-on-the-web), [Desktop](https://code.claude.com/docs/en/desktop)). Codex's Hand off moves a chat and its git state to another host ([remote connections](https://learn.chatgpt.com/docs/remote-connections.md)). Cursor's `&` prefix hands a message to the cloud ([CLI](https://cursor.com/docs/cli/overview)). `sbx move` moves a sandbox between local and cloud ([sbx](https://docs.docker.com/reference/cli/sbx/)).
- **Why it matters daily:** work often starts on the laptop. When the user decides to close the lid, they want the same conversation to carry on, not a fresh one.
- **Our state:** `run` keeps the laptop's paths and `HOME`, and copies the agent's settings, but not its conversations (`docs/how-to/sandboxes.md#mirror-a-laptop-folder`).
- **Proposed change:** `run --continue`. It copies this project's conversation files for the agent (a new agent-table field, such as Claude's per-project folder under `~/.claude/projects/` and Codex's session files), then starts the agent with the table's `continue` command. The paths match because the mirror keeps them. `pull` offers to bring the conversation back.
- **Size:** M.
- **Rule conflicts:** none of the four rules. Transcripts can hold secrets that the user pasted, so the copy needs the paste guard's checks and a clear note. The transcript then lives on the host as session data, like any session's conversation.

### 9. Check the link, not only the host

- **Who:** Coder, Tailscale, Codex.
- **What they do:** `coder ping` says whether the path is direct or relayed, with `-o json`; `coder netcheck` and `coder speedtest` test the network ([ping](https://coder.com/docs/reference/cli/ping), [troubleshooting](https://coder.com/docs/admin/networking/troubleshooting)). `tailscale netcheck --format json` and `tailscale status` show direct or relayed paths ([CLI](https://tailscale.com/kb/1080/cli)). `codex doctor --network-only` ([manual](https://learn.chatgpt.com/docs/codex-manual.md)).
- **Why it matters daily:** typing lag is the main complaint about remote terminals. The user needs to know whether the cause is Wi-Fi, a relay, a tunnel or the host.
- **Our state:** `host test` says whether the host answers and how fast (`docs/reference/cli/host_test.md`). The launcher shows an uneven link as `31/100ms` (`docs/how-to/troubleshoot.md`), and `--debug=net` records pings (`docs/how-to/debug-a-session.md`).
- **Proposed change:** `host test --samples 50` reports the median, the 95th percentile, the maximum and the loss, over the bridge's existing ping. It names the SSH path: the `ProxyJump` chain from `ssh -G`, a `ProxyCommand` such as IAP or SSM, and, for a Tailscale address, direct or relayed from the local `tailscale status --json` when it is installed. `--speed` times an upload. A verdict line ends with a `Try:` hint, such as "relayed: check that UDP is open".
- **Size:** S for the samples and verdict, M for the path and the speed test.
- **Rule conflicts:** none. It uses the existing SSH path, and runs the user's own `tailscale` only when present.

### 10. Sign in to a Claude subscription in one step

- **Who:** Docker Sandboxes, Daytona.
- **What they do:** Docker signs Claude Code in with `/login` inside the sandbox, and "the session token stays on your host" ([get started](https://docs.docker.com/ai/sandboxes/get-started/)). `sbx secret set` stores a value in the OS keychain ([credentials](https://docs.docker.com/ai/sandboxes/configuration/credentials/)). Daytona switches to a device code over SSH ([login](https://www.daytona.com/docs/cli/login-and-context.md)).
- **Why it matters daily:** it blocks the first session, and comes back when the token expires.
- **Our state:** `claude setup-token`, a password manager, and a hand-written `[secrets]` line (`README.md`, `docs/how-to/secrets.md`). Codex already has `agents login codex` (decision 0059).
- **Proposed change:**
  1. `agents login claude --token` on the laptop runs `claude setup-token` and reads the token without showing it. It is to be checked that the token can be read from that command's output. It then stores the token in the OS keychain (`security add-generic-password` on macOS, `secret-tool store` on Linux), writes the matching `[secrets]` command, and runs `config check`.
  2. `secret set NAME` does the same for any secret.
  3. Later, an in-sandbox `/login` captured by the egress process, as the Codex gateway does.
- **Size:** M for 1 and 2, L for 3.
- **Rule conflicts:** principle 5 says "no stored secrets". 1 and 2 write to the user's own keychain, never to our files or to a host, but they still need a decision record. 3 needs a host sign-in exception like 0059.

### 11. A `logs` command

- **Who:** Coder, Codespaces, E2B, Daytona.
- **What they do:** `coder logs <ws> -f` ([logs](https://coder.com/docs/reference/cli/logs)); `gh cs logs -f` ([logs](https://cli.github.com/manual/gh_codespace_logs)); `e2b sandbox logs --level --follow --format json` ([CLI](https://docs.e2b.dev/sdk-reference/cli/v2.25.0/sandbox.md)); `daytona sandbox logs --follow` ([CLI](https://www.daytona.com/docs/cli/sandboxes-and-resources.md)).
- **Why it matters daily:** "why did my session stop?" or "why does the setup fail?", answered without an SSH login to the host.
- **Our state:** `holder.log` and `supervisor.log` stay in the session's folder on the host (`docs/how-to/troubleshoot.md#logs`). `debug bundle` collects them, and `events`, `policy log` and `host alerts log` cover parts.
- **Proposed change:** `logs <session> [--follow] [--json] [--since 1h]` merges `holder.log`, `supervisor.log` and the setup output of proposal 2, redacted as today. It never shows the agent's own output.
- **Size:** S.
- **Rule conflicts:** none.

### 12. Wait for a state

- **Who:** Daytona, Coder, Claude Code.
- **What they do:** `daytona sandbox wait --for running` ([sandboxes](https://www.daytona.com/docs/linux-sandboxes.md)); `coder ssh --wait` ([ssh](https://coder.com/docs/reference/cli/ssh)); `claude -p "msg" --cloud <id> --output-format json` ([web](https://code.claude.com/docs/en/claude-code-on-the-web)).
- **Why it matters daily:** scripts, and agents that drive other agents, send a prompt, wait for the turn to end, then read the screen.
- **Our state:** `send`, `show --screen` and `events --follow --json` exist; a script must parse the stream to wait (`docs/how-to/sessions.md`). Roadmap X9 asks for background runs with a result (`docs/roadmap.md`).
- **Proposed change:** `wait <session> --for idle|needs_input|ended|running [--timeout 30m] [--json]`. It exits 0 when the state is reached, 124 on a timeout (as `exec` does) and 3 if the session goes. `send --wait idle` combines both. Built as `--until`, because `--for` is a duration in `cli-spec` 10.2.
- **Size:** S.
- **Rule conflicts:** none.

### 13. Memory and CPU per session

- **Who:** Docker Sandboxes, Coder, E2B, Daytona.
- **What they do:** `sbx tui` shows CPU and memory per sandbox (search excerpt of [usage](https://docs.docker.com/ai/sandboxes/usage/); UNVERIFIED on the page). `coder stat` ([CLI](https://coder.com/docs/reference/cli)), `e2b sandbox metrics -f` ([CLI](https://docs.e2b.dev/sdk-reference/cli/v2.25.0/sandbox.md)) and `daytona sandbox usage --history` ([CLI](https://www.daytona.com/docs/cli/sandboxes-and-resources.md)).
- **Why it matters daily:** agents run out of memory. The user wants to see which session is close before it happens.
- **Our state:** memory caps warn at 90 % and 95 % and raise `needs_input` (`docs/explanation/architecture.md`, 3.7; `docs/how-to/memory.md`). The docs do not show live memory or CPU in `show`, `ls` or the launcher.
- **Proposed change:** add `Memory 2.1 of 2.9 GiB` and `CPU 40 %` to `show`, `ls --json` (`memory_current`, `memory_max`, `cpu_percent`) and the launcher's detail line, from the readings the supervisor already takes each second.
- **Size:** S.
- **Rule conflicts:** none.

### 14. Diagnostics ready to paste

- **Who:** Docker Sandboxes, Tailscale, Coder.
- **What they do:** `sbx diagnose --format github-issue`, stable check IDs, and redacted bundles ([diagnose](https://docs.docker.com/reference/cli/sbx/diagnose/), [release notes](https://docs.docker.com/ai/sandboxes/release-notes.md)). `tailscale bugreport --record` ([CLI](https://tailscale.com/kb/1080/cli)). Coder's flight recorder prints recent log entries on an error ([CLI](https://coder.com/docs/reference/cli)).
- **Why it matters daily:** rarely, but it decides how fast a stuck user gets help.
- **Our state:** `doctor --json`, `host doctor --json` and a redacted `debug bundle` (`docs/how-to/troubleshoot.md`, `docs/how-to/debug-a-session.md`). The docs do not say that checks have stable IDs.
- **Proposed change:** `doctor --format markdown` runs `doctor`, `host doctor` for a named host and `version`, and prints one redacted Markdown block for the bug form. Give every check a stable `id` in JSON. On an unexpected error (kind `failed`), print the last few debug records held in memory.
- **Size:** S.
- **Rule conflicts:** none, as long as nothing is uploaded. The user pastes the block.

### 15. Leave private files behind, and say so

- **Who:** Claude Code on the web.
- **What they do:** when the CLI uploads a bundle, secret-like files stay behind, and a `Left on this machine:` notice names them ([web](https://code.claude.com/docs/en/claude-code-on-the-web)).
- **Why it matters daily:** a stray `dev.pem` or a `.env.local` that git does not ignore should not block `run`.
- **Our state:** the mirror stops the start with `copy_sensitive` (exit code 5) when an untracked, non-ignored file or a newly staged file has a private name (`internal/client/mirror.go`; `docs/how-to/sandboxes.md#mirror-a-laptop-folder`).
- **Proposed change:** skip such files, print `Left on this laptop: .env.local, certs/dev.pem` on stderr and in `show`, and keep the refusal behind `[sandbox] mirror_private = "refuse"`. A private folder as the workspace itself is still refused.
- **Size:** S.
- **Rule conflicts:** none. It sends less, not more.

### 16. Upgrade with one command

- **Who:** Ona, Tailscale, and package managers for most of the others.
- **What they do:** `ona version update --verify-slsa` ([CLI](https://ona.com/docs/ona/integrations/cli.md)); `tailscale update --dry-run` ([CLI](https://tailscale.com/kb/1080/cli)). Docker, E2B and Daytona install through Homebrew ([Docker](https://docs.docker.com/get-docker/sandboxes.md), [E2B](https://docs.e2b.dev/cli), [Daytona](https://www.daytona.com/docs/cli)).
- **Why it matters daily:** releases come often before 1.0. Running a `curl` line again, then upgrading each host, is friction.
- **Our state:** to update, run the installer again; hosts get a new helper on the next connection, or with `host upgrade` (`docs/how-to/install.md#update`). The tap is not published (`README.md`). The installer leaves the `PATH` line to the user.
- **Proposed change:** publish the tap. Add `upgrade`, run only by the user: it downloads the latest release with the installer's signature and SHA-256 checks, then lists hosts with an older helper and offers `host upgrade`, with `--dry-run`. The installer prints the exact `PATH` line for the user's shell.
- **Size:** S.
- **Rule conflicts:** it must never check for updates by itself, which would phone home. A download of a verified release that the user asks for is allowed: releases are signed and checked as [decision 0017](../contributing/decisions/0017-release-signatures.md) says.

### 17. Pause with memory

- **Who:** E2B, Claude Code on the web, Modal.
- **What they do:** E2B's pause keeps the filesystem and memory, resumes in about 1 s, and keeps a paused sandbox until it is killed ([persistence](https://docs.e2b.dev/sandbox/persistence.md)). Claude's cloud VM pauses after a few minutes idle ([cloud environments](https://code.claude.com/docs/en/cloud-environments)). Modal has memory snapshots in alpha ([snapshots](https://modal.com/docs/guide/sandbox-snapshots)).
- **Why it matters daily:** on a small host, stopping idle sessions frees memory, but a stop ends the running turn and every process, such as dev servers and watchers.
- **Our state:** `stop` keeps the disk and the conversation, and frees memory; `resume` starts the agent with its resume command (`docs/how-to/sessions.md`). Checkpoints are planned (P5.4, `docs/roadmap.md`).
- **Proposed change:** for microVM walls, `stop --keep-memory` through the VMM's snapshot and restore (support in the pinned versions to be checked), and an `idle_stop` that uses it.
- **Size:** L.
- **Rule conflicts:** none. The snapshot is a file on the host's disk, like `disk.img`.

### 18. Read a standard status sequence

- **Who:** Zellij.
- **What they do:** programs report their state with OSC 7501 (`state=…`, `kind=permission|question|auth`), and Zellij also reads OSC 133 and 633 prompt marks with exit codes ([inbox](https://zellij.dev/documentation/inbox.html)).
- **Why it matters daily:** fewer wrong "working" or "idle" marks, and status for programs that have no row in the agent table.
- **Our state:** status comes from screen rules, hooks, terminal notifications, progress and output (`docs/explanation/architecture.md`, 2.3).
- **Proposed change:** read OSC 7501 and OSC 133 in the holder's passive status reader, as sources below hooks, mapping `blocked` to `needs_input` and `error` to `errored`.
- **Size:** S.
- **Rule conflicts:** none, because the reader only observes. The bytes still reach the terminal unchanged.

## Seen, but not proposed

These features help other tools, but each breaks a project rule.

| Feature | Seen in | The rule it breaks |
| --- | --- | --- |
| Public or signed preview URLs | Codespaces public ports ([forwarding](https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace)), Daytona ([preview](https://www.daytona.com/docs/preview.md)), E2B ([public URL](https://docs.e2b.dev/network/public-url.md)), `tailscale funnel` ([serve](https://tailscale.com/kb/1312/serve)) | Nothing listens. A user who wants to share can run their own tool on the forwarded laptop port. |
| Predictive local echo | mosh ([mosh.org](https://mosh.org/)) | The client draws nothing while attached, and the agent's bytes pass unchanged. |
| Switching sessions while attached | Zellij `Ctrl o Tab` ([inbox](https://zellij.dev/documentation/inbox.html)), tmux | Only the detach and image-paste keys may be intercepted. Proposal 7 is the allowed form. |
| A web client, or phone control through our own relay | Zellij web server on `127.0.0.1:8082` ([web client](https://zellij.dev/documentation/web-client.html)), Codex's relay ([remote connections](https://learn.chatgpt.com/docs/remote-connections.md)) | Nothing listens; no relay. Proposal 4 uses SSH instead. |
| Usage telemetry and automatic update checks | Docker Sandboxes ([FAQ](https://docs.docker.com/ai/sandboxes/faq.md), [release notes](https://docs.docker.com/ai/sandboxes/release-notes.md)), Eternal Terminal, with telemetry on by default ([README](https://raw.githubusercontent.com/MisterTea/EternalTerminal/master/README.md)) | No telemetry; nothing phones home. |
| Read-only share tokens | Zellij `--create-read-only-token` ([web client](https://zellij.dev/documentation/web-client.html)) | Needs a listener. A read-only attach over SSH would fit, but serves one developer little. |
| Slack, Linear and pull-request triggers, and CI auto-fix | Cursor ([capabilities](https://cursor.com/docs/cloud-agent/capabilities)), Claude `/autofix-pr` ([web](https://code.claude.com/docs/en/claude-code-on-the-web)) | Not a rule, but a non-goal: the tool is not an agent wrapper (`docs/explanation/design.md`). |

## Where we are already better

Keep these strengths in the plan.

1. **The agent's real terminal.** The bytes pass unchanged, and a reconnect replays by byte offset, so native scrollback stays whole (`docs/explanation/architecture.md`, 3.3). mosh has no full scrollback and advises tmux or screen on the remote side ([mosh.org](https://mosh.org/)). Zellij and tmux draw from their own screen model. Eternal Terminal replays by byte count too, but listens on TCP 2022 and sends telemetry by default ([README](https://raw.githubusercontent.com/MisterTea/EternalTerminal/master/README.md)).
2. **Nothing listens, nothing phones home.** No port on the host, no relay, no telemetry (`docs/explanation/design.md`, principle 5). mosh needs UDP ports 60000 to 61000 ([mosh.org](https://mosh.org/)). Claude's Remote Control keeps the transcript on Anthropic's servers ([Remote Control](https://code.claude.com/docs/en/remote-control)). Docker's CLI sends usage telemetry ([FAQ](https://docs.docker.com/ai/sandboxes/faq.md)).
3. **Any agent, any login, any host.** Codex cloud needs GitHub or GitLab, and does not support self-hosted GitHub Enterprise Server ([cloud](https://learn.chatgpt.com/docs/cloud)). Claude's cloud sessions clone from GitHub, or upload a bundle under 100 MB ([web](https://code.claude.com/docs/en/claude-code-on-the-web)). We reach any host that OpenSSH reaches, through `ProxyJump`, IAP, SSM or Tailscale (`docs/explanation/architecture.md`, 8.3).
4. **No time limits.** A codespace has a 12-hour maximum life ([timeout](https://docs.github.com/en/codespaces/setting-your-user-preferences/setting-your-timeout-period-for-github-codespaces)). An E2B sandbox runs at most 24 hours on Pro ([persistence](https://docs.e2b.dev/sandbox/persistence.md)). A Modal sandbox lives 5 minutes by default and 24 hours at most ([sandboxes](https://modal.com/docs/guide/sandboxes.md)). Our sessions run until the user stops them, or until `max_run` if they set it.
5. **Secrets outside the wall, from the user's own store.** On a par with Docker, E2B, Daytona, Claude and Codex, and ahead of Codespaces and Modal's default, which put keys in the environment, and Coder, which stores them in plaintext unless the database is encrypted (section 5).
6. **A scripting contract.** `"v": 1`, keys only ever added, no `null`, exit codes by kind, and `--no-input` that names the missing flag (`docs/how-to/scripting.md`, `docs/reference/exit-codes.md`). Cursor's exit codes are only zero or non-zero ([headless](https://cursor.com/docs/cli/headless)), Modal's are undocumented ([CLI](https://modal.com/docs/cli/latest/intro.md)), and Tailscale's `status --json` may change ([CLI](https://tailscale.com/kb/1080/cli)).
7. **Doctors that fix.** `--fix` shows each fix, never runs `sudo`, and checks kernel advisories (`docs/how-to/troubleshoot.md`, `docs/how-to/sandboxes.md`). `sbx diagnose` and `coder netcheck` diagnose, but have no fix mode that we found.
8. **Alerts with the laptop shut.** Sent from the host to ntfy, Slack, Discord, OTLP, webhooks or a command, with `delay` and `quiet_when_typing` (`docs/how-to/alerts.md`). We found no notifications in Docker Sandboxes or Codespaces; Coder sends email and webhooks; Zellij's notifications are local only.
9. **A reviewed way home.** `pull` checks the bundle, quarantines it, and scans for files that can run code, hidden Unicode and leaked secrets (`docs/how-to/pull.md`). None of the other tools documents such a review on the way out.
10. **A calm launcher across hosts,** with search, peek and the next waiting session (`docs/reference/keymap.md`), and **image paste** into a remote agent (`docs/how-to/image-paste.md`).
11. **Docs** that are generated from the code, with help topics, `llms.txt` and an `AGENTS.md` snippet (`docs/reference/_index.md`, `docs/how-to/use-with-agents.md`). On a par with Daytona, E2B and Modal, and more consistent than Codex's or Cursor's.

## Ranking: the top 10 for one developer using it daily

| Rank | Proposal | Size |
| --- | --- | --- |
| 1 | Show a diffstat on detach, and `pull --apply` into the working tree (1) | S, then M |
| 2 | Run `.simstim/setup` inside walled sessions (2) | M |
| 3 | Native laptop notifications from `events --follow --notify`, aware of where you are (3) | S |
| 4 | Forward ports on every attach, with a notice and `ports --open` (5) | S |
| 5 | `attach --next`, and a waiting-session line after a detach (7) | S |
| 6 | Answer from the phone: launch the SSH picker, and test agents' own phone features (4) | M |
| 7 | `open <session>` in VS Code, Cursor or Zed (6) | S |
| 8 | `run --continue` to carry a local conversation into the session (8) | M |
| 9 | `host test` with jitter, path and verdict (9) | S |
| 10 | One-step Claude subscription login and `secret set` into the OS keychain (10) | M |

Next come `logs` (11), `wait` (12), memory and CPU in `show` (13), leaving private files behind (15), paste-ready diagnostics (14), `upgrade` and the tap (16), reading OSC 7501 (18), and pause with memory (17).

## What could not be verified

- Whether Docker Sandboxes' TUI shows CPU and memory: seen only in a search excerpt.
- The flags of `codex doctor`: the consolidated manual names them, but my own search found only third-party pages.
- Whether ntfy alerts can carry a link that opens a phone's SSH app (proposal 4). Not researched.
- Whether `claude setup-token` prints its token in a form that a program can read (proposal 10).
- The exact `ssh://` form that Zed accepts from a command line (proposal 6).
- Whether the pinned Cloud Hypervisor and Firecracker versions support the snapshot and restore that proposal 17 needs.
- How well any of the cloud environment tools reconnects after a laptop sleeps: none of Coder, Codespaces, DevPod or Ona documents it.
- Whether VS Code's remote terminal sets `BROWSER` to open URLs on the laptop. Its Remote-SSH page does not say.
