# Pass secrets to a session

Use this guide when an agent needs an API key, a Claude or ChatGPT subscription token, or a tool token — and you want the secret to stay in your laptop's keychain or password manager rather than on the host's disk or inside the sandbox environment.

![Your laptop fetches a secret from your keychain or password manager and sends it over SSH into the host egress gateway's RAM. Inside the sandbox wall, the agent holds only a placeholder and calls the gateway route while the gateway injects the real header over verified TLS.](../images/secrets-keychain-to-gateway.svg)

`simstim` fetches each secret on your laptop when a session starts and stores no secret values in config files: `config.toml` keeps only the names and the commands that fetch them. In walled sessions (the default), **bound secrets** stay outside the sandbox in the host's egress process (the local proxy that inspects outbound requests) and never enter the agent's environment. Pass `--expose` only when a program inside a sandbox must read a variable directly.

## Store a secret in your OS keychain

To store a secret in your laptop's own keychain and add its `[secrets]` command in one step, run:

<!-- test: help (writes to the user's keychain and config.toml) -->
```sh
simstim secret set ANTHROPIC_API_KEY
```

`secret set` prompts without echoing (or reads from standard input when piped), stores the value in your OS keychain, writes the matching lookup command under `[secrets]` in `config.toml`, and checks the configuration with `config check`.

- **macOS:** writes to your login Keychain through `security -i` (`add-generic-password -U -X` over standard input, never on a command line) and configures `security find-generic-password -s simstim -a <NAME> -w` (piped through `xxd -r -p` for multi-line secrets).
- **Linux:** writes to your Secret Service keyring through `secret-tool store` (from `libsecret-tools`, over standard input) and configures `secret-tool lookup service simstim account <NAME>`.
- **Existing `[secrets.<NAME>]` tables:** only `run` is updated; `hosts`, `header`, `format`, `route`, `on_hosts` and `kind` stay unchanged.
- **No stored values:** `simstim` never writes the secret value to `config.toml`, `hosts.toml`, logs or any host ([decision 0067](../contributing/decisions/0067-close-the-dx-gaps.md)).

For a Claude Pro or Max subscription, sign in on your laptop in one step:

<!-- test: help (runs claude setup-token locally and writes to the user's keychain) -->
```sh
simstim agents login claude --token
```

This runs `claude setup-token` locally, relays the browser sign-in prompt, captures the `sk-ant-oat01-...` token without showing it on your terminal, stores it in your OS keychain, writes `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]`, and runs `config check`.

## Walk through binding a custom secret

Suppose an agent needs to call `api.acme.example` with a bearer token `ACME_TOKEN`, without ever seeing the raw token inside the sandbox. Add a `[secrets.ACME_TOKEN]` table to `config.toml`:

```toml
[secrets.ACME_TOKEN]
run = "op read op://dev/acme/token"
hosts = ["api.acme.example"]
route = "acme"
```

Check your config, start a session with `--secret ACME_TOKEN`, and inspect it with `show`:

<!-- test: help (starts a session with a bound secret) -->
```sh
simstim config check
simstim new my-server --wall microvm --memory 512M --secret ACME_TOKEN --name auth-fix --detach
simstim show my-server/auth-fix
```

Real output from the current build:

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all
```

```text
auth-fix on my-server
  ID              hlnaoe3p
  ...
  Secrets         ACME_TOKEN
  Bound secrets   ACME_TOKEN
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Policy          preset open, unknown deny
```

Inside the sandbox, `ACME_TOKEN` does not appear in `env` or on disk; requests to `http://127.0.0.1:3128/gw/acme/...` get the `Authorization: Bearer <token>` header injected outside the wall over verified TLS.

## Name each secret and its command

In `config.toml` on your laptop (`simstim config path` prints where it is), add a `[secrets]` table. Each key is the variable's name; each value is a command that prints the secret:

```toml
[secrets]
OPENAI_API_KEY = "op read op://dev/openai/key"
ANTHROPIC_API_KEY = "security find-generic-password -s anthropic-api-key -w"
GITHUB_TOKEN = "gh auth token"
```

The command runs with `sh -c` on your laptop. What it prints is the value, less one final line break. Never put a value itself in `config.toml`.

| Store | Command |
| --- | --- |
| 1Password CLI | `op read op://<vault>/<item>/<field>` |
| macOS Keychain | `security find-generic-password -s <service> -w` |
| pass | `pass show <path>` |
| Bitwarden CLI | `bw get password <item>` |
| Linux Secret Service | `secret-tool lookup <attribute> <value>` |

## Bound secrets in a sandbox

In every walled session (`process`, `gvisor` and `microvm`), bound secrets do not enter the sandbox environment. The host's egress process holds them in memory only and injects them into outbound requests over verified TLS on its gateway route (`/gw/<route>`):

- **Model API keys bind automatically.** For Claude Code (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`) and Codex (`OPENAI_API_KEY`, `CODEX_API_KEY`), define the secret under `[secrets]` in `config.toml`. When you run `simstim new my-server --agent claude` or `--agent codex`, the client fetches the matching secret automatically, the egress process injects the real key on `/gw/anthropic` or `/gw/openai`, and the sandbox receives only a non-secret placeholder plus `ANTHROPIC_BASE_URL` or a session-local `.codex/config.toml` (`supports_websockets = false`, `sandbox_mode = "danger-full-access"`). Setting `sandbox_mode = "danger-full-access"` inside the walled session lets Codex run commands directly inside `simstim`'s wall instead of nesting its own bubblewrap sandbox, without changing Codex's approval policy or touching your own `~/.codex/config.toml` on the host.
- **Claude Code subscription token (`claude setup-token`).** To use a Claude Pro or Max subscription inside a walled session without an API key, run `simstim agents login claude --token` on your laptop (or run `claude setup-token` yourself, store the resulting `sk-ant-oat01-...` token in your password manager, and configure `CLAUDE_CODE_OAUTH_TOKEN` under `[secrets]`):

  ```toml
  [secrets]
  CLAUDE_CODE_OAUTH_TOKEN = "op read op://dev/claude/oauth-token"
  ```

  When `ANTHROPIC_API_KEY` is not configured (or when you pass `--secret CLAUDE_CODE_OAUTH_TOKEN`), `simstim` binds `CLAUDE_CODE_OAUTH_TOKEN` to `api.anthropic.com` on `/gw/anthropic`. The egress process injects `Authorization: Bearer <token>`, strips any `x-api-key` header, and preserves Claude Code's `anthropic-beta` header (`oauth-2025-04-20`).

- **Codex with ChatGPT sign-in.** A ChatGPT subscription reaches a walled Codex session through `/gw/chatgpt` (`chatgpt.com`), where the egress process injects `Authorization: Bearer` and `Chatgpt-Account-Id`, refreshes expired access tokens at `auth.openai.com/oauth/token`, and allows only Codex model endpoints (`/backend-api/codex/responses`, `/responses/compact`, `/responses/input_tokens` and `/models`). Non-model ChatGPT endpoints, including provider-hosted MCP (`/backend-api/ps/mcp`), are refused by design ([decision 0057](../contributing/decisions/0057-model-gateway-route.md)). The sandbox receives only a non-secret placeholder `.codex/auth.json` and gateway `.codex/config.toml` (`supports_websockets = false`, `sandbox_mode = "danger-full-access"`). Two setups work:
  1. **Sign in on the host (recommended).** Run `simstim agents login codex my-server` (which runs `codex login --device-auth` on the host and saves `~/.codex/auth.json`). When you start a walled Codex session with no `OPENAI_API_KEY`, `CODEX_API_KEY` or `CODEX_AUTH_JSON`, the supervisor arms the egress gateway from the host's `~/.codex/auth.json`. When tokens rotate, egress coordinates concurrent sessions with an advisory lock and atomically updates that pre-existing file (mode `0600`) without ever putting real tokens into the sandbox.
  2. **Push from your laptop (`CODEX_AUTH_JSON`).** Define `CODEX_AUTH_JSON` under `[secrets]` with a command that prints a ChatGPT `auth.json` document (for example `op read op://dev/codex/auth-json`). `simstim` holds the tokens strictly in egress memory and writes nothing to the host disk. Because OpenAI rotates single-use refresh tokens on every refresh, use a dedicated login for laptop-pushed `CODEX_AUTH_JSON` (otherwise the first refresh on the host invalidates your laptop's own copy), or sign in on the host instead.
- **Custom destination bindings.** Use a `[secrets.NAME]` table in `config.toml` to bind any secret to its allowed hosts:

```toml
[secrets.ACME_TOKEN]
run = "op read op://dev/acme/token"
hosts = ["api.acme.example"]
header = "Authorization"       # optional; default is "Authorization"
format = "Bearer {value}"      # optional; also supports "{value}" and "basic:user:{value}"
route = "acme"                 # optional; defaults to a slug derived from the host
```

- **Unbound secrets fail closed.** In a walled session, passing `--secret NAME` for a secret with no bound hosts fails with `secret_unbound`. Add `hosts` under `[secrets.NAME]`, or use `--expose` below.
- **SSH keys stay in the supervisor's SSH agent.** Entries with `kind = "ssh-key"` are passed with `--ssh-key` or `[sandbox] ssh_keys` and served over `/run/simstim/ssh-agent.sock`, never through `--secret` or `--expose` ([use SSH keys in a sandbox](ssh-keys.md)).

## Expose a secret inside a sandbox

Some tools inside a sandbox need to read a token directly from an environment variable rather than through an HTTP gateway route. Pass `--expose NAME` (repeatable, or comma-separated) to place a secret from `[secrets]` directly in the sandbox's environment:

<!-- test: help (needs a host and a secret) -->
```sh
simstim new my-server --agent claude --expose GITHUB_TOKEN
```

Use `--expose` only when a bound `[secrets.NAME]` route will not work. Any process inside that sandbox can read an exposed variable, print it or write it to `/work` or `disk.img`. Because walled sessions have full internet and LAN access by default (`preset = "open"`, `network.lan = true`), a prompt-injected agent can send an exposed variable to any public or LAN host; when you must expose a secret, narrow the session's network access with `sandbox.preset = "balanced"` or `"locked"` and `network.lan = false` ([network policy](policy.md)). The egress process still redacts exposed values as `[NAME]` in `audit.jsonl`, and values never appear in manifests or host logs.

## Ask for secrets when you start a session

<!-- test: help (needs a host and a secret) -->
```sh
simstim new my-server --agent claude --secret ANTHROPIC_API_KEY
```

`--secret` takes one name, and you can repeat it. The command of each runs first, with up to 60 s each, so a password manager can ask you to unlock it.

The command gets your terminal when stdin and stderr are terminals, also when stdout goes to a file, as in `simstim new my-server --detach > out.txt`. Its questions and messages then reach you on stderr. With `--no-input`, `--json` or `SIMSTIM_NO_INPUT` set, it gets no terminal, and a password manager that must ask fails instead ([scripts](scripting.md)).

## Give a host secrets for every session

In `hosts.toml`, a host's `secrets` lists names that every new session on it gets, from the command line and from the launcher alike:

```toml
[[host]]
name = "my-server"
ssh = "my-server"
secrets = ["ANTHROPIC_API_KEY", "GITHUB_TOKEN"]
```

`--secret` adds to the list. In the launcher, a command cannot ask you anything, because the launcher owns the screen: unlock your password manager first, or start the session with `simstim new`.

## Where a value goes, and where it never goes

1. The client runs the command on your laptop and sends the value in the request that starts the session, over the same SSH connection as everything else.
2. **Bound secrets in a walled session (default):** the host writes only the names into the manifest. The supervisor arms the per-session egress process in memory over its private control channel and clears its own copy at once. Egress zeroes the byte slices on replacement or exit and never passes the value across the wall: the sandbox sees only a non-secret placeholder. The one narrow host-disk exception is host Codex sign-in (`simstim agents login codex`), which reads and atomically updates the host user's pre-existing `~/.codex/auth.json` (mode `0600`) under an advisory lock when tokens rotate ([decision 0059](../contributing/decisions/0059-codex-chatgpt-gateway.md)).
3. **Exposed (`--expose`) and unwalled (`--wall none --downgrade`) secrets:** the host passes the values in memory over stdin or the private socket to guest init or the holder, which puts them in the session's environment (and any setup script that runs before the agent). The agent and the programs it starts can then read those values.

No secret value is ever written to a manifest, a log, `audit.jsonl`, `ls --json` or an error message, and it never appears on a command line in `ps`. Printing one by mistake in the code shows `[redacted]`.

On the host, root — and anything running outside the wall as your login user that can trace processes — can still inspect process memory ([security model](../explanation/security.md#what-a-hosts-root-can-always-see)). Under [decision 0061](../contributing/decisions/0061-one-command-local-feel-sessions.md) and [decision 0062](../contributing/decisions/0062-simple-host-trust.md), a host is only infrastructure, so `trusted = true|false` in `hosts.toml` gates which secrets a host may receive ([add a host](add-a-host.md#trusted-hosts)):

- **Trusted hosts (`trusted = true`):** receive any configured secret unless its `[secrets.NAME]` table sets `on_hosts` without naming that host. When `on_hosts` excludes the chosen host, the client stops before running the secret's command with exit code `5` (`secret_not_here`), names the allowed hosts, and suggests starting without it (`--set sandbox.secrets=!<NAME>`) ([pick a host with rules](pick-a-host.md#keep-a-secret-on-specific-hosts)).
- **Untrusted hosts (`trusted = false`, the default for remote SSH hosts):** receive a secret only when `[secrets.NAME] on_hosts` explicitly lists that host. Otherwise the client stops **before** running the secret's command (so a refused secret never unlocks your password manager). At an interactive terminal (`new`, `resume` or `simstim <agent>`), it asks once whether to mark the host trusted (`Mark <host> trusted? [y/N]`), running the same pinned-key check as `host set <host> trusted=true`. Without a terminal, with `--no-input` or in the launcher, it refuses with exit code `5` (`grant_refused`) and prints `Try: simstim host set <host> trusted=true`.
- **When removing a host (`host rm` or the launcher):** `simstim` works out from your config and the host's session records which secrets that host received (`secrets`, SSH keys, `on_hosts` entries and session manifests) and prints a rotate list (`Rotate these secrets, which <host> got: …`) or shows it in the launcher's notice. There is no grant ledger file on disk.

## After a resume

A [resume](restore-after-reboot.md#bring-back-one-session) fetches the session's secrets again, on your laptop. The host's record names the secrets, so a host could ask for any secret in your `config.toml`. So a resume fetches without asking only the ones that the host's `secrets` in `hosts.toml` lists. Pass any other secret that the session started with again:

<!-- test: help (needs a host and a secret) -->
```sh
simstim resume my-server/app --secret GITHUB_TOKEN
```

Without `--secret`, `resume` fetches nothing and refuses with the exact command to pass if you trust the host with those secrets. For example, resuming a session `auth-v2` that started with `DEPLOY_KEY` prints:

```text
Error: auth-v2 on my-server asks for secrets that hosts.toml does not give my-server: DEPLOY_KEY.

Try: simstim resume my-server/hlnaoe3p --secret DEPLOY_KEY (passes them, if you trust my-server with them)
```

The launcher cannot pass extra secrets on resume, so pressing `u` says the same.

## After a host restart

When the host restarts, the session comes back without its secrets: nothing on the host has them, and your laptop may be closed. The agent starts anyway. Its terminal says which secrets it lacks, and the launcher shows "started without its secrets" on the session. To get them back, start a new session or pass `--secret` to `resume`.

## Next steps

- Give a sandbox a scoped git deploy key without exposing your SSH agent in [use SSH keys in a sandbox](ssh-keys.md).
- Narrow which domains a session can reach in [network policy](policy.md).
- Understand the trust boundary behind bound secrets in [security model](../explanation/security.md).
