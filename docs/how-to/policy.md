# Control a sandbox's network access

Use this guide when you want to tighten which web sites a walled session can reach, approve new hosts on the fly, cap model token or upload budgets, or inspect every outbound decision in the audit log.

A walled session has no network card and no route to the host or the internet. Every outbound connection and DNS query passes through a per-session egress process on the trusted side of the host. The egress process opens no listening TCP or UDP port on the host ([decision 0030](../contributing/decisions/0030-local-sockets-do-not-listen.md)). It receives flows from the sandbox over a private link socket pair, checks each destination against the session's policy, and connects straight to the allowed host ([decision 0031](../contributing/decisions/0031-the-egress-process-is-not-a-relay.md)).

![Six policy layers merge from broadest to narrowest into one atomic live egress policy while locks and deny rules always win.](../images/policy-layers-and-egress.svg)

## Presets

New walled sessions start with full network access by default (`preset = "open"` with `network.lan = true`, [decision 0060](../contributing/decisions/0060-full-network-by-default.md)): the session, not the network, is the boundary. Loopback, link-local, cloud metadata, the host's own interface addresses and direct connections to model API hosts stay refused in every preset. Narrow a host, repository, profile or session with `[sandbox] preset` or `[network] lan = false`:

| Preset | Allows | Meant for |
| --- | --- | --- |
| `open` (default) | Every public host and port, plus private LAN ranges when `network.lan = true`, outside the always-refused ranges, the host's own interfaces, direct model API hosts and denies | Default work |
| `balanced` | `locked`, plus common package registries (`registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `proxy.golang.org`, `sum.golang.org`, `crates.io`, `index.crates.io`, `static.crates.io`, `rubygems.org`) and code hosts (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `codeload.github.com`, `gitlab.com`) on port 443; private LAN ranges refused unless granted | Narrowed daily work |
| `locked` | Only the agent's own model API and login hosts from the agent table on port 443; private LAN ranges refused unless granted | Untrusted repositories and research |

**Risk and how to narrow it:** under the default `open` preset with `network.lan = true`, a prompt-injected or misbehaving agent can reach public hosts and other machines on the host's LAN (such as internal services on `10/8`, `172.16/12`, `192.168/16`, `100.64/10` or `fc00::/7`) and send workspace data out up to `network.upload_budget` (`16M` per host per hour). Package registries and object stores stay read-only, git pushes and GitHub mutations obey service rules, and bound secrets never enter the sandbox. To narrow every new session (or one `[profiles.<name>]` or `[repos."<name>"]` table) in `config.toml`:

```toml
[sandbox]
preset = "balanced" # or "locked"

[network]
lan = false         # refuse private LAN ranges under open
```

## Policy format

A session's network policy is plain TOML with flat deny-wins semantics ([decision 0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md)):

```toml
session = "devbox/auth-fix"
agent = "claude"

[sandbox]
preset = "open"

[network]
lan = true
allow = ["api.stripe.com", "*.internal.example:8443", "example.com:80"]
deny = ["pastebin.com"]
unknown = "deny"

[lock]
network.deny = ["evil.example"]
```

- **Any deny beats any allow.** A deny rule overrides `network.allow`, live session grants, agent hosts and presets.
- **Locks stay fixed.** A host in `[lock]` cannot be opened by a live grant or a policy reload.
- **Ports.** An `allow` entry without a port allows port 443. Write `host:port` to allow another port. A `deny` entry without a port denies every port on that host.
- **Method and path rules.** Prefix an allow, deny or lock rule with an HTTP method (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or `OPTIONS`) or add a canonical path pattern (`*` for one segment, `**` for any depth, or a trailing `/` for a prefix):
  - `allow = ["GET api.example.com/v1/*", "POST api.example.com/v1/items"]`
  - `deny = ["DELETE api.example.com/v1/**"]`
  - Any host covered by a method or path rule is intercepted over HTTPS so the proxy enforces the rule on each canonical request.
- **Wildcards.** `*.example.com` matches subdomains such as `api.example.com`, never the apex `example.com`. Broad wildcards over public suffixes, private shared suffixes, or wildcard entries of the Public Suffix List (such as `*.com`, `*.co.uk`, `*.vercel.app`, `*.github.io`, `*.run.app`, `*.compute.amazonaws.com` or `*.r.appspot.com`) are refused in allow rules (including method/path rules such as `GET *.vercel.app/v1/*`); name a specific host such as `app.vercel.app` or `my-svc.a.run.app` instead.
- **Unknown hosts.** Applies to hosts not matched by the preset or an allow rule (for example under `balanced` or `locked`). With `unknown = "deny"` (the default), any unmatched host gets an HTTP 403 whose body names the grant command. With `unknown = "ask"`, unmatched hosts open a held request and wait for your answer in the launcher or CLI (see [Held requests and approvals](#held-requests-and-approvals)). With `unknown = "classify"`, unmatched hosts pass through the five-step destination classifier and optional judge before falling back to `ask` or `deny` (see [Automatic classifier and judge](#automatic-classifier-and-judge)). With `unknown = "allow"`, unmatched public hosts pass and are logged as `allow-unknown`.

You can override the preset, profile or rules for one session at start time:

<!-- test: help (starts a session) -->
```sh
simstim new my-vps --agent claude --preset locked --allow api.stripe.com --deny pastebin.com
simstim new my-vps --agent claude --profile web
```

## A repository's own file

A repository can ship `.simstim/sandbox.toml` at its root to narrow a session's wall or network policy and propose hosts it needs:

```toml
# .simstim/sandbox.toml, committed in the repository. Untrusted.
[sandbox]
wall = "microvm"      # may raise the level, never lower it
preset = "locked"     # may tighten the preset, never loosen it

[network]
allow = ["api.stripe.com"]  # proposals: you answer once for each version of this file
deny = ["*.example.net"]    # applied at once
unknown = "deny"            # may make the unknown action stricter: allow, ask, deny
lan = false                 # may turn LAN access off, never on
```

Where `.simstim/sandbox.toml` is read from depends on how the session starts:

- **Host folder (`new <host> --dir …`):** the host reads `.simstim/sandbox.toml` from the repository's working tree on the host before any sandbox starts.
- **Laptop start (`run`, `new --seed`, mirrored folders):** the client reads `.simstim/sandbox.toml` from the seeded repository or mirrored folder root on your laptop under the same path, regular-file and 1 MiB checks, and sends its bytes and SHA-256 with the start request. The host checks that digest and applies the file with the same rules.
- **At most one file per start:** if a session starts from a host working tree that already has `.simstim/sandbox.toml`, the host reads only that file. Seeding more than one repository that contains `.simstim/sandbox.toml` is refused with `sandbox_file_invalid`.

In every case, `.simstim/sandbox.toml` is read outside the sandbox and never from inside it. Because the repository's authors control the file, it is untrusted:

- **Narrowing rules apply at once.** A stronger `sandbox.wall` (towards `microvm`), a tighter `sandbox.preset` (`open` to `balanced` to `locked`), a stricter `network.unknown` (`allow` to `ask` to `deny`), `network.lan = false`, and every `network.deny` entry take effect immediately.
- **Loosening requests are ignored with a note.** Asking for `sandbox.preset = "open"`, `sandbox.wall = "none"`, `network.unknown = "allow"`, `network.lan = true`, or any value looser than the session's current setting does nothing and prints a note when the session starts (including `simstim run`).
- **Other settings are refused.** `.simstim/sandbox.toml` cannot hold `[classifier]`, `[lock]`, or any host, profile, mount, secret or SSH key setting. A symlink leaving the repository, a non-regular file, a file over 1 MiB, invalid TOML, unknown keys or invalid targets stop the start with `sandbox_file_invalid`.
- **Proposed `network.allow` entries ask once per file hash.** Before starting, the host returns the proposals with the file's SHA-256 hash. In a terminal or the launcher, simstim shows the proposed hosts and the file's short hash, lets you allow or refuse each host, and keeps your answer in `~/.local/state/simstim/grant-trust.json` by host, repository and SHA-256. Any change to `.simstim/sandbox.toml` changes its hash and asks again; answers sent with an older hash apply to nothing and the host asks again. With input off (`--no-input`, `--json` or no terminal), simstim declines unapproved proposals for that start with a note and still applies the file's narrowing rules.

## Policy layers, profiles and locks

Every sandbox policy is built by merging six layers, broadest first:

| # | Layer | Where it lives | Flag |
| --- | --- | --- | --- |
| 1 | `built-in` | Presets, the agent table and refused address ranges | — |
| 2 | `all` | Top-level `[sandbox]`, `[network]`, `[classifier]` and `[lock]` in `config.toml` | `--all` |
| 3 | `host` | `[host.sandbox]`, `[host.network]`, `[host.classifier]` and `[host.lock]` in `hosts.toml` | `--host <host>` |
| 4 | `repository` | Matching `[repos."<origin>"]` sections in `config.toml` (wildcards such as `github.com/acme/*` before exact matches), then any narrowing rules in `.simstim/sandbox.toml` | `--repo <origin>\|.` |
| 5 | `profile` | Named `[profiles.<name>]` in `config.toml`, selected by `sandbox.profile` or `new --profile <name>` | `--profile <name>` |
| 6 | `session` | Flags of `new` (`--preset`, `--set`, `--allow`, `--deny`, `--mount`, `--include`) and live rules for one sandbox | `--in <host>/<session>` |

Rules of precedence:

- **Narrower layers override broader ones** for single values such as `sandbox.preset`, `network.unknown` or `sandbox.memory`. A profile comes after the repository so you can tighten or loosen a repository for one run.
- **Any deny beats any allow** across the merged policy ([decision 0053](../contributing/decisions/0053-rebuild-with-open-source-parts.md)).
- **Lists add up** (`mounts`, `secrets`, `ssh_keys`, `include`, `keep`, `copy_in` and `caches`). Prefix an item with `!` in a narrower layer to drop an inherited item, such as `secrets = ["!GITHUB_TOKEN"]`. `sandbox.env` merges by key name.
- **Locks win over every narrower layer.** Settings and denies in `[lock]` (`config.toml`) or `[host.lock]` (`hosts.toml`) refuse conflicting overrides with `policy_locked`. Because a broken `config.toml` could hide a lock, `new`, `resume`, `image pull` and `policy` stop with exit code 2 (`Try: simstim config check`) whenever `config.toml` fails to parse, while `ls` still runs with one warning.
- **Host wall floor.** A config layer asking for a wall weaker than the host's `wall_floor` is raised to the floor with a note.
- **Repository matching on `new`.** When `new <host> --dir <folder>` starts in a git repository on the host, the client reads its normalised `origin` remote once and applies matching `[repos."<origin>"]` sections. The host stores the merged layers and matched section names in the session's trusted manifest so `resume` and supervisor restarts keep the same policy.

```toml
# ~/.config/simstim/config.toml
[sandbox]
preset = "balanced"

[network]
deny = ["pastebin.com"]

[lock]
network.deny = ["evil.example"]

[repos."github.com/acme/*".network]
allow = ["artifacts.acme.example"]

[profiles.untrusted.sandbox]
preset = "locked"

[profiles.untrusted.network]
unknown = "deny"
```

## Managing rules from the command line

Use `simstim policy` to inspect or change rules at any layer (run `simstim help policy` for a quick summary):

- **Allow or deny a target:**

  ```sh
  simstim policy allow api.stripe.com --in my-vps/auth-fix --for 1h
  simstim policy allow 203.0.113.7:5432 --in my-vps/auth-fix --once
  simstim policy allow api.example.com --repo .
  simstim policy allow docs.internal.example --host my-vps
  simstim policy deny pastebin.com --all
  ```

  - Omit the door word for `net`, or name one explicitly (`net`, `push`, `mount`, `secret`, `ssh-key`, `port`, `paste`, `device`).
  - Pass `--dry-run` to check locks and preview the change without writing a file or sending a request.
  - `--once` (atomic single flow) and `--for <duration>` (time-limited grant) are only allowed with `policy allow --in <host>/<session>`.
  - Rules written to a file layer (`--all`, `--host`, `--repo`, `--profile`) are pushed at once to every matching running sandbox on every reachable host (see [Changing policy while sessions run](#changing-policy-while-sessions-run)). Settings that require a new sandbox — such as the wall level, image, sizes, mounts, secrets and SSH keys — apply at the next start.
  - Explicit RFC 1918 LAN targets (in `10/8`, `172.16/12` or `192.168/16`) are accepted only on trusted (`trusted = true`) hosts.

- **Remove a rule:** every rule gets a deterministic ID (`g` plus six base32 characters) derived from its layer, action, door and target:

  ```sh
  simstim policy rm g7k2m4q --repo .
  simstim policy rm api.stripe.com --in my-vps/auth-fix
  ```

- **Inspect the merged policy:** list every effective value, lock and rule with its source layer:

  <!-- test: help (inspects policy rules) -->
  ```sh
  simstim policy ls --in my-vps/auth-fix
  simstim policy ls --host my-vps --repo . --profile untrusted
  ```

  On a configuration with `preset = "balanced"`, `deny = ["pastebin.com"]` and a locked `evil.example`:

  ```text
  preset: balanced (all)  unknown: deny (built-in)

  Rules (net):
    gueapu7  deny   pastebin.com                     all
    gzdk5by  deny   evil.example                     lock:all
  ```

- **Check which rule decides a destination:** `policy check` runs the same decision code as the egress process, including layer-1 refused address ranges (printing `rule=range`, the reason such as `IPv4 link-local and cloud metadata (RFC 3927)` and `layer=built-in`) and direct gateway-only model API hosts (`rule=gateway:<host>`). Offline checks (`--host`, `--repo`, `--profile`, `--all`) note when an IP address still depends on the host's own network interfaces; pass `--in <host>/<session>` to ask the session's egress process directly:

  <!-- test: help (checks policy decisions) -->
  ```sh
  simstim policy check api.stripe.com --in my-vps/auth-fix
  simstim policy check 169.254.169.254 --host my-vps
  simstim policy check api.stripe.com --host my-vps --repo . --profile untrusted
  ```

  Real `policy check` answers for a refused metadata address, a direct model host and a preset-allowed registry:

  ```text
  deny   net 169.254.169.254     rule=range                     layer=built-in  (IPv4 link-local and cloud metadata (RFC 3927))
  deny   net api.anthropic.com   rule=gateway:api.anthropic.com layer=built-in  (simstim: direct CONNECT to model host api.anthropic.com is not allowed; use the model gateway route. Try: send model requests through the sandbox's gateway base URL instead of direct CONNECT)
  allow  net registry.npmjs.org  rule=registry.npmjs.org        layer=built-in:preset:balanced (all)
  ```

- **Read a session's decision log:**

  ```sh
  simstim policy log --in my-vps/auth-fix --door net --since 1h
  ```

- **Start a session with a profile or one-off overrides:**

  ```sh
  simstim new my-vps --agent claude --wall process --profile untrusted --allow api.stripe.com --set network.unknown=deny
  ```

## Changing policy while sessions run

Every live policy change swaps atomically inside each sandbox's egress process so a connection meets either the old policy or the new one, never a mix. New flows, new requests and WebSocket messages use the new policy immediately, held requests resolve immediately when the new policy allows or refuses them, and open flows (including spliced streams, intercepted SSE responses, uploads in progress and idle WebSockets) close at once when a new deny or path rule refuses or intercepts them.

- **Commands push live.** `policy allow`, `policy deny` and `policy rm` on a file layer (`--all`, `--host`, `--repo`, `--profile`) hold `~/.local/state/simstim/policy.lock` while updating the file and sending `policy.replace` in parallel to every matching running sandbox (waiting up to 5 seconds per host, retrying up to three times on hash mismatch). Network rules, push rules, `network.*`, `classifier.*`, `sandbox.preset` and `sandbox.push` change at once. Restart-only settings (such as `sandbox.wall`, `sandbox.image`, sizes, mounts, secrets and SSH keys) take effect at the next start; `ls` and `show` continue to show the running level and name a new wall level as `(… at the next start)`.
- **Offline hosts catch up automatically.** Any host that could not be reached is recorded in `~/.local/state/simstim/policy-pending.json`. The next `attach`, `ls`, `new` or `policy` command that reaches that host delivers the updated layers and clears the record. A host that is not recorded is never pushed during `ls`, so hand edits wait until you apply them. If `config.toml` fails to parse, `ls` warns once and sends no config layers.
- **Hand edits, `policy edit` and `policy apply`.** Editing `config.toml` or `hosts.toml` by hand does not change running sandboxes on its own. `ls` and the launcher mark affected running sandboxes with `~`, and `show` names the changed layers. Preview and push hand edits with `policy apply` (or edit a layer table directly with `policy edit`):

  ```sh
  simstim policy edit --repo .
  simstim policy apply --dry-run
  simstim policy apply
  simstim policy apply -y --json
  ```

  `policy edit` opens the file at that layer's section in `$VISUAL` or `$EDITOR`, runs `config check`, and previews the result with `policy apply --dry-run`. If `config.toml` or `hosts.toml` changes while `policy apply` waits for confirmation, it refuses with `policy_changed` instead of pushing unreviewed edits. Rules added with `--in <host>/<session>` change only that session's layer and never mark `~`.

- **Emergency lockdown.** When something looks wrong, `policy lockdown` adds a lockdown layer to every running sandbox (`preset = "locked"`, `unknown = "deny"`, pausing session allow rules while keeping session denies in force), closes refused open flows immediately, and writes `lockdown.json` on your laptop and on each reached host so later starts stay locked down too:

  ```sh
  simstim policy lockdown
  simstim policy lockdown --host my-vps
  simstim policy lockdown --off
  simstim policy lockdown --off --confirm=lockdown
  ```

  If a lockdown misses an unreachable host, it fails with `policy_unreached` naming that host and delivers the lockdown on the next contact. Lifting a lockdown with `--off` requires typing `lockdown` at a terminal or passing `--confirm=lockdown` (failing with `lockdown_confirm` otherwise). In the launcher, `policy: lockdown` is available from the command palette (`ctrl+o`) and stays unbound by default.

- **Turn observed traffic into rules.** `policy learn` reads a session's trusted audit log and proposes allow rules (with flow counts) for hosts let through by `unknown = "allow"`, the classifier judge, or a held-request approval:

  ```sh
  simstim policy learn my-vps/auth-fix --repo . --dry-run
  simstim policy learn my-vps/auth-fix --repo .
  simstim policy learn my-vps/auth-fix --profile web -y --json
  ```

  Pick rule numbers interactively (or pass `-y` to write every proposed rule), and simstim writes them to the chosen layer and pushes them to matching running sandboxes.

## Held requests and approvals

When you narrow a session to `balanced` or `locked`, set `network.unknown = "ask"` in `config.toml` (or in a `[profiles.<name>]` or `[repos."<name>"]` table) to approve new hosts from the terminal as an agent reaches for them:

```toml
[network]
unknown = "ask"
hold = "20s"
ask_open = "5m"
```

- **Hold timers.** In explicit proxy mode, the egress process holds the connection before answering `CONNECT` (or before forwarding a plain HTTP request) for up to `network.hold` (`20s` by default). In transparent mode (microVMs), a flow waits at most `3s`, whatever `hold` says, because clients run a short connect or TLS timer there.
- **Coalescing and `ask_open`.** Many flows to the same host and port join one held request. If `hold` ends before you answer, the flow receives an HTTP 403 whose body tells the agent to retry after you answer (`waits for an answer in <session>. Try: answer in the launcher (p), then run the command again`); in transparent mode on port 443 the proxy completes TLS with a leaf from the session CA before sending that 403, and on other ports it resets the stream with code 2. The held request stays open for `network.ask_open` (`5m` by default), keeping its original deadline so a later answer lets retries pass.
- **Session state and alerts.** While any held request is open, the session's state becomes `needs_input` with source `network` and reason `wants <host>:<port>`, and the host raises `egress_blocked` (rate-limited to at most once a minute per session).
- **In the launcher.** The line under the selected session shows `● wants api.example.com:443   p policy`. Press `p` to open the Policy sheet. Held requests appear first in yellow with their opaque ID, registrable domain in bold, ASCII `xn--` Punycode form for internationalised domains, and waiting count (or "waiting for retry"):
  - `o` — allow once (lets every flow currently waiting on the held request through; if none waits, allows the next single flow; any later flow asks again)
  - `enter` — allow for this session
  - `r` — allow for this repository (writes `[repos."<name>"]` in `config.toml` and allows in this session)
  - `f` — allow for the session's profile (writes `[profiles.<name>]` in `config.toml` and allows in this session)
  - `x` — refuse the held request
  - `del` / `backspace` — remove the selected session rule (never removes a rule through a held row)
  - `ctrl+r` — refresh the policy snapshot
  - `esc` — close the sheet
  - The sheet never offers "all sessions": use `simstim policy allow <host> --all` for that.
- **From the command line.** Inspect and change policy at any layer:

<!-- test: help (needs a running walled session) -->
```sh
simstim policy ls --in my-vps/auth-fix
simstim policy allow api.example.com --in my-vps/auth-fix
simstim policy allow api.example.com --in my-vps/auth-fix --once
simstim policy allow api.stripe.com --repo github.com/acme/api
simstim policy allow docs.internal.example --profile web
simstim policy allow registry.npmjs.org --all
simstim policy deny paste.example.net --all
simstim policy rm api.example.com --in my-vps/auth-fix
simstim policy refuse h1 --in my-vps/auth-fix
simstim policy log --in my-vps/auth-fix --door net --since 1h
simstim policy log --in my-vps/auth-fix --follow
```

`policy log` reads the session's trusted audit log (`audit.jsonl`) on the host, whether the session is running or stopped, and prints one readable line per event by door:

```text
00:00:24  net     allow    example.com:443  CONNECT  (preset:open)
00:00:24  net     deny     169.254.169.254:80  GET /  link-local and cloud metadata (RFC 3927)
00:00:25  model   allow    api.anthropic.com:443  POST /v1/messages  200  1250 tokens  secret=ANTHROPIC_API_KEY  (agent:claude)
```

Filter by door (`--door`: `net`, `model`, `push`, `pull`, `port`, `ssh`, `exec`, `sftp`, `secret` or `wall`) or time window (`--since`, such as `30m`, `1h` or an RFC 3339 timestamp), stream live entries with `--follow`, or format machine output with `--json` (compact JSON lines with `--follow --json`, where `detail` is a structured object documented in [the schemas reference](../reference/schemas.md#policy_log)). In the launcher, run `session: policy log` from the command palette (`ctrl+o`) to browse recent decisions in the same readable format. `simstim show <host>/<session>` also summarises a walled session's level, policy layers, rule counts, held requests, bound secrets and any exposed secrets (`exposed: NAME`).

Allow rules refuse wildcards over shared public or private suffixes such as `*.vercel.app` (`grant_wildcard`, exit code 5) and non-ASCII internationalised domains without `--idn` (`grant_idn`, exit code 5, showing the `xn--` ASCII form). Running `policy allow` on a running session wakes waiting flows immediately.

- **Five-refusal stop.** Each refused held request (`x`, `policy refuse` or an `ask_open` expiry) counts as one refusal, regardless of how many flows waited on it. After 5 refusals in 10 minutes, `ask` pauses and refuses new unknown hosts immediately with `is not allowed`. Any `policy` command on the session resets the count.

## Automatic classifier and judge

When running many sessions under `balanced` or `locked`, set `network.unknown = "classify"` in `config.toml` (or in a `[profiles.<name>]` or `[repos."<name>"]` table) so unmatched destinations pass through fixed checks and an optional judge before asking you or denying:

```toml
[sandbox]
preset = "locked"

[network]
unknown = "classify"

[classifier]
judge     = "model"                    # "none" (default), "model" or "command"
endpoint  = "http://127.0.0.1:11434/v1" # local Ollama, or https://api.anthropic.com
model     = "qwen2.5:7b"
unsure    = "ask"                      # "ask" (default) or "deny"
max_scope = "session"                  # "once" or "session" (default)
timeout   = "5s"
rate      = 20
rdap      = false
```

Give each session a short task line with `simstim new <host> --task "..."` so the judge knows what the session is working on.

The classifier runs five steps in order and writes `"rule": "classify:<step>"` to `audit.jsonl`:

1. **Normalise:** lower-cases the host, converts non-ASCII names to IDNA `xn--` A-labels, strips one trailing dot, and refuses NUL bytes, empty labels and names over 253 bytes.
2. **Fixed denies (`internal/egress/rules/classify.toml`):** runs with zero network calls and no judge sees a denied flow. Refuses bare IP addresses not named by a rule, known exfiltration, webhook-capture, tunnel and out-of-band test hosts (`webhook.site`, `*.requestcatcher.com`, `*.lhr.life`, `*.trycloudflare.com`, `oast.fun` and other Interactsh/Burp/tunnel hosts), webhook and anonymous paste paths (`discord.com/api/webhooks/*`, `api.telegram.org/bot*`, writes to `pastebin.com`, `hooks.slack.com/services/*`, enforced inside intercepted TLS and plain HTTP even after a host allow unless a scoped path rule grants them), UTS #39 confusable lookalikes and single-edit typos of allowed or high-value hosts (including visually close letter substitutions and adjacent swaps on short built-in registry names such as `pypi.org` and `npmjs.org`), and long high-entropy DNS-tunnelling labels.
3. **Facts:** computes the Public Suffix List registrable domain and whether the session has already reached it. Optional RDAP domain age (`<= 32` days tagged `"new"`, cached 24 hours with safe outbound dialling) runs only when `classifier.rdap = true` and a judge call is about to run; optional popularity ranking runs only when `classifier.popularity` points to a local CSV file on the host.
4. **Optional judge:**
   - `judge = "none"` (default): leaves remaining sites `unsure` with no model or external process.
   - `judge = "model"`: calls an Anthropic Messages API or OpenAI-compatible Chat Completions endpoint (including local Ollama on loopback). Remote endpoints require `https://` with verified TLS; when the endpoint matches an armed model gateway route and does not use a separate `classifier.key`, the call travels through the gateway using your bound `[secrets]` key in egress memory only — and a separate `classifier.key` is sent directly over verified TLS from egress memory only. No key ever enters the sandbox.
   - `judge = "command"`: runs a host program directly (no shell), piping one JSON request on stdin and reading one JSON answer (`{"decision":"allow"|"deny"|"unsure","reason":"...","scope":"once"|"session"}`) on stdout.
   - **Structured fields only:** the judge receives only the host, port, registrable domain, Step 3 facts, intercepted HTTP method and path (stripped of query strings and cut to 256 bytes), and trusted-side metadata (repository remote, detected ecosystems, agent, profile and `--task` line). It never receives query strings, headers, request or response bodies, agent prose or file contents.
   - **Bounds and fallbacks:** a judge allow is clamped to `classifier.max_scope` (never wider than `session`), never lifts a deny or lock, and never opens a wildcard or push grant. Calls time out at `classifier.timeout` (`5s` default; transparent microVM flows wait at most `3s` while a late answer still installs its clamped rule for retries), are rate-capped at `classifier.rate` per minute (`20` default), stop after 5 distinct refused hosts in 10 minutes (denying further unknown hosts immediately until reset by any `policy` command), and record `judge_unavailable` once if the judge times out, errors or refuses its key.
5. **Unsure:** hands remaining flows to `ask` (held request) or denies immediately when `classifier.unsure = "deny"`.

The classifier reduces approval prompts; it is not a security wall. Real guarantees stay in the sandbox wall, closed DNS, bound secrets, service rules, push grants and upload budgets.

## Interception, registries and splice-only hosts

Most allowed hosts are spliced as raw TCP bytes after the port-443 TLS SNI check. The egress process terminates TLS only for hosts that need HTTP-level enforcement ([decision 0038](../contributing/decisions/0038-tls-interception-on-the-trusted-side.md)):

- **Package registries (`internal/egress/rules/registries.toml`):** `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `upload.pypi.org`, `proxy.golang.org`, `sum.golang.org`, `crates.io`, `index.crates.io`, `static.crates.io` and `rubygems.org` allow `GET` and `HEAD` only by default. Writes such as `npm publish` (`PUT`), unpublish, dist-tag updates, PyPI uploads and `cargo publish` fail with HTTP 403 and a `Try:` hint unless an explicit method/path rule allows them.
- **Code hosts (`internal/egress/rules/code_hosts.toml`):** `github.com`, `api.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `codeload.github.com` and `gitlab.com` are intercepted with all HTTP methods allowed so `git clone` and API traffic continue to work while the registry gates inspect archive downloads.
- **Object stores (`internal/egress/rules/object_stores.toml`):** `*.s3.amazonaws.com`, `s3.amazonaws.com`, `storage.googleapis.com` and `*.blob.core.windows.net` are restricted to `GET` and `HEAD` whenever a grant allows the host, unless an explicit method/path rule allows writes.
- **Method and path rules:** any host referenced by a method- or path-scoped rule in `allow`, `deny`, `lock` or a live grant is intercepted.
- **Splice-only list (`internal/egress/rules/splice.toml`):** hosts whose clients pin certificates or require mTLS (such as `mtls.googleapis.com`, `*.mtls.googleapis.com`, `controlplane.tailscale.com`, `gdmf.apple.com` and `mesu.apple.com`) are never intercepted and never receive a secret.
- **Model APIs stay on the gateway:** model hosts still travel over plain-HTTP `/gw/<route>` routes without TLS interception ([decision 0057](../contributing/decisions/0057-model-gateway-route.md)).

For intercepted hosts:

- **Per-session in-memory CA:** the egress process generates a fresh ECDSA P-256 CA at each start, keeps its private key only in memory (never in any file or over fd 3) and wipes the key on exit ([decision 0032](../contributing/decisions/0032-secret-values-in-memory-only.md)). Guest init writes the public certificate to `/run/simstim/ca.pem` and a combined system-plus-session bundle to `/run/simstim/ca-bundle.pem`, setting `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` (the CA alone) and any agent-specific `CAEnv` variables (such as `CODEX_CA_CERTIFICATE` for Codex).
- **HTTP/2 over ALPN and verified upstream TLS:** every intercepted host advertises `h2` and `http/1.1` through ALPN, and forwards requests through one shared `http.Transport` with TLS 1.2+ and full system-root certificate verification.
- **Canonical request checks:** before matching rules or forwarding upstream, the egress process checks ClientHello SNI and refuses ECH, refuses HTTP/1.1 smuggling vectors (duplicate `Host`, both `Content-Length` and `Transfer-Encoding`, multiple `Content-Length`, obsolete line folding, bare `LF`/`CR`, unsupported `Transfer-Encoding` and nested `CONNECT`), refuses any `Host`, HTTP/2 `:authority` or absolute target that differs from SNI, caps queries at 8 KiB, rejects traversal and control characters in paths, and bounds `gzip`/`deflate` decoding to 64 MiB. Intercepted requests log `"mode": "intercept"` with redacted canonical paths and no query strings.

## Registry gates

On intercepted registry and code hosts, the egress process enforces three supply-chain gates on package downloads, regardless of what the sandbox's own package-manager configuration asks for:

1. **Minimum release age (`gate:age` / `gate:unknown`):** refuses any package archive younger than `network.min_release_age` (default `7d`; set `"0d"` to turn off the age gate while keeping the feed and URL gates). Metadata requests pass unchanged so package resolvers still see every version.
   - **npm (`registry.npmjs.org`):** checks `time[<version>]` from a trusted full packument fetch (`Accept: application/json`), never abbreviated metadata.
   - **PyPI (`files.pythonhosted.org`):** checks each file's `upload-time` in the Simple JSON index (`https://pypi.org/simple/<project>/`), so a new wheel uploaded to an old release is still refused while older files of that release pass.
   - **crates.io (`static.crates.io` and `/api/v1/crates/<name>/<version>/download`):** checks `version.created_at` from `/api/v1/crates/<name>/<version>`.
   - **Go (`proxy.golang.org`):** checks `Timestamp` from an in-memory mirror of `index.golang.org` (never the author-set commit `Time` in `.info`), built lazily on the first Go module download and kept strictly in memory with no disk file. For an uncached version, the egress process fetches `.info` itself and waits up to 30 seconds for the index feed to pass that fetch time before allowing the zip.
   - Trusted lookups leave only from the egress process to the registry the guest already asked (or `index.golang.org` for Go), cache answers for 10 minutes, and fail closed with `gate:unknown` if a publish time cannot be learned within 10 seconds. Lowering `network.min_release_age` in a running session reaches the gate at once.
2. **Malicious-package feed (`gate:feed`):** refuses any npm, PyPI, crates.io or Go version listed under an OSV `MAL-*` identifier. A snapshot from `ossf/malicious-packages` ships inside each release (`internal/egress/rules/feed/malicious.json`). Run `simstim host upgrade <host> --feed` when you want your laptop to download fresh OSV `MAL-*` records, verify their digest and install them on the host (`~/.local/share/simstim/artefacts/feed/malicious.json.gz`). Nothing fetches the feed automatically.
3. **Non-registry tarballs (`gate:url`):** refuses `.tgz`, `.tar.gz`, `.zip`, `.whl`, `/tarball/` and `/tar.gz/` downloads fetched by `npm`, `pnpm`, `yarn`, `bun`, `pip` or `uv` from any intercepted host outside the registry download hosts (such as `github.com` or `codeload.github.com`). Normal `git clone` and non-package-manager downloads such as `curl` still work on intercepted code hosts. Because the gate only reads intercepted hosts, an archive fetched from a spliced host passes.

Every refusal returns HTTP 403 with a one-line explanation and a `Try:` hint, writes an audit line with `"rule": "gate:age"`, `"gate:feed"`, `"gate:url"` or `"gate:unknown"`, and raises an `egress_blocked` alert.

## Refused addresses and TLS checks

Before dialling any host, the egress process resolves the name once and checks every returned address. If any address is refused, the whole flow fails closed with HTTP 403 and nothing is dialled. The dial then uses the verified IP address directly, with no second DNS lookup, so DNS rebinding cannot redirect a connection to a refused address.

These addresses stay refused in every preset:

- Loopback (`127.0.0.0/8`, `::1/128`), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254/128`)
- Unspecified (`0.0.0.0/8`, `::/128`), IETF protocol (`192.0.0.0/24`), benchmarking and synthetic DNS (`198.18.0.0/15`), multicast (`224.0.0.0/4`, `ff00::/8`), reserved and broadcast (`240.0.0.0/4`), IPv6 discard (`100::/64`) and deprecated site-local (`fec0::/10`)
- IPv4 addresses embedded inside IPv6 transition formats: IPv4-mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), deprecated IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96` when the inner IPv4 is refused, and all of `64:ff9b:1::/48`), 6to4 (`2002::/16`) and Teredo (`2001::/32`)
- Every address assigned to the host's own network interfaces, read at start via `net.Interfaces` and refreshed on policy reloads and every 60 seconds

Private LAN ranges — RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`) and IPv6 unique local (`fc00::/7`, still excluding `fd00:ec2::254` and the host's own interface addresses) — are allowed by default under `preset = "open"` when `network.lan = true`. Set `network.lan = false` to refuse them under `open`, or switch to `preset = "balanced"` or `"locked"` (which refuse private ranges unless an explicit IP or CIDR grant names them).

On port 443, the egress process inspects the TLS ClientHello with Go's `crypto/tls` before dialling upstream. It refuses any flow whose SNI does not match the `CONNECT` host, and refuses Encrypted Client Hello (ECH) extensions (`0xfe0d` and `0xfd00`).

## DNS policy

Every sandbox DNS query crosses the private link to the egress process, which answers with `golang.org/x/net/dns/dnsmessage` and never leaks disallowed names upstream:

- **Process and gVisor walls:** direct DNS stays disabled (`/etc/resolv.conf` is a comment-only file with no `nameserver` lines, and the sandbox has zero capabilities to bind port 53), so direct lookups such as `getent hosts example.com` fail closed and tools resolve names through the explicit loopback proxy on the trusted side.
- **Guest DNS stub (microVMs and walls with a bound stub):** `wall-init` listens on UDP and TCP loopback sockets (`127.0.0.53:53` by default) and forwards raw DNS wire messages over `dns` link streams to the egress process.
- Disallowed, locked and denied names receive `NXDOMAIN` without querying any upstream resolver. Non-`IN` class queries receive `REFUSED`.
- `HTTPS` and `SVCB` queries always receive empty `NOERROR` answers without reaching upstream, so clients do not learn ECH keys.
- In `real` mode, only `A` and `AAAA` records for allowed names are resolved, unknown names under `deny` or `ask` receive `NXDOMAIN` without reaching upstream, and any name resolving to a refused IP receives `NXDOMAIN`.
- In `synthetic` mode (used by microVMs for transparent routing), allowed names — and unknown names when `unknown = "ask"`, `unknown = "classify"` or `unknown = "allow"` — receive unique addresses from `198.18.0.0/15` without querying upstream; the egress process maps the address back to the name and applies policy when a connection reaches it. Under `unknown = "deny"`, unknown names receive `NXDOMAIN`.

## Audit log

The egress process sends one JSON line per connection, gateway request or DNS query back to the supervisor over its control stream:

```json
{"v":1,"t":"2026-11-27T10:12:03Z","kind":"net","host":"example.com","port":443,"mode":"splice","method":"CONNECT","status":200,"up":512,"down":2048,"rule":"preset:open","decision":"allow"}
```

Audit lines never include query strings, header values or bodies. Before writing a path, the egress process replaces every exposed or bound secret value with `[NAME]` and cuts the path to 256 bytes.

## Model gateway and guard

Model API hosts (`api.anthropic.com`, `api.openai.com` and `chatgpt.com`) are never allowed for direct `CONNECT`, forward-proxy HTTP, transparent splice or guest DNS, even under `preset = "open"` or an explicit allow rule ([decision 0057](../contributing/decisions/0057-model-gateway-route.md)). A key planted inside the sandbox cannot reach the model provider directly.

Instead, the agent speaks plain HTTP over its isolated loopback proxy and private link to a gateway route served by the egress process (`http://127.0.0.1:3128/gw/<route>`):

- **Claude Code:** sets `ANTHROPIC_BASE_URL=http://127.0.0.1:3128/gw/anthropic` with a non-secret placeholder in its credential variable (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN`).
- **Codex:** writes a session-local `.codex/config.toml` pointing at `http://127.0.0.1:3128/gw/openai/v1` (API key) or `http://127.0.0.1:3128/gw/chatgpt` (ChatGPT sign-in) with `wire_api = "responses"`, `supports_websockets = false` and `sandbox_mode = "danger-full-access"` (so Codex runs inside simstim's wall without nesting its own bubblewrap sandbox; your host `~/.codex/config.toml` stays untouched).

For each gateway request, the egress process:

1. Refuses WebSocket upgrades, path traversal, unlisted endpoints (such as `/v1/messages/batches` and `/v1/batches`) and file uploads (`/v1/files`) unless granted.
2. Decompresses `gzip` or `deflate` request bodies up to 64 MiB and inspects the JSON body. Any `tools[].type` not on the agent's allowlist, any provider-side MCP server (`mcp_servers`, `mcp_toolset` or OpenAI `mcp`), any URL-fetched image or document, and web search under the `locked` preset are refused with HTTP 403, `x-should-retry: false` and the provider's JSON error shape.
3. Strips every guest credential header (`Authorization`, `X-Api-Key`, `Proxy-Authorization`, `Api-Key`), injects the real key held only in the egress process's memory ([decision 0032](../contributing/decisions/0032-secret-values-in-memory-only.md)), and dials the provider over verified TLS 1.2+ with no TLS interception.
4. Counts token usage from streamed SSE and plain JSON responses (estimating `(request + response) / 4` when a stream ends without usage) and attaches the count to the audit event and the `usage` control query.

To open optional provider-hosted model API tools in `config.toml` (at top level, in `[profiles.<name>.network.model_tools]`, or in `[repos."<name>".network.model_tools]`), list the tool grant names under the model host (`web_fetch`, `web_search`, `code_execution`, `mcp`, `url_content`, `files`):

```toml
[network.model_tools]
"api.anthropic.com" = ["web_fetch"]
```

You can also grant tools live on a running session without restarting it:

```sh
simstim policy allow api.anthropic.com --tools web_fetch --in my-vps/auth-fix
```

## Model usage and budgets

The egress process counts tokens per session and per model from the responses that cross its model gateway routes:

- **Anthropic Messages:** reads `usage` from plain JSON or SSE streams (`message_start`, then cumulative replacement from the last `message_delta`, never summing deltas), counting `input_tokens + cache_creation_input_tokens + cache_read_input_tokens + output_tokens` plus `server_tool_use.web_search_requests`. `/v1/messages/count_tokens` counts nothing.
- **OpenAI Responses:** reads `usage` from plain JSON or `response.completed`, `response.incomplete` and `response.failed` stream events (`input_tokens`, `cached_tokens`, `cache_write_tokens`, `output_tokens`, `reasoning_tokens` and `total_tokens`).
- **OpenAI Chat Completions:** reads `usage` from plain JSON or from the final stream chunk when the client sets `stream_options.include_usage`.
- **Estimates:** when a stream ends without usage (such as a cut connection or a Chat Completions stream without `include_usage`), the egress process estimates `(request_bytes + response_bytes) / 4` rounded up and marks the audit line `"usage": "estimate"`.
- **WebSockets:** because the model gateway runs Codex over HTTPS streaming (`supports_websockets = false`, [decision 0057](../contributing/decisions/0057-model-gateway-route.md)) and refuses WebSocket upgrades, no WebSocket frame reader or bounded 128-response WebSocket tracker is needed on this route.

`simstim show`, `simstim show --json` and `simstim ls --json` include the session's cumulative `usage` (tokens, request counts, estimated request counts, per-model breakdown and active budget). Prices are never shown because provider rates change.

Set `network.model_budget` in `config.toml` or the session policy TOML to cap a session's model tokens (`0` means no limit):

```toml
[network]
model_budget = 2000000
upload_budget = "16M"
```

Before each billable model request, the egress process compares the session's cumulative tokens with `network.model_budget`. Any request already in flight finishes normally. Once the budget is reached, every later model request is refused before dialling upstream:

- **Anthropic:** HTTP `429` with `x-should-retry: false`, no `Retry-After` header, and `{"type":"error","error":{"type":"billing_error","message":"…"}}`.
- **OpenAI:** HTTP `429` with `x-should-retry: false`, no `Retry-After` header, and `{"error":{"type":"insufficient_quota","code":"insufficient_quota","param":null,"message":"…"}}`.
- Each refusal message includes a `Try:` hint showing how to raise `network.model_budget`, and the supervisor sends the `model_budget` alert once for that cap.
- Reloading the policy with a higher `network.model_budget` lets the next model request through immediately without restarting the session.

## Upload budgets

For every non-model host (and excluding allowed `git-receive-pack` pushes to granted push remotes), a walled session may upload up to `network.upload_budget` per host in each rolling hour (`16M` by default; set `"0"` to disable). The cap applies across spliced `CONNECT` tunnels, microVM transparent connections, plain HTTP proxy requests and intercepted HTTPS uploads, and can be set or locked in any policy layer (`config.toml`, `hosts.toml`, profiles, repositories, `[lock]` or `new --set network.upload_budget=...`). If an upload reaches the cap, the egress process stops forwarding further upload bytes, logs an `upload_budget` audit event (raising `egress_blocked`), and refuses later flows to that host with HTTP `403` and a `Try:` hint until the hour rolls over or `network.upload_budget` is raised.

## Service rules, git pushes and minted credentials

On code hosts and package registries, the egress process enforces embedded service rules from `internal/egress/rules/` (`github.toml`, `npm.toml`, `pypi.toml`, `crates.toml` and `goproxy.toml`) inside intercepted TLS sessions:

- **Git over HTTPS pushes (`*/git-receive-pack`):** pushing is refused by default until you grant a repository with `network.push = ["github.com/owner/repo"]` in `config.toml` (top level, `[profiles.<name>.network]` or `[repos."<name>".network]`) or live on a running session with `simstim policy allow push github.com/owner/repo --in <host>/<session>`. When a push grant is active, the egress process reads the pkt-line ref update list before forwarding the packfile, allowing updates only under `refs/heads/simstim/<id>/` and refusing default branches, tags, branch deletes (zero new object ID) and malformed framing; allowed pushes to granted repositories are exempt from `network.upload_budget`. You can also use [`simstim pull`](pull.md) to bring commits back to your laptop or [SSH deploy keys](ssh-keys.md) to push over SSH.
- **Public repository guard:** `simstim policy allow push` checks repository visibility on GitHub and GitLab from your laptop (using `GITHUB_TOKEN` or `GITLAB_TOKEN` from `[secrets]` when configured) and fails closed with `grant_public` (exit code `5`) for public or unverifiable repositories unless you pass `--public`. Remove a push grant with `simstim policy rm <repo-or-id> <layer>` or `simstim policy deny push <repo> --in <host>/<session>`.
- **GitHub REST and GraphQL:** even with a granted token, the egress process refuses creating or deleting repositories (`POST /user/repos`, `POST /orgs/*/repos`), changing repository visibility or `default_branch` (`PATCH /repos/*/*`), creating or editing gists (`POST /gists`), changing `.github/` files or workflows, registering self-hosted runners, changing collaborators, branch merges and renames, file writes outside the session branch prefix, and restricted GraphQL mutations parsed with `vektah/gqlparser` (`createRepository`, `mergeBranch`, `mergePullRequest`, `updateRepository` visibility, `createCommitOnBranch`, `createRef`, `updateRef`, `updateRefs` and `deleteRef`). Unparsable GraphQL bodies fail closed. An explicit scoped allow rule naming the method and path lifts a static service deny.
- **Token-minting endpoints and response scanning:** known token-minting endpoints on GitHub, npm, PyPI and crates.io are refused by default. On any host with a bound secret, the egress process asks upstream for uncompressed responses (`Accept-Encoding: identity`), still decodes `gzip` or `deflate` if upstream sends compressed bytes, replaces echoes of known secrets with their sentinels, and replaces newly observed credential-shaped strings (`internal/egress/rules/secrets-patterns.toml`) with opaque in-memory sentinels (`snt_…`) bound to that host while raising a `secret_minted` audit event and alert. Sentinels never cross to other hosts or URLs and are zeroed in memory when the session stops.

## Process hardening

On Linux, the egress process clears `PR_SET_DUMPABLE` and sets `RLIMIT_CORE` to 0 at start. If the egress process is killed, new flows fail closed and no second egress process starts.

## Next steps

- Bind API keys and tokens outside the sandbox in [pass secrets](secrets.md).
- Read the full threat model behind walls, DNS and gateways in [the security model](../explanation/security.md).
