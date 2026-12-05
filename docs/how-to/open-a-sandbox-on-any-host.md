# Open a sandbox on any of your hosts

Use `simstim new auto` when you have more than one host and do not want to check by hand which machine is awake, has the session image cached, and has enough free memory. `new auto` picks the best host from live room, cached images and round-trip latency, and if the chosen host fills up before the start lands, the client moves to the next candidate on its own.

![An explicit host name wins first; otherwise profile or repository rules apply, or new auto ranks eligible hosts by wake state, live room, cached images and latency.](../images/host-routing-and-auto.svg)

## Pick a host automatically

Pass `auto` in place of a host name:

<!-- test: help (starts a session) -->
```sh
simstim new auto --agent claude --dir /path/to/repo
simstim new auto --memory 512M --dry-run
simstim new auto --need arch=arm64,gpu --memory 16G --dry-run
```

Add `--dry-run` to see which host `new auto` would pick and why, without waking any machine or starting a session. On a setup with one `microvm` host and one `gvisor`-only host:

```text
Need: 512 MiB, 2 CPUs, microvm, docker.io/library/buildpack-deps:trixie-scm@d524aa66

  Host  Level       Room    RTT  Wake   Verdict  Why
  box   microvm  2.8 GiB   18ms  awake  chosen   awake, image cached, most room
  nuc   gvisor   2.8 GiB   42ms  awake  skipped  only gvisor, need microvm

Would start on box. Nothing was started.
```

Add `--json` with `--dry-run` for scripts.

## Make automatic placement your default

Set `default = "auto"` in `hosts.toml` so `simstim new`, `simstim run <agent>` and the launcher's new-session dialog pick a host automatically:

<!-- test: help (changes local config) -->
```sh
simstim host default auto
simstim host default
simstim host default --clear
```

You can also name one saved host (`simstim host default box`), pass `--host auto` to `simstim run`, or override the default for one shell with `SIMSTIM_DEFAULT_HOST=auto`. Shared hosts cannot be the default.

When `simstim run claude` runs with `auto` active (from `--host auto`, `SIMSTIM_DEFAULT_HOST=auto` or `host default auto`), it first checks for a remembered session for the current folder on any saved host and otherwise places a new sandbox with `new auto`.

In the launcher, the new-session form includes `auto` in the **Host** row alongside your saved hosts whenever you have more than one host.

## What `new auto` asks for

`new auto` always runs in a sandbox:

- Its default minimum wall level is `microvm`.
- You can pass `--wall gvisor` (or set `sandbox.wall = "gvisor"` in `config.toml`) to allow `gvisor` as well.
- `gvisor` is the weakest wall level `new auto` accepts. It never picks `process` or `none`; name a host explicitly when you want a weaker wall.

Use `--memory`, `--cpus` and `--image` to size the request, and `--need` (repeated or comma-separated) to add placement requirements:

| Requirement | Meaning |
| --- | --- |
| `--need gpu` | Require the named feature listed under `[host.place] features` in `hosts.toml` |
| `--need arch=arm64` | Require a specific CPU architecture (`amd64` or `arm64`) |
| `--need tier=shared` | Include shared hosts (such as E2B) in the candidate pool |

## Which hosts join the pool

Before contacting any host, the client filters your saved hosts to build the candidate pool. Hosts outside the pool are never dialled:

- Your non-shared hosts join the pool by default.
- Shared hosts (such as `e2b` or hosts labelled `tier = "shared"`) stay out of the pool unless you pass `--need tier=shared` or set `pool = true` under `[host.place]`.
- Any host with `pool = false` under `[host.place]` stays out of the pool.
- A host that lists `mandatory = ["gpu"]` under `[host.place]` is only considered when you ask for `--need gpu`, so expensive or specialised machines stay free for jobs that need them.
- A host that cannot receive a secret named for the session (untrusted without an explicit `on_hosts` grant) is dropped before start.

## How candidates are ranked

The client asks every awake host in the pool for its live facts in parallel (`host.facts`, with a 2.5-second deadline and a 30-second cache under `~/.cache/simstim/facts.json`). Stopped machine hosts are checked through their provider's status without dialling, judged by their last cached facts of any age, and re-filtered with live facts after waking.

Any awake host that is draining, has an out-of-date helper (shown as `helper out of date (host upgrade <host>)`), has too little free memory (counting in-flight auto placements from the last 60 seconds under a local lock) or free disk, has reached `max_sandboxes`, lacks the required wall level or architecture, or disagrees with its saved `[host.prepared]` fingerprint by more than 1% memory, on architecture, or on a stronger level is skipped. A host that only lacks this client's pinned runtime stays eligible and installs the runtime before admission.

Eligible hosts are ordered by:

1. **Wake state:** already awake, then stopped with a free wake (such as a local Lima VM), then stopped with a paid wake (cloud provider or E2B).
2. **Penalty band:** hosts under elevated memory pressure (≥ 10%), high CPU pressure (≥ 50%), running on battery, or that took more than half of your last 4 or more auto placements in 10 minutes rank after peers with a lower penalty.
3. **Preference order:** hosts listed in `[placement] prefer` in `config.toml`, in order.
4. **Cached image:** hosts that already hold the requested session image.
5. **Nearness:** awake hosts with a round trip of 10 ms or less.
6. **Room:** the most free room under `strategy = "spread"` (default), or the tightest fit under `strategy = "pack"`.
7. **Sandbox count and name:** fewest running sandboxes, then host name.

## Waking stopped hosts

Stopped hosts are only woken when no awake host fits:

- **Free wakes** (Lima, Docker, or a provider script with `cost = "free"`) start automatically with a progress line.
- **Paid wakes** (E2B, or a provider script with `cost = "paid"`, the default for scripts) ask before starting:

```text
No awake host can take it. Wake cloud (e2b, billed while it runs)? [y/N]
```

Pass `--allow-wake` to answer yes without asking (required with `--no-input` or `--json`), set `wake = "always"` in `[placement]` to skip the question, or set `wake = "never"` to fail instead of waking any stopped host.

## Configure placement

In `config.toml`:

```toml
[placement]
strategy = "spread"          # or "pack"
wake = "ask"                 # "ask", "always" or "never"
prefer = ["box", "nuc"]
```

In `hosts.toml` under any `[[host]]`:

```toml
[host.place]
pool = true
features = ["gpu", "fast-disk"]
mandatory = ["gpu"]
cost = "paid"                # "free" or "paid"
max_sandboxes = 6

[host.provider]
script = "~/bin/cloud-vm"
wake_on_attach = true
cost = "paid"
```

Run `simstim config check` to validate both files.

## Parallel starts and retries

Before sending `new` to the chosen host, the client records the placement under a lock in `~/.cache/simstim/placements.json`. Parallel `new auto` invocations on your laptop count each other's in-flight memory for 60 seconds, so a burst of sessions spreads cleanly across hosts.

If the chosen host refuses with `no_room`, `busy` or `draining`, the client cancels its local entry, updates its cached facts from the refusal, and tries the next ranked candidate (up to 3 hosts). Every session started with `new auto` records `placed_by = "auto"` and `place_reason` in its manifest, visible in `simstim ls --json` and `simstim show --json`.

## Next steps

- Route specific repositories or profiles to named hosts (and keep secrets on named hosts) in [pick a host with rules](pick-a-host.md).
- Understand host memory caps and admission in [give a session more memory](memory.md).
