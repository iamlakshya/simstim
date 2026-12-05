# Pick a host with rules

Use this guide when you want work repositories, personal repositories or profiles to land on the right host automatically — and when you want sensitive tokens to stay off other machines even if you name another host by hand.

You always choose which host runs a session. When you leave the host out of `simstim new`, `simstim run` or the launcher's new-session form, `sandbox.host` rules in `config.toml` pick a host for the repository, the organisation or the profile.

![An explicit host name wins first; otherwise profile or repository rules pick a host or failover list, or hand off to automatic placement.](../images/host-routing-and-auto.svg)

## The order that picks a host

`simstim new`, `simstim run` and the launcher resolve the host in this order:

1. **The host you name**, on the command line (`simstim new nuc`, `simstim run --host nuc claude`), in the launcher's Host row, or `-` for the host of your last attached session. It always wins over every rule.
2. **`auto`**, when you pass `simstim new auto` or `simstim run --host auto` ([open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md)).
3. **The narrowest `sandbox.host` rule** that matches:
   - `--set sandbox.host=…` on `new`;
   - `[profiles.<name>]` for the active profile (`--profile` or `sandbox.profile`);
   - `[repos."<pattern>"]` for the laptop repository (exact repository match wins over `/*`).
4. **`SIMSTIM_DEFAULT_HOST`**, then the saved default set with `simstim host default <host>`, then your only saved non-shared host.
5. Otherwise, the command stops and lists your saved hosts.

When a rule picks the host, `new` prints what chose it, such as `mac1, from the rule for github.com/acme/*.`. In the launcher, the new-session form fills the Host row from the same rule and notes the reason beneath it; changing the row replaces it with your own choice.

## Route repositories, organisations and profiles

Add `sandbox.host` under `[repos."<origin>"]`, `[repos."<path>/*"]` or `[profiles.<name>]` in `config.toml`:

```toml
[repos."github.com/acme/*"]                # every repository in one organisation
sandbox.host = ["mac1", "mac2"]            # the first that answers and has room
sandbox.secrets = ["ACME_GITHUB_TOKEN"]

[repos."github.com/acme/infra"]            # adds to the section above, and wins for sandbox.host
sandbox.host = "mac2"

[profiles.review]                          # simstim new --profile review
sandbox.host = "nuc"

[secrets.ACME_GITHUB_TOKEN]
run = "op read op://acme/github/token"
hosts = ["github.com", "api.github.com"]   # web sites the value may reach
on_hosts = ["mac1", "mac2"]                # only hosts that may receive it
```

`sandbox.host` accepts three forms:

- **One host name** (`"mac2"`): always use that saved host, including a shared host.
- **A list of host names** (`["mac1", "mac2"]`): try each host in order and use the first one that answers and admits the session. When a host is away, draining, busy, below the wall floor or out of room, `new` moves to the next host and says why, such as `mac1 has no room, so mac2.`. If none can take the session, `new` stops with `no_host` and lists each reason.
- **`"auto"`**: hand placement to automatic ranking across your host pool ([open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md)).

### How repository matching works

- **Laptop repository only.** To pick a host before dialling any machine, the client reads the `origin` remote of the first `--seed` folder, or else the current folder. A folder passed with `--dir` lives on a host, so it never picks the host (its `origin` still selects repository policy layers once connected).
- **Normalised `origin`.** The client strips the scheme, any user name and a trailing `.git`, converts `git@host:path` to `host/path`, and lower-cases the host while keeping the path's case.
- **Prefix patterns end in `/*`.** `*` is allowed only once at the end, after `/`. Matching respects `/` boundaries: `github.com/acme/*` matches `github.com/acme/api` and `github.com/acme/team/api`, but not `github.com/acme-labs/api`.
- **Every matching section applies.** Wildcard sections apply from shortest to longest, and an exact repository section applies last. Single values such as `sandbox.host` take the last match (`github.com/acme/infra` wins over `github.com/acme/*`), while lists add up (`github.com/acme/infra` still inherits `ACME_GITHUB_TOKEN` from `github.com/acme/*`).

### Where `sandbox.host` is not allowed

- **`[sandbox]` (all sessions):** refused by `simstim config check` with `host_rule_layer`. Use `simstim host default <host>` for your default host instead.
- **`[lock.sandbox]` and `[host.lock.sandbox]`:** refused with `host_rule_layer`. A lock never overrides the host you name.
- **`.simstim/sandbox.toml` inside a repository:** refused with `layer_key`, because a repository file can only narrow policy.

Check every rule and host name before using them:

<!-- test: help (reads config.toml and hosts.toml) -->
```sh
simstim config check
```

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all -> repo:github.com/acme/*
```

If a rule names a host that is not in `hosts.toml`, both `config check` and `new` report `host_unknown` and suggest the closest saved name.

## Keep a secret on specific hosts

A host you name on the command line always wins over `sandbox.host`, so `simstim new nuc` inside an `acme` clone targets `nuc`. To make sure a sensitive token never leaves your laptop for the wrong machine, add `on_hosts` under `[secrets.<NAME>]`:

```toml
[secrets.ACME_GITHUB_TOKEN]
run = "op read op://acme/github/token"
hosts = ["github.com", "api.github.com"]
on_hosts = ["mac1", "mac2"]
```

- `hosts` lists the **web sites** that the bound token may reach through the egress gateway.
- `on_hosts` lists the **saved host names** that may receive the secret (or `"e2b"` for per-session E2B machines).

If you run `simstim new nuc --seed .` with that rule, the client stops **before** running the secret's command or contacting the password manager, exits with code `5` (`secret_not_here`), and tells you the allowed hosts and how to start without it:

```text
ACME_GITHUB_TOKEN may go only to mac1 and mac2.
Try: simstim new mac1, or start without it: --set sandbox.secrets=!ACME_GITHUB_TOKEN
```

See [pass secrets to a session](secrets.md) for host trust (`trusted = true|false`) and bound gateways.

## Labels are notes, not rules

Host labels are metadata for you and for provider scripts. No host rule, automatic placement step or secret grant reads a label.

Set or edit labels when adding or updating a host:

<!-- test: help (changes hosts.toml) -->
```sh
simstim host add mac1 --label location=annex
simstim host set mac1 label.location=office
simstim host set mac1 label.location=
```

Setting `label.<key>=` with an empty value removes the label. Labels appear in `simstim host ls`, `simstim host show`, `--json` output, the launcher's host details, and the JSON job sent to provider scripts.

## Next steps

- Let `simstim new auto` rank your hosts by live room and cached images in [open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md).
- Combine a homelab and office Macs over Tailscale in [run hosts in two locations](hosts-in-two-locations.md).
