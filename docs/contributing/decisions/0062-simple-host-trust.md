---
status: proposed
date: 2026-11-28
---

# 0062 Simple per-host trust in `hosts.toml`

This record replaces [0036](0036-host-tiers-and-the-grant-gate.md), following [0053](0053-rebuild-with-open-source-parts.md), [0054](0054-simple-pinned-host-keys.md), [0061](0061-one-command-local-feel-sessions.md) and [the reuse research](../../research/reuse.md#5-host-identity-tiers-grants-and-the-ledger-h4-h5-spec-1472-148).

## Context

Record 0036 proposed a separate `tiers.toml` file, three trust tiers (`own`, `throwaway`, `shared`), a per-host random `host-id` sent in `proto.Hello`, a 13-row grant table and a client-side grant ledger. That machinery grew to roughly 7,200 lines of custom policy code.

Under [0061](0061-one-command-local-feel-sessions.md), a host is only infrastructure: every session brings its own pinned runtime, pinned agent binary and mirrored workspace. Host trust therefore only gates which secrets a host may receive, and a host's pinned SSH host key ([0054](0054-simple-pinned-host-keys.md)) already identifies the machine.

## Options

1. Build `tiers.toml`, three tiers, `host-id` and the grant ledger of 0036.
2. Keep one boolean `trusted = true|false` per host in `hosts.toml`, use the pinned SSH host key as host identity, and gate secrets with `trusted` and `[secrets.NAME] on_hosts`.

## Decision

Option 2.

- **One boolean in `hosts.toml`.** Each saved host carries `trusted = true|false` (`client.Host.Trusted`). There is no `tiers.toml`, no `throwaway` tier, no `host-id` file or `Hello.HostID` field, and no grant ledger.
- **Host identity is the pinned SSH host key.** Every SSH host's identity is enforced by its private `known_hosts-<host>` pin ([0054](0054-simple-pinned-host-keys.md)).
- **Scope of `trusted`.** Because the host is only infrastructure ([0061](0061-one-command-local-feel-sessions.md)), `trusted` only gates which secrets (such as API tokens and SSH keys) a host may receive. Untrusted hosts receive a secret only when `[secrets.NAME] on_hosts` explicitly lists that host.
- **Defaults at each way in:**
  - `host add --local`, `host create lima` and `host create docker` default to `trusted = true`, because they run on the user's own machine. Passing `--trusted=false` overrides the default.
  - `host create e2b` and plain `host add` default to `trusted = false`. Passing `--trusted` marks them trusted.
  - Interactive setup (`setup` and the launcher's add-host wizard) asks "Do you control root on this host?" for new SSH hosts, defaulting to no (untrusted). Plain `host add` keeps the `--trusted` flag without asking interactively.
- **Visibility and changes:**
  - `host ls`, `host show` and the launcher's hosts view and host details sheet show whether each host is trusted.
  - `host set <host> trusted=false` takes effect at once. `host set <host> trusted=true` checks the pinned SSH host key and asks for the typed host name (or `--confirm <host>`).
  - `host rekey <host>` resets `trusted = false` whenever a host's pinned key is replaced, and says so, so the user must explicitly mark the rebuilt host trusted again.
- **Shared wall floors stay narrow.** `client.IsSharedHost` checks only the `e2b` provider and `Labels["tier"] == "shared"`, with no `tiers.toml` file lookup.

## Consequences

- Good, because host trust is one readable boolean in `hosts.toml` instead of a second state file, three tiers and a host-ID protocol field.
- Good, because local Lima and Docker hosts work out of the box as trusted while remote SSH hosts and E2B sandboxes stay untrusted by default.
- Good, because rekeying a host always drops trust until the user confirms again.
- Bad, because there is no separate `throwaway` tier or automatic per-host secret ledger; rotating secrets after removing a host relies on the configured secret lists in `config.toml` and `hosts.toml`.
