---
status: accepted
date: 2026-11-29
decision-makers: the owner
---

# 0065 Join a machine with OpenSSH and a printed account script

This record replaces the invite, join, reply and leave protocol of [isolation spec 18.3](../isolation-spec.md#183-a-machine-that-joins-h20), following [0053](0053-rebuild-with-open-source-parts.md), [0054](0054-simple-pinned-host-keys.md), [0062](0062-simple-host-trust.md), [CLI spec 11.5](../cli-spec.md#115-host-add---host-key-and-trusted) and [the reuse research](../../research/reuse.md#9-machines-that-join-h20-spec-183).

## Context

Section 18.3 of the isolation spec proposed `host invite`, `host join`, `host leave` and `host add --accept`: versioned base32 invite and reply codes with per-group check characters, a client nonce store, a root-owned join ledger on the host and generated multi-hop SSH configuration. That custom protocol grew to roughly 11,600 lines of Go.

Standard OpenSSH tools and the existing client already cover every part of onboarding a machine from its own console without trust-on-first-use:

- `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` reads the machine's SHA-256 host key fingerprint at its keyboard.
- `ssh-copy-id` (or `authorized_keys`, or Tailscale SSH) installs the laptop's public key.
- `host add <name> <target> --host-key SHA256:…` pins that fingerprint through OpenSSH ([0054](0054-simple-pinned-host-keys.md)) and records host trust with `--trusted` ([0062](0062-simple-host-trust.md)).
- `ProxyJump` in `~/.ssh/config` or a file passed to `--ssh-config` handles multi-hop routes, with forwarding disabled on every hop ([0034](0034-ssh-options-on-the-command-line.md)).

The one gap is preparing a dedicated, restricted Linux login account with a hardened `sshd` drop-in and an exact undo script.

## Options

1. Build the custom `host invite`, `host join`, `host leave` and `host add --accept` protocol of isolation spec 18.3, adapted to `trusted` from 0062.
2. Drop those four commands. Document the OpenSSH, Tailscale SSH and `ProxyJump` onboarding flows in a how-to guide, and add `host add <name> --account-script print` to print a reviewable, idempotent Linux account, `sshd` drop-in and exact undo script in the same shape as `--root-step print`.

## Decision

Option 2.

- **No invite or join commands.** There are no `host invite`, `host join`, `host leave` or `host add --accept` commands, and no generated multi-hop SSH configuration. The laptop still starts every connection.
- **Console trust via OpenSSH.** To add a machine from its own keyboard without trust-on-first-use, read its fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, copy the laptop's public key with `ssh-copy-id` (or use Tailscale SSH), and run `simstim host add <name> <user>@<addr> --host-key SHA256:…`.
- **Multi-hop via `ProxyJump` in `ssh_config`.** Hosts behind a jump box use standard `ProxyJump` entries in `~/.ssh/config` or a file passed with `--ssh-config`. The existing generated wrapper hardens both the jump hop and the destination.
- **Dedicated restricted Linux account via `--account-script print`.** `simstim host add <name> [<user>@<addr>] --account-script print` prints a strict POSIX `/bin/sh` script on stdout (with its SHA-256 digest and usage note on stderr) and exits without connecting or writing client state. When run as root on the target Linux host, the script:
  - checks for `sshd`, `Include /etc/ssh/sshd_config.d/*.conf` and any supplied raw `.pub` key before changing anything;
  - records initial state once under root-owned `/var/lib/simstim/account/<account>/` and writes an exact `undo.sh` before mutating the host;
  - creates the passwordless account (or reuses an existing non-root account), installs the key with `restrict,pty,port-forwarding`, writes `/etc/ssh/sshd_config.d/00-simstim.conf` (or `00-simstim-<account>.conf` for custom accounts) with `AuthenticationMethods publickey`, `AllowTcpForwarding local`, `AllowStreamLocalForwarding local`, `PermitListen none`, `PermitTunnel no`, `AllowAgentForwarding no`, `X11Forwarding no` and `PermitUserRC no`;
  - verifies syntax with `sshd -t` and effective settings with `sshd -T -C user=<account>,host=localhost,addr=127.0.0.1` (rolling back the drop-in if either fails), reloads `sshd` if running, enables systemd linger when active, and prints the host's `SHA256:` fingerprint;
  - stays idempotent on re-runs and reverses only the changes it made when `sudo sh /var/lib/simstim/account/<account>/undo.sh` runs.

## Consequences

- Good, because roughly 11,600 lines of custom code-encoding, nonce-store, ledger and multi-hop machinery never need to be built or maintained.
- Good, because users who already know `ssh-keygen`, `ssh-copy-id`, Tailscale SSH and `ProxyJump` reuse the same tools without learning a new invite protocol.
- Good, because administrators who want an isolated login account get a short, auditable shell script with an exact undo.
- Bad, because setting up a machine from its own console takes two or three standard OpenSSH commands instead of a single check-charactered code pair.
