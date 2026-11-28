# Use SSH keys in a sandbox

A walled session starts with no SSH agent and never gets your laptop's own SSH agent. When an agent needs to push to a git remote over SSH, name a dedicated deploy key in `config.toml` with `kind = "ssh-key"`. The supervisor keeps the private key in memory only and serves a restricted SSH agent to the sandbox over `/run/simstim/ssh-agent.sock`. The private key never enters the sandbox.

## Define an SSH key secret

In `config.toml` on your laptop (`simstim config path` prints where it is), add a `[secrets.NAME]` table with `kind = "ssh-key"` and a `run` command that prints an unencrypted OpenSSH or PEM private key:

```toml
[secrets.DEPLOY_KEY]
run = "op read op://dev/repo/deploy-key"
kind = "ssh-key"
on_hosts = ["my-server"]
```

Use a deploy key scoped to one repository rather than a personal key. The egress process cannot inspect an SSH stream, so HTTP push-door branch limits do not apply over SSH.

## Allow the SSH host in narrowed network policies

Under the default `open` preset, every public host and port — including `github.com:22`, and private LAN hosts when `network.lan = true` — is already allowed outside the always-refused ranges, host interfaces, direct model API hosts and explicit denies ([network policy](policy.md)). If you narrow a session to `sandbox.preset = "balanced"` or `"locked"`, or set `network.lan = false` for a git server on your LAN, add a `[network]` allow rule for the server and port 22:

```toml
[network]
allow = ["github.com:22"]
```

Inside a process or gVisor sandbox, guest init writes a minimal `~/.ssh/config` (when none exists) that tunnels `ssh` through the sandbox's loopback proxy via `simstim-host proxy-connect`, so SSH traffic obeys the session's egress policy.

## Give keys to sessions

You can name keys at three layers, from broadest to narrowest:

1. **Every walled session** in `config.toml`:

   ```toml
   [sandbox]
   ssh_keys = ["DEPLOY_KEY"]
   ```

2. **One host** in `hosts.toml` (use `!NAME` to drop an inherited key):

   ```toml
   [[host]]
   name = "my-server"
   ssh = "my-server"
   trusted = true

   [host.sandbox]
   ssh_keys = ["!DEPLOY_KEY", "SERVER_DEPLOY_KEY"]
   ```

Or pass a key for one session on the command line:

<!-- test: help (needs a host and a key) -->
```sh
simstim new my-server --wall process --ssh-key DEPLOY_KEY --agent claude
```

`simstim show` lists active keys as `ssh-key: DEPLOY_KEY`.

## Trust and grant checks

Before running a key's `run` command or sending any key to a host, the client checks whether the host is allowed to hold it:

- An untrusted host (`trusted = false`, the default) is refused with exit code `5` unless `[secrets.NAME].on_hosts` lists that host.
- If `on_hosts` is set on a key, only the listed hosts may receive it, even when other hosts are marked `trusted = true`.

Passing a non-`ssh-key` secret to `--ssh-key` or `sandbox.ssh_keys` fails with `ssh_key_kind`. Passing an `ssh-key` secret to `--secret` or `--expose` is also refused so private keys never enter the sandbox environment.

## What the sandbox agent allows

Inside the sandbox, `SSH_AUTH_SOCK` points to `/run/simstim/ssh-agent.sock`. The supervisor's agent:

- Lists only the named keys (`ssh-add -L`).
- Signs requests with those keys and writes an `ssh_sign` line to the session's audit log with the key's SHA-256 fingerprint and, when OpenSSH sends `session-bind@openssh.com`, the verified server host key fingerprint.
- Refuses requests to add, remove or lock keys (`ssh-add -D`, `ssh-add -x`) and refuses every agent extension other than `session-bind@openssh.com`.
- Zeroes private key material in memory when the supervisor stops.

Your laptop's own SSH agent is never forwarded to any host ([decision 0034](../contributing/decisions/0034-ssh-options-on-the-command-line.md)) and never enters a sandbox; opt-in agent forwarding for unwalled sessions (`new --ssh-agent`) is deferred to a later release.
