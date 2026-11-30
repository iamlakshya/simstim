# Open a session in an editor, scp, sftp or rsync

Open a running session in VS Code, Cursor or Zed with one command:

<!-- test: help (needs a running session and editor) -->
```sh
simstim open my-server/auth-fix
```

Pass `--editor` to choose an editor for one run, or set a default in `config.toml`:

<!-- test: help (needs a running session and editor) -->
```sh
simstim open my-server/auth-fix --editor cursor
simstim open - --editor zed
```

```toml
# ~/.config/simstim/config.toml
[sessions]
editor = "code"   # code | cursor | zed
```

Without `--editor` or `[sessions] editor`, `simstim open` picks the first installed launcher it finds on your `PATH` in the order `code`, `cursor`, `zed`. In the launcher, select a running session and press `o` (or run `session: open in editor` from `Ctrl+O`).

If your SSH configuration for `*.simstim` is not set up yet, `simstim open` asks before running the `ssh-config` setup (pass `-y` or `--yes` to skip the question). The first time you run `open` on a laptop, it prints a one-time notice about remote editor extensions and untrusted repositories.

For VS Code and Cursor, `open` runs `<editor> --remote ssh-remote+<id>.<host>.simstim <workspace>`. For Zed, it runs `zed ssh://<id>.<host>.simstim<workspace>`.

## Set up SSH configuration directly

You can also set up the SSH `ProxyCommand` block on its own so editors and standard file tools can connect to any session as `<session>.<host>.simstim`:

<!-- test: help (edits ~/.ssh) -->
```sh
simstim ssh-config
```

This writes `~/.ssh/simstim/config` and `~/.ssh/simstim/known_hosts` with a per-laptop Ed25519 host key, and asks before adding `Include ~/.ssh/simstim/config` to the top of `~/.ssh/config` (pass `-y` or `--yes` to add it without asking). Run `simstim ssh-config --remove` to undo both.

SSH ends in the client on your laptop, so no SSH daemon listens in the session. Only interactive shells, `exec`, `subsystem sftp` (`github.com/pkg/sftp`), and loopback `direct-tcpip` forwards are allowed. Agent forwarding (`-A`), X11 (`-X`), reverse port forwarding (`-R`), `SendEnv`, Unix socket forwards and non-loopback forwards are refused with a reply so no client hangs.

## Stopped sandboxes, ports and visibility

- **Waking:** connecting over SSH wakes a stopped sandbox automatically, just like `attach`.
- **Port forwards:** on a walled session, SSH `direct-tcpip` forwards (`ssh -L` or an editor's port forward) only reach loopback ports that already have an active port grant. A port without a grant is refused with a hint naming `simstim policy allow port`. Grant a port first with [`simstim forward`](ports.md) or `simstim policy allow port`.
- **Visibility and audit:** each SSH connection to a walled sandbox writes an `ssh_open` line (and `ssh_close` when it ends) to the session's `audit.jsonl`, keeps `idle_stop` from stopping the sandbox while you are editing, and shows `ssh` on the session's row in the launcher (`[ssh]` in `ls`, `SSH` in `show`) while open.

## Plain tools

Once `ssh-config` is set up, standard SSH tools work unchanged:

<!-- test: skip (needs a running session) -->
```sh
ssh auth-fix.my-server.simstim
scp ./data.csv auth-fix.my-server.simstim:data.csv
sftp auth-fix.my-server.simstim
rsync -av ./dir/ auth-fix.my-server.simstim:dir/
```

## Editor settings for walled sessions

- **VS Code and Cursor:** set `"remote.SSH.localServerDownload": "always"` so the editor uploads its server over SFTP even when a session's network policy is narrowed (`balanced` or `locked`).
- **Zed:** enable `upload_binary_over_ssh` in your Zed settings.

> [!WARNING]
> VS Code and Cursor run a remote extension host that can execute commands on your laptop by design. For a repository you do not trust, use plain `ssh`, `scp`, `sftp` or [`cp`](copy-files.md), or open the editor in restricted mode.
