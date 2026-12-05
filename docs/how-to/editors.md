# Open a session in an editor, scp, sftp or rsync

Use `simstim open` or `simstim ssh-config` when you want to inspect code, step through diffs or sync folders inside a running session using VS Code, Cursor, Zed or familiar SSH tools (`ssh`, `scp`, `sftp`, `rsync`). No SSH daemon listens inside the sandbox — the client terminates SSH right on your laptop and streams traffic over the session's own link.

![Diagram showing how editors and standard file tools connect to a sandboxed workspace through a local SSH proxy on your laptop, so no SSH server needs to run inside the sandbox.](../images/files-in-and-out.svg)

## Walkthrough: set up SSH and open a session in your editor

### 1. Open a session directly in VS Code, Cursor or Zed

Run one command pointing at any running session:

<!-- test: help (needs a running session and editor) -->
```sh
simstim open my-server/auth-fix
```

Pass `--editor` to pick an editor for one run, or set a default under `[sessions]` in `~/.config/simstim/config.toml`:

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

When neither `--editor` nor `[sessions] editor` is set, `simstim open` chooses the first installed CLI it finds on `PATH` in the order `code`, `cursor`, `zed`. In the launcher, highlight a running session and press `o` (or run `session: open in editor` from `Ctrl+O`).

If `*.simstim` SSH configuration is not yet installed, `simstim open` asks before running `ssh-config` (pass `-y` or `--yes` to accept without prompting). The first time you run `open` on a laptop, it also prints a one-time reminder about remote editor extensions on untrusted repositories.

Under the hood, `open` launches:

- **VS Code / Cursor:** `<editor> --remote ssh-remote+<id>.<host>.simstim <workspace>`
- **Zed:** `zed ssh://<id>.<host>.simstim<workspace>`

### 2. Or set up SSH configuration directly for all SSH tools

Run `simstim ssh-config` on its own when you want `<session>.<host>.simstim` ready for editors, `ssh`, `scp`, `sftp` and `rsync`:

![Terminal output setting up SSH for editors: the client confirms the configuration is ready, prints a safety reminder for VS Code and Cursor, and shows the generated local proxy rule.](../images/howto-ssh-config.svg)

<!-- test: help (edits ~/.ssh) -->
```sh
simstim ssh-config
```

`ssh-config` creates `~/.ssh/simstim/config` and `~/.ssh/simstim/known_hosts` with a per-laptop Ed25519 host key, and asks before prepending `Include ~/.ssh/simstim/config` to `~/.ssh/config` (pass `-y` or `--yes` to skip the prompt). Run `simstim ssh-config --remove` at any time to undo both cleanly.

Because SSH ends inside the client process on your laptop, no SSH daemon listens inside the session. Only interactive shells, `exec`, `subsystem sftp` (`github.com/pkg/sftp`) and loopback `direct-tcpip` forwards are permitted. Agent forwarding (`-A`), X11 (`-X`), reverse forwards (`-R`), `SendEnv`, Unix socket forwards and non-loopback forwards are refused cleanly so no client hangs.

## Stopped sandboxes, port forwards and visibility

- **Automatic wake:** connecting over SSH wakes a stopped sandbox automatically, just like `attach`.
- **Port forwards require a grant:** on a walled session, SSH `direct-tcpip` forwards (`ssh -L` or an editor's built-in port forwarding) can reach only loopback ports that already have an active port grant. Unapproved ports are refused with a hint naming `simstim policy allow port`; grant a port first with [`simstim forward`](ports.md) or `simstim policy allow port`.
- **Audit and idle protection:** every SSH connection to a walled sandbox logs `ssh_open` and `ssh_close` in the session's `audit.jsonl`, keeps `idle_stop` from putting the sandbox to sleep while you edit, and shows `ssh` on the session's row (`[ssh]` in `ls`, `SSH` in `show`, and in the launcher) while active.

## Use plain SSH tools

Once `ssh-config` is installed, standard tools connect by session and host name:

<!-- test: skip (needs a running session) -->
```sh
ssh auth-fix.my-server.simstim
scp ./data.csv auth-fix.my-server.simstim:data.csv
sftp auth-fix.my-server.simstim
rsync -av ./dir/ auth-fix.my-server.simstim:dir/
```

## Editor settings for walled sessions

When a session uses a restricted network policy (`balanced` or `locked`), tell your editor to upload its remote server binary from your laptop over SSH instead of downloading it from the internet inside the sandbox:

- **VS Code and Cursor:** set `"remote.SSH.localServerDownload": "always"` in your user settings.
- **Zed:** enable `upload_binary_over_ssh` in your Zed settings.

> **Warning:** VS Code and Cursor run a remote extension host whose remote side can run commands on your laptop by design. For a repository you do not trust, use plain `ssh`, `scp`, `sftp` or [`simstim cp`](copy-files.md), or open the editor in restricted mode.

## Next steps

- [Copy files in and out of a session](copy-files.md) for quick checked file transfers without configuring SSH or an editor.
- [Forward a port from a session](ports.md) to grant loopback ports for web previews and editor port forwarding.
- [Pull work back from a session](pull.md) to bring reviewed git commits back to your local clone.
