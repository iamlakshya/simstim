# Rewind a microvm session to a checkpoint

MicroVM sandboxes on a filesystem that supports copy-on-write reflinks (such as XFS with reflinks or Btrfs) save a disk checkpoint after each finished agent turn. You can list checkpoints and restore an earlier disk state with `rewind`.

<!-- test: help (needs a running microvm session) -->
```sh
simstim rewind my-server/auth-fix --list
simstim rewind my-server/auth-fix 2
simstim rewind my-server/auth-fix 1 -y   # undo the last rewind
```

## Where checkpoints work

Checkpoints run only on microVM sandboxes (`--wall microvm`) whose session folder sits on a filesystem that accepts Linux `FICLONE` reflinks. The supervisor tests `FICLONE` in the session folder rather than guessing from the filesystem name.

On filesystems without reflinks (such as ext4), checkpoints stay off. `simstim host show <host>`, `ls` and `show` say why (`checkpoints: off, ext4 cannot clone files`), and `rewind` fails with `rewind_off`.

## How checkpoints are taken

When the agent finishes a turn, the supervisor:

1. Skips if a checkpoint was already saved in the last 30 seconds.
2. Skips if host free space is below `sandbox.disk_max` and marks the session `checkpoints paused: low disk`.
3. Freezes the guest's session filesystem with `FIFREEZE` and a 5-second auto-thaw watchdog, clones `disk.img` into `checkpoints/<UTC time>.disk` via `FICLONE`, writes a JSON sidecar with the claimed git branch heads and each session's trusted conversation ID, and thaws with `FITHAW`.
4. Keeps the newest `sandbox.checkpoints` pairs (default `10`) and removes older ones.
5. Writes a `checkpoint` entry in the session's trusted audit log (`policy log --in <host>/<session>`).

Configure how many checkpoints to keep in `config.toml`, `hosts.toml`, a profile or repository section, or with `--set sandbox.checkpoints=<n>`. Set `0` to turn checkpoints off:

```toml
[sandbox]
checkpoints = 10
```

## What `rewind` does

`simstim rewind <host>/<session> <n>`:

1. Shows the chosen checkpoint's time and every git branch whose head differs from the current session, then asks before changing anything (skip with `-y` for scripts).
2. Stops the sandbox cleanly.
3. Clones the current session disk as a new checkpoint first (keeping every existing checkpoint until the swap finishes), so `simstim rewind <host>/<session> 1` undoes the rewind.
4. Replaces `disk.img` atomically with a reflink clone of the chosen checkpoint, then prunes excess checkpoints.
5. Restores each session's agent conversation ID from the checkpoint's trusted sidecar without touching the list of already-pulled commits, and starts the sandbox again with the agent's resume command.
6. Writes a `rewind` entry in the session's trusted audit log.

If the session started with secrets that `hosts.toml` does not grant automatically to the host, pass `--secret <NAME>` to `rewind` just as you would for [`resume`](restore-after-reboot.md).
