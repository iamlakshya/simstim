# Rewind a microvm session to a checkpoint

Use checkpoints when you want a fast safety net for a `microvm` session — so if an agent heads down a dead end or breaks a build, you can roll the entire session disk and conversation back to an earlier turn in seconds. MicroVM sandboxes running on a copy-on-write **reflink** filesystem (a filesystem such as XFS with reflinks enabled or Btrfs that can clone a file instantly by sharing unchanged disk blocks) save a checkpoint automatically after every finished agent turn.

![Fork copies a walled session into independent children, while microVM checkpoints clone the session disk after each finished turn so rewind can restore an earlier state.](../images/fork-and-checkpoints.svg)

## Walkthrough: check support and rewind a session

### 1. Check whether checkpoints are active on your host

Inspect a host or running session with `host show` or `show`:

<!-- test: help (needs a running microvm session) -->
```sh
simstim show my-server/auth-fix
```

On an ext4 host (which cannot perform copy-on-write clones), `show` reports why checkpoints are off:

```text
auth-fix on my-server
  ID              pb2fdni6
  Agent           shell
  Folder          /work
  State           working (from start)
  Memory          367 of 512 MiB
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Attach          simstim attach my-server/pb2fdni6
```

If you run `rewind` on an ext4 host, it explains the same reason and points you to `host show`:

```text
Error: checkpoints are off on my-server: ext4 cannot clone files.

Try: simstim host show my-server
```

On an XFS (with reflinks) or Btrfs host, checkpoints turn on automatically for every `microvm` session with no extra setup.

### 2. List checkpoints and restore an earlier turn

List the saved checkpoints for a session, pick the number you want to restore, or undo a rewind by restoring checkpoint `1`:

<!-- test: help (needs a running microvm session) -->
```sh
simstim rewind my-server/auth-fix --list
simstim rewind my-server/auth-fix 2
simstim rewind my-server/auth-fix 1 -y   # undo the last rewind
```

## Where checkpoints work

Checkpoints run only on `microvm` sandboxes (`--wall microvm`) whose session folder sits on a Linux filesystem that accepts `FICLONE` copy-on-write reflinks. Rather than guessing from the filesystem name, the supervisor tests `FICLONE` directly inside the session folder.

On filesystems without reflinks (such as ext4), checkpoints stay off. `simstim host show <host>`, `simstim ls` and `simstim show` display `checkpoints: off, ext4 cannot clone files`, and `rewind` exits with `rewind_off`.

## How checkpoints are taken

After the agent finishes a turn, the supervisor runs five steps:

1. Skips if a checkpoint was already saved within the last 30 seconds.
2. Skips if host free disk space is below `sandbox.disk_max` and marks the session `checkpoints paused: low disk`.
3. Freezes the guest's session filesystem (`FIFREEZE`, protected by a 5-second automatic thaw watchdog), clones `disk.img` into `checkpoints/<UTC time>.disk` using `FICLONE`, writes a JSON sidecar holding the claimed git branch heads and each session's trusted agent conversation ID, and thaws the filesystem (`FITHAW`).
4. Keeps the newest `sandbox.checkpoints` pairs (default `10`) and deletes older ones.
5. Writes a `checkpoint` entry to the session's trusted audit log (`simstim policy log --in <host>/<session>`).

Change how many checkpoints to keep in `config.toml`, `hosts.toml`, a profile or repository section, or for one session with `--set sandbox.checkpoints=<n>`. Set `0` to turn checkpoints off:

```toml
[sandbox]
checkpoints = 10
```

## What `rewind` does

When you run `simstim rewind <host>/<session> <n>`:

1. Displays the chosen checkpoint's timestamp and every git branch whose head differs from the current session, then asks before making changes (pass `-y` in scripts).
2. Stops the sandbox cleanly.
3. Clones the current session disk as checkpoint `1` first (keeping all older checkpoints until the swap completes), so running `simstim rewind <host>/<session> 1` undoes the rewind cleanly.
4. Replaces `disk.img` atomically with a reflink clone of the chosen checkpoint, then prunes any checkpoints beyond the retention count.
5. Restores each session's agent conversation ID from the checkpoint's trusted sidecar — without altering the list of already-pulled commits — and restarts the sandbox using the agent's resume command.
6. Writes a `rewind` entry to the session's trusted audit log.

If the session originally started with secrets that `hosts.toml` does not grant to the host automatically, pass `--secret <NAME>` to `rewind` just as you would for [`resume`](restore-after-reboot.md).

## Next steps

- [Fork a sandboxed session](fork.md) to branch an existing session into two or more independent experiments instead of rolling back.
- [Pull work back from a session](pull.md) to bring verified commits back to your laptop.
- [Sandboxes](sandboxes.md) to learn how `microvm` walls manage session disks and limits.
