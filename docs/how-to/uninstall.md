# Uninstall

## From a host

Remove everything simstim put on a host with one command:

<!-- test: help (needs a saved host) -->
```sh
simstim host rm my-server --purge
```

The command asks you to type the host's name before it changes anything. Pass `--confirm my-server` in a script when input is off.

`host rm --purge`:

1. Refuses while a session is working, or while a worktree has uncommitted or unpushed work or a sandbox has unpulled commits, unless you pass `--force`.
2. Stops and deletes every session on the host while blocking new starts.
3. Disables and removes the restore and idle systemd user units, and reverts `simstim.slice`.
4. Undoes changes the helper recorded in `footprint.json` (newest first), such as linger and terminfo entries that it added.
5. Removes `~/.local/share/simstim`, `~/.local/state/simstim`, `~/.config/simstim` and the runtime socket folder.
6. Runs, prints or skips the undo script for any recorded root step (`--root-step run|print|skip`).
7. Lists any agent login files on the host and asks whether to delete them (default no; pass `--delete-logins` to delete them without asking).
8. Compares your shell startup files, `~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.config/systemd/user/` and `crontab -l` with the baseline saved when you added the host, and prints any unexplained changes.
9. Leaves your SSH key in `~/.ssh/authorized_keys`, lists any configured secrets to rotate, and forgets the host from `hosts.toml`.

If a purge stops part way, run `simstim host rm my-server --purge` again. It skips steps that already finished and never reinstalls the helper.

A wipe is best effort. Deleted files can stay on SSDs and copy-on-write file systems, and a secret already sent to a host cannot be recalled.

## From a host you cannot reach

If the client can no longer reach the host, remove the host files directly on the host after stopping your sessions:

<!-- test: skip (removes the helper from the host) -->
```sh
systemctl --user disable --now simstim-restore.service
rm -f ~/.config/systemd/user/simstim-restore.service
systemctl --user disable --now simstim-idle.timer
rm -f ~/.config/systemd/user/simstim-idle.timer ~/.config/systemd/user/simstim-idle.service
systemctl --user daemon-reload
systemctl --user revert simstim.slice
rm -rf ~/.local/share/simstim ~/.local/state/simstim ~/.config/simstim
```

`systemctl --user revert` removes the memory limit that the helper put on the sessions' slice ([memory](memory.md)). Removing `~/.local/share/simstim` also deletes downloaded sandbox runtimes, cached OCI session images and the read-only agents disk.

Linger stays on until you turn it off with `loginctl disable-linger` (if nothing else needs it). Then forget the host on your laptop with `simstim host rm my-server`.

## From the laptop

Forget any remaining saved hosts, or delete a machine created with `host add --local` or `host create` (which also unregisters `limactl autostart` for Lima VMs):

<!-- test: help (needs a saved host) -->
```sh
simstim host rm my-server
simstim host rm dev --destroy
```

If you ran `simstim ssh-config` for editors or file tools, remove the generated files under `~/.ssh/simstim/` and the `Include` line from `~/.ssh/config`:

<!-- test: help (edits ~/.ssh) -->
```sh
simstim ssh-config --remove
```

Then remove the client and its local files:

<!-- test: skip (removes the client) -->
```sh
rm -f ~/.local/bin/simstim
rm -rf ~/.config/simstim ~/.cache/simstim ~/.local/state/simstim
```

If you never ran `simstim ssh-config`, the client never edited `~/.ssh/config`.
