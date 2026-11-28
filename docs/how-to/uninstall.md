# Uninstall

## From each host

Stop your sessions first (`simstim ls`, then `simstim rm <host>/<session>`). Then, on the host:

<!-- test: skip (removes the helper from the host) -->
```sh
systemctl --user disable --now simstim-restore.service
rm -f ~/.config/systemd/user/simstim-restore.service
systemctl --user revert simstim.slice
rm -rf ~/.local/share/simstim ~/.local/state/simstim ~/.config/simstim/alerts.toml
```

`systemctl --user revert` removes the memory limit that the helper put on the sessions' slice ([memory](memory.md)). Removing `~/.local/share/simstim` also deletes downloaded sandbox runtimes, cached OCI session images and the read-only agents disk.

Linger, which `host add` turned on, stays on; `loginctl disable-linger` turns it off if nothing else needs it.

## From the laptop

Forget a saved host (or delete a machine created with `host add --local` or `host create`, which also unregisters `limactl autostart` for Lima VMs) first:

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
