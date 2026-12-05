# Restart a host

Use this guide before a kernel update, VM resize or maintenance reboot so no new sandboxes start on the host while you wrap up running work. Draining keeps active sessions alive, refuses new sandboxes until you clear the mark, and lets `host restore` bring sessions back after the reboot even while the host is still drained.

![Drain the host with drain=reboot so new sandboxes are refused while running sessions finish, reboot while the drain mark stays on disk, check health with host doctor, then reopen with drain=off.](../images/host-drain-reboot.svg)

## 1. Drain the host

Set a drain reason on the host:

<!-- test: help (sets a host setting) -->
```sh
simstim host set my-server drain=reboot
```

```text
my-server: draining (reboot).
```

This writes `~/.local/state/simstim/drain.json` on the host and appends a record to `~/.local/state/simstim/drain.log`. While the mark is present:

- New walled sandboxes on `my-server` are refused with `draining`.
- Sessions already running on `my-server` keep running.
- `host doctor`, `host show`, `host ls` (from the cached health summary) and the launcher show `draining (reboot)`.

## 2. Finish or stop running sessions

Check what is running on the host:

<!-- test: help (lists sessions on one host) -->
```sh
simstim ls --host my-server
```

Wait for active turns to finish, or stop sessions cleanly so their files, worktrees, caches and conversations stay on disk:

<!-- test: help (stops a session) -->
```sh
simstim stop my-server/app
```

## 3. Restart the host

Restart the machine through your normal admin path (for example, `ssh my-server sudo reboot`). The drain mark stays on disk across the restart, so no new sandboxes start on the host before you check it.

## 4. Check health and restored sessions

When the host comes back, `simstim-restore.service` (when linger is on) or `simstim host restore my-server` skips the drain check and brings eligible sessions back ([restore after a reboot](restore-after-reboot.md)).

Run `host doctor` to confirm that the reboot notice cleared and that every wall driver and health item is clean:

<!-- test: help (checks host health) -->
```sh
simstim host doctor my-server
```

`host doctor` and `host show` report structured health items (also under `health` in `--json`), including:

| Item | Severity | Meaning |
| --- | --- | --- |
| `drain` | `blocks_new` | The host is draining (`drain.json` is set) or being purged. |
| `disk-low` | `warn` / `blocks_new` | Free space is below 10 % or below twice the largest stored image (`warn`), or below one stored image (`blocks_new`). |
| `level-drift` | `blocks_new` | The live sandbox level dropped below the host's prepared level or floor. |
| `runtime-missing` | `blocks_new` | The host lacks a runtime file named by the client's release manifest. |
| `reboot` | `warn` | `/var/run/reboot-required` exists on the host. |
| `memory-pressure` | `warn` | Host memory pressure (`/proc/pressure/memory` `some avg10`) reached 10 %. |
| `vm-crashed` | `warn` | A microVM session ended with a VMM error in the last 24 hours. |
| `linger` | `warn` | Systemd user linger is off, so sessions stop when you log out. |
| `runtime-eol` | `warn` | A pinned runtime passed its end-of-life date. |
| `advisory` | `warn` | A running session uses a runtime matched by a known advisory. |
| `clock` | `warn` | The host's clock differs from your laptop by more than 5 minutes. |
| `mac-on-battery`, `mac-sleep-on` | `warn` | A local Mac host is on battery power or still has system sleep enabled. |

## 5. Accept new sandboxes again

Clear the drain mark once the host is healthy:

<!-- test: help (clears host drain) -->
```sh
simstim host set my-server drain=off
```

```text
my-server: drain off.
```

This removes `drain.json`, logs the undrain in `drain.log`, and allows new sandboxes on `my-server` again.

## Runtime updates on running sandboxes

When you start a `microvm` or `gvisor` sandbox and the host lacks a small runtime file named by your client's release manifest, the client installs the missing file with one progress line on your own hosts and asks first on shared hosts. Already running sandboxes keep their own runtime until stopped and show `outdated` in `ls`, `show` and the launcher (`exposed` when the older runtime has a known advisory). End them when idle and start new sessions to move onto the updated runtime.

## Next steps

- Bring eligible sessions back automatically after a reboot in [restore after a reboot](restore-after-reboot.md).
- Check host memory caps and admission after resizing a VM in [give a session more memory](memory.md).
