# Give a host the root step

Run a one-time root step when a Linux host has hardware or kernel capabilities your ordinary user account cannot quite open yet — such as `/dev/kvm` access for `microvm` sandboxes, Ubuntu's `bubblewrap` AppArmor profile for `process` walls, or `systemd` linger for surviving SSH logout. Every root step is optional: a host works without one at the strongest sandbox level your user can already run, and every root step leaves a standalone undo script on the host.

![Terminal help for preparing a host, showing options to run, print or skip optional one-time root steps, choose how runtime files download and set the weakest allowed sandbox level.](../images/howto-root-step.svg)

## What a root step never does

- The host helper never runs a root step and never asks for a `sudo` password.
- Your laptop generates the script locally from fixed templates, prints every command, its purpose, its undo command and the script's SHA-256 before anything executes, and runs `sudo` only in your own terminal after you confirm.
- No untrusted string from the host enters the script, aside from your validated login username.
- It never installs packages, starts daemons, opens listening ports or creates setuid binaries.

## Walkthrough: probe a host and print its root step

### 1. Run `host prepare` with `--root-step print`

`simstim host prepare` probes the host's sandbox capabilities, installs or repairs pinned runtime files, offers any needed root step, pins the host's wall floor and boots a short verification sandbox. Using `--root-step print` is the safest way to inspect the script first (or hand it to the machine's administrator):

<!-- test: help (needs a saved host) -->
```sh
simstim host prepare my-server --root-step print
```

On a Linux host that has Intel VT-x hardware (`/dev/kvm`) where your user is not yet in the `kvm` group, `host prepare` prints the probe, writes the script with its SHA-256, and verifies the strongest wall available right now (`gvisor`):

```text
Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✕ /dev/kvm not open to me (crw-rw---- root kvm)
    Try: sudo usermod -aG kvm me (then reboot or restart your login session)
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  ✓ 35.6 GiB free in ~/.local/share/simstim, ext4
  – checkpoints: off, ext4 cannot clone files (use XFS with reflinks or Btrfs)
  Level now: gvisor.

The root step needs the machine's owner. It is in ./simstim-root-my-server.sh (SHA-256 fb54cf8a88f2).
  Ask them to run: sudo sh ./simstim-root-my-server.sh
  ✓ gvisor walls ready: a test sandbox booted in 1.1s and was deleted

my-server is ready. Floor: gvisor. Start a session with `simstim run --host my-server claude`, or run `simstim`.
```

### 2. Run, print or skip on demand

Both `host prepare` and `host add` accept `--root-step`:

<!-- test: help (needs a saved host) -->
```sh
simstim host prepare my-server
simstim host prepare my-server --root-step run
simstim host prepare my-server --root-step skip
```

How each mode behaves:

- **`run`:** displays the full script and its SHA-256, then executes `/usr/bin/sudo /bin/sh -c …` over SSH with a TTY so you type your password directly into `sudo`. On an untrusted or shared host, it asks you to type the host's exact name first, and refuses with exit code `5` when input is off or `--yes` is set. On a trusted host with `--yes`, `run` proceeds only when passwordless `sudo` is already configured.
- **`print`:** writes `./simstim-root-<host>.sh` (mode `0600`) on your laptop and prints its SHA-256 and `sudo sh …` command for the machine's owner to audit and run from a root console. This is the default on untrusted hosts, on hosts without `sudo`, and on hosts where sandboxes have already run.
- **`skip`:** changes nothing as `root` and keeps the host's current sandbox level.

## Steps the script can include

| Step ID | What it changes | Scope |
| --- | --- | --- |
| `kvm-acl` | Grants your login user immediate read/write ACL access on `/dev/kvm` (`setfacl -m u:<user>:rw /dev/kvm`). | Your user |
| `kvm-group` | Adds your login user to the `kvm` group (`usermod -aG kvm <user>`) so `/dev/kvm` access survives reboots. | Your user |
| `userns-apparmor` | Loads Ubuntu's distribution `bwrap-userns-restrict` AppArmor profile when Ubuntu restricts unprivileged user namespaces. | Machine-wide |
| `linger` | Keeps your `systemd` user manager running after SSH logout (`loginctl enable-linger <user>`). | Your user |
| `slots` | Optional (`--separate-accounts` only; not available in release builds yet): creates 16 system slot accounts (`simstim-s00`..`simstim-s15`), adds them to `kvm` (plus `/dev/nitro_enclaves` ACL and udev entries when present) and creates the root-owned store and state folders under `/var/lib/simstim`. | Machine-wide |
| `launcher` | Optional (`--separate-accounts` only; not available in release builds yet): installs the static, signed root-owned slot launcher and one argument-less `sudoers` line. | Your user |

## Undo a root step

Before making any change, the script writes a root-owned executable undo script to `/var/lib/simstim/root-steps/<user>/undo.sh` (mode `0700`) and logs each applied step in `/var/lib/simstim/root-steps/<user>/applied.json` (mode `0644`). Later root steps prepend their undo commands ahead of earlier ones so everything reverses cleanly in order.

The machine's owner can reverse all changes at any time without needing the client:

<!-- test: skip (run by the machine owner as root on the host) -->
```sh
sudo sh /var/lib/simstim/root-steps/<user>/undo.sh
```

Removing a host with `simstim host rm my-server --purge` also offers to run or print the recorded undo script ([uninstall](uninstall.md)).

## Optional separate accounts (`--separate-accounts`)

> [!NOTE]
> Separate accounts are not available in release builds yet. The slot launcher (`simstim-launch`) ships separately from the client's embedded runtime manifest while waiting for an outside security review, so passing `--separate-accounts` on a release binary fails with `launcher_unavailable`. Leave `--separate-accounts` off for release installs, or build from source with a launcher manifest to test it.

By default, a microVM's virtual machine monitor (VMM) runs inside a jail under your own login account. In a source build wired with a launcher manifest, adding `--separate-accounts` to `host prepare` (or `host add`) includes the optional `slots` and `launcher` steps so every microVM runs under its own dedicated Linux slot account from a read-only runtime store owned by `root` ([decision 0043](../contributing/decisions/0043-separate-accounts-for-sandboxes.md)):

<!-- test: help (needs a saved host) -->
```sh
simstim host prepare my-server --separate-accounts --root-step print
```

What `slots` and `launcher` install:

1. **Sixteen system slot accounts (`slots`)** named `simstim-s00` through `simstim-s15` (`--system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin`), added to the `kvm` group (and granted `/dev/nitro_enclaves` ACL and udev rules where that device exists). Each running microVM claims one slot through a root-held `flock` lease until its VMM exits; a 17th concurrent sandbox is refused with `no_room`.
2. **A root-owned runtime store and VM state tree (`slots`)** under `/var/lib/simstim/`:
   - `/var/lib/simstim/store/sha256/<digest>` (`root:root`, mode `0555` for executables and `0444` for kernels and disk images), staged through `/var/lib/simstim/store/incoming/` (`root:root`, mode `0700`) only after the launcher verifies exact byte size and SHA-256.
   - `/var/lib/simstim/slots/`, `/var/lib/simstim/sessions/` and `/var/lib/simstim/vms/` (`root:root`, mode `0755`). Each session's VM folder is mode `02770` owned by its slot UID and the caller's primary GID so the supervisor can talk to VMM sockets while the slot account cannot read your home folder, SSH keys or any other session's disk.
3. **A static, root-owned launcher binary (`launcher`)** at `/usr/local/libexec/simstim/launch` (`root:root`, mode `0755`). `host prepare` stages the architecture-matched binary from the release manifest into a root-owned temporary file inside `/usr/local/libexec/simstim`, checks its SHA-256 there and renames it atomically. It takes zero command-line arguments, reads at most `64 KiB` of strict JSON on stdin, and handles `store`, `prune`, `slots`, `prepare`, `start`, `kill`, `copy`, `destroy` and `update`. On `start`, it enforces strict user, PID, mount, IPC, UTS and network namespaces plus seccomp (never falling back to a weaker jail), confirms cgroup vacancy and checks that no process of that slot UID survives before launching the VMM in a child sub-cgroup under the caller's session unit.
4. **One argument-less `sudoers` rule (`launcher`)** in `/etc/sudoers.d/simstim-<user>` (`root:root`, mode `0440`), validated with `visudo -cf` before moving into place:

```text
<user> ALL=(root) NOPASSWD: /usr/local/libexec/simstim/launch ""
```

The trailing `""` instructs `sudo` to reject any command-line argument.

5. **Signed self-updates verified in Go.** The `update` request replaces `/usr/local/libexec/simstim/launch` only when the release signing key signed `launch-<arch>.json` in the `simstim-launch` SSHSIG namespace (verified in Go via `github.com/hiddeco/sshsig`, never shelling out to `ssh-keygen`), the envelope specifies role `launch`, the current architecture, a strictly newer semantic version and the exact SHA-256 of the uploaded binary. Candidate binaries are never executed before replacement, and any refusal leaves the existing binary untouched.
6. **Sudoers-first multi-user undo.** Because `slots` applies before `launcher`, `undo.sh` reverses them in order: it removes `/etc/sudoers.d/simstim-<user>` first, then removes `/usr/local/libexec/simstim/launch`, Nitro slot grants, the 16 slot accounts and `/var/lib/simstim/{store,slots,sessions,vms}` only when no other users' `simstim-*` sudoers files remain.

When both `slots` and `launcher` are installed from a source build with a launcher manifest, `host show`, `host prepare` and `show` display the wall level as `microvm (own account)`. Separate accounts are not available in release builds yet while the launcher waits for an outside security review.

## Next steps

- [Add a host](add-a-host.md) for the full `host add` and `host upgrade` workflow.
- [Sandboxes](sandboxes.md) to compare `process`, `gvisor` and `microvm` isolation guarantees.
- [Uninstall or remove a host](uninstall.md) to cleanly purge a host and reverse its root step.
