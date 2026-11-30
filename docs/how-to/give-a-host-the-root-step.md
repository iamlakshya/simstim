# Give a host the root step

Every root step is optional. A host works without one, at the strongest sandbox level its account can already open. Running the one-time root step lets a host unlock stronger sandboxes, such as KVM microVMs or Ubuntu process walls, and leaves an undo script on the host.

## What the root step never does

- The host helper never runs a root step, and never prompts for a sudo password.
- The client builds the script locally from fixed templates, shows every command, its reason, its undo and the script's SHA-256 first, and runs `sudo` only in your terminal after you confirm.
- No untrusted string from the host enters the script, apart from your checked login user name.
- The root step never installs a package, starts a daemon, opens a listening port or adds a setuid program.

## Prepare a host and run or print the root step

Run `host prepare` on any saved host to probe its sandbox walls, install or repair the pinned runtime files, offer any optional root step, pin the wall floor and boot a short test sandbox:

<!-- test: help (needs a saved host) -->
```sh
simstim host prepare my-vps
simstim host prepare my-vps --root-step print
simstim host prepare my-vps --root-step run
simstim host prepare my-vps --root-step skip
```

`host add` accepts the same `--root-step run|print|skip` flag when you first connect a host.

How `--root-step` behaves:

- **`run`:** shows the script and its SHA-256, then runs `/usr/bin/sudo /bin/sh -c …` over SSH with a TTY so you type your password directly into `sudo`. On an untrusted or shared host, it asks you to type the host's exact name first, and refuses with exit code `5` when input is off or `--yes` is set. With `--yes` on a trusted host, `run` works only when passwordless `sudo` is already active.
- **`print`:** writes `./simstim-root-<host>.sh` (mode `0600`) on your laptop and prints its SHA-256 and `sudo sh …` command for the machine's owner to inspect and run from a root console. This is the default on untrusted hosts, on hosts without `sudo`, and after sandboxes have already run on that host.
- **`skip`:** leaves the host unchanged and keeps its current sandbox level.

## Steps the script can include

| Step ID | What it changes | Scope |
| --- | --- | --- |
| `kvm-acl` | Grants your login user read/write ACL access on `/dev/kvm` immediately (`setfacl -m u:<user>:rw /dev/kvm`). | Your user |
| `kvm-group` | Adds your login user to the `kvm` group (`usermod -aG kvm <user>`) so access lasts across reboots. | Your user |
| `userns-apparmor` | Loads Ubuntu's distribution `bwrap-userns-restrict` AppArmor profile when Ubuntu restricts unprivileged user namespaces. | Machine-wide |
| `linger` | Keeps your systemd user manager alive after logout (`loginctl enable-linger <user>`). | Your user |
| `launcher` | Optional, only with `--separate-accounts`: installs the static, signed root-owned slot launcher and one argument-less sudoers line. | Your user |

## Undo a root step

Before changing anything, the script writes an executable root-owned undo script to `/var/lib/simstim/root-steps/<user>/undo.sh` (mode `0700`) and records each finished step in `/var/lib/simstim/root-steps/<user>/applied.json` (mode `0644`). Later root steps prepend their new undo lines ahead of earlier ones so everything reverses in order.

The machine's owner can undo the changes at any time without the client:

```sh
sudo sh /var/lib/simstim/root-steps/<user>/undo.sh
```

Removing a host with `simstim host rm my-vps --purge` also offers to run or print the recorded undo script (see [uninstall](uninstall.md)).

## Optional separate accounts (`--separate-accounts`)

By default, a microVM's VMM runs inside a jail under your login account. Passing `--separate-accounts` to `host prepare` (or `host add`) adds the optional `launcher` step for running sandboxes under dedicated accounts ([decision 0043](../contributing/decisions/0043-separate-accounts-for-sandboxes.md)):

<!-- test: help (needs a saved host) -->
```sh
simstim host prepare my-vps --separate-accounts --root-step print
```

What the `launcher` step puts in place:

1. **A static, root-owned launcher binary** at `/usr/local/libexec/simstim/launch` (`root:root`, mode `0755`). `host prepare` stages the architecture-matched binary from the release manifest, copies it into a fresh root-owned temporary file inside `/usr/local/libexec/simstim`, checks its SHA-256 there and moves it into place atomically. It accepts no command-line arguments and reads at most 64 KiB of strict JSON on standard input.
2. **One argument-less sudoers line** in `/etc/sudoers.d/simstim-<user>` (`root:root`, mode `0440`), validated with `visudo -cf` before moving into place:

```text
<user> ALL=(root) NOPASSWD: /usr/local/libexec/simstim/launch ""
```

The trailing `""` tells `sudo` to refuse any command-line argument.

3. **Signed self-updates verified in Go.** The `update` request replaces `/usr/local/libexec/simstim/launch` only when the release signing key signed `launch-<arch>.json` in the `simstim-launch` SSHSIG namespace (verified in Go with `github.com/hiddeco/sshsig`, never by calling `ssh-keygen`), the envelope names role `launch`, the current architecture, a strictly newer semantic version and the exact SHA-256 of the uploaded binary. The launcher never executes a candidate binary before replacing itself, and any refusal leaves the installed binary untouched.
4. **Sudoers-first undo.** The undo script removes `/etc/sudoers.d/simstim-<user>` first, then removes `/usr/local/libexec/simstim/launch` and its empty directory only when no other users' `simstim-*` sudoers files remain.

Separate accounts stay optional and off by default. An outside security review is required before the launcher and slot-account flow become the default.
