# Add a host

Connect any Linux machine you can reach over SSH so it can run persistent, sandboxed agent sessions. A host can be an amd64 or arm64 cloud server, a home mini PC, a work VM or an Apple silicon Mac. Any Linux host with `sh`, `uname` and `sha256sum` works; when `systemd` is present, sessions also get memory caps, keep running after you log out and return after a reboot.

![The launcher's add-host sheet, where you can add a saved SSH host interactively.](../images/add-host.svg)

## Start with the guided setup

If this is your first host, `simstim setup` connects the machine, checks its sandboxes and offers to install or sign in to agents ([getting started](../tutorials/getting-started.md#2-run-the-guided-setup)). Pass `--host` to skip the first prompt:

<!-- test: help (it changes the host) -->
```sh
simstim setup --host my-server
```

`--host` accepts a saved host name, a `Host` entry from `~/.ssh/config`, or `user@address`. The sections below show how to add, inspect and manage hosts directly with `simstim host`.

## Walkthrough: add and inspect an SSH host

### 1. Add a host from `~/.ssh/config`

If `ssh my-server` already works on your laptop, add it by name:

```sh
simstim host add my-server --yes
```

The client calls your system `ssh`, so everything in `~/.ssh/config` works automatically: `ProxyJump`, SSH keys, agents, certificates and Tailscale names. Your `~/.ssh/config` is never edited. Forwarding is the one exception: the client never forwards your SSH agent or X11 display to a host, even if your SSH config enables it ([security](../explanation/security.md)). For office, home or borrowed machines behind a firewall or router without a public IP, see [reach a host behind NAT](reach-a-host-behind-nat.md).

### 2. Inspect the saved host and its sandboxes

Run `host show` to view saved settings, trust level, pinned sandbox floor, system specifications and each sandbox driver without waking a stopped host or reinstalling the helper:

<!-- test: help (needs a saved host) -->
```sh
simstim host show my-server
```

On a Debian 13 Linux host with KVM hardware virtualisation, `host show` prints:

```text
my-server
  Target      my-server
  SSH config  ~/.ssh/config
  Trusted     yes
  Floor       microvm
  System      Debian GNU/Linux 13 (trixie) · amd64 · 2 CPUs · 3.8 GiB · 32.7 GiB free
  Helper      simstim-host 0.1.3-0.20261204231835-9329e4696005
  Agents      claude 2.1.332, codex 0.172.0, shell
  Limits      2.8 GiB for sessions · 0 sessions

Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✓ Cloud Hypervisor 55.0
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  ✓ 32.7 GiB free in ~/.local/share/simstim, ext4
  – checkpoints: off, ext4 cannot clone files (use XFS with reflinks or Btrfs)
  Level now: microvm (floor: microvm).

Wall drivers on my-server:
  ✕ nitro      microvm  Nitro Sandboxes require /dev/nitro_enclaves, and this host has none
  ✓ chv        microvm  ok (55.0)
  ✕ firecracker microvm  host kernel 6.12.118+deb13-cloud-amd64 is not supported by Firecracker (requires Linux 5.10, 6.1 or 6.18)
  ✓ gvisor     gvisor   ok (release-20261123.1)
  ✓ process    process  ok (0.12.0)
  ✓ none       none     ok (0.1.3-0.20261204231835-9329e4696005)
```

### 3. Run the host health check

Run `simstim host doctor box` to verify `systemd` linger (which keeps background services alive after SSH logs out), cgroup v2 memory caps, sandbox runtimes, kernel checks and available agents:

![Terminal output from the host health check on box confirming sandbox drivers, hardware virtualisation support and ready agent versions so you know which isolation level is active.](../images/howto-host-doctor.svg)

## Add a host by IP address or hostname

If the machine is not yet in `~/.ssh/config`, copy your public SSH key to it first:

<!-- test: skip (copies an SSH key to a remote machine) -->
```sh
ssh-copy-id me@203.0.113.7
```

On the remote machine, read its SSH host key fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then pass that fingerprint with `--host-key` so your laptop verifies the machine's identity before connecting:

<!-- test: help (needs a reachable address and fingerprint) -->
```sh
simstim host add box me@203.0.113.7 --host-key SHA256:3f9a…c1 --yes
```

You can also omit `--host-key` and let `ssh` display the fingerprint in your terminal on first use:

<!-- test: help (needs a reachable address) -->
```sh
simstim host add box me@203.0.113.7 --yes
```

## Trusted hosts

A host is infrastructure, not a secret vault ([decision 0061](../contributing/decisions/0061-one-command-local-feel-sessions.md)). The `trusted` flag in `hosts.toml` decides whether a host may receive laptop secrets, SSH keys and credentialed alert settings ([decision 0062](../contributing/decisions/0062-simple-host-trust.md)). An untrusted host never receives a secret from `[secrets]` unless `[secrets.NAME] on_hosts` explicitly lists it, never receives alert tokens or credentialed alert URLs, trims `SendEnv` down to `LANG` and `LC_*` in its generated SSH config, and refuses to connect if your SSH config sets `SetEnv` for it ([secrets](secrets.md#where-a-value-goes-and-where-it-never-goes)).

- Remote SSH hosts added with `host add` and hosted E2B sandboxes start **untrusted** (`trusted = false`). Pass `--trusted` only when you control `root` on that machine.
- Local hosts created on your own computer (`host add --local`, `host create lima` and `host create docker`) start **trusted** (`trusted = true`). Pass `--trusted=false` to override.
- `simstim setup` and the launcher's add-host sheet ask "Do you control root on this host?" for new SSH hosts, defaulting to untrusted.

<!-- test: help (needs a reachable address) -->
```sh
simstim host add box me@203.0.113.7 --trusted --yes
```

`host ls`, `host show` and the launcher's hosts screen display whether each host is trusted. Change the flag later with `host set`:

<!-- test: help (needs a saved host) -->
```sh
simstim host set box trusted=true
simstim host set box trusted=false
```

Raising a host from untrusted to trusted verifies its pinned SSH host key and asks you to type the host's name (or pass `--confirm <host>` in a script). Lowering trust takes effect immediately. Replacing a host's pinned key with `host rekey` also resets `trusted = false` until you confirm again.

## Pinned host keys and rekey

Every SSH host gets its public host key pinned in `~/.config/simstim/ssh/known_hosts-<host>`. The client passes that pin on every `ssh` command line, so `StrictHostKeyChecking no` or `UserKnownHostsFile /dev/null` in your own SSH config cannot bypass it.

- If your OpenSSH files already trust the host, `host add` pins its key without prompting.
- If the host is new, `host add` lets `ssh` display the fingerprint and confirm at your terminal. Pass `--host-key SHA256:…` to check it without a prompt, or `--yes` to pin on first use. To prepare a machine from its own keyboard without trust-on-first-use — or to print a dedicated restricted Linux account script with `--account-script print` — see [join a machine from its own keyboard](join-a-machine.md).
- If a host's key later changes, every command stops with exit code `5` and prints both fingerprints. `host add` never overwrites an existing pin.

If you reinstalled the host and expect its key to have changed, replace the pin with `host rekey`:

<!-- test: help (needs a saved host) -->
```sh
simstim host rekey my-server
```

`host rekey` prints the old and new fingerprints and asks you to type the host's name. If the host was trusted, `host rekey` resets it to untrusted and warns you. In a script, pass `--host-key` and `--confirm`:

<!-- test: help (needs a saved host and fingerprint) -->
```sh
simstim host rekey my-server --host-key SHA256:77b0…02 --confirm my-server
```

## Use a repository's own SSH config

Some teams keep an SSH configuration inside a repository with jump hosts and aliases. Point `host add` at it with `--ssh-config`:

<!-- test: help (needs that config) -->
```sh
simstim host add dev-vm dev-vm --ssh-config ~/src/infra/ssh/config --yes
```

## Add this Mac as a host

On an Apple silicon Mac (macOS 15 or later), `--local` creates a local Linux VM using a pinned Lima release and enables automatic startup through `limactl autostart` ([use a Mac as a host](a-mac-as-a-host.md)):

<!-- test: help (it downloads Lima and makes a VM) -->
```sh
simstim host add --local
```

## What host add does

1. **Pins the SSH host key** in `~/.config/simstim/ssh/known_hosts-<host>`, using your OpenSSH files, `--host-key` or a first-use confirmation.
2. **Checks connectivity** and detects the host's operating system and CPU architecture.
3. **Installs the host helper** after asking (unless you pass `--yes`), uploading it into `~/.local/share/simstim/bin/` and checking its SHA-256 digest. In a script, or with `--no-input`, it cannot prompt and exits with code `4` unless you pass `--yes` ([scripts](scripting.md)).
4. **Enables persistence** by turning on `systemd` linger for your user so sessions survive logout, and installing the restore unit so sessions return after a reboot.
5. **Prepares sandbox walls** (pass `--no-sandbox` to skip this step):
   - Runs the sandbox probe and prints a **Sandboxes** summary covering the kernel, `systemd`, cgroup v2, `/dev/kvm`, `bubblewrap`, Landlock, seccomp, user namespaces and known host kernel root bugs.
   - Delivers the sandbox runtime files pinned in your client (`cloud-hypervisor`, `ch-remote`, `firecracker`, the Kata guest kernel and gVisor `runsc`) into `~/.local/share/simstim/artefacts/sha256/` according to `[images] fetch` (or `--images`), checking every file's exact size and SHA-256.
   - Offers an optional one-time root step when `root` access can unlock a stronger wall (such as granting `/dev/kvm` access or loading Ubuntu's `bubblewrap` AppArmor profile). The client displays every command, why it is needed, its undo command and the script's SHA-256 before anything runs. Pass `--root-step run`, `--root-step print` or `--root-step skip` to choose non-interactively. On an untrusted host, the default is `print` (writing `./simstim-root-<host>.sh` with mode `0600` for the machine's owner), and `--root-step run` asks you to type the host's name in a terminal (refusing when input is off). On a trusted host with `--yes`, `--root-step run` runs only when passwordless `sudo` is available.
   - Boots a short test sandbox (`512 MiB`, `1 CPU`, locked network, running `true`) at the host's ready wall level and deletes it right away, including after a failure, a 60-second timeout or a lost connection. On a KVM host, it finishes with `microvm walls ready` and the boot time. If the test boot succeeds, `host add` pins `wall_floor` (unless `--floor` picks a lower level) and writes the `[host.prepared]` cache in `hosts.toml` ([sandboxes](sandboxes.md)). If the test boot fails, it prints the error and saves the host without a wall floor so you can diagnose it with `host doctor`.
6. **Saves the host** in `hosts.toml` ([configuration](../reference/config.md)).
7. **Lists ready agents.** When a sandbox wall floor (`process`, `gvisor` or `microvm`) is pinned, it lists each agent from the pinned release table with its version (`cached` or `fetched on first use`), requiring no host install. Only on unwalled hosts (`--floor none`, `--no-sandbox` or a failed test boot) does it check host installs and, at a terminal without `--yes`, offer the install checklist ([install agents](install-agents.md)).

The launcher's add-host sheet (`a`) follows the same steps, adding **Sandboxes** and **Root step** panels after installing the helper.

## Check and update a host

```sh
simstim host test my-server
simstim host show my-server
simstim host doctor my-server
simstim host upgrade my-server
```

- `host show` prints saved settings, trust level, sandbox floor, live system details and each wall driver without waking a stopped host or installing a helper. If a host runs an older helper, `host show` displays both versions and suggests `host upgrade`. Streaming commands (`events`, `logs --follow`, `policy log --follow` and walled `exec` or `sftp` streams) likewise report an outdated or missing helper and point to `host upgrade` rather than installing one silently.
- `host doctor` retires any stale shared SSH connection before checking `systemd`, linger, sandboxes, known host kernel bugs, agents and the helper, so group changes such as joining `kvm` take effect right away. `host doctor --fix` offers to repair what it can ([troubleshoot](troubleshoot.md#let-the-doctor-fix-it)), including pruning unused old runtime files (`old-runtime`).
- `host upgrade` installs or reinstalls this client's matching helper without pruning helpers used by newer clients, checks every stored sandbox runtime file against the client's embedded SHA-256 digests, and fetches or replaces any missing or damaged file.
- `host set` updates `trusted`, `floor`, `idle` or `label.<key>` later ([pin a host's floor](sandboxes.md#pin-a-hosts-floor)).

## How sandbox runtime files reach a host

Every client build embeds the pinned sandbox runtime manifest (`cloud-hypervisor`, `ch-remote`, `firecracker`, the Kata guest kernel and gVisor `runsc`). `host add` and `host upgrade` store those files under `~/.local/share/simstim/artefacts/sha256/` on Linux hosts and verify every file's size and SHA-256 against the client's digests. `host upgrade` also re-hashes stored runtime files and downloads them again if any bytes differ, repairing a `digest_mismatch` error. No host ever copies runtime files from another host.

Choose how files are downloaded with `[images] fetch` in `config.toml` ([configuration](../reference/config.md)), or pass `--images` to `host add` or `host upgrade`:

- `auto` (the default): the host downloads directly over HTTPS when it can reach the release, and falls back once to copying from your laptop if that fails.
- `host`: the host downloads directly over HTTPS only.
- `laptop`: your laptop downloads each file into `~/.cache/simstim/runtime/sha256/`, verifies its SHA-256, copies it over the host transport, and the host verifies it again before keeping it.

<!-- test: help (needs a saved host) -->
```sh
simstim host upgrade my-server --images laptop
```

`simstim-host prune` (and `host doctor --fix`) retains runtime files belonging to the two newest runtime labels, files used by any existing session, and files under one hour old.

## Next steps

- [Give a host the root step](give-a-host-the-root-step.md) to unlock KVM microVMs, Ubuntu AppArmor user namespaces or linger.
- [Create a host](create-a-host.md) if you want a local Lima VM, a test container or an E2B cloud sandbox instead of bringing your own SSH server.
- [Pass secrets safely](secrets.md) to bind API tokens to specific hosts and models.
