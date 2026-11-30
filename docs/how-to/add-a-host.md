# Add a host

Any Linux host you can reach with `ssh` can run sessions: amd64 or arm64, with `sh`, `uname` and `sha256sum`. systemd is used when it is there, so sessions survive a logout and come back after a reboot.

## With the guided setup

`simstim setup` asks where agents will run, connects the host, then offers to install agents and log in to them ([getting started](../tutorials/getting-started.md#2-run-the-guided-setup)). To give it the host at once:

<!-- test: help (it changes the host) -->
```sh
simstim setup --host my-server
```

`--host` takes a saved host, a Host from your SSH config, or `user@host`. The rest of this page adds a host by hand.

## A host from your SSH config

If `ssh my-server` works, then:

```sh
simstim host add my-server --yes
```

The client uses the system `ssh`, so everything in `~/.ssh/config` applies: `ProxyJump`, keys, agents, certificates and Tailscale. It never edits your SSH config. Forwarding is the exception: the client never forwards your SSH agent or your X11 display to a host, even when your config turns it on ([security](../explanation/security.md)). For office, home or borrowed machines without a public IP, see [reach a host behind NAT](reach-a-host-behind-nat.md).

## A host by address

Copy your SSH public key to the host first if it is not already in `~/.ssh/authorized_keys`:

<!-- test: skip (copies an SSH key to a remote machine) -->
```sh
ssh-copy-id admin@203.0.113.7
```

Read the host's SSH key fingerprint on that machine with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then pass it with `--host-key`:

<!-- test: help (needs a reachable address and fingerprint) -->
```sh
simstim host add box admin@203.0.113.7 --host-key SHA256:3f9a…c1 --yes
```

Or add the host directly and let `ssh` ask at the terminal on first use:

<!-- test: help (needs a reachable address) -->
```sh
simstim host add box admin@203.0.113.7 --yes
```

## Trusted hosts

A host is only infrastructure ([decision 0061](../contributing/decisions/0061-one-command-local-feel-sessions.md)), so the `trusted` flag in `hosts.toml` gates which secrets, SSH keys and alert credentials a host may receive ([decision 0062](../contributing/decisions/0062-simple-host-trust.md)). An untrusted host never receives a secret from `[secrets]` unless `[secrets.NAME] on_hosts` lists it, never receives alert tokens or credentialed alert URLs, clears `SendEnv` down to `LANG` and `LC_*` in its generated SSH config, and refuses connecting when your SSH config sets `SetEnv` for it ([secrets](secrets.md#where-a-value-goes-and-where-it-never-goes)).

- Remote SSH hosts added with `host add` and hosted E2B sandboxes start untrusted (`trusted = false`). Pass `--trusted` only when you control root on the machine.
- Local hosts created on your own computer (`host add --local`, `host create lima` and `host create docker`) start trusted (`trusted = true`). Pass `--trusted=false` to override.
- `simstim setup` and the launcher's add-host wizard ask "Do you control root on this host?" interactively for new SSH hosts, defaulting to untrusted.

<!-- test: help (needs a reachable address) -->
```sh
simstim host add box admin@203.0.113.7 --trusted --yes
```

`host ls`, `host show` and the launcher's hosts view show whether each host is trusted. You can change the flag later with `host set`:

<!-- test: help (needs a saved host) -->
```sh
simstim host set box trusted=true
simstim host set box trusted=false
```

Raising a host from untrusted to trusted checks its pinned SSH host key and asks you to type the host's name (or pass `--confirm <host>` in a script). Lowering it takes effect at once. Replacing a host's pinned key with `host rekey` also resets `trusted = false` until you confirm again.

## Pinned host keys and rekey

Every host added over SSH gets its host key pinned in `~/.config/simstim/ssh/known_hosts-<host>`. The client passes that pin on every `ssh` command line, so a `StrictHostKeyChecking no` or `UserKnownHostsFile /dev/null` in your SSH config cannot turn it off.

- If your OpenSSH settings already trust the host, `host add` pins its key without asking.
- If the host is new, `host add` lets `ssh` show the fingerprint and ask at a terminal. Pass `--host-key SHA256:…` to verify it without a prompt, or `--yes` to pin on first use. To prepare a machine from its own keyboard without trust-on-first-use — or print a dedicated restricted Linux account script with `--account-script print` — see [join a machine from its own keyboard](join-a-machine.md).
- If a host's key later changes, every command stops with exit code 5 and shows both fingerprints. `host add` never replaces an existing pin.

If you reinstalled the host and know why its key changed, replace the pin with `host rekey`:

<!-- test: help (needs a saved host) -->
```sh
simstim host rekey my-server
```

`host rekey` shows the old and new fingerprints and asks you to type the host's name. If the host was marked trusted, `host rekey` resets it to untrusted and says so. In a script, pass `--host-key` and `--confirm`:

<!-- test: help (needs a saved host and fingerprint) -->
```sh
simstim host rekey my-server --host-key SHA256:77b0…02 --confirm my-server
```

## A repo's own SSH config

Some teams keep an SSH config in a repository, with jump hosts and names of their own. Name it with `--ssh-config`:

<!-- test: help (needs that config) -->
```sh
simstim host add dev-vm dev-vm --ssh-config ~/src/infra/ssh/config --yes
```

## This Mac as a host

On an Apple silicon Mac (macOS 15 or later), `--local` sets up this Mac as a host inside a pinned Lima VM under your own account, with automatic startup through `limactl autostart` ([use a Mac as a host](a-mac-as-a-host.md)):

<!-- test: help (it downloads Lima and makes a VM) -->
```sh
simstim host add --local
```

## What host add does

1. Pins the host's SSH key in `~/.config/simstim/ssh/known_hosts-<host>`, from your OpenSSH settings, `--host-key` or a first-use confirmation.
2. Checks that the host answers, and finds its system and CPU.
3. Asks before it installs the helper, unless you pass `--yes`, then uploads it into `~/.local/share/simstim/bin/` and checks its SHA-256. In a script, or with `--no-input`, it cannot ask, so it fails with exit code 4 unless you pass `--yes` ([scripts](scripting.md)).
4. Turns on systemd's linger for your user, so sessions keep running when you log out, and installs the unit that restores sessions after a reboot.
5. Prepares the host for sandboxes in order (pass `--no-sandbox` to skip this step and keep the pre-sandbox flow):
   - Runs the sandbox probe and prints a **Sandboxes** block showing the kernel, systemd, cgroup v2, `/dev/kvm`, `bubblewrap`, Landlock, seccomp, user namespaces and known host kernel root bugs.
   - Delivers the sandbox runtime files pinned in this client (`cloud-hypervisor`, `ch-remote`, `firecracker`, the Kata guest kernel and gVisor `runsc`) into `~/.local/share/simstim/artefacts/sha256/` according to `[images] fetch` (or `--images`), checking every file's size and SHA-256.
   - Offers an optional one-time root step when root access can unlock a stronger wall (such as opening `/dev/kvm` or loading Ubuntu's `bubblewrap` AppArmor profile). The client shows every command, why it is needed, its undo command and the script's SHA-256 before anything runs. Pass `--root-step run`, `--root-step print` or `--root-step skip` to choose non-interactively. On an untrusted host, the default is `print` (writing `./simstim-root-<host>.sh` with mode `0600` for the machine's owner), and `--root-step run` asks you to type the host's name at a terminal (refusing when input is off). On a trusted host with `--yes`, `--root-step run` runs only when `sudo` needs no password.
   - Boots a short test sandbox (`512 MiB`, `1 CPU`, locked egress, running `true`) at the host's ready wall level and deletes it at once, also after a failure, a 60-second timeout or a lost connection. On a KVM host, it ends with `microvm walls ready` and the boot time. On a host without KVM, it names the level the host can run now. If the test boot succeeds, `host add` pins `wall_floor` (unless `--floor` asks for a lower level) and writes the `[host.prepared]` cache in `hosts.toml` ([sandboxes](sandboxes.md)). If the test boot fails, it prints the error and saves the host without a wall floor so you can check it with `host doctor`.
6. Saves the host in `hosts.toml` ([configuration](../reference/config.md)).
7. Lists the agents ready for sessions on the host. When a sandbox wall floor (`process`, `gvisor` or `microvm`) is pinned, it lists each agent from the pinned release table with its version (`cached` or `fetched on first use`), with no host install needed. Only for unwalled hosts (`--floor none`, `--no-sandbox` or a failed test boot) does it check host installs and, at a terminal without `--yes`, offer the host-install checklist ([install agents](install-agents.md)).

The launcher's add-host sheet (`a`) follows the same flow, adding **Sandboxes** and **Root step** steps after installing the helper.

## Check and update a host

```sh
simstim host test my-server
simstim host show my-server
simstim host doctor my-server
simstim host upgrade my-server
```

`host show` prints the host's saved settings, trust flag, sandbox floor, live system details and each wall driver's probe without waking the host or installing a helper. When a host has an older helper installed, `host show` prints the installed and expected helper versions and suggests `host upgrade`. Streaming commands (such as `events`, `logs --follow`, `policy log --follow` and walled `exec` or `sftp` streams) also report an out-of-date or missing helper with `host upgrade` instead of installing one silently. `host doctor` retires any stale shared SSH connection before checking systemd, linger, sandboxes, known host kernel bugs, agents and the helper, so group changes such as joining `kvm` take effect right away. `host doctor --fix` offers to fix what it can ([troubleshoot](troubleshoot.md#let-the-doctor-fix-it)), including removing unused old runtime files (`old-runtime`). `host upgrade` installs or reinstalls this client's matching helper without pruning helpers used by newer clients, checks the host's stored sandbox runtime files against the client's embedded SHA-256 digests, and installs any missing file or replaces any file whose bytes do not match. Use `host set` to change `trusted`, `floor`, `idle` or `label.<key>` later ([pin a host's floor](sandboxes.md#pin-a-hosts-floor)).

## How sandbox runtime files reach a host

Every client build embeds the pinned sandbox runtime manifest (`cloud-hypervisor`, `ch-remote`, `firecracker`, the Kata guest kernel and gVisor `runsc`). `host add` and `host upgrade` install those files into `~/.local/share/simstim/artefacts/sha256/` on Linux hosts and verify each file's size and SHA-256 against the digests in your client. `host upgrade` also re-hashes stored runtime files and fetches any file again if its bytes do not match, repairing a `digest_mismatch` error. No host ever copies files from another host.

Set `[images] fetch` in `config.toml` ([configuration](../reference/config.md)), or pass `--images` on `host add` or `host upgrade`:

- `auto` (the default): the host downloads directly over HTTPS when it can reach the release, and falls back once to copying from your laptop if the host download fails.
- `host`: the host downloads directly over HTTPS only.
- `laptop`: your laptop downloads each file into `~/.cache/simstim/runtime/sha256/`, checks its SHA-256, copies it to the host over the transport, and the host checks it again before keeping it.

<!-- test: help (needs a saved host) -->
```sh
simstim host upgrade my-server --images laptop
```

`simstim-host prune` (and `host doctor --fix`) keeps runtime files named by the two newest runtime labels, files used by any non-deleted session, and files less than one hour old.
