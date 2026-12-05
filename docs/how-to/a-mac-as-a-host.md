# Use a Mac as a host

Turn an Apple silicon Mac — the laptop in front of you, or a Mac mini sitting on a desk — into a session host when you want Linux isolation walls without renting a cloud server. A Mac host runs sessions inside a local Linux virtual machine managed by [Lima](https://lima-vm.io) (a lightweight tool for running Linux virtual machines on macOS). Because the standard Linux host helper runs inside that VM, your sessions get Linux sandbox walls, `systemd` memory caps and automatic restore after a restart, with no hidden macOS account and no hand-written `launchd` plist.

![The launcher's hosts screen showing saved hosts side by side with their status and session counts.](../images/hosts.svg)

## What you need

- An Apple silicon Mac running macOS 15 or later.
- An M3 chip or later if you want `microvm` walls (which rely on nested virtualisation — running a lightweight virtual machine inside the Linux VM). M1 and M2 Macs turn nested virtualisation off automatically and run `process` walls out of the box, or `gvisor` walls once installed.

## Walkthrough: add this Mac and start a session

### 1. Add this Mac as a local host

Run one command to download a pinned Lima release, create the Linux VM and install the host helper:

<!-- test: help (it downloads Lima and makes a VM) -->
```sh
simstim host add --local
```

When you leave out the host name, it defaults to `mac`. Pass a name and sizing flags when you want more CPUs, memory or disk space, or a different startup mode:

<!-- test: help (it downloads Lima and makes a VM) -->
```sh
simstim host add my-mac --local --cpus 4 --memory 8G --disk 40G --autostart boot
```

Here is what `host add --local` does behind the scenes:

1. Checks that this Mac has Apple silicon and macOS 15 or later, and confirms that Lima's SSH socket path fits macOS's 104-byte Unix socket limit before creating the VM.
2. Downloads the pinned Lima 2.3.0 release archive, verifies its SHA-256 digest and extracts it under `~/.local/share/simstim/lima/2.3.0/`. Homebrew updates cannot alter the pinned binary.
3. Creates a plain Apple Virtualization (`vz`) Ubuntu LTS VM (`--plain`, with no home-folder mounts and no automatic port forwards) with `networkOpts.hostLoopback: false` and fewer than half of the Mac's CPUs and memory. During creation, a provisioning script installs `bubblewrap`, loads Ubuntu's `bwrap-userns-restrict` AppArmor profile and adds the VM user to the `kvm` group, so `process` walls work immediately (`Level now: process`) and `/dev/kvm` is ready for nested virtualisation on M3 or later.
4. Registers automatic startup through `limactl autostart enable`:
   - `boot` (the default) runs `limactl autostart enable --condition=boot --keep-alive`, installing Lima's LaunchDaemon with `sudo` so the VM starts at boot before login.
   - `login` runs `limactl autostart enable --condition=login --keep-alive`, installing Lima's LaunchAgent without `sudo` so the VM starts when you log in. When terminal input is off and passwordless `sudo` is unavailable, an implicit default falls back to `login` and prints the `boot` command.
   - `off` skips automatic startup.
5. Installs the host helper inside the VM, turns on session persistence and restore after restart, pins the host's sandbox wall floor, marks the local host trusted (`trusted = true`) and keeps idle power-off disabled (`--idle-stop never`) so the Mac host stays ready.

The client reaches the VM through the system `ssh` and Lima's own generated `ssh.config`. Your `~/.ssh/config` is never modified.

### 2. Install an agent and start a session

Install an agent on the new host (or rely on the pinned agent release table for walled sessions) and start your first session:

<!-- test: help (requires a created Mac host) -->
```sh
simstim agents install claude mac
simstim run --host mac claude
```

Configure a Claude token (`CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`, or `ANTHROPIC_API_KEY`) under `[secrets]` in `config.toml`, or sign Codex in on the host with `simstim agents login codex mac` ([pass secrets](secrets.md#bound-secrets-in-a-sandbox)).

Press `Ctrl+\` at any time to detach and leave the session running inside the VM. Reconnect later with `simstim attach` or open the launcher with `simstim`.

### 3. Check the Mac host's health

Verify the VM, sandbox walls, loopback isolation and startup service at any time:

<!-- test: help (requires a created Mac host) -->
```sh
simstim host doctor mac
```

`host doctor` checks the VM's Linux setup (`systemd`, linger, cgroup v2 memory caps and sandbox runtimes), confirms that `laptop loopback` stays closed (`networkOpts.hostLoopback: false`, blocking agents from reaching local services on `127.0.0.1`), and verifies the `autostart` registration.

For full details on Lima's loopback isolation and how `host create lima` works when you manage Lima yourself, see [create a host](create-a-host.md#your-macs-loopback-services).

## Keep the Mac awake

- Keep the Mac connected to power with the lid open and good airflow. With the lid shut and no external display, macOS sleeps even when sleep on power is turned off.
- To keep the Mac awake on power, run `sudo pmset -c sleep 0` yourself; the client never changes your power settings behind your back.
- After a reboot with FileVault enabled, log in once at the Mac to unlock the disk. `launchd` then starts the Lima VM and the helper restores sessions that were running.

## Reach another Mac over SSH

To use a second Mac (such as an office Mac mini) from your laptop:

1. Run `simstim host add --local` on that second Mac so its Lima VM is created and set to start automatically.
2. Reach that VM over SSH from your laptop using a `ProxyJump` through the Mac's `sshd`, or install Tailscale inside the VM so it has its own stable tailnet name.
3. Add it from your laptop with `simstim host add` (see [run hosts in two locations](hosts-in-two-locations.md)).

## Remove the Mac host

When you no longer want to run sessions on this Mac, unregister automatic startup, delete the Lima VM and its disk, and forget the host in one command:

<!-- test: help (it deletes a VM) -->
```sh
simstim host rm mac --destroy
```

## Next steps

- [Create a host](create-a-host.md) for self-managed Lima VMs, Docker test containers and cloud E2B sandboxes.
- [Run hosts in two locations](hosts-in-two-locations.md) to split work between office Macs and a home Linux server.
- [Sandboxes](sandboxes.md) to understand `process`, `gvisor` and `microvm` walls.
