# Use a Mac as a host

Use this tutorial when you want to run sandboxed agent sessions right on your own Apple silicon Mac — with Linux isolation walls, systemd memory caps and automatic restart — without renting a cloud server. In about ten minutes you will turn your Mac into a host in one command (`simstim host add --local`), check its health, start a walled session, detach and re-attach, and learn how to reach another Mac or remove the VM cleanly.

> **Mac-only step:** `simstim host add --local` runs on Apple silicon Macs with macOS 15 or later. If you are following the tutorials on Linux, use a Linux SSH host instead ([getting started](getting-started.md)) or rent a small server ([your first cloud host](first-cloud-host.md)).

![Your laptop connects over SSH to a local Linux virtual machine on your Mac, where sessions and agents keep running inside a sandbox wall.](../images/laptop-host-session.svg)

A few words this page uses:

- **Lima VM:** [Lima](https://lima-vm.io) runs a lightweight Ubuntu Linux virtual machine inside macOS's own Apple Virtualization framework (`vz`). `simstim` downloads and SHA-256-verifies its own pinned copy of Lima (`2.3.0`) under `~/.local/share/simstim/lima/2.3.0/`, so Homebrew updates cannot break it.
- **Autostart (`limactl autostart`):** registers a macOS `launchd` service so the VM starts automatically at boot (or at login) and keeps sessions running.
- **Wall level on Apple silicon:** M3 and newer Macs enable nested virtualisation inside the VM so sessions can use `microvm` walls; M1 and M2 Macs turn nested virtualisation off automatically and run `process` (or `gvisor`) walls.

## What you need

- An Apple silicon Mac running **macOS 15 or later**.
- The client installed (`simstim version` works; see [getting started](getting-started.md)).
- Optional: your Claude or ChatGPT subscription wired in `config.toml` ([run a sandboxed agent](sandboxed-agent.md#3-wire-your-subscription-outside-the-sandbox)).

## 1. Turn this Mac into a host

Run one command on your Mac:

<!-- test: help (macOS only; downloads Lima and creates a VM) -->
```sh
simstim host add --local
```

When you omit a name, the host is saved as `mac`. You can also pick a name, size or autostart mode (`boot`, `login` or `off`):

<!-- test: help (macOS only; downloads Lima and creates a VM) -->
```sh
simstim host add my-mac --local --cpus 4 --memory 8G --disk 40G --autostart login
```

Here is what `host add --local` does for you automatically:

1. Checks that this Mac has Apple silicon, macOS 15+, and a short enough home path for macOS's 104-byte Unix socket limit.
2. Downloads pinned Lima `2.3.0`, checks its SHA-256 digest, and unpacks it under `~/.local/share/simstim/lima/2.3.0/`.
3. Creates a plain Ubuntu LTS VM (`--plain`: no automatic home-folder mount, no automatic port forwards, `networkOpts.hostLoopback: false` so a sandbox cannot reach services on your Mac's `127.0.0.1`), installs `bubblewrap`, loads Ubuntu's AppArmor profile and joins the `kvm` group.
4. Registers `limactl autostart enable`: `boot` (default) uses `sudo` to start before login; `login` starts when you log in with no `sudo`; `off` skips autostart.
5. Installs `simstim-host` inside the VM, enables linger and restore, pins `wall_floor`, and turns idle power-off off (`--idle-stop never`).

Your `~/.ssh/config` is never touched. You can also run the same setup from the launcher's add-host screen:

![The launcher's add-host form offering to connect an existing SSH server or set up a local virtual machine.](../images/add-host.svg)

## 2. Check the VM's health

List your saved hosts and run `host doctor mac`:

<!-- test: help (needs a created Mac host) -->
```sh
simstim host ls
simstim host test mac
simstim host doctor mac
```

In `host doctor mac`, check three lines in particular:

- **Sandboxes (`Level now:`):** `process` on M1/M2 (or `gvisor` once installed), or `microvm` on M3+.
- **`laptop loopback`:** confirms `networkOpts.hostLoopback: false` keeps your Mac's `127.0.0.1` closed to the VM.
- **`autostart`:** confirms `limactl autostart` is active.

In the launcher (`simstim`), your Mac host appears right alongside any remote Linux servers:

![The launcher showing saved hosts, their sandbox levels and active sessions side by side.](../images/hosts.svg)

## 3. Start a walled session, detach and come back

Start a detached shell session on `mac` (passing `--memory 512M` so the VM keeps room for several sessions), inspect it, and run a command inside the wall:

<!-- test: help (needs a created Mac host) -->
```sh
simstim new mac --name first --memory 512M --detach
simstim ls --host mac
simstim show mac/first
```

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec mac/first -- id
```

You should see `uid=1000(agent) gid=1000(agent) groups=1000(agent)` — isolated inside the Linux VM's sandbox wall, with no access to your macOS home folder or Keychain.

To run Claude Code directly from a local git folder on your Mac against `mac`:

<!-- test: help (starts an interactive session on mac) -->
```sh
cd ~/src/my-app
simstim run --host mac claude
```

Press **`Ctrl+\`** to detach while the agent keeps working inside the VM, then open the launcher (`simstim`) or run `simstim attach mac/first` to come back.

Watch navigating hosts, peeking at a session and starting a new one in the launcher:

![Recorded terminal showing the launcher listing hosts, opening sessions, peeking at live output and starting a new session.](../images/launcher.svg)

## 4. Keep the Mac awake (or reach another Mac)

- **Prevent sleep while plugged in:** keep your Mac on power with the lid open (or an external display attached). To stop macOS sleeping on power, run `sudo pmset -c sleep 0` yourself — `simstim` never changes macOS power settings behind your back.
- **After a reboot with FileVault:** log in once at the Mac to unlock the disk; `launchd` then starts the Lima VM and `simstim` restores eligible sessions.
- **Use a second Mac on your network:** run `simstim host add --local` on that desk Mac, then reach its Lima VM over SSH from your laptop using a `ProxyJump` through the desk Mac's `sshd` (or Tailscale inside the VM) and add it with `simstim host add` ([hosts in two locations](../how-to/hosts-in-two-locations.md)).

## 5. Clean up

Remove your test session first:

<!-- test: help (needs the test session on mac) -->
```sh
simstim rm mac/first -y
```

When you no longer want this Mac configured as a host, one command unregisters `limactl autostart`, deletes the Lima VM and its disk, and forgets `mac` from `hosts.toml`:

<!-- test: help (deletes the Lima VM) -->
```sh
simstim host rm mac --destroy
```

## Next

- [Use a Mac as a host (how-to reference)](../how-to/a-mac-as-a-host.md): full option details for `host add --local` and autostart.
- [Run a sandboxed agent with keys through the gateway](sandboxed-agent.md): store Claude `setup-token` in macOS Keychain so no real credential enters the VM or sandbox.
- [Move files in and out, and pull work back](files-and-pull.md): seed a local git repo, copy files with `cp` and pull commits home.
- [Your first cloud host](first-cloud-host.md): move heavy or overnight workloads onto a Linux server in the cloud.
