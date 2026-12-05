# Create a host

Use `simstim host create` when you do not already have a Linux server and want a ready-to-use host set up in one command. It creates a local virtual machine, a test container or a cloud sandbox, installs the host helper, configures isolation walls and connects your laptop. When you are done with it, `simstim host rm <name> --destroy` deletes the machine and cleans up its config. The provider design is recorded in [decision 0013](../contributing/decisions/0013-host-providers.md).

![Terminal help listing the three built-in host providers — local Lima virtual machines, Docker test containers and cloud E2B sandboxes — with their sizing options and default trust levels.](../images/howto-create-host.svg)

## Choose a provider

| Provider | What you get | How the client reaches it | Account needed |
| --- | --- | --- | --- |
| `lima` | An Ubuntu LTS Linux VM on your Mac or Linux computer | System `ssh` through Lima's own SSH config | None |
| `docker` | A local Linux container, for testing (experimental) | `docker exec -i` | None |
| `e2b` | A small [E2B](https://e2b.dev) VM in the cloud that pauses when idle | E2B's process API | E2B account and API key |

Creating a host counts as your consent to install the host helper on it; `host create` still prints everything it installs and where. Nothing new listens on the host — access travels over `sshd` or the provider's own `exec` API. Local `lima` and `docker` hosts start **trusted** (`trusted = true`; pass `--trusted=false` to override) because they run on your own machine, while `e2b` hosts start **untrusted** (`trusted = false`).

## Start with the guided setup

`simstim setup` checks whether `limactl`, `docker` or an E2B API key is already available on your computer. If a tool is missing, it shows the provider's install steps and re-checks before creating the host, connecting it and offering the agent checklist ([install agents](install-agents.md#pick-them-from-a-checklist)). To skip interactive prompts:

<!-- test: help (it makes a VM) -->
```sh
simstim setup --create lima --name dev --agents claude --yes
```

Press `Ctrl+C` while Lima or Docker is building the machine and setup removes the unfinished VM or container so nothing is left behind. Once saved, remove it with `simstim host rm dev --destroy`. The launcher's setup wizard (`s`) runs the same flow and cancels with `Esc`.

## Walkthrough: create a local VM with Lima

[Lima](https://lima-vm.io) runs Linux virtual machines on macOS and Linux for free with no account. On an Apple silicon Mac (macOS 15 or later), [`simstim host add --local`](a-mac-as-a-host.md) downloads a pinned Lima 2.3.0 release and sets up automatic startup for you. Use `host create lima` when you install and manage Lima yourself on macOS or Linux.

### 1. Install Lima 2.3.0 or later

Follow [Lima's installation guide](https://lima-vm.io/docs/installation/). `host create` checks `limactl --version` and refuses older Lima releases.

### 2. Create and inspect the VM

<!-- test: help (it creates a Lima VM) -->
```sh
simstim host create lima dev --cpus 2 --memory 4G --disk 40G
simstim host status dev
simstim host doctor dev
```

Here is what `host create lima dev` does:

1. Creates the VM `simstim-dev` with 2 CPUs, 4 GiB of memory and a sparse 40 GiB disk that grows as it fills (change sizing with `--cpus`, `--memory` and `--disk`; bare whole numbers still work as GiB with a warning). It uses Lima's `--plain` mode, so the VM cannot mount your home folder and forwards no ports to your machine. A provisioning script installs `bubblewrap`, loads Ubuntu's `bwrap-userns-restrict` AppArmor profile and adds the VM user to the `kvm` group so `process` walls work right away (`wall_floor = "process"`).
2. Installs the host helper, enables `systemd` linger, pins the host's wall floor and sets up idle power-off. On an Apple silicon Mac, the first run (including downloading the Ubuntu image) takes about a minute.
3. Prepares the host for sessions: install an agent with `simstim agents install claude dev` (or `simstim setup --host dev`), then run `simstim run --host dev claude`.

The client connects through your system `ssh` and Lima's generated `ssh.config` — your `~/.ssh/config` is never altered.

### Your Mac's loopback services

By default, Lima allows a VM to reach services listening on your Mac's loopback address (`127.0.0.1`) via `host.lima.internal` — such as local databases, development servers or local APIs. Without closing that path, an agent inside the VM could connect to them too.

On macOS, `host create lima` closes loopback access automatically:

- It uses Apple's Virtualization framework (Lima's `vz` VM type) and sets `networkOpts.hostLoopback: false`, blocking connections from the VM to your Mac's `127.0.0.1`.
- Lima's global `~/.lima/_config/override.yaml` overrides per-VM settings. Before starting the VM for the first time, `host create` inspects the merged settings. If `override.yaml` leaves loopback open — or if `default.yaml` or `override.yaml` forces a `user-v2` network, which cannot close loopback — `host create` deletes the new VM and tells you which settings to remove.
- It also requests nested virtualisation so `microvm` sandboxes can run inside the VM. macOS supports nested virtualisation on Apple M3 or later with macOS 15 or later: `/dev/kvm` appears inside the VM and the VM user is already in the `kvm` group, so installing the pinned arm64 microvm runtime (`simstim-host wall install microvm`) and pulling the default root image (`simstim image pull default dev`) unlocks `microvm` walls ([sandboxes](sandboxes.md)). On an M1/M2 Mac or older macOS release, Lima refuses nested virtualisation; `host create` turns it off, starts the VM again and notes that the host uses `process` (or `gvisor` once installed) instead. If `override.yaml` pins `nestedVirtualization: true`, `host create` deletes the VM and tells you to remove that line.

On Linux, Lima uses QEMU, which cannot block host loopback. `host create` and `host doctor` warn about this; run untrusted repositories on a remote Linux host instead.

`host doctor` checks loopback isolation on its `laptop loopback` line. If an older `vz` VM can still reach your Mac's loopback services, stop it, edit its setting and start it again:

<!-- test: skip (it changes a Lima VM) -->
```sh
limactl stop simstim-dev
limactl edit --set '.networkOpts.hostLoopback = false' simstim-dev
limactl start simstim-dev
```

Lima accepts that setting only on `vz` VMs, not QEMU VMs. On a Mac, replace an older QEMU VM with a fresh `vz` host:

<!-- test: skip (it deletes and makes a VM) -->
```sh
simstim host rm dev --destroy
simstim host create lima dev
```

Two extra cases appear in `host doctor`'s `Try:` hint:

- If `~/.lima/_config/override.yaml` sets `networkOpts.hostLoopback: true`, it wins over the per-VM edit. Remove that line from `override.yaml`, then stop and start the VM.
- A running VM keeps the network configuration it booted with. After editing VM settings or Lima's `default.yaml`/`override.yaml`, stop and start the VM so the change takes effect.

### Idle stop and wake

- A Lima VM created with `host create lima` powers off automatically after 30 minutes with no connected client and no working session. A `systemd` user timer runs the check every few minutes — no extra daemon is installed.
- Idle power-off relies on passwordless `sudo` inside the VM (which Lima provides). Without it, idle stop is unavailable and `host doctor` says so.
- Adjust the timeout with `simstim host set dev idle=2h`, or disable it with `simstim host set dev idle=never`.
- Attaching to a session or running `simstim host start dev` boots the VM again; sessions restore automatically and each agent resumes its conversation.
- Opening the launcher never wakes a stopped host; it shows the host as stopped until you choose to start or attach.

## Create a Docker container (experimental, for testing)

The Docker provider proves the `exec` transport and runs in automated tests:

<!-- test: help (it creates a Docker container) -->
```sh
simstim host create docker test
```

It starts a container from `debian:stable-slim` (override with `--image`; the image must include `sh`, `bash` and coreutils) using `--init` and `sleep infinity`, adds a `user` account, and connects over `docker exec -i` with no SSH server and no open port.

Limitations of a container host:

- No `systemd`, so sessions run as detached processes without memory caps and do not restore after a container restart.
- Without per-session `systemd` units, a program in one session can reach another session's socket; `host doctor` reports session sockets as weak ([security model](../explanation/security.md)).
- Docker's default seccomp profile blocks `bubblewrap` and user namespaces, pinning `wall_floor = "none"`. Starting a session requires `--wall none --downgrade` (otherwise `new` exits with code `5`, `wall_floor`).
- `forward` relies on SSH and does not work on Docker hosts.
- No automatic idle stop; stop the container manually with `simstim host stop test`.

## An E2B sandbox

[E2B](https://e2b.dev) runs each sandbox as a lightweight cloud VM. Pausing an E2B sandbox freezes its memory without killing processes and costs nothing while paused.

1. **Supply your API key.** The client checks these sources in order when needed:
   1. `E2B_API_KEY` in your environment.
   2. The E2B CLI's own login (`e2b auth login`), read without modifying it.
   3. A command passed via `--token-command` that prints the key (such as a keychain lookup).

   Your API key is never written to disk, logged or sent to any host.
2. **Build a template once.** CPUs and memory come from the template; agents work best with at least 2 vCPUs and 4 GiB of memory. Write `FROM e2bdev/base` into `e2b.Dockerfile`, then run:

   <!-- test: skip (runs the external E2B CLI) -->
   ```sh
   e2b template create simstim --cpu-count 2 --memory-mb 4096
   ```

   If the template does not exist, `host create` prints this command for you. Pass `--template <name>` to use a different template name.
3. **Create the host:**

<!-- test: help (it creates an E2B sandbox) -->
```sh
simstim host create e2b cloud
```

The sandbox pauses when its lease expires, never wakes for stray network traffic and keeps its URLs private.

To create a fresh E2B sandbox for one session alone and destroy it automatically on `rm`, use `simstim new --machine e2b` with optional `[machines.e2b]` defaults in `config.toml` ([one provider machine per session](sandboxes.md#one-provider-machine-per-session)).

### How the E2B lease works

- While a client is connected, it renews the sandbox's lease every minute: 60 minutes while a session is working, 15 minutes when idle. When your laptop closes or sleeps, renewals stop and the sandbox pauses automatically.
- Change those timers with `idle_stop` and `busy_lease` in `hosts.toml` ([configuration](../reference/config.md)).
- Attaching to a session wakes a paused sandbox automatically.
- Note that the lease is not an idle timer: an agent still working when the lease runs out freezes mid-request, and its open model request fails on resume. On E2B's free tier, every run also stops after one hour.

### E2B limits

- Keystrokes travel one request at a time by default. Setting `stdin = "stream"` under `[host.machine]` switches to a single streaming request (not yet tested against live E2B servers).
- `forward` needs SSH and does not work on E2B hosts.
- The E2B provider was built from E2B's public API specification and verified against recorded responses rather than a live E2B account.

## Remove or destroy a host

Delete the VM, container or cloud sandbox along with its disk and remove it from `hosts.toml` and generated SSH configs:

<!-- test: help (it deletes a host) -->
```sh
simstim host rm dev --destroy
```

At a terminal it asks you to type the host's name (pass `--confirm dev` in scripts). It refuses while a session is actively working unless you add `--force`. Running `simstim host rm dev` without `--destroy` interactively asks whether to delete the underlying machine as well; pressing Enter forgets the host while leaving the machine untouched.

## Provider host commands

| Command | What it does |
| --- | --- |
| `host create <provider> [<name>]` | Creates, bootstraps and connects a new host |
| `host start <host>` | Starts a stopped VM/container or resumes a paused sandbox |
| `host stop <host>` | Stops a VM/container or pauses a sandbox |
| `host status <host>` | Queries the provider for the host's running state |
| `host set <host> idle=<duration>\|never` | Changes idle stop (`host idle` still works with a warning) |
| `host rm <host> --destroy` | Destroys the machine and removes the host (`host destroy` still works with a warning) |

All flags are listed in [the `host create` reference](../reference/cli/host_create.md).

## Next steps

- [Use a Mac as a host](a-mac-as-a-host.md) for the managed Apple silicon `--local` workflow with automatic startup.
- [Add a host](add-a-host.md) to connect an existing Linux server over SSH.
- [Sandboxes](sandboxes.md) to compare `process`, `gvisor` and `microvm` walls.
