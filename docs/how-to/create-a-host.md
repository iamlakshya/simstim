# Create a host

`host create` makes a host and sets it up in one step. It starts a VM, a container or a sandbox, installs the helper, and connects. `host rm --destroy` deletes it again. The design and its reasons are in [decision 0013](../contributing/decisions/0013-host-providers.md).

| Provider | What you get | How simstim reaches it | Account |
| --- | --- | --- | --- |
| `lima` | An Ubuntu LTS VM on your Mac or Linux machine | The system `ssh`, through Lima's own SSH config | None |
| `docker` | A container, for testing (experimental) | `docker exec -i` | None |
| `e2b` | An E2B sandbox in the cloud | E2B's own process API | An E2B account and API key |

Creating a host counts as your consent to install the helper on it. `host create` still prints what it installs and where. Nothing new listens on the host: the door is sshd, or the provider's own exec API. Local `lima` and `docker` hosts start trusted (`trusted = true`, override with `--trusted=false`) because they run on your own machine; `e2b` hosts start untrusted (`trusted = false`).

## With the guided setup

`simstim setup` offers each provider when it asks where agents will run. It says whether this computer can use each one now: `limactl` or `docker` on your `PATH`, or an E2B key. If not, it shows the steps to install it, from the provider's own guide, and checks again. Then it makes the host, connects it, and offers the agent checklist and the logins ([install agents](install-agents.md#pick-them-from-a-checklist)). To skip the questions:

<!-- test: help (it makes a VM) -->
```sh
simstim setup --create lima --name dev --agents claude --yes
```

Press Ctrl+C while Lima or Docker makes the machine, and the setup deletes the half-made VM or container, so nothing is left behind. After that, the host is saved: `simstim host rm dev --destroy` deletes it. The launcher's setup (`s`) does the same, and Esc stops it.

## A local VM with Lima

[Lima](https://lima-vm.io) runs Linux VMs on macOS and Linux. It is free and needs no account. On an Apple silicon Mac (macOS 15 or later), [`simstim host add --local`](a-mac-as-a-host.md) downloads a pinned Lima 2.3.0 binary and sets up `limactl autostart` for you; use `host create lima` when you manage Lima yourself on macOS or Linux.

Install Lima 2.3.0 or later first: see [its install guide](https://lima-vm.io/docs/installation/). `host create` checks the version with `limactl --version`, and refuses an older Lima. Then create the host:

<!-- test: help (it creates a Lima VM) -->
```sh
simstim host create lima dev
```

What `host create lima dev` does:

1. Makes the VM `simstim-dev` with 2 CPUs, 4 GiB of memory and a 40 GiB disk that grows as it fills. Change them with `--cpus`, `--memory` (such as `8G`) and `--disk` (such as `80G`; bare whole numbers still work as GiB and warn). The VM is made with Lima's `--plain`, so it cannot see your home folder, and its ports are not forwarded to your machine. At create time, a system provisioning script installs `bubblewrap`, loads Ubuntu's `bwrap-userns-restrict` AppArmor profile and adds the VM user to the `kvm` group, so `process` walls work out of the box (`wall_floor = "process"`).
2. Installs the helper, turns on linger, pins the host's wall floor and sets up idle stop. The first time, with the image download, this took about a minute on an Apple silicon Mac.
3. Ready for agents: install them with `simstim agents install claude dev` (or `simstim setup --host dev`), then start a walled session with `simstim run --host dev claude`.

simstim reaches the VM with the system `ssh` and Lima's generated `ssh.config`, which its own generated config includes. Your `~/.ssh/config` is never changed.

### Your Mac's loopback services

Lima lets a VM reach the services on your Mac's loopback address, `127.0.0.1`, through the name `host.lima.internal`. Such a service can be a local database, a development server or a tool's local API. Without a change, an agent in the VM can connect to them too.

On a Mac, `host create lima` closes this path:

- It makes the VM with Apple's Virtualization framework (Lima's `vz`), and sets Lima's `networkOpts.hostLoopback` to false. The VM then cannot connect to your Mac's loopback services.
- Lima's `~/.lima/_config/override.yaml` wins over these settings. Before the VM first starts, `host create` checks them again. If the file keeps the path open, `host create` deletes the new VM and tells you which settings to remove from the file. It does the same when `default.yaml` or `override.yaml` gives every VM a `user-v2` network, which Lima cannot run with the path closed, and it names that network.
- It also asks Lima for nested virtualisation, which `microvm` sandboxes need to run a VM inside the VM. macOS allows it on Apple M3 or later, with macOS 15 or later: inside that Lima VM, `/dev/kvm` is exposed and the VM user is already in the `kvm` group, so installing the pinned arm64 microvm runtime (`simstim-host wall install microvm`) and pulling the default root image (`simstim image pull default dev`) enables `microvm` walls ([sandboxes](sandboxes.md)). On an older Mac or older macOS release, Lima refuses nested virtualisation when the VM starts. `host create` then turns it off, starts the VM again, and says that the host gets no microvm sandboxes (it still runs `process` walls, or `gvisor` once installed). If the VM still does not start, `host create` deletes it, because no host names it yet. If `override.yaml` sets `nestedVirtualization: true`, the change has no effect: `host create` deletes the VM and tells you to remove that setting from the file.

On Linux, Lima runs the VM with QEMU, which cannot close the path. `host create` and `host doctor` warn you about this. Run untrusted work on a remote host instead.

`host doctor` checks the path of a Lima VM, on your computer, in its "laptop loopback" line. It warns for a VM that can still reach your loopback services, such as a VM made before this check. To close the path of such a VM, stop it, change the setting, and start it again:

<!-- test: skip (it changes a Lima VM) -->
```sh
limactl stop simstim-dev
limactl edit --set '.networkOpts.hostLoopback = false' simstim-dev
limactl start simstim-dev
```

This works only for a VM that uses `vz`. Lima refuses the setting for a VM on QEMU. On a Mac, replace a VM on QEMU with a new host, which uses `vz`:

<!-- test: skip (it deletes and makes a VM) -->
```sh
simstim host rm dev --destroy
simstim host create lima dev
```

Two cases need another step, and `host doctor` names it in its Try line:

- If `~/.lima/_config/override.yaml` sets `networkOpts.hostLoopback: true`, that file wins over the VM's own setting, and the edit above does nothing. Remove the setting from the file, then stop and start the VM.
- A running VM keeps the network that it started with. If the VM's settings, or Lima's `default.yaml` or `override.yaml`, changed after the VM started, `host doctor` warns until you stop and start the VM.

### Idle stop and wake

- The VM powers itself off after 30 minutes with no client connected and no session working. A systemd user timer runs the check every few minutes; no daemon is added.
- It needs passwordless sudo, which Lima gives. Without it there is no idle stop, and `host doctor` says so.
- Change the time with `simstim host set dev idle=2h`, or turn it off with `simstim host set dev idle=never`.
- Attach to a session, or run `simstim host start dev`, and the VM boots again. Sessions come back after the restart, and each agent resumes its own conversation.
- The launcher does not start a stopped host when it opens. It shows the host as stopped instead.

## A container, for testing

The Docker provider is experimental. It proves the exec transport, and it runs in CI.

<!-- test: help (it creates a Docker container) -->
```sh
simstim host create docker test
```

It starts a container from `debian:stable-slim` (change it with `--image`; the image needs `sh`, `bash` and coreutils) with `--init`, running `sleep infinity`, and adds a user called `user`. simstim reaches it with `docker exec -i`: no SSH and no port.

What does not work in a container:

- There is no systemd, so sessions run as detached processes, without memory caps, and they are not restored after a restart.
- Without a unit for each session, a program in one session can still attach to, type into or stop another through its socket. `host doctor` reports the session sockets as weak ([security model](../explanation/security.md)).
- Docker's default seccomp profile blocks `bubblewrap` and user namespaces, so the host's wall floor is `none`. Starting a session on it requires `--wall none --downgrade` (otherwise `new` fails with exit code 5, `wall_floor`).
- `forward` needs SSH, so it does not work.
- There is no idle stop. Stop the container with `simstim host stop test`.

## An E2B sandbox

[E2B](https://e2b.dev) runs each sandbox as a small VM. A paused sandbox keeps its memory, so sessions are frozen, not killed, and it costs nothing while paused.

1. **Your API key.** simstim looks for it in this order, when it needs it:
   1. `E2B_API_KEY` in your environment;
   2. the E2B CLI's own login (`e2b auth login`), which it reads and never changes;
   3. a command that prints it, which you give with `--token-command`, for example a read from your keychain.

   simstim never writes the key down, logs it, or sends it to a host.
2. **A template, once.** CPUs and memory belong to the template, and agents want 2 vCPUs and 4 GiB or more. Write `FROM e2bdev/base` into `e2b.Dockerfile`, then run:

   ```sh
   e2b template create simstim --cpu-count 2 --memory-mb 4096
   ```

   If the template is missing, `host create` says so and prints this command. Use another name with `--template`.

Then create the E2B host:

<!-- test: help (it creates an E2B sandbox) -->
```sh
simstim host create e2b cloud
```

The sandbox pauses when its lease runs out, does not wake for stray traffic, and keeps its URLs private.

To make a fresh E2B sandbox for one session alone and destroy it automatically when you run `rm`, use `simstim new --machine e2b` with optional `[machines.e2b]` defaults in `config.toml` ([one provider machine per session](sandboxes.md#one-provider-machine-per-session)).

### The lease

- While any client is connected, it renews the sandbox's lease every minute: 60 minutes while a session is working, 15 when none is. When your laptop sleeps or closes, nobody renews it, and the sandbox pauses.
- Change the times with `idle_stop` and `busy_lease` in `hosts.toml` (see [the configuration](../reference/config.md)).
- Attaching to a session resumes a paused sandbox.
- The lease is not an idle timer. An agent still working when the lease runs out is frozen, and its open request to its model fails on resume. On E2B's free plan, every run also stops after one hour.

### Limits

- Keys travel in one request each by default. Set `stdin = "stream"` in the host's `[host.machine]` table to send them in one long request instead; this is not yet proved on E2B's servers.
- `forward` needs SSH, so it does not work.
- The E2B provider is built from E2B's public API spec and tested against recorded answers. No live E2B account was used to build it.

## Remove or destroy a host

<!-- test: help (it deletes a host) -->
```sh
simstim host rm dev --destroy
```

At a terminal it asks you to type the host's name (or pass `--confirm dev` in a script). It refuses while a session is working, unless you pass `--force`. It deletes the VM, the container or the sandbox, with its disk, then removes the host from `hosts.toml` and its generated SSH config. Running `simstim host rm dev` without `--destroy` at a terminal asks whether to delete the machine too; pressing Enter forgets the host and leaves the machine intact.

## The commands

| Command | Does |
| --- | --- |
| `host create <provider> [<name>]` | Makes, bootstraps and connects a new host |
| `host start <host>` | Starts or resumes it |
| `host stop <host>` | Stops a VM or container, or pauses a sandbox |
| `host status <host>` | Asks the provider whether it runs |
| `host set <host> idle=<duration>\|never` | Sets the idle time (`host idle` still works and warns) |
| `host rm <host> --destroy` | Deletes it and forgets it (`host destroy` still works and warns) |

Every flag is in [the command reference](../reference/cli/host_create.md).
