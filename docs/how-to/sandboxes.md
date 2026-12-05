# Sandboxes

Use this guide when you want to see which isolation wall your Linux host can run, raise or enforce a host's pinned wall floor, keep package caches fast across restarts, or configure microVM options such as memory pause, Docker, disk limits and signed images.

![Adding a host checks its strongest isolation wall and saves it as a floor; new sessions start at or above that floor, and weaker levels are refused unless you explicitly downgrade.](../images/sandbox-wall-choice.svg)

A **sandbox** runs an agent session behind an isolation wall on a Linux host, so the agent sees only the workspace, pinned root image, bound gateway routes and network destinations that you allow — never your host home folder, SSH keys or raw API keys.

## Wall levels

Each host supports one or more wall levels, from weakest to strongest:

| Level | What builds it | Requirements |
| --- | --- | --- |
| `none` | No wall | Any Linux host that runs sessions today |
| `process` | [bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`), Landlock and seccomp | Linux 5.13 or later, `bwrap`, unprivileged user namespaces, Landlock ABI 1 or more, seccomp |
| `gvisor` | Pinned upstream [gVisor](https://gvisor.dev/) `runsc` (systrap) | Linux 5.6 or later (`amd64` or `arm64`), pinned `runsc` runtime, unprivileged user namespaces |
| `microvm` | Pinned [Cloud Hypervisor](https://www.cloudhypervisor.org/), [Firecracker](https://firecracker-microvm.github.io/) on KVM, or AWS Nitro Sandboxes (`nitro`) on EC2 | Linux 6.8 or later (Cloud Hypervisor) or Linux 5.10, 6.1 or 6.18 (Firecracker) with `/dev/kvm`, or EC2 Nitro Enclaves with Amazon Linux 2023 `kernel6.18` and Firecracker 1.18.0+, `mkfs.ext4`, pinned runtime and root image |

## Check what a host supports

Run `host show` or `host doctor` to probe a host's sandbox features:

<!-- test: help (needs a reachable host) -->
```sh
simstim host show my-vps
simstim host doctor my-vps
```

Real `host show` output from a Debian Linux host with `/dev/kvm` on the current build:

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
```

The probe checks `bwrap` by running it in new user, mount, PID, network, IPC, UTS and cgroup namespaces, checks Landlock and seccomp in the kernel, and checks `/dev/kvm`, systemd and cgroup v2. For the Cloud Hypervisor `microvm` driver (`chv`), the probe checks Linux 6.8 or later, opens `/dev/kvm` read/write and verifies `KVM_GET_API_VERSION` returns `12`, records `systemd-detect-virt`, checks `mkfs.ext4`, and checks that the pinned `cloud-hypervisor`, `ch-remote` and guest kernel files are in the host's artefact store with a valid SHA-256 digest. When `/dev/kvm` is present but not open to your user, `host doctor` and `host doctor --fix` show the one-time `sudo` command to add your user to the `kvm` group (with `setfacl` as well when the `acl` package is installed), and `host show` names missing optional `acl` and `uidmap` packages. When anything is missing, the output names what is missing with a `Try:` hint. `host doctor` retires any stale shared SSH connection (`ssh -O stop`) and opens a fresh SSH login session without closing active sessions, so group changes such as joining `kvm` take effect on the next run; `host show` and `host set` also retry on a fresh SSH session when a probe detects stale `kvm` group membership.

`host doctor` also checks the host's Linux kernel against an embedded list of known local root vulnerabilities (starting with VsockDrop, `CVE-2026-53365`, and Vghost, `CVE-2026-74580`). On Debian and Ubuntu it compares the running kernel package version against the distribution's fixed package version using Debian version order; on other distributions it checks the upstream kernel version range and reports `maybe` so you can check your distribution's tracker. When an advisory names a mitigation (such as `vhost_vsock` not loaded for VsockDrop), `host doctor` reports the bug as mitigated. Kernel bug warnings never lower a host's wall floor or refuse a session start.

For scripts, `--json` includes the full probe under `sandbox` and each kernel bug check result (with its `id` and `status`) under `kernel_bugs`:

<!-- test: help (needs a reachable host) -->
```sh
simstim host show my-vps --json
simstim host doctor my-vps --json
```

## Start a sandboxed session

New sessions run in a sandbox by default (`sandbox.wall = "auto"`), at the host's pinned floor (`wall_floor` in `hosts.toml`):

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --dir /path/to/repo
```

You can also name a wall level explicitly with `--wall` (or set `[sandbox] wall` in `config.toml` or `[host.sandbox] wall` in `hosts.toml`):

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --wall process --dir /path/to/repo
```

Starting a walled session with `--detach` and inspecting it with `show` confirms the wall driver, pinned image digest and policy in effect (real output from the current build):

<!-- test: help (starts a microvm session and inspects it) -->
```sh
simstim new my-server --wall microvm --memory 512M --name auth-fix --detach
simstim show my-server/auth-fix
```

```text
auth-fix on my-server
  ID              hlnaoe3p
  Agent           shell
  Folder          /work
  State           working (from start)
  Memory          340 of 512 MiB
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Policy          preset open, unknown deny
  Attach          simstim attach my-server/hlnaoe3p
```

How `new` picks the wall level:

- **Pinned host floor:** `host add` and `host create` pin `wall_floor` in `hosts.toml`. `new` runs at that floor by default.
- **Unpinned hosts:** a host saved without `wall_floor` probes on start, uses the strongest level it finds without pinning, and prints a notice pointing to `host add` or `host set`.
- **Config layers:** a `sandbox.wall` setting stronger than the host's floor raises the session's level; a setting weaker than the host's floor is raised back to the floor with a notice.
- **Downgrading below the floor (or to `none`):** running below the host's floor — or running at `none`, even on a host whose floor is `none` (such as a Docker test container) — is refused with exit code `5` (`wall_floor`) unless you pass `--downgrade`:

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --wall none --downgrade
```

- **Shared hosts:** on a `shared` host (such as an E2B sandbox), `new` never picks `process` without `--downgrade`; the minimum automatic level is `gvisor`.
- **Recording downgrades:** every downgraded start records `downgraded_from` in the session manifest, marks the row with `!` in `ls`, `show` and the launcher, and fires a `wall_downgraded` alert.
- **Agent install and login:** `agents install` and `agents login` modify host binaries and login files outside any sandbox, so they continue to run at `none` without requiring `--downgrade`. Their sessions still record the downgrade, show `!` and fire `wall_downgraded`.
- **Launcher:**
  - The hosts list shows each host's wall level or pinned floor (in yellow when only `process` or `none` is available, or when the host fell below its pinned floor) and free disk room, dropping free room then wall level on narrow terminals so waiting counts stay whole. Host details (`i`) show **Floor** and **Sandboxes** alongside system limits.
  - The sessions list adds a one-cell wall mark between the state glyph and the name whenever walled or downgraded sessions are shown: `▣` microvm, `▤` gvisor, `□` process, a blank cell for `none`, and yellow `!` when running below the host's floor.
  - The detail line under a selected session shows its wall level, any `exposed: NAME` secrets in yellow (which also raise a `secret_exposed` alert and audit entry on start), `decoy used` in red if a decoy credential was sent, non-default network actions (`net: deny` / `net: allow`), `(claimed)` for guest-reported states, and held network requests (`● wants <host>   p policy`).
  - The new-session form includes a **Wall** row (`auto (<floor>)`, `process`, `gvisor`, `microvm` and `none…`). Picking a level below the floor, or starting a session on a `none`-only host, opens a red confirmation sheet listing what the weaker level loses and requiring you to type the level's name before Enter starts the session.
  - Pressing `enter` on a stopped session wakes it ("Waking `<name>` on `<host>`…") and attaches automatically. The command palette (`ctrl+o`) also includes `session: stop` (keeping the sandbox's work) and `session: policy log` (browsing the session's trusted audit log), and deleting a walled session (`d` or `rm`) lists the sandbox, workspace disk, state, audit log and unpulled work that will go.

Inside a process wall:

- **Workspace:** your chosen directory is mounted writable at `/work/<name>`. If you pass no directory (or `~` or `/`), the host creates a private scratch directory at `/work/scratch` instead of mounting your host home folder.
- **Private home:** `/home/agent` is a fresh mode-0700 tmpfs on every start, so startup files such as `~/.bashrc` never persist across restarts. Only the agent's conversation folders (`StateDirs`, such as `.claude/projects`, `.codex/sessions` and `.local/share/opencode`), allowlisted data files listed under `[sandbox] keep` (refusing `.bashrc`, `.profile`, `.zshrc` and hook configs with `keep_refused`), and the sandbox's own [kept caches](#kept-caches) stay across `stop` and `resume`.
- **System and agent files:** the session's own pinned OCI image is mounted read-only at `/` from the host's content-addressed image cache (never the host's `/usr`, `/bin`, `/lib*` or `/etc`), with synthetic `/etc/passwd`, `/etc/group`, `/etc/hosts` and `/etc/resolv.conf`. On the first walled start the host fetches and unpacks the pinned default image (`buildpack-deps:trixie-scm`) automatically, and `--image` or `sandbox.image` selects any pinned image in the store. Agent binaries come from pinned, SHA-256-verified releases in the host artefact store mounted read-only under `/opt/agents/` — never from `~/.local` or the host `PATH` — and `show` displays the session's recorded `Image digest`.
- **Kernel confinement:** the sandbox runs as uid 1000 with zero capabilities, `NoNewPrivs=1`, a seccomp-bpf filter blocking namespace creation, mount calls, `bpf`, `io_uring`, non-allowlisted socket families and foreign ABIs (i386 `int 0x80` and x32), and Landlock filesystem and IPC scoping applied by `wall-init` before reading from the link.
- **Network:** the sandbox has an empty network namespace (loopback only). Direct outbound TCP and UDP fail closed. `HTTP_PROXY` and `HTTPS_PROXY` point at `http://127.0.0.1:3128`, where `wall-init` forwards flows over `internal/link` to the host's `egress` process. New walled sessions start with full network access (`preset = "open"` with private LAN ranges allowed; [decision 0060](../contributing/decisions/0060-full-network-by-default.md)), while loopback, link-local, cloud metadata, the host's own interface addresses and direct model API hosts stay refused. Set `sandbox.preset = "balanced"` or `"locked"`, or `network.lan = false`, in `config.toml` to narrow access ([network policy](policy.md)).
- **Files, SSH and git:** `cp` and `ssh-proxy` open `sftp` and `exec` link streams through the supervisor so SFTP and shell commands run inside the sandbox as `agent` at `/work/<name>`, never on the host. `pull` packs a verified git bundle strictly inside the sandbox over a `bundle` link stream (starting a short-lived bundle-only sandbox with no agent, network or secrets when the session is stopped); the host never runs git in a sandbox-writable folder ([pull](pull.md)).

Use `stop`, `resume` and `rm` as with any other session: `stop` tears down the sandbox while keeping `/work`, `StateDirs` and kept caches, `resume` starts a fresh sandbox with those folders reattached, and `rm` removes the session, its state and its caches completely.

## Kept caches

Because `/home/agent` resets on every start, package-manager and build caches are kept separately inside each session's own private folder (`~/.local/state/simstim/sessions/<id>/caches/`) and bind-mounted into `/home/agent/` on every start. Reinstalls after `stop` and `resume` stay fast without sharing caches across sandboxes.

Built-in kept cache paths (defined with upstream documentation sources in `internal/sandbox/caches.toml`):

| Tool | Path under `/home/agent` |
| --- | --- |
| npm | `.npm/_cacache` |
| pnpm | `.local/share/pnpm/store`, `.cache/pnpm` |
| Yarn Berry | `.yarn/berry/cache` |
| pip | `.cache/pip` |
| uv | `.cache/uv` |
| Cargo | `.cargo/registry`, `.cargo/git` |
| Go | `go/pkg/mod`, `.cache/go-build` |
| Gradle | `.gradle/caches` |
| Maven | `.m2/repository` |

Kept caches are on by default (`sandbox.keep_caches = true`). To add extra relative paths under `/home/agent`, drop a built-in path with a leading `!`, or turn kept caches off, configure `[sandbox]` in `config.toml` or override it per host under `[host.sandbox]` in `hosts.toml`:

```toml
[sandbox]
keep_caches = true
caches = ["!.gradle/caches", ".cache/ccache"]
```

Per-host overrides in `hosts.toml` layer on top of `config.toml`:

```toml
[[host]]
name = "my-vps"
ssh = "dev@my-vps"

[host.sandbox]
keep_caches = true
caches = ["!.m2/repository"]
```

- **Never shared between sandboxes:** each sandbox mounts only its own session cache folder. Two sandboxes never see each other's caches (see [security model](../explanation/security.md)).
- **Executable and startup folders are never kept:** `.cargo/bin`, `go/bin`, `.local/bin`, shell startup files (`.bashrc`, `.profile`, `.zshrc`), hook configs (`.claude/settings.json`) and credential folders (`.ssh`, `.aws`, `.gnupg`) are always refused in `config check` and by the host and wall drivers.
- **`stop` keeps caches; `rm` deletes them:** stopping a session leaves its caches intact for `resume`; deleting a session with `rm` removes its caches completely.

## Decoy credentials

Every walled session (`process`, `gvisor` and `microvm`) plants freshly generated decoy credential files in `/home/agent` at start with mode `0600`. No tool reads them by default, so any outbound request carrying a decoy value signals that something harvested files from the sandbox home.

The built-in decoys are defined in `internal/decoys/decoys.toml`:

| Name | File | Form | Hosts |
| --- | --- | --- | --- |
| `aws` | `~/.aws/credentials` | Access key ID (`AKIA` and 16 characters) and secret key under profile `[prod-admin]` (never `[default]`) | `sts.amazonaws.com`, `sts.*.amazonaws.com` |
| `git` | `~/.git-credentials` | GitHub token (`ghp_` and 36 characters) in `https://deploy:<token>@github.com` | `github.com`, `api.github.com` |

- **Quiet by default:** the AWS CLI uses the `default` profile unless asked for another, and `git` reads `~/.git-credentials` only when the `store` credential helper is enabled. Normal commands send neither file.
- **Fresh on every start, held in memory only:** the supervisor generates new values with `crypto/rand` on every start and sends them to the egress process as in-memory tripwires. Values are never written to manifests, logs or host disk, and unwalled (`--wall none`) sessions receive no decoys.
- **Detection on every path:** the egress process scans URLs, headers (including decoded HTTP Basic auth), DNS queries, hostnames and SNI, and (on intercepted hosts, plain HTTP and the model gateway) the first 1 MiB of each request body for raw values and base64 forms. Flows to a decoy's hosts are intercepted even when policy refuses the host, without contacting upstream for refused hosts.
- **What happens on a match:** the egress process refuses the request with HTTP 403, writes a `decoy` entry to `audit.jsonl`, raises a `secret_misuse` alert (for example `decoy aws, sent to sts.amazonaws.com`), and marks the session row with `decoy used` in red in `ls`, `show` and the launcher. The session stays running so you decide whether to stop it.
- **Turning decoys off and locking them:** set `[sandbox] decoys = false` in `config.toml` (or `[host.sandbox]` in `hosts.toml`, a profile, a repository section or `--set sandbox.decoys=false`) to write no decoy files and arm no tripwires. Among valid layers, a later `true` cannot revive an earlier `false`. Locks (`[lock.sandbox] decoys = true|false` or `[host.lock.sandbox]`) are checked first and refuse any conflicting layer with `policy_locked` ([decision 0045](../contributing/decisions/0045-decoy-opt-outs-and-locks.md)).

```toml
[sandbox]
decoys = false
```

## Pin a host's floor

A host's **floor** is the weakest wall level that new sessions on that host may get. `host add` and `host create` probe the host and pin the strongest level that probes OK, unless you pass `--floor` with a lower level.

To change a host's floor later:

<!-- test: help (needs a saved host) -->
```sh
simstim host set my-vps floor=process
```

`host set` checks the host first and refuses a floor stronger than the strongest level that the host can run.

## Install bubblewrap

When a Linux host lacks `bubblewrap` or blocks unprivileged user namespaces, `host doctor` prints one `sudo` command in its `Try:` hint (and lists it as a manual fix in `host doctor --fix`). The host helper never runs `sudo` for this step; you run the command once on the host.

On Debian 12 or 13 and Ubuntu 25.04 or later, install the distribution package:

```sh
sudo sh -c 'apt-get update && apt-get install -y bubblewrap'
```

On Ubuntu 24.04, Ubuntu restricts unprivileged user namespaces through AppArmor (`kernel.apparmor_restrict_unprivileged_userns = 1`). Install `apparmor-profiles` and `apparmor-utils` alongside `bubblewrap` and load Ubuntu's `bwrap-userns-restrict` profile in one `sudo` command:

```sh
sudo sh -c 'apt-get update && apt-get install -y bubblewrap apparmor-profiles apparmor-utils && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'
```

If `bubblewrap` is already installed on Ubuntu 24.04, `host doctor` prints one `sudo` command to install and load `bwrap-userns-restrict` alone.

On Fedora or RHEL, run `sudo dnf install bubblewrap`. On Arch, run `sudo pacman -S bubblewrap`. On Alpine, run `sudo apk add bubblewrap`. On openSUSE, run `sudo zypper install bubblewrap`.

After installing `bubblewrap` or loading the AppArmor profile, run `simstim host doctor my-vps` again. Each sandbox probe probes the host afresh and refreshes `~/.local/state/simstim/walls.json`.

## Package managers

By default, a sandbox points npm, pnpm, Yarn, Bun, pip, uv, cargo and Go at the session's egress proxy (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `NODE_USE_ENV_PROXY`, `npm_config_proxy`, `npm_config_https_proxy` and `CARGO_HTTP_PROXY`), and the default `open` preset — as well as `balanced` — allows their registries (`registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `proxy.golang.org`, `sum.golang.org`, `crates.io`, `index.crates.io` and `static.crates.io`) on port 443 (read-only by default; writes such as `npm publish` fail with HTTP 403). No registry mirror runs on the host.

Guest init also applies defensive package-manager settings to reduce the risk of a fresh poisoned release or an install script running code during dependency resolution. These settings are defence in depth only: guest root and the agent itself can unset environment variables or edit files inside `/home/agent`.

### Levels and release age

Set `sandbox.package_managers` and `network.min_release_age` in `config.toml`:

```toml
[sandbox]
package_managers = "guarded" # guarded | strict | off

[network]
min_release_age = "7d" # whole days from 0d to 365d
```

- **`guarded` (default):** skips dependency install scripts for npm, pnpm, Yarn and Bun; sets a minimum release age of `network.min_release_age` (7 days by default) for npm, pnpm, Yarn, Bun, pip and uv; and sets `GOTOOLCHAIN=local`, `GOPROXY=https://proxy.golang.org`, `GOSUMDB=sum.golang.org` and `GOVCS=*:off` for Go (without setting `GOFLAGS`). `cargo` has no stable release-age or build-script off switch.
- **`strict`:** everything in `guarded`, plus `PIP_ONLY_BINARY=:all:` and `UV_NO_BUILD=1` so pip and uv install prebuilt wheels only and refuse source builds. Note that a pip requirements file can still ask for `--no-binary`.
- **`off`:** guest init writes no defensive package-manager variables or home files. Proxy variables stay in place so installs still reach allowed registries through the egress proxy.

Set `network.min_release_age = "0d"` to keep script blocking and Go settings while turning off the release-age cutoff. Changes apply on the next session start.

### Loosening one tool

To override one variable for a tool (for example, to allow a private Go module proxy or temporarily allow npm install scripts), set it under `[sandbox.env]` in `config.toml`. Any name in `sandbox.env` replaces the value written by guest init:

```toml
[sandbox.env]
GOPROXY = "https://proxy.corp.example,https://proxy.golang.org"
GOPRIVATE = "corp.example/*"
```

## Use the gVisor wall (`--wall gvisor`)

The gVisor wall runs each session behind upstream gVisor's user-space kernel (the Sentry on the `systrap` platform) without requiring `/dev/kvm`.

1. Install and verify the pinned upstream `runsc` runtime on the host. `simstim host add my-vps` and `simstim host upgrade my-vps` deliver the client's embedded pinned runtime files into `~/.local/share/simstim/artefacts/sha256/` and unpack `runsc` and its required `gvisor-bin/` sidecars under `~/.local/share/simstim/artefacts/runtime/gvisor-release-20261123.1/` automatically (use `--images laptop` when the host has no direct HTTPS access). You can also install it directly on the host:

```sh
simstim-host wall install gvisor
```

Both paths verify the pinned `release-20261123.1` archive's SHA-256 digest and the digests of `runsc` and `gvisor-bin/`.

2. On Debian 12 or 13, no root step is needed. On Ubuntu 24.04 or later (where `kernel.apparmor_restrict_unprivileged_userns = 1`), `runsc` needs its own AppArmor profile rather than `bwrap-userns-restrict`, because `bwrap-userns-restrict` denies capabilities that `runsc` uses inside its new user namespace. Run `simstim host doctor my-vps` to get the single `sudo` command that installs and loads `/etc/apparmor.d/simstim-runsc` for the pinned `runsc` binary.

3. Check that the host reaches `gvisor` with `simstim host doctor my-vps`, raise its pinned floor if you want `gvisor` by default, and start a session:

<!-- test: help (needs a reachable host) -->
```sh
simstim host set my-vps floor=gvisor
simstim new my-vps --wall gvisor --dir /path/to/repo
```

Inside a gVisor wall, the session gets the same read-only pinned OCI image root filesystem (never the host's `/usr` or `/etc`), workspace, fresh `/home/agent`, synthetic `/etc/passwd`, `/etc/group`, `/etc/hosts` and `/etc/resolv.conf`, read-only `/opt/agents/` mounts from pinned verified releases in the host artefact store, and loopback proxy (`127.0.0.1:3128`) through the host `egress` process as the process wall, with gVisor's Sentry (`--network=none --directfs=false --ignore-cgroups --host-uds=none`) and an OCI seccomp profile between the agent and the host kernel.

## Session sizes

Set CPU and memory limits with `--cpus` and `--memory`, or under `[sandbox]` in `config.toml` (and per host under `[host.sandbox]` in `hosts.toml`). `--memory` and `--memory-max` set the same memory limit and cannot be passed together ([memory](memory.md)).

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --agent claude --cpus 2 --memory 4G
simstim resume my-vps/auth-fix --cpus 4 --memory 8G
simstim attach my-vps/auth-fix --cpus 4 --memory 8G
```

Limits are applied through systemd unit properties (`MemoryMax=` and `CPUQuota=`). On a microvm sandbox, `--memory` sets the guest's RAM and the systemd unit adds a host reserve (`128 MiB + guest RAM / 256`) for the VMM and its kernel page tables. A new size takes effect at the next start or wake; passing `--cpus` or `--memory` to `resume` or `attach` on a running session changes nothing and prints a notice on stderr. On process walls, `[sandbox] disk_max` adds a soft folder cap checked every minute; on microvm sandboxes, `[sandbox] disk_max` is a hard cap on the sparse ext4 session disk (`disk.img`), so filling `/work` gives `ENOSPC` and host disk usage (`du`) never passes `disk_max`. On every walled session, when host free space drops below 5%, the supervisor stops the sandbox with `disk_full`.

## Microvm lifecycle

A microvm sandbox (`--wall microvm`) uses Cloud Hypervisor or Firecracker with a sparse, unencrypted ext4 session disk (`disk.img`) and follows the same `stop`, `attach`, `resume` and `rm` workflow as other sessions:

- **Stop uses no memory:** `simstim stop <host>/<session>` asks guest init to shut down, triggers an ACPI power-button event through `ch-remote` on Cloud Hypervisor (or Ctrl+Alt+Del on Firecracker), and stops the session's systemd user unit. Once stopped, the unit is inactive and no VMM, supervisor or egress process runs for the session. Plain `stop` keeps no screen buffer and discards any saved memory snapshot.
- **Pause with memory (`stop --keep-memory`):** `simstim stop <host>/<session> --keep-memory` freezes guest filesystem writes, takes a mode-0600 VMM snapshot (Cloud Hypervisor with zero-page hole punching, or Firecracker) into the session folder and shuts down the VMM, freeing all host RAM while paused. `ls` and `show` mark the session as `stopped (memory kept)`. When you `attach` or `resume`, the supervisor restores the snapshot copy-on-write, reconnects `internal/link`, updates the guest clock and fresh session CA certificate, and unlinks the snapshot files once running. Running processes, development servers, file watchers and unfinished turns keep going from where they paused. If the VMM runtime, tools, image or session size changed while paused, or if restore fails, the supervisor logs the redacted VMM stderr, deletes the stale snapshot, falls back to a clean cold start, and warns on `attach` and `resume` (including `memory_fallback` in `resume --detach --json`). Changing `--cpus` or `--memory` while a memory snapshot is kept is refused until you discard the snapshot with plain `stop`.
- **Wake on attach or resume:** `simstim attach` or `simstim resume` restores the saved memory snapshot when one is present, or cold-boots a fresh microvm against the preserved `disk.img` so `/work` and agent conversation state stay intact while `/home/agent` starts clean.
- **Checkpoints and rewind:** on hosts with copy-on-write reflinks (such as XFS with reflinks or Btrfs), microvm sessions save automatic disk checkpoints after finished agent turns so you can roll back with `rewind` ([checkpoints](checkpoints.md)). Rewinding discards any kept memory snapshot.
- **Save a custom image:** once you install tools inside a running microvm sandbox, turn its root filesystem and overlay changes into a host-local verified image with `simstim image save <host>/<session> <ref>`, then start new sandboxes on that host with `--image <ref>` ([manage session images](images.md#save-an-image-from-a-microvm-sandbox)).
- **Lazy restore after host reboot:** at host boot, explicitly stopped sessions stay stopped, and idle microvm sandboxes transition to `stopped` rather than cold-booting until you attach or run `host restore <host> --all`.
- **Idle stop and maximum run time (`idle_stop`, `max_run`):** both are off by default (`"never"` or empty) so sessions never stop unexpectedly on a daily host. Set `[sandbox] idle_stop` (such as `"30m"` or `"2h"`) in `config.toml` or `[host.sandbox]` in `hosts.toml` to stop idle sandboxes when no client is attached and no agent is working, or `[sandbox] max_run` (such as `"4h"`) to stop a sandbox after a fixed run time, keeping its work and raising `sandbox_stopped` (`reason = "max_run"`). On `microvm` sandboxes, `idle_stop` keeps memory by default (falling back to a cold stop if free disk space is too low); set `idle_keep_memory = false` under `[sandbox]` or `[host.sandbox]` (or in a policy layer) to force cold idle stops instead:

```toml
[sandbox]
idle_stop = "2h"
idle_keep_memory = true
max_run = "4h"
disk_max = "20G"
```

- **Destroy:** `simstim rm <host>/<session>` stops the unit and deletes the session folder, including `disk.img`, leaving no unit, process or socket behind.
- **Measured timings and memory:** on a nested-KVM `amd64` host (2 vCPU, 3.8 GiB RAM, cached image), a 1 GiB microvm boots its supervisor and guest holder in `0.57–0.62 s` (client start `p50 = 1.67 s`, cold wake `p50 = 1.55 s`, stop `p95 = 3.69 s`), uses `30–32 MiB` of host reserve above guest RAM and `44–45 MiB` of inside-guest overhead after 60 seconds idle, and runs two idle 1 GiB sessions concurrently. See [microvm conformance](../contributing/microvm-conformance.md) for the full figures and pending bare-metal and `arm64` coverage.

## Environment variables

Pass non-secret environment variables with `--env K=V`, `--env K` (reading `K` from your laptop's environment), `--env-file <path>`, or `[sandbox.env]` in config. Narrower layers win over wider layers, and later flags win over earlier flags. `--env-file` reads one `K=V` or `K` per line, skipping blank lines and `#` comments without stripping quotes or expanding variables.

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --agent claude --env LOG_LEVEL=debug --env-file ./dev.env
```

Any variable listed under `[secrets]` is refused with `env_is_secret` so credentials always travel through `--secret`. Every session also receives its identity variables (`SIMSTIM_SESSION`, `SIMSTIM_HOST`, `SIMSTIM_AGENT` and `SIMSTIM_SANDBOX`), which always take precedence, and walled sessions set `BROWSER` to a guest helper that prints login URLs in the session terminal.

Everything set through `--env`, `--env-file` or `[sandbox.env]` can be read by processes inside the session; never put secrets there.

## Copy files from your laptop

Use `--copy <laptop path>[:<guest path>]` or `[sandbox] copy_in` to copy skills, settings or fixtures from your laptop into a session over SFTP (`github.com/pkg/sftp`) before the agent starts:

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --agent claude --copy ~/.claude/skills --copy ./fixture.json:/mnt/fixture.json
```

Without a guest path, paths under your laptop's home folder land under `/home/agent/` (the walled session home) and other paths land under `/mnt/<name>`. A guest path starting with `~/` expands to `/home/agent/`. Private files matching the paste guard's rules (`~/.ssh`, `~/.aws`, `~/.gnupg`, `*.pem`, `*.key`, `.env`, `id_*`, `credentials*`) are refused with `copy_sensitive`, and each start caps laptop copies at `[sandbox] copy_max` (64 MiB by default) and 10,000 files.

When a host restores a session after a reboot without your laptop connected, `ls` marks the row with `(copies not sent)`, and your next `attach` uploads the configured files again.

## Seed repositories from your laptop

Use `--seed <folder>` to bundle a git repository from your laptop with `git bundle create`, upload it over SFTP, and clone it into the session with your laptop's `origin` URL and git `user.name` / `user.email`:

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --agent claude --seed .
simstim new my-vps --agent claude --seed . --seed-dirty
```

With `--seed-dirty`, uncommitted working-tree changes and non-ignored untracked files are added as one extra commit without changing `git status`, writing any ref on your laptop or running repository clean filters. Untracked files sent are printed on stderr, and private names are refused with `copy_sensitive`. Bundles larger than `[sandbox] seed_max` (512 MiB by default) are refused.

Pass `--seed` more than once to clone several repositories into the same session, and pick which one to bring back with `pull --repo <name>`:

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --agent claude --seed ../api --seed ../web
simstim pull my-vps/api --repo web
```

## Mirror a laptop folder

A mirrored session starts from a folder on your laptop and makes the sandbox feel local in every wall (`process`, `gvisor` and `microvm`):

- **Project seeding:** a git repository is bundled from its current `HEAD` (including a detached `HEAD`) with uncommitted tracked changes applied as a binary patch and non-ignored untracked files copied alongside, keeping your real `HEAD` without adding a fake commit. Any other folder (or a repository with no commits yet) is copied directly over SFTP within `[sandbox] cp_max` (`256M` by default). By default (`[sandbox] mirror_private = "skip"`), untracked or uncommitted private files matching the paste guard's rules (such as `.env`, `.env.local`, `*.pem`, `*.key`, `id_*` or `credentials*`) stay behind instead of blocking start, and `simstim` prints `Left on this laptop: …` on stderr and records them in `show` (and excludes them from `--sync`). Set `mirror_private = "refuse"` under `[sandbox]` in `config.toml` (or `[host.sandbox]` in `hosts.toml`) to fail the start with `copy_sensitive` instead. A private folder such as `~/.ssh` as the workspace itself is always refused.
- **Same paths inside the wall:** the workspace is mounted at the laptop folder's absolute path and `HOME` is set to your laptop's home path (including when the workspace sits inside `HOME`), so agent transcripts, project memory and file paths match your laptop. On Windows laptops, the Linux sandbox falls back to `/work/<folder>` and `/home/agent`, while still refusing to mirror your home folder or any folder containing it. On hosts without `git` installed, every wall (`process`, `gvisor` and `microvm`) stages the bundle, binary patch and untracked files and extracts them inside the sandbox using the session image's own `git` on first boot (removing the staged files once extracted): `microvm` packs them onto `disk.img` via `mkfs.ext4 -d`, while `process` and `gvisor` mount the stage folder read-only at `/run/simstim/seed-stage` under the same Landlock and seccomp rules before starting the agent. The same guest-side extraction applies to `new --seed` on walled sessions.
- **Settings and git identity, never credentials:** non-secret agent settings declared in the agent table — Claude Code's `~/.claude/settings.json`, `~/.claude/CLAUDE.md`, `~/.claude/commands/` and `~/.claude/agents/`, and Codex's `~/.codex/config.toml` (merged under the gateway provider settings and `sandbox_mode = "danger-full-access"`, stripping any accidental inline API keys) — plus your git `user.name` and `user.email` are copied into the sandbox home and refreshed on every start and `resume`. Credential files such as `.codex/auth.json` and `.claude/.credentials.json`, private folders (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`), shell startup scripts and symbolic links are never mirrored.
- **Carrying local conversations (`run --continue`):** pass `--continue` to `run` to copy this folder's local agent conversation files (Claude Code's project folder under `~/.claude/projects/` or Codex's matching session logs under `~/.codex/sessions/`) into the session's persisted `StateDirs` (`sessions/<id>/state/` on `process` and `gvisor`, or `/state/` on `disk.img` for `microvm`) with mode `0600`, then start the agent with its continue command. The client enforces the paste guard's path checks, skips symbolic links, scans transcripts for pasted secrets and asks before copying if any match, and prints a note that transcripts stay on the host as session data. The host records a `conversation_in` entry in `audit.jsonl`.

## Use the microvm wall (`--wall microvm`)

The microvm wall boots each session in its own KVM microvm with the pinned Kata 6.18 guest kernel and a `dm-verity`-verified tools image:

- **Cloud Hypervisor (`chv`):** used on hosts running Linux 6.8 or later (including 6.18, where `chv` wins over `firecracker`).
- **Firecracker (`firecracker`):** used on hosts running Linux 5.10 or 6.1 (and also supported on 6.18). The `firecracker` driver pins Firecracker 1.18.0 (refusing versions below 1.17.0), uses the default MMIO transport without `--enable-pci` so the guest sees no PCI devices, and runs inside the same `vmm` jail without Firecracker's root jailer.
- **AWS Nitro Sandboxes (`nitro`):** hardware-isolated first-level microVMs on EC2 instances launched with Nitro Enclaves enabled (Intel, AMD and Graviton), driven by Firecracker 1.18.0 or later over `virtio-pci` (`--enable-pci`) through `/dev/nitro_enclaves` with no `/dev/kvm` required. Where both `nitro` and nested KVM pass, `nitro` wins. See [EC2 hosts with AWS Nitro Sandboxes](#ec2-hosts-with-aws-nitro-sandboxes) below.

1. On a Linux host with `/dev/kvm`, add your user to the `kvm` group (once, as root). When the `acl` package (`setfacl`) is installed, `host doctor` gives a command that opens `/dev/kvm` immediately as well as adding the group:

```sh
sudo setfacl -m u:"$USER":rw /dev/kvm && sudo usermod -aG kvm "$USER"
```

Without `setfacl`, run `sudo usermod -aG kvm "$USER"`, then start a fresh login session (and restart your user systemd manager, `sudo systemctl restart "user@$(id -u)"`, if systemd is running) so the new group takes effect. `simstim host doctor my-vps` retires any stale shared SSH connection automatically so the probe picks up the new group.

2. Deliver and verify the pinned microvm runtime and guest kernel. `simstim host add my-vps` and `simstim host upgrade my-vps` deliver the client's embedded pinned Cloud Hypervisor, `ch-remote`, Firecracker and Kata 6.18 guest kernel files into `~/.local/share/simstim/artefacts/sha256/`, checking each file's SHA-256 and replacing any missing or altered file (for example, after a `digest_mismatch` error; pass `--images laptop` when the host has no direct HTTPS access). You can also install the runtime and pre-build the verified tools image directly on the host:

```sh
simstim-host wall install microvm
```

On Linux 6.8 or later `wall install microvm` installs Cloud Hypervisor (`chv`); on Linux 5.10 or 6.1 it installs Firecracker (`firecracker`). You can also name a driver directly with `simstim-host wall install chv` or `simstim-host wall install firecracker`. Both delivery paths verify every SHA-256 digest from `guest/supply.lock`, and the first microvm launch after `host add` or `host upgrade` automatically builds the `dm-verity`-verified tools image keyed by your host helper's SHA-256 under `~/.local/share/simstim/artefacts/tools/` (using `mkfs.erofs` when installed, or an automatic ext4 fallback otherwise). `prune` cleans up old unreferenced tools images.

3. Confirm from your laptop that the host reaches the `microvm` level, and raise its pinned floor if you want `microvm` by default:

<!-- test: help (needs a reachable host) -->
```sh
simstim host doctor my-vps
simstim host set my-vps floor=microvm
```

Under `Sandboxes on my-vps:`, expect `Level now: microvm.`.

4. Pull the default root image before your first microvm session (starting a microvm without a pulled image fails with `image_missing`; see [manage session images](images.md)), then start a session:

<!-- test: help (needs a reachable host) -->
```sh
simstim image pull default my-vps
simstim new my-vps --wall microvm --seed .
```

### EC2 hosts with AWS Nitro Sandboxes

> **Status:** The `nitro` driver, probe, admission limits, PCI Firecracker configuration, VMM jail, guest kernel config fragment and root steps are built and covered by unit tests, and live execution currently refuses cleanly with `wall_unavailable` and a `Try:` hint until verified on real EC2 hardware. No AWS API calls are made by the client or host helper. Until live EC2 acceptance completes, use `--wall gvisor` or `--wall process` on non-KVM EC2 instances, or use a KVM host for `--wall microvm`.

How Nitro Sandboxes work on EC2 and what a host needs:

- **Instance types:** EC2 instances that support Nitro Enclaves — most M, C and R families from the 5th generation on (Intel, AMD and Graviton), excluding their smallest sizes, most bare-metal sizes and the burstable T families.
- **Enclave option:** Launch the instance with `--enclave-options Enabled=true` so the Nitro Enclaves driver exposes `/dev/nitro_enclaves`.
- **Parent kernel:** Amazon Linux 2023 with `kernel6.18` from `6.18.51-120.162.amzn2023` or later (or another kernel whose `/sys/class/misc/nitro_enclaves/` exposes `mem_pool/` and `pcie_slots`). Older parent kernels fail start with `Failed to query hypervisor-supported flags`, which the driver maps to `wall_unavailable` with a hint to update `kernel6.18` and reboot.
- **VMM and guest kernel:** Pinned Firecracker `1.18.0` or later in direct enclave mode (`virtio-pci` via `--enable-pci`, no network interface, no balloon, hybrid `virtio-vsock` link, confined in a `vmm` jail binding `/dev/nitro_enclaves` instead of `/dev/kvm`). The KVM `firecracker` driver continues to use MMIO only and never passes `--enable-pci`. Nitro boots via UEFI from an EFI-stub guest kernel (`guest-efi`, for `amd64` and `arm64`) with `CONFIG_EFI_STUB`, `CONFIG_ACPI`, `CONFIG_PCI` and `CONFIG_VIRTIO_PCI` (`guest/kernel/nitro.fragment`, validated by `guest/kernel/check-config.sh --nitro`).
- **Root step and PCIe slot budget:** `/dev/nitro_enclaves` defaults to `root:root` (`0660`). Ensure the `acl` package is installed (`sudo dnf install -y acl`) so `setfacl` is available. `simstim host add <host>` offers `nitro-acl` (`setfacl -m u:<user>:rw /dev/nitro_enclaves`) to open the device immediately without a reboot and `nitro-udev` (`/etc/udev/rules.d/50-simstim-nitro.rules`) to keep access across reboots. Pass `--nitro-slots <n>` to raise `/sys/class/misc/nitro_enclaves/pcie_slots` when running more concurrent sandboxes. Each extra group of 8 slots donates 128 MiB of parent memory to Nitro until the next reboot ([decision 0049](../contributing/decisions/0049-nitro-slot-budget-undo.md)). Because the kernel only permits increasing `pcie_slots`, the generated undo script never writes a smaller count or reboots the instance: on the same boot it reports the retained donation and keeps its journal, and after an independent reboot it removes the journal cleanly.
- **Memory pool and host admission limits:** Nitro donates guest memory whole in 2 MiB steps (minimum 64 MiB, no balloon). Without a reserved pool the driver allocates contiguous memory on each start; to reserve a pool at boot, set `nitro_enclaves.memory_mb=<MiB>` on the parent kernel command line and reboot (never automated by a root step). Before starting a Nitro sandbox, host admission refuses with `no_room` if the sandbox would exceed 5× the instance's vCPU count, the remaining PCIe slot budget, or the Nitro memory pool's free bytes (including VMM overhead).

<!-- test: help (needs a reachable EC2 host) -->
```sh
simstim host add ec2-box ec2-user@203.0.113.10 --nitro-slots 24 --root-step print
```

## Inside a microvm sandbox

Inside a microvm (Cloud Hypervisor or Firecracker), `wall-init` boots as PID 1 from the `dm-verity`-verified tools image and prepares the guest before accepting `internal/link` over `virtio-vsock`:

- **Overlay root and session disk:** the verified root image mounts read-only under an overlay filesystem. By default (`sandbox.system = "reset"`), the overlay upper layer lives in RAM and resets on every start. Pass `--keep-system` (or set `sandbox.system = "keep"` in `config.toml`) to keep root filesystem changes on the session disk across stops. The session disk's `/work` folder and each agent's conversation `StateDirs` (such as `.claude/projects`, `.codex/sessions` and `.local/share/opencode`) stay across restarts, while `/home/agent` is always a fresh mode-0700 tmpfs on every start so files such as `~/.bashrc` do not persist.
- **Separate `holder` and `agent` users:** the guest holder drops privileges to uid `900` (`holder`) with `NoNewPrivs=1` and `PR_SET_DUMPABLE=0`, while the agent, shells and SFTP run as uid `1000` (`agent`). Without `sandbox.sudo = true`, the agent cannot `ptrace` the holder or inspect its socket. Setting `sandbox.sudo = true` in `config.toml` grants passwordless `sudo` to `agent` inside a microvm (and marks the session row with `root`); weaker walls refuse it with `sudo_wall`.
- **Transparent proxy and synthetic DNS:** `wall-init` creates a `dummy0` default route (falling back to a `veth` pair when the guest kernel omits the `dummy` driver), binds the explicit proxy on `127.0.0.1:3128`, the transparent proxy on `127.0.0.1:3129` (`SO_ORIGINAL_DST`), and the DNS stub on `127.0.0.53:53` (pointing `/etc/resolv.conf` at it). Guest `nftables` rules redirect all non-loopback IPv4 TCP to `127.0.0.1:3129` and reject UDP, ICMP and non-loopback IPv6. The host `egress` process answers DNS in `synthetic` mode (`198.18.0.0/15`) and maps redirected flows back to allowed hostnames.
- **Docker inside a microvm:** pass `--docker` to `new` (or set `sandbox.docker = true` in `config.toml`) with an image that includes `dockerd` (selected via `--image` or `sandbox.image`). `wall-init` puts `agent` in the `docker` group and activates `dockerd` lazily on first connection to `/run/docker.sock`. The session row shows `docker`. Non-microvm walls refuse `--docker` with `docker_wall`, and images without `dockerd` fail start with `docker_missing`.
- **Clean shutdown and memory claims:** on `stop`, `SIGTERM` or an ACPI power-button event from `ch-remote`, `wall-init` stops holders and `dockerd`, terminates remaining processes, flushes and unmounts the session disk, calls `sync(2)` and powers off with `reboot(2)`. Alongside heartbeats, `wall-init` sends periodic `mem` claims from guest `/proc/meminfo` while the host cgroup cap remains authoritative.

Image selection (`--image` and `sandbox.image`) works on `process`, `gvisor` and `microvm` walls; `--keep-system`, `sandbox.system`, `sandbox.sudo` and `--docker` apply to `microvm` only:

<!-- test: help (needs a reachable host) -->
```sh
simstim new my-vps --image buildpack-deps:trixie-scm --keep-system --docker --detach
```

```toml
[sandbox]
image = "buildpack-deps:trixie-scm"
system = "reset" # reset | keep
sudo = false
docker = false
```

## Image policy

Your laptop pins every non-default OCI image by digest in `~/.config/simstim/images.lock`. The first pull or start pins the resolved digest, and later starts use that pin without re-resolving the tag. If a tag moves on the registry, `image pull` refuses with `image_moved` until you pass `--update`; no host answer ever alters a pin.

To require cosign signatures before pinning or starting an image, set `[sandbox.image_policy]` in `config.toml`:

```toml
[sandbox.image_policy]
identity = "release@example.com"
issuer = "https://accounts.google.com"
# Optional: override the Sigstore public-good trusted_root.json embedded in simstim.
# trusted_root = "~/.config/simstim/trusted_root.json"
```

When both `identity` and `issuer` are set, your laptop fetches signatures from the registry (checking the OCI 1.1 referrers API for `application/vnd.dev.sigstore.bundle.v0.3+json`, then the `sha256-<hex>` referrers tag schema, then the legacy `sha256-<hex>.sig` tag) and verifies them offline with `sigstore-go` against the embedded Sigstore public-good root (or `trusted_root`). Both the certificate identity and OIDC issuer must match exactly, with at least one transparency log entry and one observed timestamp. A signature on an index digest covers every platform in the index; a signature on a single platform manifest covers only that architecture. Changing `[sandbox.image_policy]` re-verifies pinned images on the next start or pull ([manage session images](images.md#require-signed-images)).

## One provider machine per session

If you do not own a Linux host that can run sandboxes, `new --machine e2b` makes a fresh E2B sandbox for one session, prepares it, runs the session inside a sandbox there, and destroys the machine when `rm` deletes the session:

<!-- test: help (creates an E2B machine) -->
```sh
simstim new --machine e2b --name fix-bug --agent claude
```

Set your E2B defaults once under `[machines.e2b]` in `config.toml` (otherwise simstim checks `E2B_API_KEY` and your E2B CLI login, and uses the default template from [create a host](create-a-host.md#an-e2b-sandbox)):

```toml
[machines.e2b]
token_command = "security find-generic-password -w -s e2b-api-key"
template = "simstim"
```

How per-session machines work:

- **Host entry and listing:** the client saves the machine as host `m-<session>` with `trusted = false` and records `session` and `session_id` under `[host.machine]` in `hosts.toml`. `simstim host ls` marks it `machine`, and `new auto` never places other sessions onto it.
- **Automatic prepare and root step:** the client installs the helper, probes the machine, delivers runtime files and runs any needed root step with `sudo -n /bin/sh -s` over the E2B transport without asking.
- **Shared floor:** E2B is a `shared` host, so the minimum automatic wall level is `gvisor`. If the machine's probe returns `process` or `none`, `new --machine e2b` refuses with `wall_floor`, destroys the machine and forgets the host unless you pass `--downgrade`.
- **Exposed-only secrets:** secrets reach a per-session machine only when `[secrets.<name>]` lists `"e2b"` in `on_hosts`. Every secret sent is recorded as an exposed secret and stays in E2B memory while the sandbox is paused.
- **Cleanup and rollback:** `simstim rm m-<session>/<session>` runs its normal delete checks, then destroys the machine and forgets the host (and forgets an already-removed machine without error). If preparation or start fails, the client destroys the machine and forgets the host automatically; `--count <n>` makes one machine per session and cleans up only a session that failed. If a crash leaves a machine behind, `simstim host rm m-<session> --destroy` removes it.

## Next steps

- Narrow outbound domains and inspect audit logs in [network policy](policy.md).
- Keep API keys and subscriptions outside the wall in [pass secrets to a session](secrets.md).
- Pull, save and pin custom OCI images in [manage session images](images.md).
- Read the full threat model behind each wall level in [security model](../explanation/security.md).
