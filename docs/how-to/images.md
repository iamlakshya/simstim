# Manage session images

Manage session images when you want a custom toolchain, specific system packages or signed container images inside your sandboxed sessions. Every walled session (`process`, `gvisor` and `microvm`) boots from a read-only root filesystem converted from an OCI container image that **your laptop pins by digest**.

Each image in the host's content-addressed store contains both an ext4 disk image protected by a **dm-verity** integrity tree (a cryptographic hash tree the Linux kernel checks block by block for `microvm` walls) and a sealed read-only unpacked root directory (for `process` and `gvisor` walls). No sandbox ever mounts the host's `/usr` or `/etc`, the host never chooses which digest to trust, and registry logins never leave your laptop.

![Terminal output listing the pinned default Debian session image stored on a host alongside the subcommands for pulling, saving and removing images.](../images/howto-images.svg)

## Walkthrough: pull, inspect and run a session image

### 1. Pull the default image onto a host

The default image is Debian's official `buildpack-deps:trixie-scm`, which ships `git`, `curl`, `python3`, `ssh` and CA certificates with no proprietary agents bundled. Your client embeds its pinned OCI index digest and per-architecture (`amd64` and `arm64`) dm-verity verification hashes.

On the first `process` or `gvisor` session, the host pulls and unpacks the default image automatically if it is missing. You can also pre-fetch it ahead of time:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull default my-server
```

### 2. List stored images on the host

<!-- test: help (needs a host) -->
```sh
simstim image ls my-server
```

```text
sha256:7a8e8efa733d amd64   384.7 MiB  docker.io/library/buildpack-deps:trixie-scm
```

Every walled session records its pinned image digest in its manifest, and `simstim show my-server/auth-fix` prints it as `Image digest`:

```text
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
```

## Pull and pin another OCI image

Pass any public OCI image reference to resolve its tag on your laptop, record the exact digest in `~/.config/simstim/images.lock`, and convert it into the host's content-addressed store:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull ghcr.io/acme/dev:1 my-server
```

On the first conversion for each CPU architecture, `images.lock` saves the dm-verity root hash as a verification value. Pulling the same pinned digest onto a second host checks that it produces the identical root hash.

If a remote tag later moves to a different digest, `image pull` stops with `image_moved` so you can audit the change before trusting it. Pass `--update` when you want to move the pin in `images.lock`:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull ghcr.io/acme/dev:1 my-server --update
```

Start a session with a specific image via `--image`, or set a default under `[sandbox] image` in `config.toml` ([sandboxes](sandboxes.md)):

<!-- test: help (starts a session) -->
```sh
simstim new my-server --wall microvm --image ghcr.io/acme/dev:1 --agent claude
```

`new --image` always uses the digest pinned in `images.lock` and never silently follows a moved tag. If a tag is not yet in `images.lock`, your laptop resolves and pins it on first use.

## Require signed images

By default, `images.lock` pins the first digest a reference resolves to. To require a cryptographic `cosign` signature before your laptop pins an image or boots a sandbox from it, configure `[sandbox.image_policy]` in `config.toml`:

```toml
[sandbox.image_policy]
identity = "https://github.com/acme/images/.github/workflows/build.yml@refs/tags/v1.0.0"
issuer = "https://token.actions.githubusercontent.com"
```

- **Offline verification:** your laptop fetches signatures from the registry (checking the OCI 1.1 referrers API for `application/vnd.dev.sigstore.bundle.v0.3+json`, then the `sha256-<hex>` referrers tag schema, then the legacy `sha256-<hex>.sig` tag) and verifies them offline using `sigstore-go` against the Sigstore public-good `trusted_root.json` embedded in the client.
- **Exact identity and timestamps:** both `identity` and `issuer` must match the signing certificate verbatim, backed by at least one verified transparency log entry and one observed timestamp.
- **Per-platform coverage:** a signature over a multi-architecture index digest covers every architecture inside it and is recorded on the `[[image]]` entry in `images.lock`. A signature over a single platform manifest covers only that architecture (`[[image.platform]]`), so starting on another unsigned architecture fails with `image_signature`.
- **Policy updates and custom roots:** changing `identity`, `issuer` or `trusted_root` changes the policy hash in `images.lock` and triggers a fresh check on the next pull or start. Point `trusted_root = "/path/to/trusted_root.json"` at a private Sigstore instance or a newer public-good root before upgrading the client. Validate `[sandbox.image_policy]` anytime with `simstim config check`.

## Save an image from a microvm sandbox

When you install extra compilers, SDKs or system packages inside a running `microvm` sandbox, save its root filesystem and overlay changes as a verified host-local image so future sessions start with those tools already installed:

<!-- test: help (needs a running microvm session) -->
```sh
simstim image save my-server/setup devtools
```

Saved image names must match `^[a-z0-9][a-z0-9._-]{0,63}$` and cannot be named `default`. Under the default `system = "reset"` mode, `image save` captures changes made since that sandbox last started. The sandbox must still be running (including after its agent exits); stopped sandboxes need `resume` first.

Because the agent runs as an unprivileged user (`agent`, uid `1000`), it cannot alter the root filesystem on its own. To install system packages before saving, start the setup session with `sandbox.sudo = true` on an image that includes `sudo` ([sandboxes](sandboxes.md)). `/home/agent` is a fresh tmpfs on every start, so files placed there never enter a saved image.

Before keeping a saved image, the host runs four checks:

- **Excluded paths:** `/proc`, `/sys`, `/dev`, `/work` (and any mirrored workspace path), `/mnt`, `/tmp`, `/var/tmp`, `/run`, `/opt/agents`, `/opt/simstim`, every agent's `StateDirs`, kept package caches, every agent's `LoginFiles`, decoys, and private home paths matching the paste guard (`.ssh`, `.aws`, `.config`, `.gnupg`, `.kube`, `.docker`, `.env`, `*.pem`, `*.key`, `id_*`, `credentials*`) never enter the image, even if the guest attempts to include them.
- **Secret scan:** a jailed, network-isolated converter scans every file for the session's secret values (fetched on your laptop and held in memory only), gateway sentinels and decoy values in raw bytes and all three standard base64 alignments. Any match aborts the save with `image_secret` and keeps nothing.
- **Memory and disk isolation:** on hosts with a `systemd` user manager, the jailed converter runs in its own `512 MiB` memory-capped scope (`OOMPolicy=kill`, swap off) outside the session's cgroup so saving never OOM-kills a small `512 MiB` microVM. Free memory and disk space are verified before touching the session; insufficient headroom stops early with `image_no_room` while leaving the session running.
- **Change review:** edits to shell startup files, git configuration or templates, directories on `PATH` or `~/.local/bin`, `systemd` units, cron files, dynamic loader config (`/etc/ld.so.preload`, `/etc/ld.so.conf.d/`) and setuid/setgid binaries are flagged for review. Confirm interactively or pass `--allow-flagged` to keep a flagged image; otherwise the staged image is deleted with `image_flagged`. Unkept staged saves are pruned after one hour.

> **Note:** Each agent's `LoginFiles` are omitted at their standard paths so an in-sandbox login does not enter the saved image there. A copy of credentials saved at some other path can still enter the image because the secret scan knows only values from your laptop and the gateway. Treat every saved image as private to its host.

Saved images stay local to the host that created them. Your laptop pins the saved image's SHA-256 digest and dm-verity root hash in `images.lock` with `host_id` set to that host, marks it `made on <host>` in `image ls`, `show` and the launcher, and refuses to start it on another host (`image_elsewhere`). Pass `--replace` to overwrite an existing saved image name on the same host:

<!-- test: help (needs a running microvm session) -->
```sh
simstim image save my-server/setup devtools --allow-flagged --replace
simstim new my-server --wall microvm --image devtools
```

## List and remove stored images

List converted images stored on a host (in text or JSON):

<!-- test: help (needs a host) -->
```sh
simstim image ls my-server
simstim image ls my-server --json
```

Delete an unused image by its full digest or an unambiguous prefix:

<!-- test: help (needs a host) -->
```sh
simstim image rm sha256:7a8e8efa733d my-server
```

`image rm` refuses while any existing session still references that image. Removing a host-local saved image also drops its `host_id` pin from `images.lock` and reports the dropped pin in both text and `--json` (`dropped_pins`) output; pins for pulled OCI images (which can be re-pulled) and images saved on other hosts stay intact. If a future session start encounters a saved-image pin whose image was already deleted from its host, it fails with `image_missing` and tells you how to save it again (`--replace`) or remove the pin from `images.lock`. `simstim-host prune` cleans up unreferenced images older than 7 days while keeping the default image and any image referenced by a session.

## The read-only agents disk

MicroVM sandboxes receive pinned, verified agent binaries from one read-only disk image owned by uid and gid `1000` under `~/.local/share/simstim/images/agents/`, mounted read-only at `/opt/agents` so an agent cannot modify its own executable. Nothing is mounted from `~/.local` or the host's `PATH`.

- When `mkfs.erofs` (`erofs-utils`) is installed on the host, the helper creates an EROFS image (`.erofs`). Otherwise it builds an ext4 image (`.img`) in pure Go with no extra host packages required.
- Starting a microVM for a pinned agent downloads and verifies the release into `~/.local/share/simstim/artefacts/sha256/` (verifying exact size, SHA-256 and SRI `sha512` integrity for npm tarballs) and builds or reuses the read-only agents disk automatically.
- `simstim-host prune` retains the newest agents disk plus any disk still referenced in a non-deleted session's manifest, and deletes older ones.

## Next steps

- [Sandboxes](sandboxes.md) to configure wall levels, resource caps and `sandbox.sudo`.
- [Add a host](add-a-host.md#how-sandbox-runtime-files-reach-a-host) to control how runtime files download (`--images auto|host|laptop`).
- [Fork a sandboxed session](fork.md) to clone a running microVM session quickly on top of its image.
