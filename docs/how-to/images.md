# Manage session images

Walled sessions (`process`, `gvisor` and `microvm`) run on read-only root filesystems built from OCI images that your laptop pins by digest. Each image in the host's content-addressed store keeps both an ext4 disk image with a dm-verity Merkle tree (for `microvm`) and a sealed read-only unpacked root filesystem directory (for `process` and `gvisor`), so no wall mounts the host's `/usr` or `/etc`. The host never chooses which digest to trust, and no registry login ever leaves your laptop.

## The default image

The default session image is the official Debian `buildpack-deps:trixie-scm` image, which includes `git`, `curl`, `python3`, `ssh` and CA certificates with no proprietary agents. simstim pins its OCI index digest and its per-architecture (`amd64` and `arm64`) dm-verity check values.

On the first `process` or `gvisor` start, the host pulls and unpacks the default image automatically if it is not yet cached. You can also pull it onto a host ahead of time:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull default my-server
```

Every walled session records the pinned image digest in its manifest, and `simstim show` prints it as `Image digest`. To run a session on a different pinned image from the host store, pass `--image <ref>` to `new` or set `[sandbox] image` in `config.toml`.

## Pull and pin another OCI image

Pass any public OCI image reference to resolve its tag on your laptop, pin the digest in `~/.config/simstim/images.lock`, and convert it into the host's content-addressed store:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull ghcr.io/acme/dev:1 my-server
```

On the first conversion for each architecture, `images.lock` records the dm-verity root hash as a check value. Pulling the same pinned digest onto a second host checks that it produces the same root hash.

If a tag later moves to a new digest, `image pull` stops with `image_moved` so you can check the new image first. Pass `--update` to move the pin in `images.lock`:

<!-- test: help (needs a host and registry access) -->
```sh
simstim image pull ghcr.io/acme/dev:1 my-server --update
```

Select a pulled image for one session with `new --image`, or set `[sandbox] image` in `config.toml` ([sandboxes](sandboxes.md)):

<!-- test: help (starts a session) -->
```sh
simstim new my-server --wall microvm --image ghcr.io/acme/dev:1 --agent claude
```

`new --image` always uses the digest pinned in `images.lock` and never follows a moved tag. If the tag is not yet in `images.lock`, your laptop resolves and pins it on first use.

## Require signed images

By default, `images.lock` trusts the first digest that a reference resolves to. To require a cosign signature before your laptop pins an image or starts a sandbox with it, configure `[sandbox.image_policy]` in `config.toml`:

```toml
[sandbox.image_policy]
identity = "https://github.com/acme/images/.github/workflows/build.yml@refs/tags/v1.0.0"
issuer = "https://token.actions.githubusercontent.com"
```

- **Offline verification:** simstim fetches signatures from the registry on your laptop (checking the OCI 1.1 referrers API for `application/vnd.dev.sigstore.bundle.v0.3+json`, then the `sha256-<hex>` referrers tag schema, then the legacy `sha256-<hex>.sig` tag) and verifies them offline with `sigstore-go` against the Sigstore public-good `trusted_root.json` embedded in the client.
- **Exact identity and timestamps:** both `identity` and `issuer` must match the signing certificate exactly, with at least one verified transparency log entry and one observed timestamp.
- **Per-platform coverage:** a signature on a multi-architecture index digest covers every architecture in it and is recorded on the `[[image]]` entry in `images.lock`. A signature on one platform manifest covers that architecture alone and is recorded on `[[image.platform]]`, so starting on another unsigned architecture fails with `image_signature`.
- **Policy changes and custom roots:** changing `identity`, `issuer` or `trusted_root` changes the policy hash recorded in `images.lock` and forces a fresh verification on the next pull or start. Set `trusted_root = "/path/to/trusted_root.json"` under `[sandbox.image_policy]` to use a private Sigstore instance or a newer public-good root before upgrading simstim. Run `simstim config check` to validate `[sandbox.image_policy]`.

## Save an image from a microvm sandbox

When you have installed toolchains or system packages inside a running `microvm` sandbox, save its root filesystem and overlay changes as a verified image on the same host:

<!-- test: help (needs a running microvm session) -->
```sh
simstim image save my-server/setup devtools
```

Saved image names match `^[a-z0-9][a-z0-9._-]{0,63}$` and cannot be `default`. With the default `system = "reset"` mode, `image save` captures the changes made since the sandbox last started. The sandbox itself must still be running (including after its agent has exited); stopped sandboxes need `resume` first.

The agent runs as an ordinary user (`agent`, uid 1000) and cannot change the root filesystem on its own. To install system packages before a save, start the session with `sandbox.sudo = true` and an image that includes `sudo` ([sandboxes](sandboxes.md)). `/home/agent` is a fresh tmpfs on every start, so files there never enter a saved image.

What `image save` leaves out and checks before keeping the image:

- **Left-out paths:** `/proc`, `/sys`, `/dev`, `/work` (and any mirrored workspace path), `/mnt`, `/tmp`, `/var/tmp`, `/run`, `/opt/agents`, `/opt/simstim`, every agent's `StateDirs`, kept package caches, every agent's `LoginFiles`, decoys, and private home folders and filenames matching the paste guard (such as `.ssh`, `.aws`, `.config`, `.gnupg`, `.kube`, `.docker`, `.env`, `*.pem`, `*.key`, `id_*` and `credentials*`) never enter the image, even if the guest tries to send them.
- **Secret scan:** a jailed converter with no network scans every file in the stream for the session's secret values (fetched on your laptop and held in memory only), gateway sentinels and decoy values in both raw bytes and all three standard base64 alignments. Any match stops the save with `image_secret` and keeps nothing.
- **Memory and disk isolation:** on hosts with a systemd user manager, the jailed converter runs in its own memory-capped scope (`512 MiB`, with swap off and `OOMPolicy=kill`) outside the session's cgroup so a save cannot OOM-kill a small `microvm` (such as a `512 MiB` sandbox). Before touching the session, the host checks that enough memory room and free disk space remain; if not, the save stops up front with `image_no_room` and leaves the session running.
- **Change review:** changes to shell start files, git configuration or templates, folders on `PATH` or `~/.local/bin`, systemd units, cron files, dynamic loader config (`/etc/ld.so.preload` and `/etc/ld.so.conf.d/`) and setuid or setgid binaries are listed for review. Pass `--allow-flagged` (or answer yes at a terminal) to keep an image with flagged changes; otherwise the staged image is deleted and the command stops with `image_flagged`. Unkept staged saves are pruned after one hour.

> [!NOTE]
> Every agent's `LoginFiles` are omitted at their own paths, so a login made inside the sandbox does not enter an image there. A copy of a sandbox login written to another path can still enter the image, because the secret scan only knows values from your laptop and the gateway. Treat every saved image as private to its host.

Saved images stay on the host that made them. Your laptop pins the saved image's SHA-256 digest and dm-verity root hash in `images.lock` with `host_id` set to that host, marks it `made on <host>` in `image ls`, `show` and the launcher, and refuses to start it on any other host (`image_elsewhere`). Pass `--replace` to update an existing saved image name on the same host:

<!-- test: help (needs a running microvm session) -->
```sh
simstim image save my-server/setup devtools --allow-flagged --replace
simstim new my-server --wall microvm --image devtools
```

## List and remove stored images

List the converted images on a host:

<!-- test: help (needs a host) -->
```sh
simstim image ls my-server
simstim image ls my-server --json
```

Remove a stored image by its full digest or an unambiguous prefix:

<!-- test: help (needs a host) -->
```sh
simstim image rm sha256:ab12cd34 my-server
```

`image rm` refuses while any session still uses that image. When `image rm` removes a saved image that `images.lock` pins to that host (`host_id`), it drops that pin from `images.lock` too and reports the dropped pin in both text and `--json` (`dropped_pins`) output. Pins for pulled OCI images (which can be pulled again) and pins saved on other hosts stay untouched. If a later session start finds a saved-image pin whose image is already gone from its host, it stops with `image_missing` and explains how to save it again (`--replace`) or drop the pin from `images.lock`. `simstim-host prune` removes unreferenced images older than 7 days while keeping the default image and any image referenced by a session.

## The agents disk

Microvm sandboxes get verified, pinned agent releases from one read-only disk image owned by uid and gid 1000 under `~/.local/share/simstim/images/agents/`, mounted read-only at `/opt/agents` so agents cannot alter their own binaries. Nothing comes from `~/.local` or the host `PATH`.

- When `mkfs.erofs` (`erofs-utils`) is installed on the host, the helper builds an EROFS image (`.erofs`). When `mkfs.erofs` is absent, it automatically writes an ext4 image (`.img`) in Go with no extra package needed.
- Starting a microvm for a pinned agent fetches and verifies the agent's pinned release into `~/.local/share/simstim/artefacts/sha256/` (checking exact size, SHA-256, and SRI `sha512` integrity for npm tarballs) and builds or reuses the read-only agents disk automatically.
- `simstim-host prune` keeps the newest agents disk and any disk still named in a non-deleted session's manifest, and deletes older ones.
