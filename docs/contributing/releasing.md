# Versions and releases

## Versioning

Versions follow [Semantic Versioning](https://semver.org): `MAJOR.MINOR.PATCH`.

- **Before 1.0**, a minor version may break the CLI, the config or the wire protocol between the client and the host helper. The CHANGELOG says how to move over.
- **From 1.0**, a breaking change to the CLI, the config file, the key map or the wire protocol needs a new major version.
- **Client and helper.** A client installs the helper that matches it, on each host, side by side with older ones, so running sessions keep their own helper. The hello message carries a protocol version, and an older client says what to update.
- **Security fixes** go to the latest minor release only ([SECURITY.md](../../SECURITY.md)).
- **Old names.** When a command, a flag or a value changes, its old form keeps working for two releases or 12 months, whichever is later. It does what it did. It also prints one warning on stderr with the new form and its end. The table of old forms is in `internal/cli/deprecated.go`, and the reference page of each command lists its old forms ([the CLI spec, section 3](cli-spec.md#3-old-names-and-warnings-c5-c6-c7)).

## What a release contains

Every release is built by `.github/workflows/release.yml` from a tag on `main` checked by [the signed-tag gate](#the-signed-tag-gate) (signature checks are deferred until a hardware key is listed, [decision 0072](decisions/0072-defer-the-signed-tag-gate.md)), with nothing cached:

| File | What it is |
| --- | --- |
| `<name>_<version>_<os>_<arch>.tar.gz` | The client, for macOS and Linux on amd64 and arm64 |
| `<name>-host_<version>_linux_<arch>.tar.gz` | The host helper |
| `helpers_<version>.tar.gz` | The host helpers and shadow terminals, for clients built with `go install` |
| `checksums.txt` | SHA-256 of every archive |
| `checksums.txt.sig` | An SSH signature of the checksums, by the key in [.github/release-signers](../../.github/release-signers); `install.sh` and `go install` clients check it ([decision 0055](decisions/0055-lean-release-signing.md)) |
| `*.sbom.json` | An SBOM for each archive |
| GitHub attestations | Build provenance over `checksums.txt`, checked with `gh attestation verify` or `gh release verify-asset` |
| The Homebrew cask | Pushed to the tap when the `HOMEBREW_TAP_TOKEN` secret is set |
| `release-manifest.json` | Signed release manifest naming the mirrored VMMs, guest kernels, tools images and slot launchers by SHA-256 and size |
| Raw VMM files and their source archives | The exact runtime files named by the release manifest |

`just repro` (`scripts/repro.sh`) builds every release binary, the guest kernel and the dm-verity EROFS tools images twice from empty caches and fails if any byte differs ([spec 20.6](isolation-spec.md#206-reproducible-kernel-and-tools-image-p43)). It validates `guest/supply.lock`, refuses any `mkfs.erofs` older than 1.9.3 (`repro: mkfs.erofs is <ver>, and a reproducible tools image needs 1.9.3 or later`), sets `SOURCE_DATE_EPOCH` from the newest commit that changed `guest/` along with `KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER=builder` and `KBUILD_BUILD_HOST=guest`, and compares every built binary, guest kernel, config and tools image (with its appended verity Merkle tree) between the two runs. CI's `reproducible` job builds the pinned `erofs-utils` 1.9.4 binary from `guest/supply.lock` via `guest/build-erofs.sh` and runs `scripts/repro.sh` on every push. The unit tests run in the `test` job, which does not wait for the reproducibility job, and run `scripts/test-repro.sh` offline.

### VMM pins and mirrors

`guest/supply.lock` pins Cloud Hypervisor and Firecracker for amd64 and arm64. Each VMM has one version for both architectures, a source archive, release and support dates, and a watched tag and commit. The client compiles the same pinned runtime digests into `internal/client/runtime_manifest.go`, while the release workflow runs `cmd/supply` to mirror the VMM binaries and write `release-manifest.json`; a host's inventory supplies no trusted digest.

Run `just mirror-vmm` to download and check the inputs without starting a VMM. `cmd/supply mirror-vmm` checks every download's exact size and SHA-256 before writing a runtime file or source archive, and `cmd/supply manifest` rechecks every mirrored asset before upload. Missing inputs fail a release build.

Firecracker v1.18.0 was [released on 9 November 2026](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0). Its tag names commit `eaf83bb718a559d324613d566eaf776b31a62340`. The [upstream release policy](https://github.com/firecracker-microvm/firecracker/blob/main/docs/RELEASE_POLICY.md) gives 9 May 2027 as the minimum end of support for 1.18. The lock uses that conservative date. Its [kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/kernel-policy.md) tests host kernel lines 5.10, 6.1 and 6.18, with 4 KiB pages.

The Firecracker architecture pins cover upstream `.tgz` archives. At pin time, compare each downloaded archive with its upstream `.sha256.txt` and GitHub's release asset digest. The mirror selects only the exact `firecracker-v<version>-<machine>` member, checks its static 64-bit ELF architecture, then writes it as `firecracker-<version>-linux-<arch>` for `release-manifest.json` alongside the prefixed source archive `firecracker-v<version>.tar.gz`. It never extracts or runs the jailer. The source snapshot is checked by its own pinned size and SHA-256. The release carries its Apache-2.0 licence and upstream notices.

| Upstream archive member | Release asset | Size in bytes | SHA-256 |
| --- | --- | ---: | --- |
| `firecracker-v1.18.0-x86_64` | `firecracker-1.18.0-linux-amd64` | 3,921,872 | `b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba` |
| `firecracker-v1.18.0-aarch64` | `firecracker-1.18.0-linux-arm64` | 3,623,592 | `6f9e08df0a0072e3e7086c51ff434c034d705845e349175a01beb3f9cc025ce3` |

These hashes come from the downloaded files and match the archive's `SHA256SUMS`. The release verifies every mirrored VMM binary, source archive and `release-manifest.json` before upload, and signs all of them in `checksums.txt`. A release still fails if its known-bad list covers any of its own items.

The mirror checks files without booting them. Guest-kernel compatibility, fidelity and escape tests remain separate checks on a supported Linux host. A successful mirror gives no boot-test result.

### The guest kernel and tools image

`just guest` (or `just guest amd64` / `just guest arm64`) builds and checks the microvm boot pair into `build/guest/`. It needs `tar`, `zstd`, `mkfs.erofs` (from `erofs-utils`), the pinned Go toolchain and (for the shadow terminal) Zig.

1. `go run ./cmd/supply check-lock` validates `guest/supply.lock` with strict TOML decoding and confirms every named `[builder]`, `[erofs_utils]` (`>= 1.9.3`), `[kernel]` and `[[vmm]]` table agrees with its watched `[[pin]]` entry.
2. `go run ./cmd/supply fetch-kernel` fetches Kata Containers' pinned prebuilt Linux 6.18.62 substrate archives for amd64 and arm64 ([decision 0053](decisions/0053-rebuild-with-open-source-parts.md)), checks each archive's exact size and SHA-256 against `guest/supply.lock`, extracts `vmlinux-amd64`, `Image-arm64`, `config-amd64` and `config-arm64`, checks every extracted file's exact size and SHA-256, and runs `guest/kernel/check-config.sh` on both configs. With `--mirror-source` (enabled in releases), it also verifies the pinned `linux-6.18.62.tar.xz` kernel source tarball. Setting `GUEST_KERNEL_BUILD=source` (optionally with `GUEST_CONTAINER=1` to run inside the digest-pinned `[builder]` container) runs `guest/build-kernel.sh` to compile the kernel from that pinned tarball unpacked at `/build/linux` with no `.git`, `SOURCE_DATE_EPOCH` and the three `KBUILD_BUILD_*` values.
3. `go run ./cmd/supply mirror-vmm` downloads and verifies the pinned Cloud Hypervisor, `ch-remote` and Firecracker static binaries (and, in releases, their source archives) against `guest/supply.lock`.
4. `guest/build-erofs.sh` fetches and verifies the pinned `erofs-utils` 1.9.4 source archive (`cmd/supply fetch-erofs`), builds `mkfs.erofs` (requiring `build-essential`, `autoconf`, `automake`, `libtool` for `libtoolize`, and `pkg-config`) and confirms it passes `cmd/supply check-erofs` (`>= 1.9.3`). `go run ./cmd/supply build-tools` then packs each architecture's host helper at `/init`, its shadow terminal under `/bin/` when built, and the empty mount folders of [spec 20.1](isolation-spec.md#201-the-boot-pair-p31) into a deterministic EROFS image (`mkfs.erofs --tar=f --all-root -U clear -T <epoch> --mkfs-time -b 4096`), pads it to 4096-byte blocks and appends a raw SHA-256 dm-verity Merkle tree with no superblock and a 32-zero-byte salt (the same logic exposed standalone as `go run ./guest/verity`).
5. `go run ./cmd/supply manifest` writes `release-manifest.json` naming each kernel (with `source_url`), tools image (with `root_hash`, `salt` and `data_blocks`), VMM and launcher item, and `go run ./cmd/supply verify-manifest` rechecks every asset's digest, size and dm-verity tree on disk before upload.

In `.github/workflows/release.yml`, the release job builds pinned `erofs-utils` 1.9.4 via `guest/build-erofs.sh` and runs `guest/build.sh all` with `GUEST_MIRROR_SOURCE=1`, `GUEST_REQUIRE_REPRO_EROFS=1` and `GUEST_REQUIRE_LAUNCH=1` after GoReleaser builds the host helpers, shadow terminals and slot launchers, appends the boot pair, mirrored VMMs (Cloud Hypervisor and Firecracker), launcher binaries and envelopes and `release-manifest.json` to `dist/checksums.txt`, uploads them to the draft release and then signs `dist/checksums.txt` (`checksums.txt.sig`) and the launcher envelopes (`launch-<arch>.json.sig`) and generates the GitHub build-provenance attestation.

`just guest-boot` runs `go run ./cmd/supply boot-test` on a Linux host with `/dev/kvm`. It boots only the pinned Cloud Hypervisor, guest kernel and verified tools image with no network device and `-- wall-init --self-test`, checks that the guest prints `self-test ok` on the serial console within 60 seconds, and powers off cleanly. It never changes KVM permissions.

## Steps to release

1. Make sure `main` is green in CI and the end-to-end tests pass (`just e2e`).
2. The signed-tag gate is currently deferred until the first key is listed in `.github/tag-signers` on `main` ([decision 0072](decisions/0072-defer-the-signed-tag-gate.md)). Once a key is listed there, make sure your tag key is in that file ([set up your tag key](#set-up-your-tag-key)).
3. Remove each old name whose end has passed: its row in `internal/cli/deprecated.go`, and the code that keeps the old form working. Add an old command name to the synonyms in `internal/cli/errors.go`, so that a user who types it gets "Did you mean" ([CLI spec, section 3](cli-spec.md#3-old-names-and-warnings-c5-c6-c7)). Add an old flag to `flagSynonyms` in the same file. When this release adds a warning, set the release's day in `releaseDays` in the same file: the 12 months of its old forms start that day. Then refresh the stored release schemas with `go run ./cmd/schemacheck -update -release vX.Y.Z` (pass `-allow-breaking` only when removing a schema version whose deprecation window has passed) and run `just docs`, because each reference page lists its old names with their end.
4. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, and add a new empty `## [Unreleased]` above it. The release notes are taken from this section (`scripts/release-notes.sh`), so write them for users and keep the section well under GitHub's 125,000-character release body limit (`scripts/release-notes.sh` truncates at 120,000 characters and links to `CHANGELOG.md` if a section still exceeds it).
5. Commit ("Release X.Y.Z") on a branch, open a pull request, and merge it when CI passes: `main` takes changes only through a pull request ([decision 0023](decisions/0023-protect-main.md)). Then tag the merged commit and push it. While `.github/tag-signers` lists no key, make an annotated tag (`git tag -a vX.Y.Z -m "X.Y.Z"`). Once a hardware key is listed in `.github/tag-signers`, sign the tag with your key, check it, and push it (touch the key when it asks):

   ```sh
   git switch main && git pull --ff-only
   git tag -s vX.Y.Z -m "X.Y.Z"
   git -c gpg.ssh.allowedSignersFile=.github/tag-signers verify-tag vX.Y.Z
   git push origin vX.Y.Z
   ```

6. The release workflow checks the tag, then builds, signs and uploads a **draft** release (failing if the draft's notes body comes out empty). Check its files and notes, then publish it.
7. Check one archive by hand:

   ```sh
   ssh-keygen -Y verify -f .github/release-signers -I release -n file -s checksums.txt.sig < checksums.txt
   sha256sum -c --ignore-missing checksums.txt
   ```

8. Refresh the published docs site by dispatching the `Docs` workflow on `main`:

   ```sh
   gh workflow run docs.yml --ref main
   ```

   Publishing a draft release does not start `.github/workflows/docs.yml` on purpose. A `release` event runs on the tag ref rather than `main`, so the `main`-only `github-pages` environment rejects it, `pages` would be skipped or race `main` in a separate concurrency group, and `scripts/pages-assemble.sh` would build `/dev/` from the tag instead of `main`. Dispatching on `main` rebuilds `/` for the new release, unpacks its `docs-site.tar.gz` into `/vX.Y/`, keeps `/dev/` on `main`, and updates `versions.json`. (If you skip this step, the next push to `main` or the Monday schedule picks up the release.)

## The signed-tag gate

The release job runs `main`'s copy of `scripts/verify-tag.sh` right after the checkout, before any build step ([decisions 0041](decisions/0041-a-signed-tag-release-gate.md) and [0072](decisions/0072-defer-the-signed-tag-gate.md)). It never runs the tagged commit's copy, so a tag cannot bring its own gate. Any failure stops the job there. Both fetches use no token, on purpose. This repository is public, and a token in the gate would be one more secret that a tag's run can reach. A private fork must give the gate's fetch a read-only token, and remove it before the build.

The hardware-key signature check is currently deferred because `.github/tag-signers` on `main` lists no key yet ([decision 0072](decisions/0072-defer-the-signed-tag-gate.md)). While the file lists no key, the gate prints a GitHub Actions notice and still requires that the tag names the commit this job checked out and that the commit is on `main`. Merging a pull request that adds the first hardware key line to `.github/tag-signers` turns signature enforcement on automatically.

The script runs these checks, in this order:

1. The tag's name does not start with `-`, and the runner has git 2.34 or later and OpenSSH 8.8 or later.
2. It fetches `main` and the tag again.
3. It reads `.github/tag-signers` from `main`, never from the tag, so a tag cannot bring its own key or empty the list. Each line that is not a comment must be a hardware key with `namespaces="git"`.
4. When `.github/tag-signers` lists at least one key:
   - The tag is an annotated tag, not a lightweight one.
   - The tag's last signature block is an SSH signature, and `git verify-tag` finds a good signature by a key in that file.
   - The signed tag was made for this name, not for an older release.
5. The tag names a commit, the same commit that the job checked out, and that commit is on `main`. When `.github/tag-signers` lists no key yet, the script prints the `decision 0072` notice here and passes.

The checkout is pinned at v6.0.2 or later, as [spec 20.7](isolation-spec.md#207-a-signed-tag-release-gate-p44) asks. The gate fetches the tag again, so it does not rely on the checkout's copy.

GoReleaser then builds the tag that the gate checked. The job sets `GORELEASER_CURRENT_TAG` to the pushed tag. Without it, GoReleaser picks the highest version among the tags on the commit, which may be another, unsigned tag.

`scripts/test-verify-tag.sh` tests each case in a temporary repository, with throwaway keys. It runs the gate's step as `release.yml` has it. `just test` and CI's `test` job run it. Never push a tag to test the gate.

### Set up your tag key

The signed-tag gate is currently deferred ([decision 0072](decisions/0072-defer-the-signed-tag-gate.md)). Merging a pull request that adds the first hardware key line to `.github/tag-signers` turns it on.

Each maintainer signs release tags with a hardware key, which needs a touch for each signature. The release job needs only the public key. You need OpenSSH 8.8 or later and git 2.34 or later. The steps use a key file of its own, `~/.ssh/id_ed25519_sk_tags`, so that they do not overwrite a key you have.

1. On macOS, install OpenSSH from Homebrew. Apple's OpenSSH has no built-in support for hardware keys, so it cannot make or use this key:

   ```sh
   brew install openssh
   ```

2. Plug in the key, and make an SSH key on it. On macOS, use Homebrew's `ssh-keygen`:

   ```sh
   "$(brew --prefix)/bin/ssh-keygen" -t ed25519-sk -C "release tags" -f ~/.ssh/id_ed25519_sk_tags
   ```

   On Linux, run `ssh-keygen -t ed25519-sk -C "release tags" -f ~/.ssh/id_ed25519_sk_tags`.

3. Tell git, in your checkout, to sign with it. `user.signingkey` names the key file, not the `.pub` file, so that signing needs no `ssh-agent`. The key file of a hardware key is only a handle: the secret stays on the key.

   ```sh
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/id_ed25519_sk_tags
   ```

4. On macOS, tell git to sign and check with Homebrew's `ssh-keygen`:

   ```sh
   git config gpg.ssh.program "$(brew --prefix)/bin/ssh-keygen"
   ```

5. Add the key's line to `.github/tag-signers`:

   ```sh
   echo "you@example.com namespaces=\"git\" $(cut -d' ' -f1,2 ~/.ssh/id_ed25519_sk_tags.pub)" >> .github/tag-signers
   ```

6. For the first key, delete the comment "No key is listed yet" and the lines after it from the file.
7. Open a pull request to `main` with the file. Merging this pull request turns the signed-tag gate on.

A key counts only after its pull request merges. To retire a key, remove its line the same way.

### The settings the gate needs

On a tag push, the release job checks out the tagged commit. The workflow file probably comes from that commit too (UNVERIFIED: GitHub's docs do not say so in these words). This leaves two ways around the gate:

- **A tag on a commit that changes `release.yml`.** The gate's script comes from `main`, so a change to the script alone changes nothing. A change to `release.yml` can skip the gate.
- **A tag on a commit from before the gate,** such as the commit of 0.1.2. That commit's `release.yml` has no gate, and it reads the release key. The tag can be lightweight or unsigned.

The gate needs three repository settings, which the owner sets once. The gate does not check them:

- **A tag ruleset** on `refs/tags/v*` that lets only the owner's account create, move or delete those tags (in place).
- **Branch protection on `main`**, so that commits reach it only through pull requests ([decision 0023](decisions/0023-protect-main.md), in place).
- **The `release` environment**, restricted to `v*` tags (in place), which holds the release secrets once `RELEASE_SSH_KEY` is rotated into it. Until that rotation happens, `RELEASE_SSH_KEY` still lives in the repository's secrets (deferred alongside [decision 0072](decisions/0072-defer-the-signed-tag-gate.md)).

With all three, only the owner's account can push a release tag, and only reviewed commits reach `main`. The check that the tagged commit is on `main` catches a tag on an unreviewed branch by mistake. It does not stop a person who can change the workflow in the tagged commit.

A tag on a commit from before the gate still runs. It makes a draft release with the job's own token, and that older workflow's step that signs with the release key fails, so the draft has no `checksums.txt.sig` and no attestation. `install.sh` and the client's download of helpers refuse it. Delete any draft release that you did not start.

### Set up the release environment

The `release` environment (restricted to `v*` tags) now exists, but rotating `RELEASE_SSH_KEY` out of the repository's secrets is deferred. Until you run this rotation, the gated job reads the release key from the repository's secrets, and so can a workflow from before the gate. A stolen token could push a branch made from a commit before the gate, change only Go code, and tag it. That commit's `release.yml` would then sign the build with the release key. Only a key that old workflows cannot read closes this.

The release key exists only as the secret `RELEASE_SSH_KEY` ([decision 0017](decisions/0017-release-signatures.md)), and GitHub never shows a secret again. So the move is a rotation to a new key. It has two steps, so that `install.sh` and the client can always check the latest release.

**Step A: list both keys, and release with the new one.**

1. Confirm that the `release` environment under **Settings → Environments** restricts **Deployment branches and tags** to `v*` tags (already set).
2. Make the new release key in the git-ignored `private/` folder. The private key never enters the checkout's tracked tree:

   ```sh
   mkdir -p private
   ssh-keygen -t ed25519 -N '' -C release -f private/release-key
   ```

3. Store it as the `release` environment's secret `RELEASE_SSH_KEY`, and delete the private key at once, before any pull request. The `&&` deletes it only when the upload worked. If the upload fails, the key stays: run the command again.

   ```sh
   gh secret set RELEASE_SSH_KEY --env release < private/release-key && rm private/release-key
   ```

4. Delete `RELEASE_SSH_KEY` from the repository's secrets, under **Settings**, then **Secrets and variables**, then **Actions**. A workflow from before the gate then reads an empty key.
5. In one pull request, add the new public key from `private/release-key.pub` as a second `release` line, beside the old one. It goes in `.github/release-signers`, in `RELEASE_SIGNERS` in `install.sh`, and in `Signers` in `internal/release/release.go`. A test keeps the three lists equal. Merge it. A release before this merges fails safely, because the job checks its signature against `.github/release-signers`.
6. Publish the next release as usual. The environment's key signs it. Both keys are listed, so `install.sh` and the client accept the older releases and the new one. Say in its notes that a new key signs it, as 0017 asks.
7. When the tap repository exists, add `HOMEBREW_TAP_TOKEN` to the `release` environment, never to the repository.

**Step B: drop the old key.** After that release is published, a later pull request removes the old key's line from the same three places. Then delete `private/release-key.pub`. From then on, `install.sh` accepts only releases signed by the new key. A release from before the rotation needs the old key, as 0017 says.

### Publish the Homebrew tap

`.goreleaser.yaml` builds the Homebrew cask on every release and publishes it to `iamlakshya/homebrew-tap` once `HOMEBREW_TAP_TOKEN` is set in the `release` environment:

1. Create the public GitHub repository `iamlakshya/homebrew-tap`.
2. Create a fine-grained personal access token scoped only to `iamlakshya/homebrew-tap` with `Contents: Read and write` permission.
3. Save that token as the secret `HOMEBREW_TAP_TOKEN` in the `release` environment of this repository (never as a repository-wide secret).
4. On the next tagged release, GoReleaser pushes `Casks/simstim.rb` automatically. Users can then install with `brew install --cask iamlakshya/tap/simstim` and update with `brew upgrade --cask simstim`.

### When the gate fails

Each failure prints a line that starts with `release:`, and a `Try:` line. A hint that tags again names the commit that the tag names now. It quotes the tag for the shell, because a tag name may hold `;`, `$(…)`, quotes or a leading `-`.

| The failure | What to do |
| --- | --- |
| `vX.Y.Z is a lightweight tag, and a release needs a signed annotated tag.` | Sign the tag again with `git tag -s -f -m vX.Y.Z -- vX.Y.Z <commit>`, then push it again with `git push --force origin refs/tags/vX.Y.Z` |
| `vX.Y.Z is not signed by a key in .github/tag-signers on main.` | Sign it with your key from that file, as for a lightweight tag. If your key is new, add it to the file through a pull request first |
| `line N of .github/tag-signers on main is not a hardware key with namespaces="git".` | Fix the line through a pull request |
| `vX.Y.Z is a signed tag made for vA.B.C, under another name.` | If you did not push it, delete it and find out who did. Otherwise sign it again, as for a lightweight tag |
| `vX.Y.Z does not name a commit.` | Tag a commit that is on `main` |
| `the commit of vX.Y.Z is not on main.` | Tag a commit that is on `main` |
| `vX.Y.Z now names another commit than the one this job checked out.` | The tag moved while the job ran. The push that moved it starts its own release run, which checks the tag again. Use that run |
| `the runner has OpenSSH 8.7, and the check needs 8.8 or later.` (or git older than 2.34) | Pin a newer runner image in `release.yml` |
| `main has no .github/tag-signers, so no key may sign a release.` | Add the file to `main` through a pull request, with the line of your tag key |
| `cannot read scripts/verify-tag.sh from main. The gate fetches with no token, so it needs a public repository.` | Run the release job again. If it fails again, check that `main` has the script. A private fork must give the gate's fetch a read-only token, and remove it before the build |
| `cannot fetch main and vX.Y.Z from origin. The gate fetches with no token, so it needs a public repository.` | Run the release job again. If it fails again, check that the tag still exists. In a private fork, give the fetch a read-only token, as above |
| `-v1 starts with "-", and git tag cannot make a tag with that name.` | Delete it by its full ref, with `git push --delete origin refs/tags/-v1` and `git update-ref -d refs/tags/-v1`, then choose a release tag name that starts with `v` |
| `cannot make a temporary folder in <folder>.` | Run the release job again |
| `verify-tag.sh needs one argument, the tag to check.` | Pass the tag. `release.yml` passes it from the push |

## Checking a release

Anyone can check a release with the SSH signature or the GitHub attestation ([decision 0055](decisions/0055-lean-release-signing.md)). Use files from the same selected release throughout.

### SSH signature

In a fresh directory, select a tag and archive from this repository's release assets. This example selects the Linux amd64 client for v0.1.0:

```sh
tag='v0.1.0'
archive='simstim_0.1.0_linux_amd64.tar.gz'
gh release download "$tag" --repo iamlakshya/simstim \
  --pattern "$archive" \
  --pattern checksums.txt \
  --pattern checksums.txt.sig

ssh-keygen -Y verify -f .github/release-signers -I release -n file -s checksums.txt.sig < checksums.txt
```

Change `tag` to the exact release tag, including `v`, and `archive` to that release's exact asset name for your OS and architecture.

Only after `ssh-keygen` succeeds, check the selected archive against the signed checksums. On Linux:

```sh
awk -v file="$archive" '$2 == file' checksums.txt | sha256sum -c -
```

On macOS:

```sh
awk -v file="$archive" '$2 == file' checksums.txt | shasum -a 256 -c -
```

Require an `OK` result for the selected archive before using it. A valid signature on the checksums alone does not check the archive's bytes.

### GitHub attestation

Use an up-to-date [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) and an authenticated session (`gh auth login`). If `gh attestation --help` is not available, update the CLI first. With the selected archive downloaded and `archive` set as above:

```sh
gh attestation verify "$archive" --repo iamlakshya/simstim
```

Once GitHub immutable releases are enabled on the repository, `gh release verify-asset "$tag" "$archive" --repo iamlakshya/simstim` also checks the immutable release attestation.

## Advisories for pins outside package ecosystems

Dependabot and govulncheck watch the Go modules, the npm packages and the actions. Some pins have no package ecosystem, so no scanner matches an advisory to them. The Ghostty commit of the shadow terminal is one: its advisories have free-text commit ranges, and they are in neither OSV nor GitHub's advisory database ([build facts](../research/build-facts.md#61-ghostty-and-its-advisories)).

The pins watch (`.github/workflows/pins-watch.yml`) checks these pins every day. It also runs on demand, and on pull requests that change a pin, the watch's script, its tests, its verdicts or its workflow. [Spec 19.5](isolation-spec.md#195-the-watch-job-for-pins-p09) has its rules.

| Pin | Where it is |
| --- | --- |
| The Ghostty commit | The URL of the `ghostty` dependency in `vt/build.zig.zon`, in the form `…/archive/<commit>.tar.gz` |
| Each guest pin | A `[[pin]]` entry of `guest/supply.lock`, with its name, repository, tag and commit |
| Each walled agent pin | An `[[agent]]` entry of `internal/agents/releases.toml`, with its version, hashes and repository commit or npm package |

For each pin on GitHub, `scripts/pins-watch.py`, with its code in `scripts/pinswatch/`, first checks that the pin's commit is in its repository. Then it reads the repository's own advisories. When a range names commits, the script asks GitHub's compare API whether the pin holds each fix. When a range names release versions, the script finds the release tags, and asks whether the pin holds a patched release. It also asks OSV about every pin by its commit. A pin with `watch = "osv"` gets the OSV check only. The daily run also runs govulncheck for the Go toolchain of `go.mod` and the modules.

The job fails in each of these cases:

- **A pin is in an advisory's range.** The pin lacks the advisory's fix, or a patched release. Move the pin past the fix: `vt/README.md` says how for Ghostty. If the advisory does not apply to the way the project uses the pin, record a verdict instead.
- **An advisory's range cannot be read.** The range is outside the grammar of spec 19.5, it holds a character that is not printable ASCII, or it names a commit or a tag that the repository does not have. Or the pin is older than the first affected release, and no patched release reaches it. Check the advisory by hand against the pin's commit, then record a verdict.
- **A pin's commit or ref is wrong.** The commit is not in the pin's repository, or the `ref` of a `guest/supply.lock` pin names another commit. Correct the pin.
- **A file is bad.** `vt/build.zig.zon` has no Ghostty commit in the expected form, or `guest/supply.lock` or `scripts/pins-watch-reviewed.toml` breaks its rules. Or one of these files is not UTF-8 text. The message names the problem.
- **An API call fails.** The job never passes on a partial read. Run it again later.
- **govulncheck finds a vulnerability** in the Go toolchain or a module, on the daily run. Update the toolchain or the module, as for the same finding in CI.

On the daily run, a separate job opens an issue for each finding and for each advisory that cannot be read. It skips a problem when one of its own open issues already has the same title. It counts only issues that `github-actions[bot]` opened with the label `dependencies`, so an issue that someone else opens cannot silence a problem. A finding's title is `pins-watch: <pin> is in <advisory>`. An unread advisory's title is `pins-watch: <pin> cannot be checked against <advisory>`. Both get the labels `dependencies` and `needs triage`. Only this job may write to the repository's issues.

A run on your machine needs no token. It makes about 20 calls to GitHub, and GitHub allows 60 calls an hour without a token. If you hit that limit, wait for the hour to end, or set `GITHUB_TOKEN` to a fine-grained token with no permissions. The script sends it to `api.github.com` only, and it follows no redirect to another host.

```sh
python3 scripts/pins-watch.py
```

### Verdicts

A verdict records what a person found when they checked one advisory against one pin commit. It goes in `scripts/pins-watch-reviewed.toml`:

```toml
[[verdict]]
advisory = "GHSA-3r5j-c6rj-xq2v"
pin = "ghostty"
commit = "<the pin's 40-character commit>"
verdict = "fixed"     # "fixed" or "not-affected"
why = "The pin holds 44c4c8f5."
```

A verdict silences the advisory for that commit only. When the pin moves, the watch checks the new commit again, and each advisory needs a new verdict if it still fails. A verdict may name the advisory by its GHSA ID, by its CVE ID, or by an alias that OSV gives. Say in `why` what you checked, so that a reviewer can check it too.

### The time to answer an advisory

A release ships within 7 days of an advisory's publication. It carries the advisory's entry in the release manifest's `advisories` list of known-bad versions, and a fixed pin where one exists ([spec 20.9](isolation-spec.md#209-known-bad-versions-p46)). The rule covers an advisory of severity high or critical (CVSS 7.0 or more), and any advisory whose range holds a pin of the current release. The 7 days are the project's own choice ([question 42](isolation-spec.md#15-open-questions)). The nearest outside norm is the linux-distros list, whose members release a fix within 10 days of a public issue.

The known-bad list lives in `internal/supply/knownbad.go` and is written into `release-manifest.json` by `cmd/supply manifest`. Each entry names a `kind` (`vmm`, `kernel`, `gvisor`, `terminal` or `laptop_terminal`), a `name`, the first fixed version (`before`), `severity`, optional `cvss`, `published` date and `url`. `cmd/supply check-lock` and `cmd/supply verify-manifest` fail closed with `release: <name> <version> matches <id>. Try: bump the pin in guest/supply.lock` if any pinned item in the lock or release manifest matches its own list. The client reads the same list to refuse starts on affected `microvm` or `gvisor` runtimes (`runtime_advisory`), mark running sessions `exposed` in `ls`, `show` and the launcher, warn in `host doctor` (`advisory` and `runtime pin` ages), and warn on `attach` and `doctor terminal` when a local terminal's `XTVERSION` reply matches.

## Action pins and immutable releases

Every action in the workflows is pinned to a full commit SHA ([decision 0055](decisions/0055-lean-release-signing.md) dropped the unmaintained SLSA generator that had required a tag reference). Turning on GitHub immutable releases in the repository's settings locks published release tags and assets so they cannot be edited after publication.

For every client release, refresh and review the vendored Sigstore trust root
and its provenance in the release commit before making the signed tag. Follow
the [trust-root refresh procedure](image-signature-trust-root.md). Ordinary
builds and the offline verifier use those frozen bytes; they do not fetch a
different trust root during a build or a signature check.
