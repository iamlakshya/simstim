# Install

## With the installer (macOS and Linux)

<!-- test: skip (needs a published release; scripts/test-install.sh tests the installer) -->
```sh
curl -fsSL https://raw.githubusercontent.com/iamlakshya/simstim/main/install.sh | sh
```

It downloads the release for your system, checks its signature with `ssh-keygen` and its SHA-256, and installs into `~/.local/bin`. If the install directory is not on your `PATH`, it prints the exact line for your shell (`fish`, `zsh`, `bash` or POSIX `sh`). It changes nothing else. Options, as environment variables:

| Variable | Does |
| --- | --- |
| `INSTALL_DIR` | Install somewhere else |
| `VERSION` | A release tag, such as `v0.1.0`, instead of the latest |

## With Go

<!-- test: skip (installs into your GOBIN) -->
```sh
go install github.com/iamlakshya/simstim@latest
```

A client built this way has no host helpers inside it. The first time it connects a host, it downloads the helper bundle of its own release, checks the release's signature with `ssh-keygen` and the bundle's SHA-256, and keeps it in `~/.cache/simstim/helpers/`. Set `SIMSTIM_RELEASES_URL` to fetch from a mirror instead.

## With Homebrew

Each release builds a Homebrew cask and pushes it to `iamlakshya/homebrew-tap` once `HOMEBREW_TAP_TOKEN` is configured in the release environment (see [releasing](../contributing/releasing.md#publish-the-homebrew-tap)). The tap is not published yet; until it is, use the installer or Go. Once published:

<!-- test: skip (requires the published Homebrew tap) -->
```sh
brew install --cask iamlakshya/tap/simstim
```

For binaries managed by Homebrew, update with `brew upgrade --cask simstim`; `simstim upgrade` detects Homebrew-managed binaries and refuses to overwrite them.

## From source

Install the macOS or Linux [bootstrap prerequisites](../../CONTRIBUTING.md#set-up) first. You do not need just on PATH yet:

```sh
git clone https://github.com/iamlakshya/simstim
cd simstim
scripts/setup.sh
.tools/bin/just build
```

The client is `bin/simstim`. To run `just` and the other installed tools by name in this shell, run `export PATH="$PWD/.tools/bin:$PATH"` from the checkout. The setup script cannot change your shell's PATH.

## Check a release by hand

[Releasing](../contributing/releasing.md#checking-a-release) shows the two ways: the SSH signature and the GitHub attestation.

## Update

Run `simstim upgrade`:

<!-- test: skip (downloads a published release) -->
```sh
simstim upgrade
```

`simstim` never checks for updates on its own. When you run `simstim upgrade`, it fetches the latest signed release (or the tag named by `--to vX.Y.Z`), checks the SSH signature of `checksums.txt` with `ssh-keygen` and the archive's SHA-256 checksum, replaces the client binary atomically, then scans your saved hosts without waking stopped machines and offers to run `simstim host upgrade` on any host whose helper is older or missing. Running sessions keep the helper they started with.

Useful flags:

| Flag | Does |
| --- | --- |
| `--dry-run` | Show the target release and which saved hosts need `host upgrade`, without downloading or changing anything |
| `--to <version>` | Install a specific release tag or version (such as `v0.2.0`), required when fetching from `SIMSTIM_RELEASES_URL` |
| `-y`, `--yes` | Run `host upgrade` on outdated saved hosts without asking |
| `--json` | Print structured output (`upgrade` schema) and ask nothing |

You can also run the installer again, or update a single host's helper and sandbox runtime files directly with `simstim host upgrade <host>`.
