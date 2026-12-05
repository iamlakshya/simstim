# Install

Install the client on your laptop (macOS or Linux) to connect to your hosts, start walled sessions and run the terminal launcher. You only need to install the client on your laptop: when you add a host later, the client copies the matching host helper over SSH for you.

![Installing or updating verifies the release SSH signature and SHA-256 checksum on your laptop before replacing the client binary and offering to update awake hosts.](../images/install-verified-update.svg)

## With the installer (macOS and Linux)

Use the installer script when you want a pre-built, signed binary with bundled host helpers ready to go:

<!-- test: skip (needs a published release; scripts/test-install.sh tests the installer) -->
```sh
curl -fsSL https://raw.githubusercontent.com/iamlakshya/simstim/main/install.sh | sh
```

It downloads the release for your system, checks its signature with `ssh-keygen` and its SHA-256 checksum, and installs `simstim` into `~/.local/bin`. If that folder is not on your `PATH`, the script prints the exact line to add for your shell (`fish`, `zsh`, `bash` or POSIX `sh`). It changes nothing else.

Options, as environment variables:

| Variable | Does |
| --- | --- |
| `INSTALL_DIR` | Install somewhere else |
| `VERSION` | A release tag, such as `v0.1.0`, instead of the latest |

## With Go

Use `go install` if you already have Go installed and prefer managing CLI tools in `GOBIN`:

<!-- test: skip (installs into your GOBIN) -->
```sh
go install github.com/iamlakshya/simstim@latest
```

A client built this way has no host helpers inside it. The first time it connects to a host, it downloads the helper bundle of its own release, checks the release's signature with `ssh-keygen` and the bundle's SHA-256 checksum, and keeps it in `~/.cache/simstim/helpers/`. Set `SIMSTIM_RELEASES_URL` to fetch from a mirror instead.

## With Homebrew

Each release builds a Homebrew cask and pushes it to `iamlakshya/homebrew-tap` once `HOMEBREW_TAP_TOKEN` is configured in the release environment (see [releasing](../contributing/releasing.md#publish-the-homebrew-tap)). The tap is not published yet; until it is, use the installer or Go. Once published:

<!-- test: skip (requires the published Homebrew tap) -->
```sh
brew install --cask iamlakshya/tap/simstim
```

For binaries managed by Homebrew, update with `brew upgrade --cask simstim`; `simstim upgrade` detects Homebrew-managed binaries and refuses to overwrite them.

## From source

Build from source when you are developing locally or testing an unreleased commit. Install the macOS or Linux [bootstrap prerequisites](../../CONTRIBUTING.md#set-up) first. You do not need `just` on `PATH` yet:

```sh
git clone https://github.com/iamlakshya/simstim
cd simstim
scripts/setup.sh
.tools/bin/just build
```

The client binary is `bin/simstim`. To run `just` and the other installed tools by name in this shell, run `export PATH="$PWD/.tools/bin:$PATH"` from the checkout. The setup script cannot change your shell's `PATH`.

## Verify your install

Check that the binary is on your `PATH`, prints its version and finds your local tools (SSH and terminal support):

<!-- test: help (runs local environment checks) -->
```sh
simstim version
simstim config check
```

Output from a fresh install looks like this:

```text
simstim 0.1.3 (protocol 1.0, host helper 0.1.3-fa190f66)
```

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all
```

If anything is missing on your laptop, run `simstim doctor` to see each local check and its `Try:` hint.

## Check a release by hand

[Releasing](../contributing/releasing.md#checking-a-release) shows the two ways to verify a release archive yourself: the SSH signature and the GitHub attestation.

## Update

Run `simstim upgrade` whenever you want a newer release:

<!-- test: skip (downloads a published release) -->
```sh
simstim upgrade
```

`simstim` never checks for updates on its own. When you run `simstim upgrade`, it fetches the latest signed release (or the tag named by `--to vX.Y.Z`), checks the SSH signature of `checksums.txt` with `ssh-keygen` and the archive's SHA-256 checksum, replaces the client binary atomically, then scans your saved hosts without waking stopped machines and offers to run `simstim host upgrade` on any host whose helper is older or missing. Running sessions keep the helper they started with.

Preview an update without downloading or changing anything:

<!-- test: help (checks for updates without modifying files) -->
```sh
simstim upgrade --dry-run
```

Useful flags:

| Flag | Does |
| --- | --- |
| `--dry-run` | Show the target release and which saved hosts need `host upgrade`, without downloading or changing anything |
| `--to <version>` | Install a specific release tag or version (such as `v0.2.0`), required when fetching from `SIMSTIM_RELEASES_URL` |
| `-y`, `--yes` | Run `host upgrade` on outdated saved hosts without asking |
| `--json` | Print structured output (`upgrade` schema) and ask nothing |

You can also run the installer again, or update a single host's helper and sandbox runtime files directly with `simstim host upgrade <host>`.

## Next steps

- Follow [getting started](../tutorials/getting-started.md) to add your first host and run a walled session.
- Turn on Tab completion for your shell in [shell completion](shell-completion.md).
- To remove the client and host helpers later, see [uninstall](uninstall.md).
