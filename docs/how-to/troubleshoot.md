# Troubleshoot

Use this guide when a host will not connect, a sandbox refuses to start, typing feels laggy, an outbound request hits HTTP 403, or an agent stops unexpectedly.

![Three-step troubleshooting path: run simstim doctor on your laptop, simstim host test across the SSH link, then simstim host doctor and simstim logs on the host, applying --fix or generating a redacted Markdown report.](../images/troubleshoot-checks.svg)

Work from your laptop outwards: check your local SSH and config first, test the SSH path second, and inspect the host and session logs third. Every failing check prints a `Try:` hint telling you what to run next.

## Start here

Run these three commands first:

```sh
simstim doctor
simstim host test my-server
simstim host doctor my-server
```

Real output from a healthy laptop and Debian Linux host on the current build:

```text
This computer:
  ✓ ssh                    OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026
  ✓ config.toml            ~/.config/simstim/config.toml
  ✓ hosts.toml             ~/.config/simstim/hosts.toml
```

```text
my-server answers: connect 743ms, round trip 1ms
Path: direct
Verdict: steady link.
```

```text
my-server: Debian GNU/Linux 13 (trixie) (linux/amd64), 2 CPUs, 3.8 GiB, 32.7 GiB free disk, helper 0.1.3-0.20261204231835-9329e4696005
route: direct
  ✓ systemd user manager   sessions run as user services with memory caps
  ✓ linger                 sessions survive logout
  ✓ memory caps            cgroup v2 memory controller is delegated
  ✓ session sockets        a program in a session gets only a ping on a session's socket...
  ✓ git scope              the helper's git runs in a scope under simstim.slice
  ✓ Ghostty terminfo       xterm-ghostty is installed

Sandboxes on my-server:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✓ Cloud Hypervisor 55.0
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  Level now: microvm (floor: microvm).
```

To check your terminal's own capabilities (interactive terminal required):

<!-- test: help (requires an interactive terminal) -->
```sh
simstim doctor terminal
```

What each check looks at:

- `doctor` checks this computer: `ssh`, the config files, and the commands of your [secrets](secrets.md). Every check in `doctor --json` and `host doctor --json` carries a stable `id` (such as `ssh`, `config-toml`, `systemd-user-manager` or `runtime-pin-cloud-hypervisor`) so scripts and bug reports can match checks reliably.
- `doctor --format markdown` runs `version`, `doctor` and (with `--host <host>`) `host doctor`, and prints one redacted Markdown block ready to paste into a bug report. `host doctor <host> --format markdown` prints the same block for that host. Private values (host names, user names, home folders, addresses, emails and SSH keys) are replaced with placeholders using the same scrubber as `debug bundle`. Nothing is uploaded.
- `doctor terminal` asks your terminal what it supports: the keyboard protocol, colours, synchronized output.
- `host test` says whether the host answers, how fast, and which SSH path it uses (direct, `ProxyJump` chain, `ProxyCommand` such as GCP IAP or AWS SSM, or Tailscale direct vs relayed when `tailscale` is installed), ending with a verdict and a `Try:` hint when something is wrong. Add `--samples 50` for median, 95th percentile, maximum and loss over the bridge's ping, and `--speed` to time an upload.
- `host doctor` checks the host: the helper, systemd and linger, the session sockets, sandboxes (bubblewrap, unprivileged user namespaces, Landlock, seccomp, Ubuntu's AppArmor restriction and `/dev/kvm`), runtime pin ages and support dates, known-bad runtime advisories, the agents, and memory. It warns when the host has less memory than an agent's docs ask for ([memory](memory.md#check-that-the-host-fits-the-agent)). For a Lima VM, it also checks whether the VM can reach your computer's loopback services ([create a host](create-a-host.md#your-macs-loopback-services)). When Lima's `override.yaml` keeps that path open, its Try line names the file. When the VM's settings changed while it ran, the Try line asks you to stop and start the VM. With `--json`, the full sandbox probe appears under `sandbox`.

## Let the doctor fix it

Both doctors can fix the common problems they find. Each fix is shown first, with what it does and the command it runs, and runs only when you say yes:

<!-- test: help (it changes the host) -->
```sh
simstim host doctor my-server --fix
simstim doctor --fix
```

| Doctor | Fixes |
| --- | --- |
| `host doctor --fix` | Linger off, so sessions stop when you log out: turns it on with `loginctl`, without sudo. |
| | The unit that restores sessions after a reboot is missing, out of date or off: writes and enables it. |
| | Ghostty's terminfo is missing: compiles this computer's `xterm-ghostty` entry into `~/.terminfo` on the host. Run it from Ghostty, which has the entry. |
| | The `current` helper link is broken, so hooks and the restore unit cannot find the helper: points it at the helper in use. |
| | Session sockets with no session behind them: removes them. |
| | Old helper versions that nothing uses: removes them, keeping the newest three and every one in use. Each install does this by itself too. |
| | Bubblewrap missing or blocked by Ubuntu's AppArmor user-namespace restriction: prints one `sudo` command for you to run (the doctor never runs `sudo`). |
| `doctor --fix` | SSH configs generated for hosts you removed: removes them. |
| | ControlMaster sockets whose SSH master died, which can make connections hang: removes them. |

The doctor never uses sudo. When a fix needs root, for example linger on some hosts, it prints the command for you to run. `--yes` applies every fix without asking. In a script, or with `--no-input`, `--fix` needs `--yes`, and fails with exit code 4 without it.

## Common problems

| What you see | Try |
| --- | --- |
| `input_read` in a JSON error | The client could not read a remote command's input. Fix the local input source, then run the command again. |
| `input_send` in a JSON error | The client could not send all the input to the sandbox. Check the sandbox with `host status`, then retry the command. |
| `cannot reach my-server` | Run `ssh my-server true`. If that fails, the problem is in SSH, not here. |
| Asked for a password every time | Load your key into an SSH agent, or use a key without a passphrase for this host. |
| A key does nothing in the agent | `simstim doctor keys` shows what your terminal sends. Some terminals keep keys for themselves. |
| Typing in a session lags now and then | Run `simstim host test my-server --samples 50 --speed` to see median, p95, max, loss, upload speed, the SSH or Tailscale path (direct vs relayed) and a verdict. In the launcher, two round-trip numbers with the second in yellow, such as `31/100ms`, also mean an uneven link. [Tracing typing lag](../contributing/debug-trace.md) shows where a key waits. |
| An agent is "not installed" (unwalled host or `--wall none`) | `simstim agents install <agent> my-server` runs its installer in a session ([install agents](install-agents.md)). An agent installed by hand must be on your `PATH` in a login shell. Walled hosts run pinned releases automatically and never need `agents install`. |
| An agent asks you to log in | Run its own login in a session; `host doctor` prints the command. |
| Sessions stop when you log out | Linger is off: `host doctor` says so, and `host doctor --fix` turns it on. |
| `bubblewrap (bwrap) is not installed` in `host doctor` | Run the one-time `sudo` command that `host doctor` prints on the host to install the distribution's `bubblewrap` package, then run `host doctor` again ([sandboxes](sandboxes.md#install-bubblewrap)). |
| `user namespaces are restricted by AppArmor` in `host doctor` | On Ubuntu 24.04, run the one-time `sudo` command that `host doctor` prints to install `apparmor-profiles` and load `/usr/share/apparmor/extra-profiles/bwrap-userns-restrict` into `/etc/apparmor.d/` ([sandboxes](sandboxes.md#install-bubblewrap)). |
| `/dev/kvm not open` or `kvm` group change not picked up | If your user is not in `kvm` yet, run the one-time `sudo` command that `host doctor` prints on the host (`sudo setfacl -m u:"$USER":rw /dev/kvm && sudo usermod -aG kvm "$USER"`, or `sudo usermod -aG kvm "$USER"` without `setfacl`). If `host doctor` says your SSH session predates the group change, the client's persisted SSH `ControlMaster` inherited old supplementary groups; `host doctor`, `host add`, `host show` and `host set floor=…` retire it automatically, or run `simstim host test my-server --reconnect` to open a fresh SSH login ([sandboxes](sandboxes.md#check-what-a-host-supports)). |
| SSH socket path too long on macOS (`ControlPath` over 104 bytes) | macOS limits Unix domain socket paths to 104 bytes (Linux allows 108). When `$XDG_CACHE_HOME/simstim/cm` would exceed that limit, the client falls back to `$XDG_RUNTIME_DIR/simstim/cm` and then a private `/tmp/simstim-<uid>` folder (or disables connection sharing if neither is private and short enough). Run `simstim doctor --fix` to clear dead sockets, or shorten `XDG_CACHE_HOME`. |
| `Lima's SSH socket path ... is too long` (`lima_socket_path`) | `host add --local` and `host create lima` check `<LIMA_HOME>/<instance>/ssh.sock.1234567890123456` against macOS's 104-byte `UNIX_PATH_MAX` limit before downloading Lima or creating a VM. Set `LIMA_HOME` to a shorter folder (such as `LIMA_HOME=~/.lima`) or choose a shorter host name, then run the command again ([use a Mac as a host](a-mac-as-a-host.md)). |
| The screen looks wrong after attaching | Detach and attach again. If it stays wrong, open an issue with your terminal's name and version. |
| A session `ended (out of memory)` | The session's memory cap stopped the agent. Resume it in the same session: `simstim resume my-server/app`, or `u` in the launcher. Claude Code and Codex pick up the same conversation. `--memory-max 4G` gives it a bigger cap ([memory](memory.md#when-the-cap-stops-an-agent)). |
| A session needs you: "close to its memory cap (2.7 of 2.9 GiB)" | The session's memory cap can soon stop a process, often the agent. Save your work first, then see [when a session comes close to its cap](memory.md#when-a-session-comes-close-to-its-cap). |
| A session's agent `exited` or crashed | `simstim resume my-server/app`, or `u` in the launcher, starts it again in the same session. `simstim rm my-server/app`, or `d`, removes the session. |
| "A process in this session ran out of memory and was stopped" | The cap stopped a process that the agent started, such as a build. The agent runs on, and usually reports the failed step itself. |
| HTTP 403 to loopback, the host's own IP, link-local or cloud metadata (`169.254.169.254`) | These addresses are refused in every preset, including the default `open` preset, so a sandbox cannot reach host services or cloud metadata. Talk to services inside the same sandbox on `127.0.0.1`, or forward a sandbox port to your laptop with `simstim forward` ([ports](ports.md), [network policy](policy.md#refused-addresses-and-tls-checks)). |
| HTTP 403 to a private LAN address (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`) | LAN ranges are allowed under the default `open` preset when `network.lan = true`, and refused when `network.lan = false` or under `balanced` or `locked`. Add an explicit IP or CIDR allow rule (`simstim policy allow`), or use `preset = "open"` with `network.lan = true` ([network policy](policy.md)). |
| HTTP 403 on direct connection to `api.anthropic.com`, `api.openai.com` or `chatgpt.com` | Direct `CONNECT` to model API hosts is refused in every preset, even `open`. Configure your API key or subscription through `[secrets]` or `agents login codex` so calls go through the model gateway ([pass secrets](secrets.md#bound-secrets-in-a-sandbox)). |
| HTTP 403 on `npm publish`, PyPI upload, object-store write, `git push` or a GitHub mutation | Package registries and object stores allow `GET` and `HEAD` only by default, and git pushes and GitHub mutations obey service rules even under `open`. Grant a scoped method/path rule or push target ([network policy](policy.md#service-rules-git-pushes-and-minted-credentials)). |
| `<runtime> <version> on my-server has a known advisory` (`runtime_advisory`) | The client refuses a `microvm` or `gvisor` start when its VMM, guest kernel or `runsc` matches the known-bad list. Run `simstim host upgrade my-server` to install the fixed runtime, then start the session again. |
| A running session is marked `exposed` in `ls`, `show`, `host doctor` or the launcher | That session started on a VMM, guest kernel, `runsc` or helper version that matches a known advisory. End the session when it is idle (`simstim stop` or `simstim rm`), run `simstim host upgrade my-server`, and start a new session. |
| `your terminal (...) matches a known advisory` on `attach` or `doctor terminal` | Your local terminal's `XTVERSION` reply matches an advisory in the known-bad list. Update your terminal before attaching to untrusted sessions. |

## Logs

Read a session's host-side logs from your laptop with `logs`:

<!-- test: help (needs a host) -->
```sh
simstim logs my-server/app
simstim logs my-server/app --since 1h
simstim logs my-server/app --follow
simstim logs my-server/app --follow --json
```

Real output from the current build showing supervisor start, sandbox boot timings and a setup script finishing:

```text
02:28:06  supervisor  info   supervisor starting  session=hlnaoe3p version=0.1.3-0.20261204231835-9329e4696005
02:28:06  supervisor  info   session socket open  peer_check=true
02:28:07  supervisor  info   secrets received  count=2
02:28:08  supervisor  info   sandbox boot timings  guest_init_ms=851 holder_ms=59 link_ctl_ms=1 sandbox_start_ms=1026 total_ms=1087 vmm_up_ms=0
02:28:08  setup       -      [simstim: running /work/.simstim/setup]
02:28:08  supervisor  info   setup finished  kind=setup script=/work/.simstim/setup session=hlnaoe3p
02:28:08  setup       -      Setting up auth-fix in /work
```

`logs` merges the session's `holder.log`, `supervisor.log` and `setup.log` (when present) in time order. It works on running, stopped and ended sessions, and it never shows the agent's own output. Before printing (in plain text, `--json` and `--follow`), the host and the client redact alert destination credentials as `(hidden)`, session and host `[secrets]` values (raw, JSON-escaped and URL-escaped) as `<secret>`, and well-known token shapes (such as GitHub, Anthropic, OpenAI, AWS, Stripe, Slack and PEM private keys) as `<secret:<type>>`, sharing the same rules as [debug bundles](debug-a-session.md#what-the-bundle-replaces).

On the host itself, those logs live in `~/.local/state/simstim/sessions/<id>/` (`holder.log`, `supervisor.log` for walled sessions, and `setup.log` when a setup or resume script runs). Each line of `holder.log` and `supervisor.log` is one event: the time, a level (`INFO`, `WARN` or `ERROR`), a short message, and its details as `key=value` pairs:

```text
time=2026-10-15T09:12:03.512+00:00 level=WARN msg="snapshot failed, replaying the ring" err="the shadow terminal did not answer within 3s. Try: attach again"
```

The logs never hold what the agent prints, or the value of a secret. They turn over at 1 MiB to `.1` (for example `holder.log.1`). At an out-of-memory kill, `holder.log` lists the session's largest processes by memory.

For more, turn on the debug mode: `--debug` on any command, or `simstim debug start` in a running session ([debug a session](debug-a-session.md)). Even when `--debug` is off, the client keeps a small ring of recent debug records in memory and prints the last few on unexpected (`failed`, exit code 1) errors.

## Still stuck

Generate a redacted Markdown report ready to paste into the bug form (nothing is uploaded):

<!-- test: help (runs local doctor and optional host doctor) -->
```sh
simstim doctor --format markdown
simstim doctor --format markdown --host my-server
```

Real output from the current build:

```text
### Diagnostics

- **Version:** `simstim 0.1.3-0.20261205010629-974d83fb004b (protocol 1.0, host helper 0.1.3-0.20261205010629-974d83fb004b-33b6ce1f)`
- **Client:** `linux/amd64`

#### Local doctor

- [x] `ssh` — OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026
- [x] `config-toml` — none yet, at ~/.config/simstim/config.toml
- [x] `hosts-toml` — ~/.config/simstim/hosts.toml

Redacted 2 home folders. Nothing was uploaded — review and paste into your bug report.
```

Open an issue with the bug form and paste that block (or attach a redacted [debug bundle](debug-a-session.md#collect-the-files-in-a-bundle)), after checking that nothing private remains.

## Next steps

- Collect a full redacted support archive in [debug a session](debug-a-session.md).
- Inspect blocked outbound requests with `simstim policy log` in [network policy](policy.md).
- Check host memory budgets in [memory](memory.md).
