# Docs

simstim runs Claude Code, Codex or any terminal program inside sandboxed sessions on hosts you own, over your own SSH, and shows you the agent's real screen byte for byte.

## When you need it

Running a coding agent straight on your laptop stops as soon as you shut the lid or drop Wi-Fi. Running it straight on a shared machine puts your SSH keys, tokens and other folders within reach.

simstim fixes both without a hosted account or central relay. You keep your own terminal and your own SSH setup, while the agent runs inside an isolated session on a Linux server or Apple silicon Mac you already own.

![Three steps from installing the client on your laptop to connecting your host over SSH, starting a sandboxed session with Claude or Codex in your real terminal, and detaching while it keeps working.](images/landing-overview.svg)

New to the tool? Four plain words cover everything you see in these docs:

- **Host:** a Linux server (or a pinned Lima Linux VM on Apple silicon) where your sessions run.
- **Session:** a persistent workspace and terminal on a host. It keeps running when you detach with `Ctrl+\` or close your laptop.
- **Sandbox wall:** the isolation boundary around a session (`process`, `gvisor` or `microvm`). It keeps your host files and secrets out of the agent's reach.
- **Model gateway:** a small process on your host, outside the wall, that holds your Claude subscription, Codex login or API keys in memory and attaches them to model calls.

Start with [Install](how-to/install.md), then follow [Getting started](tutorials/getting-started.md) — or set up [this Mac as a host](how-to/a-mac-as-a-host.md) in a pinned Lima VM.

## A quick tour with real output

Once you install the client and connect a host with `simstim setup` (or `simstim host add my-vps`), check what your host supports:

```sh
simstim host doctor my-vps
```

```text
my-vps: Debian GNU/Linux 13 (trixie) (linux/amd64), 2 CPUs, 3.8 GiB, 32.6 GiB free disk, helper 0.1.3-0.20261204231835-9329e4696005
route: direct
  ✓ systemd user manager   sessions run as user services with memory caps
  ✓ linger                 sessions survive logout
  ✓ memory caps            cgroup v2 memory controller is delegated
  ✓ memory for sessions    sessions may use 2.8 GiB together, and 1.1 GiB is kept for the system. Swap: none, and swap would not give sessions more room
  ...
Sandboxes on my-vps:
  ✓ kernel 6.12.118+deb13-cloud-amd64, systemd 257, cgroup v2 with cpu, memory, pids
  ✓ /dev/kvm present, Intel VT-x
  ✓ Cloud Hypervisor 55.0
  ✓ gVisor release-20261123.1 (systrap)
  ✓ bubblewrap 0.12.0
  ✓ Landlock ABI 6, seccomp, user namespaces
  ✓ 32.6 GiB free in ~/.local/share/simstim, ext4
  Level now: microvm (floor: microvm).
Agents:
  ✓ Claude Code        2.1.326, cached
  ✓ Codex              0.172.0, cached
```

Start a walled session on that host, inspect its live wall and memory, run a command inside it, stop it and clean up when you finish:

```sh
simstim new my-vps --name auth-fix --memory 512M --detach -- sh -lc 'sleep 120'
simstim ls --host my-vps
simstim show my-vps/jdoq36zh
simstim exec my-vps/jdoq36zh -- pwd
simstim stop my-vps/jdoq36zh
simstim rm my-vps/jdoq36zh -y
```

```text
Started my-vps/jdoq36zh (auth-fix, shell).

my-vps         jdoq36zh   auth-fix             shell     microvm working          5s  /work  (checkpoints: off, ext4 cannot clone files)

auth-fix on my-vps
  ID              jdoq36zh
  Agent           shell
  Folder          /work
  State           idle (from quiet)
  Since           5 Dec 2026 02:26
  Created         5 Dec 2026 02:26
  Unit            simstim-s-jdoq36zh.service
  Memory          344 of 512 MiB
  CPU             1%
  Host helper     0.1.3-0.20261204231835-9329e4696005
  Size            80×24
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Policy layers   built-in:gateway
  Policy rules    0 allow, 3 deny
  Attach          simstim attach my-vps/jdoq36zh

/work
Stopped auth-fix (jdoq36zh) on my-vps. Resume it with simstim resume my-vps/jdoq36zh.
Deleted auth-fix (jdoq36zh) on my-vps.
```

To use an interactive coding agent instead of a shell, pass `--agent claude` (or run `simstim run claude` from a local project folder). Run `simstim` with no arguments to open the launcher, press `Enter` to attach, and press `Ctrl+\` to detach while the agent keeps working:

![Recording of a session from start to detach: opening a host in the launcher, pressing Enter so the agent fills your full terminal with no extra bars, typing a prompt, and pressing Ctrl+\ to step back while the agent keeps running.](images/landing-attach.svg)

## Follow the newcomer path

The docs are arranged in the order most people read them.

| Step | Section | What it holds |
| --- | --- | --- |
| 1 | [Tutorials](tutorials/README.md) | [Install](how-to/install.md) the client, then learn by doing across four worked stories: [getting started](tutorials/getting-started.md), running `simstim run claude` as if it were local, running a sandboxed agent on your subscription, and your first cloud host |
| 2 | [How-to guides](how-to/README.md) | One task per page: hosts, sandboxes, network policy, secrets, sessions, files, editors, images, ports, alerts and scripts |
| 3 | [Concepts](explanation/README.md) | Understand why it works this way: [how it works](explanation/how-it-works.md), the architecture, the byte-for-byte fidelity contract, the security model and how it compares |
| 4 | [Reference](reference/_index.md) | Look up any command, flag, configuration key, launcher key, agent, exit code, JSON schema or concept, generated from the code |
| 5 | [Help](how-to/troubleshoot.md) | [Troubleshoot](how-to/troubleshoot.md), [debug a session](how-to/debug-a-session.md), [common questions](faq.md) and [uninstall](how-to/uninstall.md) |

## Start by task

Already have a goal in mind? Jump straight to the guide for that task.

| Goal | Read |
| --- | --- |
| Connect a Linux server over SSH | [Add a host](how-to/add-a-host.md) · [Join a machine](how-to/join-a-machine.md) · [Hosts in two locations](how-to/hosts-in-two-locations.md) |
| Run sessions on this Mac or a Mac on your network | [Use a Mac as a host](how-to/a-mac-as-a-host.md) |
| Pick a host by repository, organisation, profile or live room | [Pick a host with rules](how-to/pick-a-host.md) · [Open a sandbox on any host](how-to/open-a-sandbox-on-any-host.md) |
| Create a local Lima VM, Docker container or E2B sandbox | [Create a host](how-to/create-a-host.md) |
| Choose sandbox walls (`process`, `gvisor`, `microvm`), sizes, seeds and kept caches | [Sandboxes](how-to/sandboxes.md) |
| Narrow network access, LAN rules, DNS policy and budgets | [Network policy](how-to/policy.md) |
| Bind Claude `setup-token`, Codex ChatGPT sign-in or API keys outside the wall | [Pass secrets](how-to/secrets.md) · [Install agents](how-to/install-agents.md) |
| Attach, stop, resume, fork, delete, batch-run or prune sessions | [Work with sessions](how-to/sessions.md) · [Fork a sandboxed session](how-to/fork.md) |
| Open a shell, run one command or join a second agent inside a sandbox | [Shells and commands](how-to/shells.md) |
| Copy files over SFTP, open a session in an editor or pull commits home | [Copy files](how-to/copy-files.md) · [Editors over SSH](how-to/editors.md) · [Pull](how-to/pull.md) |
| Pull, save and pin microVM root images | [Manage session images](how-to/images.md) |
| Forward web ports, paste screenshots or receive alerts with the lid shut | [Ports](how-to/ports.md) · [Paste images](how-to/image-paste.md) · [Get alerts](how-to/alerts.md) · [Answer from your phone](how-to/phone.md) |
| Check configuration, turn on Tab completion, script or extend with hooks and plugins | [Shell completion](how-to/shell-completion.md) · [Use in scripts](how-to/scripting.md) · [Use the stdio JSON-RPC API](how-to/stdio-api.md) · [Use the Go SDK](how-to/go-sdk.md) · [Use the MCP server](how-to/mcp.md) · [Laptop hooks and plugins](how-to/hooks-and-plugins.md) · [Use with coding agents](how-to/use-with-agents.md) |

## Next step

Ready to begin? [Install the client](how-to/install.md), then walk through [Getting started](tutorials/getting-started.md).

How the project is built, its design decisions and the research behind them live in the [contributor guide](contributing/README.md), alongside the [changelog](../CHANGELOG.md), the [roadmap](roadmap.md) and [plan progress](contributing/progress.md).
