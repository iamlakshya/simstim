# How-to guides

Each guide solves one task from start to finish, with real command output and a picture of how the pieces fit together. New here? Start with [getting started](../tutorials/getting-started.md), or use the launcher (`simstim`) to browse hosts and sessions once you have added your first host.

![The launcher showing running and waiting sessions on a host.](../images/sessions.svg)

Pick a section below based on what you want to do next:

- **Setting up a new machine?** Start under [Hosts](#hosts) or [Install and remove](#install-and-remove).
- **Choosing or signing into coding agents?** Look under [Agents](#agents).
- **Working with files, ports, memory, or network rules?** Look under [Daily work](#daily-work).
- **Scripting or connecting another tool?** Look under [Your setup](#your-setup).

## Hosts

| Guide | Task |
| --- | --- |
| [Add a host](add-a-host.md) | Connect any host you can reach with SSH, with the guided setup or by hand |
| [Join a machine from its own keyboard](join-a-machine.md) | Pin a host key from the machine's console, use Tailscale SSH or `ProxyJump`, or print a restricted-account setup script |
| [Reach a host behind NAT](reach-a-host-behind-nat.md) | Reach office, home or borrowed machines with Tailscale, `ProxyJump` or a hardened reverse tunnel |
| [Run hosts in two locations](hosts-in-two-locations.md) | Combine a homelab (Proxmox, TrueNAS, Unraid) and office Macs over Tailscale without relays |
| [Use a Mac as a host](a-mac-as-a-host.md) | Run sessions on this Mac in a pinned Lima VM with `limactl autostart` |
| [Create a host](create-a-host.md) | Make a host in one step: a local Lima VM, a Docker container for testing, or an E2B sandbox |
| [Sandboxes](sandboxes.md) | Choose wall levels, pin a host's floor, install gVisor or microVM runtimes, and set caches, sizes and seeds |
| [Give a host the root step](give-a-host-the-root-step.md) | Review, run, print or undo optional one-time root setup (KVM access, AppArmor user namespaces or linger) |
| [Restore after a reboot](restore-after-reboot.md) | Bring sessions back after the host restarts |
| [Restart a host](restart-a-host.md) | Drain a host before a reboot, check its health, and undrain it afterwards |

## Agents

| Guide | Task |
| --- | --- |
| [Install agents](install-agents.md) | Pick agents from a checklist, or install one with its own installer, then log in |
| [Manage session images](images.md) | Pin, pull, list and remove microVM root images and the read-only agents disk |
| [Pass secrets](secrets.md) | Bind API keys or subscriptions outside a sandbox, or expose a secret with `--expose` |
| [Use SSH keys in a sandbox](ssh-keys.md) | Give a walled session a named deploy key through its own SSH agent without placing the key inside |
| [Use with coding agents](use-with-agents.md) | Tell a coding agent how your project uses the tool: a snippet for `AGENTS.md`, and the docs in Markdown |

## Daily work

| Guide | Task |
| --- | --- |
| [Work with sessions](sessions.md) | Attach, describe and delete a session, and leave out its host when the name is unique |
| [Fork a sandboxed session](fork.md) | Copy a walled session's files and conversation into one or more independent sessions |
| [Rewind a microvm session to a checkpoint](checkpoints.md) | List and restore reflinked disk checkpoints of a microVM sandbox |
| [Pick a host with rules](pick-a-host.md) | Route repositories, organisations and profiles with `sandbox.host`, keep secrets on named hosts with `on_hosts`, and use labels as notes |
| [Open a sandbox on any of your hosts](open-a-sandbox-on-any-host.md) | Let `new auto` pick the best host from live room, cached images and latency, and inspect choices with `--dry-run` |
| [Shells and commands in a sandbox](shells.md) | Open a shell, run one command, or add a second agent inside a running sandbox |
| [Worktrees](worktrees.md) | Give each task its own git worktree and branch |
| [Setup hooks](setup-hooks.md) | Prepare each new session or worktree with the repository's own script |
| [Bring work to your laptop](pull.md) | Fetch a session's branch as a verified git bundle into your own clone |
| [Copy files in and out](copy-files.md) | Copy files and folders between your laptop and a session over SFTP |
| [Open a session in an editor](editors.md) | Connect VS Code, Cursor, Zed, `scp`, `sftp`, `rsync` and `ssh` to a session |
| [Ports](ports.md) | Open a web server that runs in a session |
| [Network policy](policy.md) | Control outbound hosts, DNS, held requests, the model gateway and budgets |
| [Paste images](image-paste.md) | Paste a screenshot into a remote agent |
| [Keep your scrollback](scrollback.md) | Start agents inline, so your terminal keeps the conversation |
| [Memory](memory.md) | Cap a session's memory and CPUs, and see what a host gives its sessions |
| [Get alerts](alerts.md) | Hear from a session that needs you, with the laptop shut: ntfy, webhooks, commands |
| [Answer from your phone](phone.md) | Answer any running session from a phone SSH app, and jump in from ntfy alerts |

## Your setup

| Guide | Task |
| --- | --- |
| [Change keys](rebind-keys.md) | Rebind the launcher's keys and the detach key |
| [Shell completion](shell-completion.md) | Turn on Tab completion for bash, zsh, fish or PowerShell |
| [Use in scripts](scripting.md) | Ask nothing, read JSON and exit codes, and keep data apart from messages |
| [Use the stdio JSON-RPC API](stdio-api.md) | Drive hosts, sessions and live events over stdin and stdout with `api --stdio` (experimental) |
| [Use the MCP server](mcp.md) | Connect MCP clients over stdin and stdout with `mcp` (experimental) |
| [Laptop hooks and plugins](hooks-and-plugins.md) | Run laptop-side hooks on client events (`[[hooks]]`) and add `simstim-<name>` plugins on `PATH` |
| [Use the Go SDK](go-sdk.md) | Call `api --stdio` from Go with typed options, schemas and event streams (v0 experimental) |

## Install and remove

| Guide | Task |
| --- | --- |
| [Install](install.md) | Install, update or build the client |
| [Uninstall](uninstall.md) | Remove the client, and the helper from your hosts |

## When something goes wrong

| Guide | Task |
| --- | --- |
| [Troubleshoot](troubleshoot.md) | Find out what is wrong, and fix it |
| [Debug a session](debug-a-session.md) | Record why a session goes wrong: debug files, profiles and traces |
