# Docs

simstim runs Claude Code, Codex, opencode or any terminal program inside sandboxed sessions on hosts you own, over your own SSH, and shows you the agent's real screen byte for byte.

New here? [Install the client](how-to/install.md), then follow [getting started](tutorials/getting-started.md) — or set up [this Mac as a host](how-to/a-mac-as-a-host.md) in a pinned Lima VM.

## Sections

| Section | What it holds |
| --- | --- |
| [Get started](tutorials/README.md) | Install the client, then four tutorials: getting started, running `simstim run claude` as if it were local, a sandboxed agent on your subscription, and your first cloud host |
| [Guides](how-to/README.md) | One task per page: hosts, sandboxes, network policy, secrets, sessions, files, editors, images, ports, alerts and scripts |
| [Concepts](explanation/README.md) | How it works, the architecture, the fidelity contract, the security model and how it compares |
| [Help](how-to/troubleshoot.md) | [Troubleshoot](how-to/troubleshoot.md), [debug a session](how-to/debug-a-session.md), [common questions](faq.md) and [uninstall](how-to/uninstall.md) |
| [Reference](reference/_index.md) | Every command, configuration key, launcher key, agent, exit code and concept, generated from the code |

## Start by task

| Goal | Read |
| --- | --- |
| Connect a Linux server over SSH | [Add a host](how-to/add-a-host.md) · [Join a machine](how-to/join-a-machine.md) · [Hosts in two locations](how-to/hosts-in-two-locations.md) |
| Run sessions on this Mac or a Mac on your network | [Use a Mac as a host](how-to/a-mac-as-a-host.md) |
| Pick a host by repository, organisation, profile or live room | [Pick a host with rules](how-to/pick-a-host.md) · [Open a sandbox on any host](how-to/open-a-sandbox-on-any-host.md) |
| Create a Lima VM, Docker test container or E2B sandbox | [Create a host](how-to/create-a-host.md) |
| Choose walls (`process`, `gvisor`, `microvm`), sizes, seeds and kept caches | [Sandboxes](how-to/sandboxes.md) |
| Narrow network access, LAN rules, DNS policy and budgets | [Network policy](how-to/policy.md) |
| Use Claude `setup-token`, Codex ChatGPT sign-in or bound API keys | [Pass secrets](how-to/secrets.md) · [Install agents](how-to/install-agents.md) |
| Attach, stop, resume, delete, batch-run or prune sessions | [Work with sessions](how-to/sessions.md) |
| Open a shell, run `exec` or start a second agent inside a sandbox | [Shells and commands](how-to/shells.md) |
| Copy files over SFTP, open an editor or pull commits as a bundle | [Copy files](how-to/copy-files.md) · [Editors over SSH](how-to/editors.md) · [Pull](how-to/pull.md) |
| Pull and pin microVM OCI images | [Manage session images](how-to/images.md) |
| Forward ports, paste images or set up host alerts | [Ports](how-to/ports.md) · [Paste images](how-to/image-paste.md) · [Get alerts](how-to/alerts.md) |
| Check configuration, turn on Tab completion, script or extend with hooks and plugins | [Shell completion](how-to/shell-completion.md) · [Use in scripts](how-to/scripting.md) · [Use the stdio JSON-RPC API](how-to/stdio-api.md) · [Use the Go SDK](how-to/go-sdk.md) · [Use the MCP server](how-to/mcp.md) · [Laptop hooks and plugins](how-to/hooks-and-plugins.md) · [Use with coding agents](how-to/use-with-agents.md) |

How the project is built, its decisions and the research behind them are in the [contributor guide](contributing/README.md), with the [changelog](../CHANGELOG.md), the [roadmap](roadmap.md) and [plan progress](contributing/progress.md).
