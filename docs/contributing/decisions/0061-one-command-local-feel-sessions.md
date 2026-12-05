---
status: accepted
date: 2026-11-28
---

# 0061 One command for a session that feels local, on a host that is only infrastructure

Builds on [0060](0060-full-network-by-default.md) (full network, the session is the boundary) and [0057](0057-model-gateway-route.md) (the model gateway).

## Context

Starting an agent takes several steps: pick a host, `new` with a folder on the host, an agent and a wall, then `cp` or `--seed` the project in, and `pull` the work out. The agent also runs from what the host has installed: the process and gvisor walls use the host's `/usr`, and agent binaries come from the host user's home. So a session depends on the host's software, and its files are the host's, not the laptop's.

The owner wants one command, run in a project folder on the laptop, that starts a fully self-contained session on a host. It should feel as if the agent runs on the laptop, while it runs on the host. Sessions are isolated from each other and from the host, and keep running when the laptop detaches. The agent gets its own full runtime and needs to know nothing about where it runs.

The owner chose two points:

- **Changes come home through a reviewed pull by default.** Live two-way sync is an opt-in.
- **The host is only infrastructure.** The session takes nothing from the host's installs, home or folders, and everything that runs is checked by digest. A host's root can still read a running session's memory and disk. Hiding sessions from the host's root needs confidential VMs and is out of scope.

## Options

1. Keep the commands as they are, and document a recipe.
2. Add one command with defaults over the existing commands, keeping the host's software as the runtime.
3. Add one command, and make every session self-contained: its own pinned runtime and agent, the laptop's project at the laptop's path, and the work brought home through a reviewed pull.

## Decision

Option 3.

**The command.** `simstim <agent> [agent arguments…]`, for each agent in the agent table whose name is not already a command (such as `claude`, `codex` or `opencode`). Run in a folder on the laptop, it starts the agent in a session and attaches at once. The agent's own arguments pass through unchanged (`simstim claude -p "…"`, `simstim claude --resume`), and so does its exit code. Flags of its own go before the agent's: `--on <host>`, `--new`, `--wall <level>` and `--sync`.

**The host.** `--on <host>`; otherwise `default_host` in `config.toml`; otherwise the only host; otherwise this Mac, after offering `host add --local`.

**One session per folder.** The laptop folder, the agent and the host name one session. Running the command again in that folder attaches to it. `--new` starts another.

**Self-contained.** Every wall runs on the session's own pinned image (the default image of [P3.2](../isolation-plan.md), or one that the repository's file names): the process and gvisor walls get the image's root file system, as the microvm does, not the host's `/usr`. Agents come from pinned releases with a SHA-256 for each platform in the agent table, kept in the host's content-addressed cache, never from the host user's home. No host folder is mounted. The helper, runtimes, images and agents are all checked by digest before use. Secrets stay in the egress process's memory ([0057](0057-model-gateway-route.md)).

**Feels local.**

- The workspace is the laptop folder, seeded into the session's disk: a git repository as a bundle with its uncommitted and untracked changes, and any other folder by copy, within `cp_max`.
- Inside, the workspace has the laptop's absolute path, and `HOME` has the laptop's home path, so that the agent's paths, project memory and transcripts match the laptop's.
- The agent's own settings come from the laptop, never its credentials: for Claude Code `~/.claude/settings.json`, `CLAUDE.md`, `commands/` and `agents/`; for Codex its `config.toml` without `auth.json`. Git's `user.name` and `user.email` come too. Logins reach the provider only through the gateway.
- While attached, the session's listening ports are forwarded to the same ports on the laptop's loopback address.

**Changes come home.** On detach or exit, the command offers `pull`: the session's commits and its uncommitted work arrive as the branch `simstim/<name>`, after the checks of [P1.10](../isolation-plan.md). The working tree changes only when the user merges. `--sync` instead keeps the laptop folder and the session's folder in live two-way sync with [Mutagen](https://mutagen.io) (MIT) over the session's SSH path ([P2.15](../isolation-plan.md)). It warns that the agent's writes, planted files included, then land in the laptop folder at once.

## Consequences

- Good, because one command covers the common case, and the session behaves the same on every host, whatever the host has installed.
- Good, because the host needs only the verified helper, its runtimes and resources: a fresh host is ready after `host add`.
- Good, because the laptop's working tree is never written without review, unless the user chose `--sync`.
- Bad, because every session starts with a seed and a pull, so a large repository costs time and disk on the host.
- Bad, because the agent table must pin agent releases and their digests, and keep them current (`scripts/pins-watch.py`).
- Bad, because agent shortcut names cannot also be commands, so a new command must not take an agent's name.
