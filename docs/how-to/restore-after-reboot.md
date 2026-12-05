# Bring sessions back after the host restarts

When a Linux host restarts for updates or a power cycle, every running process stops, and so do your coding agents. Use this guide when you want to stop a session cleanly before maintenance, understand what returns automatically after a reboot, or wake a stopped session on demand without losing your files or conversation.

![Before a reboot, sessions keep their workspace, caches and conversation files on disk. At boot, systemd restore wakes eligible active agents and leaves idle microVMs stopped until attach or resume from your laptop.](../images/reboot-and-restore.svg)

With a systemd user manager and the restore unit (`simstim-restore.service`) enabled — which `simstim host add` sets up for you — eligible sessions start again at boot, in their folders, using each agent's own resume command. Claude Code and Codex pick up the same conversation. A session started with a command of its own runs that command again ([what comes back](#what-comes-back)). The old terminal screen and output ring (the in-memory buffer of recent screen bytes) are not saved across a reboot.

## Walk through stopping, waking and restoring

This short example stops a running session on `my-server`, brings it back in the same folder with `resume`, and runs `host restore` to check whether any crashed or rebooted sessions remain:

<!-- test: help (stops, resumes and checks restore on a host) -->
```sh
simstim stop my-server/app
simstim resume my-server/app --detach
simstim host restore my-server
```

Real output from the current build:

```text
Stopped app (gu5pnpza) on my-server. Resume it with simstim resume my-server/gu5pnpza.
Resumed my-server/gu5pnpza (app, shell): continued the latest conversation in its folder.
Nothing to restore on my-server.
```

To restore sessions by hand — for example when the host has no systemd user manager — run:

<!-- test: help (restarts sessions) -->
```sh
simstim host restore my-server
```

Add `--all` to also restart sessions whose holder (the small host process that owns the session's terminal) stopped for another reason. A build or shell command that was mid-flight when the host stopped does not come back; the agent's conversation does.

A session that had laptop-fetched [secrets](secrets.md) or [SSH keys](ssh-keys.md) comes back without them after a reboot, because nothing on the host stores secret values on disk. Its terminal and the launcher tell you which secrets are missing; pass `--secret` to `resume`, or start a new session, to provide them again.

## Walled and microvm sessions

- **Lazy restore for idle microVMs:** after a host restart, a `microvm` session that was not actively `working` or `starting` before the reboot is marked `stopped` (`lazy restore: wakes on attach`) so idle microVMs use no RAM at boot. Attaching to it, running `simstim resume`, or running `simstim host restore <host> --all` wakes it.
- **Kept caches and state:** a walled session's kept package caches (`sandbox.keep_caches`), `sandbox.keep` files, `/work` workspace (or microVM `disk.img`) and agent state folders survive reboots. Any laptop files copied with `--copy` are marked pending until the next client-driven resume.

## What comes back

What a session runs again depends on how it started. `host restore` and `resume` follow the same rules each time they bring a session back.

| The session started with | It comes back with |
| --- | --- |
| An agent from the [agent table](../reference/agents.md), such as `--agent claude` | The agent's resume command, with the agent's own session ID when the host knows it. Otherwise, its continue command, which picks up the latest conversation in the folder. |
| The shell: `--agent shell`, or neither `--agent` nor a command | A new login shell |
| A command of its own: `new <host> -- <command>`, or "other…" in the launcher | The same command, from its start, after any number of restores and resumes. With `--agent`, one case differs: see below. |

A session with an agent from the table and a command of its own can keep its conversation. That needs the agent's resume command and the agent's session ID. The host learns the ID from the agent, or chooses it for an agent such as Claude Code. Your command must then pass the chosen ID with the `{session_uuid}` placeholder, as in `--agent claude -- claude --session-id {session_uuid} --model opus`. With the ID, the agent's resume command runs. It drops the extra arguments of your command, such as `--model opus`, as it did before. Without the ID, your command runs again and starts a new conversation.

The host checks the command before it runs. When the agent table gives the form of an agent's session IDs, such as a UUID for Claude Code, the host uses only an ID of that form, or an ID that it chose itself. For an agent without a form, it uses only an ID that it chose itself. The host drops any other ID, and the session's `holder.log` says why. The host also refuses a command with an argument that turns the agent's own approvals off, such as `--dangerously-skip-permissions` or `--permission-mode auto`, unless your session's own command holds that argument with the same value. `host restore` then reports the session as failed, and `resume` stops. Both name the argument and say what to try. The [agent table](../reference/agents.md#session-ids-and-approvals) lists the forms and the arguments.

The agent table lists each agent's resume command. An older helper did not keep a session's own command. So a session that it started with `new <host> -- <command>` and no `--agent` still comes back as a login shell. Start such a session again with `new` to keep its command.

## Stop a session and keep its state

`stop` stops a session's agent and its systemd user unit on the host while keeping its folder, manifest, worktree and conversation. Nothing keeps running in the background.

<!-- test: help (stops a session) -->
```sh
simstim stop my-server/app
```

A stopped session appears as `stopped` in `ls` and stays stopped after a host restart. Bring it back whenever you need it with `attach` (which wakes a stopped session on demand), `resume`, or `host restore <host> --all`. Use `rm` when you want to stop a session and remove its files.

## Bring back one session

`resume` starts the agent of one session again whenever its agent is not running. That can be after `stop`, after the [memory cap](memory.md#when-the-cap-stops-an-agent) stopped it, after a crash or a quit, or after its holder was lost. In the launcher, select the session and press `u`.

<!-- test: help (resumes a session) -->
```sh
simstim resume my-server/app
```

Both start the agent again as [what comes back](#what-comes-back) says, in the same session: the same ID, name, folder and worktree. Both run the session's [resume hook](setup-hooks.md) first, if it has one. They differ in these ways:

| | `host restore` | `resume` |
| --- | --- | --- |
| Sessions | Every session that a host restart stopped, or with `--all`, stopped or crashed sessions | The one you name, however its agent ended or stopped |
| When | At boot, or when you run it | When you run it |
| Tries | Three for each session, then it skips the session | As many as you like. A resume also gives restore its three tries again. |
| Secrets | None: nothing can fetch them from your laptop | Fetched again on your laptop: those that `hosts.toml` gives the host, plus `--secret` ([secrets](secrets.md#after-a-resume)) |
| Alert | `restored` | `started`, as for a new session |
| First | Nothing to stop: the restart stopped it all | Stops the old holder. With systemd, it also stops any process that the agent left in the session. |
| At the same time | One at a time for each session, with a resume or a delete | The same: another one says that the session is busy |
| Memory cap | The size the session asked for, or the host's default | The same, or the size that `--memory-max` gives |

## Next steps

- Plan a clean host maintenance window in [restart a host safely](restart-a-host.md).
- Re-send credentials after a resume in [pass secrets to a session](secrets.md#after-a-resume).
- Learn how `stop --keep-memory` pauses a microVM with live processes in [sandboxes](sandboxes.md#microvm-lifecycle).
