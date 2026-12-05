# Bring a session's work to your laptop

Use `simstim pull` when an agent has committed changes on a host and you want to review them in your local git clone without pushing from the sandbox or running host `git` inside the sandbox's folder.

Fetch the session's branch into your own clone of the repository:

<!-- test: help (needs a session in a repository) -->
```sh
cd ~/src/app
simstim pull my-server/auth-fix
```

A clean pull prints the branch it updated, a diffstat and the exact `git diff` command to review:

```text
Fetched auth-fix from auth-fix on my-server into auth-fix: 1 commits that your current branch does not have.
Changes: 1 file, +1 -0.
Next: git diff HEAD...auth-fix
```

![The sandbox packs workspace commits into a git bundle; your laptop verifies it in an isolated staging area, reviews it for unsafe files or hidden text, and only then updates a local branch or applies edits.](../images/pull-quarantine-review.svg)

`pull` packs the session's branch as a git bundle (with hooks and fsmonitor turned off), streams it over the host's transport under the `sandbox.pull_max` cap (default `512M`, with per-host overrides in `hosts.toml`), checks it with `git bundle verify`, and fetches it into a quarantine ref (`refs/simstim/sessions/<host>/<id>/<branch>`) with `transfer.fsckObjects=true`, `fetch.fsckObjects=true` and `--no-tags`. By default neither working tree changes, and `pull` prints a diffstat and the next command to inspect what came back (`git diff HEAD...<branch>`). If recording the pulled commits on the host fails after the local update succeeds, `pull` reports the completed local change and exits non-zero (`record_pulled_failed`); re-running `pull` records the commits without redoing the local update.

On walled sessions, the host never runs `git` in the sandbox's folder. Guest init packs the bundle inside the sandbox over `internal/link`, and the supervisor enforces the size cap, records the pulled commits in `manifest.json` and logs an audit entry. Pulling from a stopped walled session starts a short-lived bundle-only sandbox with no agent, network or secrets, streams the bundle, tears it down, and leaves the session stopped.

Before moving your local branch or touching your working tree, `pull` reviews the diff for files that can run code on your laptop or in CI (such as `.github/workflows/**`, `.githooks/**`, `.envrc`, agent project files from the agent table, or changed `package.json` scripts), hidden Unicode characters, leaked session secrets or gateway sentinels in added lines, and changed files over 1 MiB. A `.gitmodules` file with a carriage return (CVE-2025-48384) is always refused.

- `--into review/auth-fix` updates another branch name.
- `--apply` applies the reviewed changes directly to your laptop's working tree as staged changes using a three-way merge instead of updating a branch. It works even when the session is on the same branch you have checked out, and leaves `HEAD` unchanged. Local edits in files the session touched must be staged or committed first; otherwise `pull --apply` stops with `apply_dirty` and writes nothing. On a conflict, `pull --apply` stops with exit code 1 and lists the conflicted files while keeping the fetched changes in the quarantine ref. `--apply` cannot be combined with `--into` or `--force`.
- `--include-dirty` snapshots uncommitted tracked edits and non-ignored untracked files onto a temporary commit above the session's `HEAD` without touching the session's index or working tree, so they pass through the same bundle verification and flagged-file review. Combine it with `--apply` to bring uncommitted edits straight into your working tree.
- `--conversation` brings the session's agent conversation files for this folder back to your laptop without asking. Used alone, it pulls only the conversation (even outside a git repository or when the session is on your checked-out branch); combine it with `--into`, `--repo`, `--include-dirty` or `--apply` to pull both code and conversation.
- `--allow-flagged` updates the branch or working tree (and writes flagged conversation files) after you have inspected flagged changes in the quarantine ref.
- Without `--apply`, `pull` stops if the local branch has commits that the session's branch does not (`--force` replaces it, and replaces diverged local conversation transcripts when pulling conversations), and it will not update the branch you have checked out.
- Because `pull` uses git bundles over the host transport, it works over SSH as well as Docker, Lima and E2B hosts.
- Without `--include-dirty`, uncommitted changes in the session stay on the host; `pull` says how many there are. Commit them in the session, pass `--include-dirty`, or copy individual files with [`cp`](copy-files.md).

## Apply changes directly to your working tree

Pass `--apply` when you want a session's edits in your working tree right away instead of on a separate branch:

<!-- test: help (needs a session in a repository) -->
```sh
simstim pull my-server/auth-fix --apply
simstim pull my-server/auth-fix --include-dirty --apply
```

`pull --apply` runs the exact same bundle verification, quarantine fetch and flagged-file review before touching any file in your working tree. It then applies the diff from the merge-base with `HEAD` using `git apply --3way`, so the session's changes arrive staged in the index. Non-overlapping edits that are already staged or committed merge cleanly, and unstaged edits in untouched files stay as they are. Any unstaged local edits in files the session touched must be staged or committed first; otherwise `pull --apply` refuses with `apply_dirty` and writes nothing. If any file has an overlapping conflict, `pull --apply` exits with code 1 and lists every conflicted file.

## Bring a conversation back

When a walled session runs an agent with a conversation layout in the agent table (`claude` or `codex`), `pull` — and the detach or exit offer from `simstim run` — checks whether the session has new or updated conversation files for this folder. Interactively, it asks once (`y/N`) before copying them back into your laptop's agent folder (`~/.claude/projects/<slug>/` or `~/.codex/sessions/`). Pass `--conversation` to bring them back without the question, including in folders that are not git repositories:

<!-- test: help (needs a walled session) -->
```sh
simstim pull my-server/auth-fix --conversation
```

Conversation files come back over the session's SFTP stream (starting a short-lived no-agent, no-network sandbox when the session is stopped, leaving it stopped and logging `sftp_stopped` in `audit.jsonl`). Every file is staged inside `os.Root` without following symbolic links, written with mode `0600`, scanned for leaked session secrets and gateway sentinels, and skipped rather than overwritten when a local `.jsonl` transcript has diverged unless you pass `--force`.

## Pull on detach or exit

When you leave a [`simstim run <agent>`](sessions.md#run-an-agent-directly) session started in a git repository (without `--sync`), `simstim` stages the session's bundle into its quarantine ref, computes the diffstat and reviews flagged files before asking. If there are changes, it prints the commit count, files, line counts and any flagged count in one line (`y/N`) before moving `simstim/<name>`:

```text
auth-fix: 3 commits, 12 files, +240 -31, 1 flagged. Pull into simstim/auth-fix? [y/N]
```

Your laptop's working tree stays untouched, and after a pull `simstim` prints the next step: `git diff HEAD...simstim/auth-fix`.

Control the behaviour per run with `--pull=ask` (the default), `--pull=auto` or `--pull=never`, or set a default under `[sessions]` in `config.toml`:

```toml
[sessions]
pull = "ask"
```

## Live two-way sync (`--sync`)

Pass `--sync` to [`simstim run <agent>`](sessions.md#run-an-agent-directly) when you want edits to cross between your laptop folder and the session in real time instead of pulling on detach:

<!-- test: help (starts a session) -->
```sh
simstim run --sync claude
```

`--sync` downloads a pinned Mutagen release (checked by SHA-256), connects over the session's SSH path (`ssh-config` and `ssh-proxy`), and keeps the two folders in live two-way sync while you are attached. It warns once that the agent's writes — including planted files — land in your laptop folder at once. The sync stops automatically when you detach, when the agent exits, or when you run `simstim stop` or `simstim rm`.

Sessions started with `--worktree` work best: each has a branch of its own ([worktrees](worktrees.md)).

## Next steps

- Copy individual files or folders without git in [copy files in and out](copy-files.md).
- Give each task its own branch and folder in [worktrees](worktrees.md).
