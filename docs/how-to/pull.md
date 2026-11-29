# Bring a session's work to your laptop

When an agent has committed its work on the host, fetch its branch into your own clone of the repository:

<!-- test: help (needs a session in a repository) -->
```sh
cd ~/src/app
simstim pull my-server/auth-fix
```

`pull` packs the session's branch as a git bundle (with hooks and fsmonitor turned off), streams it over the host's transport under the `sandbox.pull_max` cap (default `512M`), checks it with `git bundle verify`, and fetches it into a quarantine ref (`refs/simstim/sessions/<host>/<id>/<branch>`) with `transfer.fsckObjects=true`, `fetch.fsckObjects=true` and `--no-tags`. Neither working tree changes.

On walled sessions, the host never runs `git` in the sandbox's folder. Guest init packs the bundle inside the sandbox over `internal/link`, and the supervisor enforces the size cap, records the pulled commits in `manifest.json` and logs an audit entry. Pulling from a stopped walled session starts a short-lived bundle-only sandbox with no agent, network or secrets, streams the bundle, tears it down, and leaves the session stopped.

Before moving your local branch, `pull` reviews the diff for files that can run code on your laptop or in CI (such as `.github/workflows/**`, `.githooks/**`, `.envrc`, agent project files from the agent table, or changed `package.json` scripts), hidden Unicode characters, leaked session secrets or gateway sentinels in added lines, and changed files over 1 MiB. A `.gitmodules` file with a carriage return (CVE-2025-48384) is always refused.

- `--into review/auth-fix` updates another branch name.
- `--include-dirty` snapshots uncommitted tracked edits and non-ignored untracked files onto a temporary commit above the session's `HEAD` without touching the session's index or working tree, so they pass through the same bundle verification and flagged-file review.
- `--allow-flagged` updates the branch after you have inspected flagged changes in the quarantine ref.
- `pull` stops if the local branch has commits that the session's branch does not. `--force` replaces it.
- It will not update the branch you have checked out.
- Because `pull` uses git bundles over the host transport, it works over SSH as well as Docker, Lima and E2B hosts.
- Without `--include-dirty`, uncommitted changes in the session stay on the host; `pull` says how many there are. Commit them in the session, pass `--include-dirty`, or copy individual files with [`cp`](copy-files.md).

## Pull on detach or exit

When you leave a [`simstim run <agent>`](sessions.md#run-an-agent-directly) session started in a git repository (without `--sync`), `simstim` checks the session for new commits and uncommitted changes. If there are any, it offers in one line (`y/N`) to pull them into the branch `simstim/<name>` through the same reviewed `pull` path, leaving your laptop's working tree untouched until you merge.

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
