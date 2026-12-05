# Keep each task in its own worktree

Use this guide when you want two or more coding agents to work on the same git repository on a host at the same time without stepping on each other's files or branches.

![One git repository on a host splits into two locked worktrees on separate branches, copying regular files named in .worktreeinclude into each worktree and mounting each inside its own sandbox wall.](../images/worktree-isolation.svg)

A **git worktree** is a second checkout folder linked to the same repository, on its own branch, sharing git's object history. Pass `--worktree` to `new` to give a session its own locked worktree and branch automatically.

## Walk through starting a worktree session

Start a session on a new branch based on `main`, check its branch and copied files inside the sandbox, and clean it up when finished:

<!-- test: help (needs a repository on the host) -->
```sh
simstim new my-server --agent claude --dir ~/src/app --base main --name auth-fix --worktree --detach
```

Real output shape when starting a detached session:

```text
Started my-server/abcd2345 (auth-fix, claude).
```

Check the branch and workspace inside the session using [`exec`](shells.md#run-one-command):

<!-- test: skip (needs a running session and --help after -- goes to the command) -->
```sh
simstim exec my-server/auth-fix -- git branch --show-current
```

```text
auth-fix
```

What `simstim` does for a `--worktree` session:

- The session starts in a new worktree next to the repository, on a branch named after the session. `--base main` starts the branch from `main` instead of the current `HEAD`.
- On `process` and `gvisor` sandboxes, the new worktree is mounted into the sandbox at `/work/<name>`. A `microvm` sandbox uses its own session disk at `/work` instead; pass `--seed .` to bring a laptop repository into a microVM and [`simstim pull`](pull.md) to bring commits back.
- The worktree is locked while the session lives, so `git worktree prune` leaves it alone.
- Files listed in the repository's `.worktreeinclude` (one pattern a line, for example `.env`) are copied into the new worktree. The rules for the copy are in [what `.worktreeinclude` copies](#what-worktreeinclude-copies).
- If the repository has a [setup script](setup-hooks.md), it runs in the new worktree after the copy, before the agent, once you trust the repository (inside the sandbox as `agent` on walled sessions, or on the host on unwalled sessions).
- When you delete the session with `rm`, the worktree is removed only if nothing would be lost: no uncommitted changes and no commits that are not on another branch. Otherwise it stays, and the client tells you where.

In the launcher, press `n`, then add `+wt` at the end of the quick-start line, or press `ctrl+f` for the form, which has a worktree switch.

If instead you want a second shell or second agent inside the **same** running sandbox and worktree, use `shell`, `exec` or `new --in` ([shells and commands](shells.md)):

![From your laptop, shell opens an interactive shell, exec runs one command and returns its output, and new --in starts a second agent inside the same running sandbox wall.](../images/shells-and-join.svg)

## What `.worktreeinclude` copies

A new git worktree starts with only tracked files. List untracked files the project needs (such as `.env` or local fixture files) in `.worktreeinclude` at the top of the repository. The copy takes files from inside the repository only, and writes them only inside the new worktree:

- A pattern is a path in the repository, as in `.env` or `config/*.env`. It may hold `*`, `?` and `[…]`. A leading `/` anchors it to the repository's top folder, as in `.gitignore`: `/.env` is the `.env` there.
- It copies regular files, with their permissions. It skips a symbolic link, also one that points to a file in the repository, and a special file such as a FIFO. A link to `~/.ssh/id_ed25519` copies nothing.
- It skips a pattern that leaves the repository, such as `../shared.env`, and a file under a folder that is a link out of the repository.
- It skips a pattern with `.` or `..` as a part, such as `./.env` or `config/../.env`. Write the plain path: `.env`.
- It never replaces a file that the worktree already has, and never writes through a link there.
- It reads `.worktreeinclude` only when that is a regular file of 64 KiB or less, with 1000 patterns or fewer. Otherwise it copies nothing, and the log says why.

The session still starts when the copy skips a file. The session's [log](troubleshoot.md#logs) on the host has one line for each skipped file, with the reason:

```text
level=WARN msg="did not copy an entry of .worktreeinclude into the worktree" file=id why="it is a symbolic link, and only regular files are copied"
```

## How the host runs git

A session can write to its worktree, and to the repository's `.git` folder, which the worktree shares. So a session can set a hook, an fsmonitor or a filter there, and git would run it the next time the host runs git. The host helper guards against this:

- Each git command of the helper turns off the repository's fsmonitor and its hooks: the scripts in `.git/hooks`, and, from git 2.54, the hooks that the repository's config defines (`hook.<name>.command`). If the helper cannot read those hooks, or cannot turn one off, git runs nothing, and the step fails with the code `git_hooks`.
- Git also runs a filter of the repository when it reads a changed file, and no option turns all filters off. So each git step runs in a process of its own. On a host with a systemd user manager, that process runs in a scope under the sessions' slice, with whatever git starts.
- Each git step has a deadline: 10 minutes to make a worktree, and 1 minute for the others. A step that runs past it is stopped, with all that it started, and fails with the code `git_timeout`. A filter that hangs is the usual cause. The deadline holds also when your connection drops, and a dropped connection stops its git steps at once. When a worktree's checkout fails or is stopped, the helper removes the half-made worktree and its branch. When it cannot, the error says where they stay. After a dropped connection, the helper waits up to a minute for that removal before it ends. If the removal fails then, no one gets the error, and `git worktree list` in the repository shows the worktree.

This covers the steps that make and remove a worktree, the check of a repository's setup script, and the question that `pull` asks the host. If systemd cannot make the scope, or the helper cannot ask systemd whether it runs, the step fails with the code `git_scope`, and no git runs. The "git scope" line of `simstim host doctor` checks that systemd can make the scope. Git that you or an agent run yourselves is not changed.

### Git 2.54

Git 2.54 runs the hooks that a repository's config defines, and has no switch that turns them all off. A session could add such a hook while the helper's git runs, so on a host with git 2.54 the helper does not make or remove worktrees, and `pull` from that host fails. Each step fails with the code `git_version`. Update git on the host to 2.55 or later. Sessions without a worktree still start there. Check the version with this command on the host:

<!-- test: skip (runs on the host) -->
```sh
git version
```

## Next steps

- Run a repository setup script inside each new worktree with [setup scripts](setup-hooks.md).
- Open an extra shell or second agent inside a running sandbox with [shells and commands](shells.md).
- Bring commits from a session back to your laptop with [pull changes home](pull.md).
