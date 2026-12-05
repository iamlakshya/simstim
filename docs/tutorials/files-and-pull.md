# Move files in and out, and pull work back

Use this tutorial when your code lives on your laptop and you want an agent to work on it inside a remote sandbox, exchange extra files cleanly, and bring the finished git commits home safely. In about ten minutes you will seed a local git repository into a walled session, copy files in and out with `cp`, pull the session's commits home as a verified git bundle, inspect the diff and clean up.

![Your laptop sends a copy of a local repository into a sandboxed session on your host; the agent commits on a branch, and pulling checks a git bundle for safety before updating a local branch without touching your working tree.](../images/run-and-pull.svg)

A few words this page uses:

- **Seed (`--seed .`):** packs your local git repository as a bundle and clones it into `/work` inside the new sandbox, without changing your laptop branches.
- **Git bundle:** a single self-contained archive of git commits. Inside a walled session, guest init packs the bundle inside the wall so your host never runs `git` in an untrusted folder.
- **Quarantine ref:** a temporary local ref (`refs/simstim/sessions/...`) where `pull` verifies objects (`fsckObjects`) and scans for risky files before moving any of your own branches.

## What you need

- The client installed and a Linux host added as `my-server` (see [getting started](getting-started.md)).
- `git` installed on your laptop.

## 1. Make a small local git repository

Create a throwaway project folder on your laptop so you can test the whole round trip safely without touching a real repository:

<!-- test: skip (creates a local scratch repo) -->
```sh
mkdir -p /tmp/my-app
cd /tmp/my-app
git init -q -b main
printf "hello\n" > hello.txt
printf "# My app\n" > README.md
git add -A
git commit -q -m "Initial commit"
printf "Check hello.txt and update the greeting.\n" > notes.md
```

Notice `notes.md` is intentionally untracked so you can copy it in separately with `cp` in step 3. If `git commit` asks who you are on a new computer, set `git config user.name` and `git config user.email` once and run the commit again.

## 2. Seed the repository into a walled session

From inside `/tmp/my-app`, start a detached walled session seeded with your local repository (`--seed .`). Passing `--memory 512M` keeps plenty of room free on a small host:

<!-- test: help (seeds the current local git repository) -->
```sh
simstim new my-server --name app-fix --seed . --memory 512M --detach
```

Example output:

```text
Started my-server/dp53pqxd (app-fix, shell).
```

Your laptop working tree and git refs stay untouched; the sandbox gets its own clone of `main` in `/work`.

## 3. Copy extra files into the sandbox with `cp`

Send `notes.md` (a file that is not in git) into the session's workspace over SFTP (file transfer over SSH):

<!-- test: help (needs the running app-fix session) -->
```sh
simstim cp ./notes.md my-server/app-fix:notes.md
```

Example output:

```text
Copied 1 file (41 bytes) to app-fix on my-server.
```

Relative paths after `:` start in the session's workspace (`/work`). `cp` streams files directly over SFTP inside the sandbox as `agent`, caps each transfer at 256 MiB (`sandbox.cp_max`), and refuses private laptop files such as `~/.ssh`, `.env` or `*.key`.

## 4. Make a branch commit and a report inside the sandbox

In daily work you would attach (`simstim attach app-fix`) and let an agent edit files and commit on a branch. Here is what attaching and working in a session looks like:

![Recorded terminal showing attaching to a running session, sending a request and detaching while the work carries on.](../images/attach.svg)

To follow this tutorial step by step right now without an AI login, run the same git commit and write `summary.md` directly inside the sandbox with `exec`:

<!-- test: skip (command after -- cannot take trailing --help) -->
```sh
simstim exec my-server/app-fix -- sh -c 'cd /work && git checkout -qb fix/greeting && printf "hello from sandbox\n" >> hello.txt && git -c user.name="Agent" -c user.email="agent@example.com" commit -qam "Update greeting" && printf "Updated hello.txt on branch fix/greeting.\n" > summary.md'
```

## 5. Copy a single file back out with `cp`

Pull `summary.md` back to your laptop folder and read it:

<!-- test: help (needs the running app-fix session) -->
```sh
simstim cp my-server/app-fix:summary.md .
```

Example output:

```text
Copied 1 file (42 bytes) from app-fix on my-server.
```

Then read the file locally:

<!-- test: skip (reads the downloaded file) -->
```sh
cat summary.md
```

```text
Updated hello.txt on branch fix/greeting.
```

On download, `cp` confines writes inside `os.Root`, ignores symbolic links, strips executable bits (`0644`), and stops for review if a file can run code on your laptop or in CI (such as `.envrc`, `.githooks/**` or `.github/workflows/**`).

## 6. Pull the commits home as a verified git bundle

Fetch the session's `fix/greeting` branch into your local repository:

<!-- test: help (needs the running app-fix session in a local git repo) -->
```sh
simstim pull my-server/app-fix
```

Example output:

```text
Fetched fix/greeting from app-fix on my-server into fix/greeting: 1 commits that your current branch does not have.
Changes: 1 file, +1 -0.
The session has 2 files with uncommitted changes; they stay on the host until they are committed there.
Next: git diff HEAD...fix/greeting
```

Notice two helpful details in that output:

- **Your working tree did not change.** `pull` verified the bundle, checked for flagged files, hidden Unicode and leaked secrets, and created the local branch `fix/greeting` so you can inspect it first.
- **Uncommitted files (`notes.md` and `summary.md`) stayed on the host.** Pass `--include-dirty` if you also want uncommitted tracked edits and untracked files included as a snapshot commit, or pass `--apply` to stage the reviewed diff straight into your working tree via a three-way merge.

Inspect the commit and diff on your laptop:

<!-- test: skip (inspects the local scratch repo) -->
```sh
git log --oneline fix/greeting -n 2
git diff HEAD...fix/greeting
```

Example output:

```text
859f3db (fix/greeting) Update greeting
b4ada1c (HEAD -> main) Initial commit
diff --git a/hello.txt b/hello.txt
index ce01362..9e2e064 100644
--- a/hello.txt
+++ b/hello.txt
@@ -1 +1,2 @@
 hello
+hello from sandbox
```

Here are `cp` in, `cp` out, `pull` and `git diff` captured live in one terminal:

![Terminal output showing a note copied into the sandbox, a summary copied back out, commits pulled into a new local branch with a change summary, and the diff ready to review.](../images/tutorial-files-pull.svg)

## 7. Clean up

Remove the session on the host and delete your local scratch folder:

<!-- test: help (needs the app-fix session) -->
```sh
simstim rm my-server/app-fix -y
```

<!-- test: skip (removes local scratch folder) -->
```sh
cd /tmp && rm -rf /tmp/my-app
```

## Next

- [Use `simstim run` from a git folder](claude-as-local.md): let `run` seed, remember your folder's session, and offer to pull automatically when you detach.
- [Copy files in and out](../how-to/copy-files.md): size caps, mirror paths and flagged-file safety checks.
- [Bring work to your laptop](../how-to/pull.md): `--apply`, `--include-dirty`, `--conversation` and `--sync`.
- [Open a session in an editor](../how-to/editors.md): edit files live with VS Code, Cursor, Zed or `rsync` over a local SSH server.
