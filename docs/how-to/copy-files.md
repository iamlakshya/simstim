# Copy files in and out of a session

Move individual files or whole folders between your laptop and a running session without installing a separate file server on the host. `simstim cp` transfers files over SFTP (SSH File Transfer Protocol, using `github.com/pkg/sftp`) straight through the session's own link, applying size limits and safety checks in both directions.

![Four controlled doors between your laptop and a sandboxed workspace: sending starting files in, copying files both ways with safety checks, connecting editors through a local SSH proxy, and pulling finished commits back for review.](../images/files-in-and-out.svg)

## Walkthrough: copy a file in, copy a folder in, and bring results back

### 1. Copy a file and a folder into the session

Relative paths on the remote side start inside the session's workspace (`/work` in a walled sandbox):

<!-- test: help (needs a running session) -->
```sh
simstim cp ./notes.md my-server/auth-fix:notes.md
simstim cp -r ./data my-server/auth-fix:data
```

On success, `cp` prints how many files and bytes moved:

```text
Copied 1 file (11 bytes) to auth-fix on my-server.
Copied 2 files (24 bytes) to auth-fix on my-server.
```

Folders copy recursively by default, and `-r` is also accepted. Pass `-f` when you want to overwrite existing files at the destination.

### 2. Copy a file back out to your laptop

Put the `<host>/<session>:<path>` argument first to pull files back to your laptop:

<!-- test: help (needs a running session) -->
```sh
simstim cp my-server/auth-fix:notes.md .
simstim cp my-server/auth-fix:~/notes.md .
```

```text
Copied 1 file (11 bytes) from auth-fix on my-server.
```

## Where `cp` can reach inside a sandbox

On walled sessions, SFTP runs inside the sandbox as the `agent` user over a link stream through the supervisor, and the host helper refuses direct host SFTP for walled sessions.

Inside a sandbox:

- A relative path resolves from the session's workspace (`/work`).
- `~/` expands to the sandbox's home folder (`/home/agent/`, or your laptop's home path in a [mirrored session](sandboxes.md#mirror-a-laptop-folder)).
- `cp` reaches only `/work`, that home folder, `/tmp`, `/mnt` and the session's workspace. Any path outside those roots or containing `..` is refused with `cp_path`.

## Size cap

A single `cp` command transfers at most `256 MiB` and `10,000` entries by default in either direction. Raise or lower the byte cap in `~/.config/simstim/config.toml`:

```toml
[sandbox]
cp_max = "512M"
```

## Safety checks

Every transfer goes through five checks so an untrusted repository or agent cannot tamper with your laptop:

- **Laptop writes stay inside `os.Root`.** Symbolic links in the destination path or inside the session are never followed, `..` path segments are refused, and files inside `.git` directories are refused (`cp_git`).
- **No tar extraction.** Files stream individually over SFTP under a per-file cap and the total `sandbox.cp_max` (`256M`) and `10,000`-entry limits.
- **Flagged files pause for review.** Files that can run code on your laptop or in CI — such as `.envrc`, `.githooks/**`, `.github/workflows/**`, or files containing hidden Unicode characters — pause before landing on your laptop unless you confirm at a terminal or pass `--allow-flagged`. A `.gitmodules` file containing a carriage return is always refused.
- **Private laptop files stay put.** Uploading from private folders (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config`) or private filenames (`.env`, `*.pem`, `*.key`, `id_*`, `credentials*`) is refused automatically.
- **File permissions do not cross.** Files copied out arrive with mode `0644` and folders with mode `0755`.

## Next steps

- [Pull work back from a session](pull.md) when you want git commits returned as a verified git bundle instead of loose files.
- [Open a session in an editor, scp, sftp or rsync](editors.md) to browse and edit `/work` directly in VS Code, Cursor, Zed or standard SSH tools.
- [Paste an image into a remote agent](image-paste.md) for quick clipboard screenshots while attached.
