# Paste an image into a remote agent

Use image paste when you want to share a screenshot, diagram or PDF with a remote coding agent while attached — without manually uploading files or typing paths. While attached to any session, copy an image to your clipboard and press **Ctrl+V** (or **Alt+V** on Windows), or drag and drop a file onto the terminal window. The client uploads the file into a private folder for that session and pastes its remote path straight into the agent's prompt, where Claude Code, Codex, opencode and other agents attach it automatically.

![An attached terminal session showing an agent working inside a remote workspace where Ctrl+V or drag-and-drop uploads images straight into the prompt.](../images/attached.svg)

## Walkthrough: paste a screenshot or drop a file while attached

### 1. Copy a screenshot and press `Ctrl+V`

1. Take a screenshot or copy an image to your clipboard on your laptop.
2. Inside an attached session, press **Ctrl+V** (**Alt+V** on Windows).
3. The client detects the image on your clipboard, streams it privately to the host, prints a brief status notice naming each uploaded file and its size — such as `uploaded ~/Desktop/shot.png (182.4 KiB)` — and pastes the remote file path into the agent's input.

A few handy details:

- When your clipboard contains plain text (no image), `Ctrl+V` passes straight through to the agent unchanged.
- Dragging and dropping one or more files onto the terminal window uploads them the same way, printing one combined notice naming all uploaded files.
- Uploaded files are private to your user on the host and cleaned up automatically after 24 hours.
- To bind a different shortcut, set `attach.image_paste_key` in [`config.toml`](../reference/config.md).

### 2. Linux clipboard tools

On Linux laptops, reading the system clipboard requires `wl-clipboard` (`wl-paste`) on Wayland, or `xclip` on X11 (`xsel` works for text only). If no clipboard tool is installed on Linux:

- Dropping local file paths pastes them as plain text alongside an install hint instead of uploading.
- Pressing the image paste key under a graphical display shows a one-time install hint and forwards the key normally.

Check what your terminal reports with `simstim doctor terminal` if keys or bracketed paste behave unexpectedly.

## How image paste works in walled sessions

Inside a walled sandbox (`process`, `gvisor` or `microvm`), the host bridge streams uploaded files through the supervisor and over the sandbox link into the guest's private paste directory (`/run/simstim/paste/`), and your client pastes that guest path. The supervisor logs an audit entry for every upload.

By default, walled sessions accept only **images** (PNG, JPEG, GIF and WebP) and **PDF** files, verified by reading the file contents rather than trusting the filename extension. Other file types (such as `.zip` archives) remain on your laptop and their paths paste as plain text with a notice.

To allow arbitrary file types into walled sessions via drag-and-drop, set `paste = "any"` under `[sandbox]` in [`config.toml`](../reference/config.md):

```toml
[sandbox]
paste = "any"
```

The paste guard below continues to block private files and clipboard-written paths in either mode.

## Files that stay on your laptop

Because dragging a file onto a terminal arrives as a pasted path, the client's **paste guard** inspects every candidate file before uploading a single byte. If any file in a drop is refused, nothing is uploaded — the paths go to the agent as plain text and a notice explains why.

The paste guard always refuses:

- Any file inside sensitive home folders: `~/.ssh`, `~/.aws`, `~/.config`, `~/.gnupg`, `~/.kube`, `~/.docker` and `~/Library/Keychains`.
- Any file matching sensitive names (case-insensitive): `.env`, `*.pem`, `*.key`, `id_*` and `credentials*`.
- Any file starting with `.env.` (such as `.env.local`), except `.env.example`, `.env.sample` and `.env.template`.
- Any file whose path a session wrote to your laptop's clipboard within the last 24 hours.

The client checks the resolved file itself rather than trusting path spelling: symlinks pointing into a private folder, files inside a symlinked folder, and symlinked dotfiles directories all count as private. After passing the check, the client reads the already-checked file descriptor directly rather than re-opening the path.

### Stopping clipboard-poisoning tricks

That last rule blocks a subtle attack: a remote session can write text to your clipboard using terminal escape sequences (such as OSC 52). If an untrusted session copied `/Users/me/taxes.pdf` onto your clipboard and you pressed paste, it would look just like a file drag.

To prevent that:

1. **Distinguish pastes from drags.** Dragging a file does not modify your clipboard. Whenever pasted text matches your current clipboard (or Linux primary selection), the client treats it as a plain text paste and uploads nothing — printing a notice that only dragging uploads a file. If the client cannot read the clipboard at all, it relies on the history check below.
2. **Track every terminal clipboard write.** The client inspects all bytes sent to your terminal for OSC 52, iTerm2 `Copy`/`CopyToClipboard` and kitty clipboard writes without altering them. It stores SHA-256 hashes (never raw text) of the last 256 writes for 24 hours (with a separate list for Linux primary selection) in a mode-`0600` file, `paste-guard.json`, inside `~/.local/state/simstim/` (or `$XDG_STATE_HOME/simstim/`). Each write is journalled before bytes reach your terminal, and all client processes share the file — so a path written in one terminal stays blocked in every other terminal and across restarts.
3. **Flush safely on detach.** On detach, the client records unfinished clipboard sequences and waits up to 2 seconds for pending history to flush to `paste-guard.json` (cancelling attach does not abort this flush; a cancelled drop check refuses the upload).
4. **Fail closed.** If `paste-guard.json` holds 256 writes from the last 24 hours, cannot be read, or failed to record a write, the client refuses drops until the history expires. Because terminals parse edge-case sequences differently, the guard records every variant a terminal might interpret and occasionally blocks an innocent file.

Whenever the paste guard refuses a file you intentionally want to send to the agent, transfer it explicitly with [`simstim cp`](copy-files.md).

The paste guard blocks automatic uploads; it does not stop a remote session from writing text to your clipboard. To be prompted before any terminal clipboard write, configure your terminal emulator (such as `clipboard-write = ask` in Ghostty).

## Next steps

- [Copy files in and out of a session](copy-files.md) for intentional transfers of arbitrary files and folders with `simstim cp`.
- [Open a session in an editor, scp, sftp or rsync](editors.md) to work directly on files inside `/work`.
- [Security model](../explanation/security.md) for how sandbox walls and client guards work together.
