# The fidelity contract

While you are attached, your terminal shows the agent's own bytes. This page explains what that promise covers, defines the terminal features in plain words, walks a real check on your own terminal, and lists the test behind each part. It is part of [the architecture](architecture.md).

## When to read this page

Read this page if you have noticed broken keys (such as `Shift+Enter` submitting a prompt instead of inserting a newline), missing scrollback search (`Cmd+F`) or broken colours inside remote sessions, and want to understand how simstim avoids those limits — and how to test your own terminal before attaching.

![While attached, raw bytes pass both ways between your terminal and the agent. Detaching or dropping the link leaves the session running; reconnecting replays missed bytes from the 8 MiB ring or redraws the screen from the shadow terminal.](../images/attach-detach-reconnect.svg)

The contract holds for both walled and unwalled sessions. In a walled session, the holder and shadow terminal run inside the sandbox, and the trusted supervisor relays attached streams after checking frame types and control-frame sizes without ever reading or altering `TOutput` or `TSnapshot` payloads.

## Plain-English guide to the terms below

If you do not work with terminal emulators every day, here is what each term in the table means:

- **Kitty keyboard protocol (`CSI u`) and `modifyOtherKeys`:** modern encodings that let a terminal tell an agent the exact difference between `Enter`, `Shift+Enter`, `Ctrl+I` and `Tab`. Older multiplexers drop these encodings, turning `Shift+Enter` into `Enter`.
- **Normal screen vs alternate screen:** normal shell commands print into your terminal's scrollable history (the normal screen, where `Cmd+F` works). Full-screen apps switch to a temporary alternate screen with no scrollback, and your terminal discards those cells when you leave it.
- **RIS (`ESC c`):** a full terminal reset sequence that wipes your local scrollback buffer. simstim never sends RIS; on detach it sends an ordered list of targeted mode resets instead.
- **OSC 52, OSC 8, OSC 9 / 777 and OSC 9;4:** standard escape sequences that let a remote program copy to your clipboard (OSC 52), render clickable links (OSC 8), trigger desktop notifications (OSC 9 and 777) and show progress indicators in your terminal tab (OSC 9;4).
- **Synchronized output (mode 2026):** lets an agent mark the start and end of a frame so your terminal paints the whole frame at once with no flicker.
- **Shadow terminal (`simstim-vt`):** a compact headless terminal running next to the holder that tracks the agent's screen so fresh attaches get a clean snapshot and terminal queries receive answers while nobody is attached.
- **Size leader:** when two devices attach to the same session at once, the newest attach — or whichever device typed most recently — sets the session's rows and columns so the two screens do not fight over resize events.

## Check your own terminal and keys

Two local commands let you verify the fidelity path on the current build.

First, run `simstim doctor terminal` to inspect what your terminal emulator supports and passes through:

```sh
simstim doctor terminal
```

In a modern terminal such as Ghostty, every capability reports green:

```text
What this terminal supports. simstim passes all of it through to agents unchanged.

  ✓ terminal                   ghostty 1.1.3
  ✓ kitty keyboard protocol    supported: Shift+Enter and every key reach the agent
  ✓ synchronized output        supported
  ✓ grapheme clustering        supported
  ✓ colour-scheme reports      supported
  ✓ bracketed paste            supported
  ✓ focus reports              supported
  ✓ background colour          rgb:1111/1212/1515
  ✓ truecolour                 COLORTERM=truecolor
  ✓ TERM                       xterm-ghostty
```

Run the same command inside tmux and you see immediately why attaching directly through simstim behaves differently:

```text
What this terminal supports. simstim passes all of it through to agents unchanged.

  ✓ terminal                   tmux (no XTVERSION answer)
  ✕ kitty keyboard protocol    not supported: agents fall back to legacy keys (Shift+Enter may act as Enter)
  ✕ synchronized output        no answer
  ✕ grapheme clustering        no answer
  ✕ colour-scheme reports      no answer
  ✕ bracketed paste            no answer
  ✕ focus reports              no answer
  ✕ background colour          no answer (light or dark cannot be detected)
  ✓ truecolour                 COLORTERM=truecolor
  ✓ TERM                       xterm-ghostty
```

Second, run `simstim doctor keys` to see the exact raw bytes your terminal sends for `Shift+Enter`, `Esc` and other keys:

```sh
simstim doctor keys
```

```text
Press keys. simstim owns ctrl+\ (detach) and ctrl+v (image paste). Press q twice to quit.

"\x1b[13;2u"
"\x1b"
"q"
```

Here `"\x1b[13;2u"` is `Shift+Enter` in the kitty keyboard protocol, and `"\x1b"` is a lone `Esc` passed out immediately. To test the full end-to-end path through SSH, the bridge, the supervisor and the holder on a host, run `simstim new box -- simstim-host keytest`.

## What the contract covers

The last column distinguishes automated checks, manual checks, documented limits and performance targets. A target is not a guarantee for every terminal or agent.

| Feature | How simstim keeps it | Test |
| --- | --- | --- |
| Keys: kitty protocol, modifyOtherKeys, Shift+Enter, Option/Alt | Raw input bytes. The filter matches only two keys and never re-encodes. A lone Esc goes out at once. Only the start of a key sequence that a read splits waits for its end, 15 ms at most. On reattach, the snapshot restores the kitty flags. | `simstim doctor keys`, run end to end |
| Truecolour, styled underlines | `TERM=xterm-ghostty` with its terminfo installed on the host. `COLORTERM=truecolor`. The client's `TERM_PROGRAM` is passed through. | Fixture replay |
| Native scrollback and Cmd+F | Output lands in the local terminal's normal screen. No RIS. Replay by offset avoids duplicates. `--inline` (or `agents.inline`) starts agents that support it in inline mode so your terminal keeps the conversation ([keep your scrollback](../how-to/scrollback.md)). | Manual check plus fixture |
| OSC 52 clipboard | Passed through live. Clipboard access depends on the local terminal's policy; simstim does not add a permission prompt or filter. The [paste guard](../how-to/image-paste.md#files-that-stay-on-your-laptop) reads each write and changes none. | Manual, and a unit test that the bytes stay the same |
| OSC 8 links, OSC 9 and 777 notifications, OSC 9;4 progress | Passed through live and may be repeated when historical output is replayed. | Fixture |
| Synchronized output (mode 2026) | Passed through, so no flicker. | Fixture |
| Mouse, focus, bracketed paste | Passed through, and reset on detach. | `x/vt` baseline after detach |
| Terminal queries (DA, XTVERSION, OSC 10/11, kitty query) | Live queries reach every attached terminal, and replies from all attached clients reach the PTY. Historical queries are removed during replay. With no client attached, the vt child answers supported queries from its own state and configured defaults; it does not cache client replies. | Fixture with no client |
| Resize | The newest attach or any attached client's input frame makes it leader. Only the leader's resize frames change the PTY size. The host caps the size at 4096 columns and 2048 rows. Every attach forces SIGWINCH. Replies and mouse events also change the leader. | Manual, two devices |
| Kitty graphics, sixel | Passed through while attached. **Not** restored on reattach. This is a known limit. | Documented |
| Added delay per keystroke | Target: under 1 ms on the client. Walled sessions add one local link hop through the supervisor without inspecting output bytes. | Performance overlay and attach trace |

Byte fidelity is not a security filter. Attach only to hosts you trust to send output to your terminal. See the [security model](security.md) for the trust limits and recommended terminal settings.

## Next steps

- Learn how reconnect, replay and the shadow terminal work: [how it works](how-it-works.md#reconnect-and-replay).
- Keep your full conversation in native scrollback: [keep your scrollback](../how-to/scrollback.md).
- Review terminal output controls and advisories: [security model](security.md#terminal-output-observation-and-local-terminal-checks).
- Inspect the 19-step detach reset and protocol details: [the architecture](architecture.md#33-attach).
