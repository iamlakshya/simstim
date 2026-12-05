# Keep your scrollback

Use this guide when scrolling up or pressing `Cmd+F` inside an attached agent shows nothing from earlier in the conversation.

![Full-screen agents draw on the terminal's alternate screen and own their own history, whereas --inline draws on the normal screen so every line enters your terminal's scrollback.](../images/scrollback-modes.svg)

Some agents draw full screen on your terminal's **alternate screen** (a separate blank canvas that full-screen programs such as `vim` switch to while they run). Because nothing prints to the normal screen, your terminal keeps no scrollback of the conversation: scrolling up and `Cmd+F` stay empty. The agent keeps its own scrollback inside its window instead. That is the agent's choice, and `simstim` passes every terminal byte through unchanged.

Claude Code and Codex can also draw **inline**, on the terminal's normal screen, so every turn flows into your terminal's own scrollback just as if there were no session at all.

## For one session

Pass `--inline` to `new` to start one session in inline mode:

<!-- test: help (opens the session) -->
```sh
simstim new my-server --agent codex --dir ~/src/app --inline
```

## For every session

To turn inline mode on by default for every supported agent, add `[agents]` to `config.toml` (`simstim config path` prints where that file lives):

```toml
[agents]
inline = true
```

Check that your configuration parses cleanly:

<!-- test: help (checks local config files) -->
```sh
simstim config check
```

```text
~/.config/simstim/config.toml: no problems
~/.config/simstim/hosts.toml: no problems
Layers for this folder: built-in -> all
```

The [agents reference](../reference/agents.md) lists which agents support inline mode and how each one turns it on (an environment variable for Claude Code, a flag for Codex). A session started inline comes back inline after a host reboot or `resume`.

## Which sessions draw full screen

Run `host doctor` on a host to check its sessions, or inspect `ls --json` in a script:

```sh
simstim host doctor my-server
```

`host doctor` lists any running session that is currently drawing full screen and prints the exact `--inline` flag when that agent supports inline mode. `simstim ls my-server --json` reports the same state in each session object as `full_screen: true` when an agent is on the alternate screen, and omits `full_screen` when the session stays on the normal screen:

<!-- test: help (lists sessions as JSON) -->
```sh
simstim ls my-server --json
```

```json
[
  {
    "v": 1,
    "host": "my-server",
    "sessions": [
      {
        "id": "zmy4oiy3",
        "name": "inline-claude",
        "agent": "claude",
        "cwd": "/work/scratch",
        "state": "idle",
        "alive": true
      }
    ]
  }
]
```

## The agents' own scrollback

Full-screen mode has real strengths: Claude Code's full-screen renderer avoids flicker and keeps memory flat during very long conversations. When you keep full-screen mode on, press `Ctrl+O` inside Claude Code to open its transcript, then `/` to search, or `[` to write the whole conversation into your terminal's scrollback.

## Next steps

- Inspect your terminal's capabilities with `simstim doctor terminal` in [troubleshoot](troubleshoot.md#start-here).
- See every agent's inline setting in the [agents reference](../reference/agents.md).
- Read how `simstim` stays byte-exact while attached in [terminal fidelity](../explanation/fidelity.md).
