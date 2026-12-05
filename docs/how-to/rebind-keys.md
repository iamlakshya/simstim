# Change keys

Use this guide when a launcher shortcut clashes with a key you prefer, or when the default detach key (`ctrl+\`) or image-paste key (`ctrl+v`) conflicts with your terminal, keyboard layout or agent.

![The launcher command palette opened with ctrl+o, listing every launcher action alongside its current key binding.](../images/commands.svg)

## The launcher

Every command in the launcher has a name. List all of them with their current key bindings:

```sh
simstim config keymap
```

Part of the output on a default configuration:

```text
session: new                     n
session: new with the form       (palette only)
session: attach                  enter
session: shell                   t
session: open in editor          o
session: policy                  p
session: peek                    space
session: rename                  r, f2
session: delete                  d
session: resume                  u
view: search                     /
view: shortcuts                  ?
view: commands                   ctrl+o
simstim: quit                    q
```

Rebind any action under `[keymap]` in `config.toml` (`simstim config path` prints where that file lives):

```toml
[keymap]
"session: delete" = "x"          # one key
"session: rename" = ["r", "f2"]  # several
"host: details" = ""             # palette only
```

Run `simstim config check` afterwards to verify the file parses cleanly and no two commands share a key on the same screen. Every command stays available in the command palette (`ctrl+o`) whatever keys you bind. The full list is in the [keys reference](../reference/keymap.md).

## While attached

Only two keys belong to the client while you are attached to a session; every other byte passes straight to the agent unchanged ([the fidelity contract](../explanation/fidelity.md)). Change those two keys in `config.toml`:

```toml
[attach]
detach_key = "ctrl+]"
image_paste_key = "ctrl+v"
```

Check how your terminal sends a candidate key before you bind it:

<!-- test: help (requires an interactive terminal) -->
```sh
simstim doctor keys
```

`simstim doctor keys` prints every key press as your terminal encodes it, so you can pick keys that reach the client cleanly.

## Next steps

- Paste screenshots into a remote agent with [paste images](image-paste.md).
- Change the phone picker detach key in [answer from your phone](phone.md#change-the-detach-key).
