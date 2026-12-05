# The phone path

**Status:** launched under [decision 0067](decisions/0067-close-the-dx-gaps.md) (DX 4, roadmap item N4; originally scaffolded under [decision 0019](decisions/0019-alerts-and-hooks.md)). See the user guide at [answer from your phone](../how-to/phone.md).

## What it is

A person who gets an alert on their phone can answer the agent from any SSH app, with no app of ours and no new listening port. The host helper provides `pick`:

```sh
ssh -t my-vps '~/.local/share/simstim/bin/current/simstim-host pick'
```

It lists the user's running sessions as a plain numbered menu, with sessions waiting for input (`needs_input`) sorted first so answering an alert is `1`. It uses no colours and no TUI library, so it works in any terminal and in a 40-column phone screen. The user types a number, session name or ID (or passes `[session]` on the command line) to attach. `Ctrl+\` (or the key given to `--detach-key`) detaches back to the menu, double-tapping sends the key itself to the session, and `q` quits.

## How it works

- `RunPickArgs` and `RunPickOptions` (in `internal/host/pick.go`) parse `[session]` and `--detach-key`, read sessions with `List`, keep those whose holder or supervisor runs, and stably sort `needs_input` sessions to the top (`pickable`).
- The attach talks to the session's Unix socket (`paths.Socket(id)`), using the same protocol (`internal/proto`) for both unwalled holders and walled supervisors. Nothing new listens: sshd is still the only door.
- `pickPump` (in `internal/host/pick_pump.go`) puts the terminal in raw mode and passes bytes both ways unchanged. Only the detach key is kept back, matched by the same input filter as the client (`internal/keys`) in every encoding. A single press detaches after the double-tap window (`400ms`), and a second press within that window sends the key itself to the session. Window size changes go to the session as resize frames.
- It asks for a snapshot (`last_offset` −1), as a new client does. Replayed history goes through `term.Catchup`, which the client's attach pump also uses, so old terminal queries are not answered again.
- On detach it writes the reset sequence from `term.Tracker`, never RIS, so the phone's scrollback stays.
- At the menu, the terminal is in its normal mode, where `Ctrl+\` would send `SIGQUIT`. `pick` ignores `SIGQUIT`.
- `host alerts set --ntfy` populates an `ssh://` `click` link from local `ssh -G` for non-loopback SSH hosts (`internal/client/alerts_click.go`), sent in ntfy's `Click` header (`internal/alerts/sink.go`). `--click off` omits it and `--click <uri>` overrides it.

The phone becomes the leader when it types, so the session takes the phone's size, as with any second client. The laptop's client gets the size back when its user types.

## Known limits

- Image paste and dropped files stay in the laptop client (`internal/client`).
- Reconnect after a phone network drop ends the SSH session; the user runs `pick` again while the session keeps running.
