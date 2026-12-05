# Answer from your phone

Use this guide when an agent finishes a turn or asks for approval while your laptop is shut and you want to reply from your phone. Any SSH app works: there is no phone app of ours, no web server on your host and no relay in the middle. Your phone connects over SSH straight to your host and opens the session picker.

[Decision 0019](../contributing/decisions/0019-alerts-and-hooks.md) and [decision 0067](../contributing/decisions/0067-close-the-dx-gaps.md) explain the design.

![Your phone opens an SSH app directly to your host and runs simstim-host pick, which connects over the session's private Unix socket to the running agent inside its sandbox wall with no relay.](../images/phone-ssh-picker.svg)

## Open the session picker

From any SSH app on your phone, connect to your host and run `simstim-host pick`:

<!-- test: skip (runs on the remote host over SSH) -->
```sh
ssh -t my-vps '~/.local/share/simstim/bin/current/simstim-host pick'
```

It prints a plain numbered list of your running sessions, sized to fit a 40-column phone screen without colours or escape sequences. Sessions that are waiting for you (`needs input`) appear at the top, so answering an alert is usually `1`:

```text
Sessions on my-vps
 1  auth-fix       needs input  12m
 2  api-refactor   working      45m
```

Type `1` and press Enter to attach:

```text
Attaching to auth-fix. Ctrl+\ detaches.
```

When you finish answering, press `Ctrl+\` to return to the menu while the agent keeps working:

```text
Detached. auth-fix keeps running.
```

- Type a number, session name or ID and press Enter to attach.
- Pass a session name or ID on the command line to attach straight away (`simstim-host pick auth-fix`).
- Press `Ctrl+\` to detach back to the menu while the session keeps running.
- Press `Ctrl+\` twice quickly to send `Ctrl+\` itself to the session.
- Type `q` at the menu to quit.

`pick` talks to each session's Unix socket using the same protocol and replay catch-up as the laptop client. It works the same way for walled sandboxes (`process`, `gvisor` and `microvm`) and unwalled sessions, passes live bytes through unchanged, and resets terminal modes on detach without sending RIS so your phone's scrollback stays intact.

### Change the detach key

Some phone keyboards make `Ctrl+\` awkward to type. Pass `--detach-key` to pick a key that sits on your app's shortcut bar, such as `ctrl+]`:

<!-- test: skip (runs on the remote host over SSH) -->
```sh
ssh -t my-vps "~/.local/share/simstim/bin/current/simstim-host pick --detach-key 'ctrl+]'"
```

You can also add a short alias in your host's `~/.bashrc` or `~/.zshrc` (for example `alias p="~/.local/share/simstim/bin/current/simstim-host pick --detach-key 'ctrl+]'"`) so typing `p` after login opens the menu.

## Phone SSH apps

Any SSH client that supports PTY allocation works. These apps were checked for `ssh://` link handling and startup commands:

| Platform | App | Handles `ssh://` alert taps | Notes |
| --- | --- | --- | --- |
| iOS | **Blink Shell** | Yes | Supports `ssh://` URIs and saved host startup commands; also supports Mosh alongside SSH. |
| iOS | **Prompt 3** | Yes | Supports `ssh://` URIs, saved keys and per-server startup commands. |
| iOS | **Termius** | Yes | Handles `ssh://` URIs and supports saved host startup commands on iOS. |
| Android | **ConnectBot** | Yes | Registers for `ssh://` intents and supports post-login automation commands. |
| Android | **Termius** | Yes | Handles `ssh://` URIs and supports saved host startup commands on Android. |
| Android | **Termux** | No | Runs full OpenSSH (`ssh -t my-vps '...'`) from the shell, but does not register an `ssh://` intent handler. |

If your SSH app lets you configure a startup command for a saved host, set it to `~/.local/share/simstim/bin/current/simstim-host pick`. Then opening the host drops straight into the numbered session list.

## Jump in from an alert in one tap

Set up ntfy alerts on the host (see [get alerts](alerts.md)):

<!-- test: help (changes host alert settings) -->
```sh
simstim host alerts set my-vps --ntfy https://ntfy.sh/<your-topic>
```

For SSH hosts that resolve to a non-loopback address in your local `ssh -G` config, `host alerts set` automatically adds a `click` link (such as `ssh://me@my-vps` or `ssh://me@my-vps:2222`) to the ntfy destination. Each alert includes that address in ntfy's `Click` header, which the ntfy server passes through unchanged to your phone so tapping the notification opens your SSH app.

To set a different address (such as a Tailscale IP or a custom SSH app URI) or leave the click link out:

<!-- test: help (changes host alert settings) -->
```sh
# Point alert taps at another address or custom port
simstim host alerts set my-vps --ntfy https://ntfy.sh/<your-topic> \
  --click ssh://me@203.0.113.10:2222

# Omit the Click header altogether
simstim host alerts set my-vps --ntfy https://ntfy.sh/<your-topic> --click off
```

You can also edit `click = "ssh://..."` directly in `~/.config/simstim/alerts.toml` on the host.

> [!NOTE]
> The `Click` header is sent to your ntfy server with every alert. If you use a public server such as `ntfy.sh` and do not want your host address or SSH username sent with each notification, pass `--click off` or run your own ntfy server.

## Agent phone features inside walled sessions

Claude Code and Codex both offer vendor-hosted phone features. They work differently from `simstim-host pick`.

> [!WARNING]
> Both Claude Code `/remote-control` and Codex Remote Connections send your prompts, session output and tool approvals through the provider's cloud servers. If you want zero relays in the middle, answer your sessions with `simstim-host pick` over SSH instead.

### Claude Code `/remote-control`

`/remote-control` **does not work inside a walled session**, by design:

- Inside a wall, Claude Code talks to the plain-HTTP model gateway (`ANTHROPIC_BASE_URL`), direct `CONNECT` to `api.anthropic.com` is always refused, and the model guard permits only message inference endpoints (`/v1/messages`, `/v1/messages/count_tokens` and optional `/v1/files`).
- `/remote-control` requires a `claude.ai` subscription login (not an API key or a custom `ANTHROPIC_BASE_URL`) and calls non-inference control-plane endpoints (`/v1/environments` and `/v1/sessions`) that the model guard refuses.

If you explicitly want Claude Code's own remote control instead of `simstim-host pick`, start an unwalled session logged in with `claude auth login`:

<!-- test: help (starts an unwalled session) -->
```sh
simstim new my-vps --wall none --downgrade --agent claude
```

The host needs outbound HTTPS (port 443) to `api.anthropic.com`, `claude.ai`, `claude.com`, `platform.claude.com` and `sso.claude.com`.

### Codex Remote Connections

Codex Remote Connections pairs from the Codex desktop app on macOS or Windows (**Settings → Connections → Control this Mac or PC**), not from the Linux CLI running inside a sandbox. Inside a walled session, Codex's generated configuration also disables WebSockets (`supports_websockets = false`), refuses direct `CONNECT` to `chatgpt.com` and `api.openai.com`, and limits the `/gw/chatgpt` gateway to four inference endpoints.

- To answer a walled Codex session from your phone without a vendor relay, use `simstim-host pick` over SSH.
- If you want to use Codex Remote Connections through the macOS or Windows Codex app instead, expose the session to your laptop with `simstim ssh-config` (see [open a session in an editor](editors.md)) and ensure your machine can reach `api.openai.com`, `chatgpt.com` and `auth.openai.com` over HTTPS and WSS (port 443).

## Good to know

- **Screen size:** when you type on your phone, the phone becomes the session's leader and the terminal resizes to your phone's width. When you return to your laptop and type, the laptop takes its size back.
- **Network drops:** if your phone switches networks and SSH drops, the session keeps running on the host. Reconnect and run `simstim-host pick` again to see the current screen.
- **Image paste:** pasting screenshots (`Ctrl+V`) is handled by the laptop client and is not available inside `pick`.

## Next steps

- Set up push notifications so you hear when a session waits for you in [get alerts](alerts.md).
- Reach a home or office host from your phone over Tailscale in [reach a host behind NAT](reach-a-host-behind-nat.md).
