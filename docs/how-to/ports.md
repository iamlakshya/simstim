# Open a web server that runs in a session

Use this guide when an agent starts a dev server, preview site or API inside a session on a remote host and you want to open it in your laptop's browser without exposing any port on the host's network.

When an agent starts a dev server on an SSH host, its listening TCP ports are forwarded automatically while you are attached — whether you attached through `run`, `attach`, `new`, `resume`, `shell`, `fork` or the launcher's Enter.

![Your browser opens localhost on your laptop, which SSH forwards to a private mode-0600 Unix socket on the host and over a port stream through the sandbox wall to the dev server.](../images/ports-forwarding.svg)

## Automatic forwarding while attached

While attached on an SSH host, `simstim` watches for listening TCP ports inside the session and forwards each one to `127.0.0.1` on your laptop:

- Each new forward sends one OSC 777 desktop notification through your terminal without drawing on the screen, such as `3000 → http://127.0.0.1:3000`.
- If that local port is already in use on your laptop, `simstim` picks a free local port instead and says which one in the notification, such as `3000 → http://127.0.0.1:54321 (port 3000 was busy)`.
- On walled sessions, each guest-claimed port is granted on a private mode-0600 Unix socket on the host and revoked automatically when the server stops listening or when you detach or exit.
- Set `[sessions] forward_ports = "off"` in `config.toml` to turn automatic forwarding off (the default is `"attached"`).

## List, open or forward ports from the command line

To list a session's ports, open one in your browser, or forward ports while detached:

<!-- test: help (needs a session with a server) -->
```sh
simstim ports my-server/app
simstim ports my-server/app --open 3000
simstim forward my-server/app 3000
```

`ports` lists every TCP listener inside the session's sandbox (marking listeners as `[claimed]` before forwarding and `[granted]` while exposed):

```text
3000   0.0.0.0          python3 (pid 158) [claimed]
```

`ports --open <port>` opens your laptop's browser at `http://<id>.localhost:<local-port>`, giving the session its own browser origin so cookies are not shared across local apps. If this laptop is already forwarding that port (from an active attach or `forward` command, including on a fallback local port), `ports --open` reuses the active forward and exits immediately. Otherwise it forwards the port until you press Ctrl+C.

`forward` makes each port reachable at `127.0.0.1` on your laptop, through an SSH connection of its own, until you press Ctrl+C. With no port, it forwards all of them. Write `8080:3000` to use another local port.

Nothing is opened to the network: every forwarded port is bound to `127.0.0.1` on your laptop only, and nothing new listens on the host.

## Walled sessions

For a walled session, no TCP port opens on the host:

- `ports` lists TCP listeners across every process inside the session's sandbox (the agent, spawned shells and commands started with `exec` or `ssh-proxy`), excluding the sandbox's own internal proxy and DNS listeners. It marks guest-reported listeners as `[claimed]` and ports currently exposed by the supervisor as `[granted]`.
- `forward`, `ports --open` and automatic attach forwarding ask the session's supervisor to grant each port on a private mode-0600 Unix socket on the host (`$XDG_RUNTIME_DIR/simstim/p/<id>/<port>.sock`), then forward `127.0.0.1:<local>` to that socket with `ssh -L`. Each connection travels over a `port` stream to the guest's loopback address. When the forward ends, the grants it opened are revoked and the Unix socket is removed.
- If you run `forward` with no port on a walled session, it lists the claimed ports and asks which to forward. With input off or without a terminal, it forwards none.
- The first manual `forward` of a walled session (and any unwalled forward on an untrusted host) prints a browser note: `localhost` shares cookies with other local apps across ports, so use `http://<id>.localhost:<port>` (or `ports --open <port>`) for a separate origin.

`forward` refuses to start when your SSH config has a `RemoteForward` or a `Tunnel` for the host, because either one lets the host reach your laptop. It also refuses `ForkAfterAuthentication yes`, which would keep the forward running after you press Ctrl+C. The error names the line. Remove it from the host's block in your config, then run `forward` again.

## Next steps

- Open the session's workspace in VS Code, Cursor or Zed in [open a session in an editor](editors.md).
- Control which outbound sites the session can reach in [network policy](policy.md).
