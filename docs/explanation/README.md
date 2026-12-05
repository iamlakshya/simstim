# Explanation

How simstim works, why it is built that way, and what each layer promises.

Read these pages when you want the mental model behind the commands: how sessions outlive your laptop, why sandboxes isolate files and API keys, what "byte for byte" guarantees, and when another tool is a better fit.

![Inside a host, the bridge ends when you disconnect while the supervisor, holder, 8 MiB output ring and shadow terminal keep the agent alive inside the sandbox wall.](../images/session-and-holder.svg)

## Pages in this section

Start with **How it works** if you are new to simstim, then follow the topic you care about most:

- [How it works](how-it-works.md): the core ideas in plain words — hosts, sessions, sandboxes, the egress gateway, attaching and detaching, and catching up on missed output.
- [Why it exists](design.md): the problem simstim solves, its goals, non-goals, ranked design principles and risks.
- [Architecture](architecture.md): the client, host helper, supervisor, egress process, isolation walls, wire protocol, files and providers in full detail.
- [The fidelity contract](fidelity.md): what "byte for byte" covers for keys, colours, scrollback, clipboard and resizing, and how to test your terminal.
- [Security model](security.md): the threat model as built — what each sandbox wall stops and does not stop, network and DNS policy, the model gateway, SSH keys, caller checks and what host root can always see.
- [How it compares](comparison.md): side-by-side comparison with multiplexers, pass-through session tools, hosted agents and cloud development environments, and when to choose them instead.

## How these concepts appear on one screen

One `simstim show` command brings almost every concept in this section together:

```sh
simstim show box/p5uzph3f
```

```text
demo-walk on box
  ID              p5uzph3f
  Agent           shell
  Folder          /work
  State           working (from start)
  Since           5 Dec 2026 02:23
  Created         5 Dec 2026 02:23
  Unit            simstim-s-p5uzph3f.service
  Memory          341 of 512 MiB
  CPU             48%
  Host helper     v0.1.2-1035-gfe5c82ddd
  Size            80×24
  Sandbox         microvm (image docker.io/library/buildpack-deps:trixie-scm)
  Image digest    sha256:7a8e8efa733d02ed2cf13e2bcc9c249941bf3dd750e043043c734b770404b341
  Checkpoints     off, ext4 cannot clone files
  Policy          preset open, unknown deny
  Policy layers   built-in:gateway
  Policy rules    0 allow, 3 deny
  Attach          simstim attach box/p5uzph3f
```

- **Unit** (`simstim-s-p5uzph3f.service`) is the systemd user service keeping the session alive on the host after your laptop disconnects.
- **Sandbox** (`microvm`) and **Image digest** show the isolation wall and pinned root image protecting your host.
- **Policy** (`preset open`, `built-in:gateway`, `3 deny`) shows the per-session egress gateway blocking direct calls to model API hosts while holding any API keys outside the wall.
- **Attach** (`simstim attach box/p5uzph3f`) connects your local terminal straight to the running session byte for byte.
