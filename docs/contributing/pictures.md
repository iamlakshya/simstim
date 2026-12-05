# Pictures and diagrams

How to draw diagrams and capture terminal pictures for the user docs so every page shares one clear, accessible visual style.

## Palette and fonts

All colours and fonts come from [theme.css](../../site/src/styles/theme.css), [fonts.css](../../site/src/styles/fonts.css) and [landing.css](../../site/src/styles/landing.css). The site uses a ruled engineering-sheet aesthetic: an off-white ground, dark ink, hairline rules and one signal orange for marks and persistent state. Every text pair meets at least 4.5:1 contrast.

| Role | Light (`[data-theme='light']`) | Dark (`:root`) | CSS token |
| --- | --- | --- | --- |
| Page ground | `#fbfbfa` | `#111215` | `--sl-color-black` |
| Raised box fill | `#ffffff` | `#18191d` | `--site-raised` |
| Cluster / tint fill | `#f4f4f2` / `#f1f1ef` | `#1b1d21` / `#1f2126` | `--sl-color-gray-7` (light) / `--sl-color-gray-6` (dark) — or `var(--sl-color-gray-7, var(--sl-color-gray-6))` — and `--site-tint` |
| Primary ink | `#16181d` | `#f2f2f0` | `--sl-color-white` |
| Secondary text | `#2b2e35` | `#c6c8cd` | `--sl-color-gray-2` |
| Muted text and arrows | `#5f636c` | `#9da1aa` | `--sl-color-gray-3` |
| Hairline borders | `#d5d7dc` | `#2e3138` | `--sl-color-gray-5` |
| Accent mark / text | `#ef5a1f` / `#c2410c` | `#ff6a2b` / `#ff8a57` | `--site-orange` / `--sl-color-text-accent` |
| Accent tint / ink | `#fde8de` / `#8a2e08` | `#3b1a0c` / `#ffb596` | `--sl-color-accent-low` / `--sl-color-accent-high` |
| OK / allowed | `#2e7a33` (`#e6f2e4` fill) | `#7fd962` (`#142a17` fill) | `--site-ok` / `--sl-color-green-low` |
| Warn / downgrade | `#b86a00` (`#fdf0dc` fill) | `#ff9a3d` (`#3b2410` fill) | `--sl-color-orange` / `--sl-color-orange-low` |
| Danger / refused | `#b3261e` (`#fbe4e2` fill) | `#ea6c73` (`#3a1416` fill) | `--site-danger` / `--sl-color-red-low` |

- **Body and diagram labels:** Inter (`Site Sans`), falling back to `ui-sans-serif, system-ui, sans-serif`.
- **Headings:** Schibsted Grotesk (`Site Display`).
- **Commands, flags, paths and terminal text:** JetBrains Mono (`Site Mono`), falling back to `SF Mono, Menlo, Consolas, monospace`.

## Shared Mermaid config and both themes

Every Mermaid diagram uses one shared config file, [mermaid.json](../images/mermaid.json), passed to `mmdc -c`. Never duplicate theme variables inside individual `.mmd` files.

```json
{
  "theme": "base",
  "look": "classic",
  "htmlLabels": false,
  "flowchart": {
    "curve": "linear",
    "padding": 20,
    "nodeSpacing": 44,
    "rankSpacing": 56
  },
  "themeVariables": {
    "fontFamily": "Inter, ui-sans-serif, system-ui, -apple-system, sans-serif",
    "fontSize": "15px",
    "background": "#fbfbfa",
    "mainBkg": "#ffffff",
    "primaryColor": "#ffffff",
    "primaryTextColor": "#16181d",
    "primaryBorderColor": "#16181d",
    "secondaryColor": "#fde8de",
    "secondaryTextColor": "#8a2e08",
    "secondaryBorderColor": "#c2410c",
    "tertiaryColor": "#f4f4f2",
    "tertiaryTextColor": "#16181d",
    "tertiaryBorderColor": "#d5d7dc",
    "lineColor": "#5f636c",
    "textColor": "#16181d",
    "edgeLabelBackground": "#fbfbfa",
    "clusterBkg": "#f4f4f2",
    "clusterBorder": "#d5d7dc",
    "titleColor": "#16181d"
  },
  "themeCSS": ".node rect, .node polygon, .node circle, .node ellipse, .node path { stroke-width: 1.5px; } .cluster rect { stroke-width: 1.25px; rx: 6px; ry: 6px; } .flowchart-link { stroke-width: 1.5px; } .edgeLabel rect { opacity: 1; }"
}
```

How a diagram looks right in both light and dark themes:

- **Committed Mermaid SVGs** render onto an opaque `#fbfbfa` ground (`-b '#fbfbfa'`), never transparent. Because Markdown pages load SVGs through `<img>`, CSS variables and Starlight's theme toggle cannot penetrate the image; an opaque light engineering plate blends seamlessly into the light page (`#fbfbfa`) and sits as a crisp, high-contrast card on dark Starlight (`#111215`) and dark GitHub (`#0d1117`).
- **Inline site SVGs** in `site/src/components/landing/` read CSS custom properties (`--sl-color-*`, `--site-*`) directly, so they switch natively between the light and dark columns above.
- **Terminal pictures** always keep their own dark Ghostty terminal frame (`#0b0e14`) in both themes, matching `--term-*` in [landing.css](../../site/src/styles/landing.css).

## Diagram rules

- **One idea per diagram.** If a picture tries to explain two mechanisms, split it into two pictures.
- **At most about 9 nodes.** Keep each diagram readable at phone width as well as desktop width.
- **Direction matches meaning:** use `flowchart LR` (left to right) for flows, connections and lifecycles; use `flowchart TD` (top to bottom) for layers, walls and stacks.
- **Consistent shapes:** the same shape and class always mean the same kind of thing across every diagram:

| Kind of thing | Mermaid syntax | Class / style |
| --- | --- | --- |
| Laptop / local client | Stadium `id(["Label"])` | `classDef laptop fill:#ffffff,stroke:#16181d,color:#16181d` |
| Host (Linux or Mac VM) | `subgraph host["Label"]` (or `[Label]` as a leaf) | Default cluster `#f4f4f2` / `#d5d7dc` |
| Sandbox / wall | `subgraph wall["Label"]` (or `[Label]`) | `style wall fill:#fbfbfa,stroke:#5f636c,stroke-dasharray:5 4` |
| Session / persistent holder | Rounded `id("Label")` | `classDef session fill:#fde8de,stroke:#c2410c,color:#8a2e08` |
| Agent | Double-bordered `id[["Label"]]` | `classDef agent fill:#ffffff,stroke:#c2410c,color:#16181d` |
| Gateway / egress proxy | Hexagon `id{{"Label"}}` | `classDef gateway fill:#f1f1ef,stroke:#16181d,color:#16181d` |

For status or policy outcomes, add semantic classes using the light table above (`ok`: `#e6f2e4`/`#2e7a33`/`#1f5c23`, `warn`: `#fdf0dc`/`#b86a00`/`#7a4600`, `blocked`: `#fbe4e2`/`#b3261e`/`#8f1d17`).

- **Plain words, short labels.** Write labels a newcomer understands without reading code (`Terminal`, not `PTY`, on introductory pages). Wrap with `\n` so boxes stay two lines tall.
- **Accessible title and description.** Every `.mmd` file starts with `accTitle:` and `accDescr:` (rendered into SVG `<title>` and `<desc>`), and every Markdown embed has descriptive alt text (`![...](../images/<name>.svg)`). Keep `htmlLabels: false` so text is real SVG `<text>`, never `<foreignObject>`.

### Model diagram

[laptop-host-session.mmd](../images/laptop-host-session.mmd) rendered to [laptop-host-session.svg](../images/laptop-host-session.svg) and embedded in [getting started](../tutorials/getting-started.md):

![Your laptop connects over SSH to a bridge on your host, which reaches a persistent session and agent inside a sandbox wall.](../images/laptop-host-session.svg)

## Terminal pictures

Use [test/ttyshot](../../test/ttyshot/) and [scripts/screenshots.sh](../../scripts/screenshots.sh) for every terminal capture; never take manual bitmap screenshots.

- **Still (`save docs/images/<name>.svg`):** use for one screen, one sheet or one command output (a host list, `host doctor`, a confirmation sheet or `ls`). Set `[ui] motion = "off"` in the temporary config so spinners stand still.
- **Recorded tape (`docs/demos/<name>.tape` -> `record save docs/images/<name>.svg docs/images/<name>.cast 2500ms`):** use when movement explains the step (navigating the launcher, attaching, typing and detaching with `Ctrl+\`). Animated SVGs freeze on a clean still frame when `prefers-reduced-motion: reduce` is set.
- **Size:** `110 × 30` cells (`-cols 110 -rows 30`) for launcher stills and tapes; `90 × 20` or `110 × 20` for focused CLI command examples.
- **Theme:** `test/ttyshot/svg.go` renders the fixed dark Ghostty reference palette (`#0b0e14` background, `#bfbdb6` foreground, JetBrains Mono 14 px). Always pass `TERM=xterm-ghostty COLORTERM=truecolor`.
- **Keep private data out:** capture launcher screens from `demo` (no network). For live CLI captures, use a throwaway `HOME` and `XDG_CONFIG_HOME` with example names (`box`, `my-server`, `me`). Never record real hostnames, IP addresses, usernames, personal paths, tokens or keys; inspect the SVG and run `just check-private` before committing.

## Files, rendering and checks

| File | Location |
| --- | --- |
| Shared Mermaid config | `docs/images/mermaid.json` |
| Diagram source and rendered SVG | `docs/images/<name>.mmd` and `docs/images/<name>.svg` |
| Terminal stills and recordings | `docs/images/<name>.svg` (and `.cast` for tapes) |
| Recording scripts | `docs/demos/<name>.tape` |

Keep each `.mmd` source and its `.svg` together in `docs/images/`. `cmd/docgen -site` copies `docs/images/*` into `site/public/images/` automatically; the normal site build needs neither Mermaid nor a browser.

Render diagrams on `ci-linux` with the pinned Mermaid CLI:

```sh
npx --yes --package=@mermaid-js/mermaid-cli@12.0.0 mmdc \
  -c docs/images/mermaid.json \
  -i docs/images/<name>.mmd \
  -o docs/images/<name>.svg \
  -b '#fbfbfa'
```

Regenerate launcher stills and tapes with `just screenshots`. Before committing any picture:

1. Open the rendered SVG (or a raster preview) and check for clipped labels, overlapping arrows and clean contrast in both light and dark views.
2. Run `just docs-check`, `just check-private` and `just check-name`.
3. Build the site (`just docs-site`) and check the page at phone and desktop widths in light and dark themes.

## Diagram list

Every diagram needed across the user docs, with its file stem in `docs/images/`, primary page(s), the one idea it shows, and the slice that owns it.

| Name | Page | One idea | Owner slice |
| --- | --- | --- | --- |
| `laptop-host-session` | [getting-started.md](../tutorials/getting-started.md), [docs/README.md](../README.md) | Your laptop reaches a persistent walled session on your host over your own SSH (done in D0, model diagram) | tutorials |
| `run-and-pull` | [claude-as-local.md](../tutorials/claude-as-local.md), [pull.md](../how-to/pull.md) | `run` seeds a local repository into a walled session, re-attaches on repeat runs, and `pull` fetches commits home as a verified git bundle | tutorials |
| `session-and-holder` | [how-it-works.md](../explanation/how-it-works.md), [architecture.md](../explanation/architecture.md) | Inside a host, the bridge is temporary while the supervisor, holder, 8 MiB ring and shadow terminal keep the agent alive | explanation |
| `attach-detach-reconnect` | [how-it-works.md](../explanation/how-it-works.md), [fidelity.md](../explanation/fidelity.md) | Detaching or dropping the link leaves the agent running; reconnecting replays missed bytes from the ring or redraws from the shadow terminal | explanation |
| `sandbox-levels` | [security.md](../explanation/security.md), [sandboxes.md](../how-to/sandboxes.md) | The four wall levels (`none`, `process`, `gvisor`, `microvm`) stacked by what each layer isolates and stops | explanation |
| `gateway-and-egress` | [security.md](../explanation/security.md), [policy.md](../how-to/policy.md), [secrets.md](../how-to/secrets.md) | API keys and subscriptions stay outside the wall in the egress gateway; calls cross `/gw/<route>` while direct model access and host addresses are refused | explanation |
| `session-lifecycle` | [how-it-works.md](../explanation/how-it-works.md), [sessions.md](../how-to/sessions.md) | How a session moves between `new`, running, `stop`, `resume`, `fork` and `rm` while keeping `/work` until `rm` | explanation |
| `kinds-of-host` | [how-it-works.md](../explanation/how-it-works.md), [add-a-host.md](../how-to/add-a-host.md), [a-mac-as-a-host.md](../how-to/a-mac-as-a-host.md) | The three host kinds over SSH: a Linux server, a Mac with a pinned Lima VM, and this Mac with `host add --local` | explanation |
| `files-in-and-out` | [copy-files.md](../how-to/copy-files.md), [sandboxed-agent.md](../tutorials/sandboxed-agent.md) | Clean doors across the sandbox wall: `--seed` and `--copy` in, `cp` both ways over SFTP, editors over local SSH, and `pull` out | how-to A |
| `fork-and-checkpoints` | [fork.md](../how-to/fork.md), [checkpoints.md](../how-to/checkpoints.md) | `fork` splits a walled session into independent copies and `rewind` restores a microVM disk to a reflinked checkpoint | how-to A |
| `alerts-and-phone` | [alerts.md](../how-to/alerts.md), [phone.md](../how-to/phone.md) | With the laptop shut, the host sends an alert (ntfy, webhook or command) so you can answer from a phone SSH app | how-to A |
| `nat-and-two-locations` | [reach-a-host-behind-nat.md](../how-to/reach-a-host-behind-nat.md), [hosts-in-two-locations.md](../how-to/hosts-in-two-locations.md) | Reaching hosts behind NAT or across home and office networks via Tailscale, `ProxyJump` or a hardened reverse tunnel, with no central relay | how-to B |
| `ports-forwarding` | [ports.md](../how-to/ports.md) | `forward` exposes a sandbox listener to `127.0.0.1` on your laptop through private host Unix sockets, with no host TCP listener | how-to B |
| `host-routing-and-auto` | [pick-a-host.md](../how-to/pick-a-host.md), [open-a-sandbox-on-any-host.md](../how-to/open-a-sandbox-on-any-host.md) | How `sandbox.host` rules and `new auto` pick a host from repository rules, live room, cached images and latency | how-to B |
| `shells-and-join` | [shells.md](../how-to/shells.md), [worktrees.md](../how-to/worktrees.md) | Opening a shell (`shell`), running one command (`exec`), or adding a second agent (`new --in`) inside the same running sandbox | how-to C |
| `ssh-deploy-keys` | [ssh-keys.md](../how-to/ssh-keys.md) | A sandbox uses a named deploy key through its own forwarded SSH agent socket without placing the private key inside the wall | how-to C |
| `reboot-and-restore` | [restore-after-reboot.md](../how-to/restore-after-reboot.md), [restart-a-host.md](../how-to/restart-a-host.md) | Draining a host before a reboot and bringing eligible sessions back afterwards with each agent's resume command | how-to C |
| `landing-overview` | [index.astro](../../site/src/pages/index.astro), [docs/README.md](../README.md) | Three-step newcomer path on the home page (inline `HeroStory`, `Sandbox` and `Hosts` plates plus a live recording) | landing |
