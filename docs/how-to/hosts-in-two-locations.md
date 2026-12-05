# Run hosts in two locations

Use this layout when you split your work across machines in two places — such as a homelab server at home and Apple silicon Macs in an office — and want one launcher that keeps work repositories and work secrets strictly separated from personal ones. Your laptop initiates every connection directly; there is no central relay and no public SSH port to expose.

![The launcher's hosts screen displaying multiple hosts across locations in one list with live status and session counts.](../images/hosts.svg)

## Walkthrough: connect home and office hosts and isolate secrets

### 1. Give every host a stable private address with Tailscale

Install your own [Tailscale](https://tailscale.com) (or self-hosted Headscale) on your laptop and on every host. Tailscale gives each machine one stable address that works from either building, upgrades to a direct peer connection when your laptop is on the same LAN, and keeps port 22 closed to the public internet ([reach a host behind NAT](reach-a-host-behind-nat.md#2-your-own-overlay-network-tailscale-or-headscale)).

- Tag server hosts in your tailnet policy so node keys do not expire after 180 days, and restrict SSH access with Tailscale grants.
- Put each host's full MagicDNS name in `~/.ssh/config`, then add it with `simstim host add <name> --host-key SHA256:…` ([join a machine from its own keyboard](join-a-machine.md)).
- On an office Mac where your account stays logged in, any Tailscale client works. If a corporate network blocks Tailscale, your laptop reaches the Mac directly on that LAN (`host doctor` reports `route: direct`).

### 2. Route repositories and secrets to the right location

Combine `[repos.*]` `sandbox.host` rules with `[secrets.*] on_hosts` in `~/.config/simstim/config.toml` so work repositories start only on office Macs and personal repositories stay on your home server — while work tokens never leave your laptop for a personal host ([pick a host with rules](pick-a-host.md)):

```toml
[repos."github.com/acme/*"]
sandbox.host = ["mac1", "mac2"]
sandbox.secrets = ["ACME_GITHUB_TOKEN"]

[repos."github.com/personal/*"]
sandbox.host = "nuc"

[secrets.ACME_GITHUB_TOKEN]
run = "op read op://acme/github/token"
hosts = ["github.com", "api.github.com"]
on_hosts = ["mac1", "mac2"]
```

Optionally tag hosts with location labels for your own reference (`simstim host set mac1 label.location=office`), then verify your config and host trust flags:

<!-- test: help (checks config and saved hosts) -->
```sh
simstim config check
simstim host ls
simstim host doctor nuc
```

![Terminal output validating configuration rules and listing two untrusted office Macs alongside a trusted home server so work and personal projects stay separate.](../images/howto-two-locations.svg)

Notice how `mac1` and `mac2` stay `untrusted` (shared office hardware where you do not control `root`) while still receiving `ACME_GITHUB_TOKEN` because `on_hosts` names them explicitly, and `nuc` stays `trusted` for your personal projects.

## Homelab hosts

### Proxmox VE

Run the host helper inside a Linux **virtual machine**, not an LXC container:

- Set the VM CPU type to `host` (or enable the `nested-virt` flag on a matching CPU model) so the VM exposes `/dev/kvm` and unlocks `microvm` walls.
- A VM with CPU type `host` cannot live-migrate across mismatched physical CPUs; shut it down or drain sessions before moving it ([restart a host](restart-a-host.md)).
- Avoid LXC containers: they share the Proxmox host kernel (no per-session kernel boundary), and simstim never recommends privileged containers or passing `/dev/kvm` into a container.

If `/dev/kvm` is missing and `/proc/cpuinfo` reports neither `vmx` nor `svm`, `simstim host doctor <host>` flags `kvm-virt` and prints the Proxmox fix to run on the Proxmox node:

<!-- test: skip (run on the Proxmox node, not the laptop) -->
```sh
qm set <vmid> --cpu host
```

Stop and start the VM after changing the CPU type, then re-run `simstim host doctor <host>` to confirm `/dev/kvm` and raise the host's wall floor if you want.

### TrueNAS and Unraid

Run the host helper inside a Linux VM on TrueNAS or Unraid rather than on the appliance base OS. TrueNAS does not support installing host packages or helper changes on its base system, whereas a Linux VM gives you standard `systemd`, cgroup v2 and `/dev/kvm` when nested virtualisation is enabled.

### Keeping hosts awake and Wake-on-LAN

Homelab servers and Mac hosts normally stay awake so your laptop can connect whenever you open it. simstim does not add a built-in waker and never needs a jump host or subnet router at either location.

If a homelab machine sleeps when idle, attach a `--provider-script` to wake it on demand ([provider scripts](../../examples/providers/README.md); the bundled scripts demonstrate cloud VMs). Remember that Wake-on-LAN magic packets do not cross Tailscale, so a Wake-on-LAN script must send the packet from a machine already on the sleeping host's local network.

## Mac hosts in a second location

Each Apple silicon Mac runs a pinned Ubuntu Linux VM under your own macOS user with `limactl autostart` ([use a Mac as a host](a-mac-as-a-host.md)). Mark a host `--trusted` only when you control `root` on it; shared or company-managed office Macs can stay untrusted while receiving only the work tokens explicitly listed in `on_hosts`.

## Next steps

- [Reach a host behind NAT](reach-a-host-behind-nat.md) for Tailscale, `ProxyJump` and hardened reverse-tunnel recipes.
- [Pick a host with rules](pick-a-host.md) for full `sandbox.host` routing and host label examples.
- [Pass secrets safely](secrets.md) to bind tokens to specific hosts and API endpoints.
