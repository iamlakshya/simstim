# Run hosts in two locations

You can split sessions between hosts in different buildings — for example a homelab at home and Macs in an office — without running any relay or opening public SSH ports. Your laptop starts every connection, and host rules keep each organisation's repositories and secrets on the right machines.

## Reach both locations with Tailscale

Install your own Tailscale (or self-hosted Headscale) on your laptop and on every host. Tailscale gives each machine one stable address that works from either location, connects directly when your laptop is on the same LAN, and keeps port 22 closed to the public internet ([reach a host behind NAT](reach-a-host-behind-nat.md#2-your-own-overlay-network-tailscale-or-headscale)).

- Tag server hosts in your tailnet policy so node keys do not expire after 180 days, and restrict SSH access with Tailscale grants.
- Use each host's full MagicDNS name in `~/.ssh/config`, then add it with `simstim host add <name> --host-key SHA256:…` ([join a machine from its own keyboard](join-a-machine.md)).
- On a Mac host where your user stays logged in, any Tailscale variant works. If a network blocks Tailscale, your laptop reaches the Mac directly on that LAN (`host doctor` reports `route: direct`).

## Homelab hosts

### Proxmox VE

Run the host helper inside a Linux **VM**, not an LXC container:

- Give the VM CPU type `host` (or enable the `nested-virt` flag on a CPU model that matches the host). Then the host exposes `/dev/kvm` and simstim runs `microvm` walls.
- A VM with CPU type `host` cannot live-migrate between different CPUs; shut it down or drain sessions before moving it ([restart a host](restart-a-host.md)).
- Avoid LXC containers: a container shares the Proxmox host kernel, so it cannot give sessions separate kernels, and simstim never recommends privileged containers or passing `/dev/kvm` into a container.

If `/dev/kvm` is absent and `/proc/cpuinfo` shows neither `vmx` nor `svm`, `simstim host doctor <host>` flags `kvm-virt` and prints the Proxmox fix:

<!-- test: skip (run on the Proxmox node, not the laptop) -->
```sh
qm set <vmid> --cpu host
```

Stop and start the VM after changing the CPU type, then run `simstim host doctor <host>` again to confirm `/dev/kvm` and upgrade the wall floor if desired.

### TrueNAS and Unraid

Run the host helper inside a Linux VM on TrueNAS or Unraid, not on the appliance base OS. TrueNAS does not support installing packages or helper changes on its base system, and a VM gives you standard Linux systemd, cgroup v2 and `/dev/kvm` when nested virtualisation is enabled.

### Keeping hosts awake and Wake-on-LAN

Homelab hosts and Mac hosts normally stay awake so your laptop can reach them at any time. simstim does not add a built-in waker or require a jump host or subnet router at either location.

If a homelab machine sleeps when idle, attach a `--provider-script` that wakes it ([provider scripts](../../examples/providers/README.md); the bundled examples cover cloud VMs). Wake-on-LAN magic packets do not cross Tailscale, so any Wake-on-LAN script must send the packet from a machine already on the sleeping host's own LAN.

## Mac hosts in a second location

Each Apple silicon Mac runs a pinned Linux Lima VM under your own macOS user with `limactl autostart` ([use a Mac as a host](a-mac-as-a-host.md)). Mark a host `--trusted` only when you control root on it; shared or office Macs can stay untrusted while still receiving work-only tokens listed in `on_hosts`.

## Keep each organisation on its own hosts

Combine `sandbox.host` rules with `on_hosts` in `config.toml` so work repositories start on office hosts by default and personal repositories use your homelab, while work secrets never leave your laptop for a home machine ([pick a host with rules](pick-a-host.md)):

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

Label hosts for your own notes if you like (`simstim host set mac1 label.location=office`), then verify everything with `simstim config check` and `simstim host doctor`:

<!-- test: help (checks config and a saved host) -->
```sh
simstim config check
simstim host doctor nuc
```
