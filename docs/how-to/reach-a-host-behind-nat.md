# Reach a host behind NAT

Use this guide when the Linux machine or Mac you want to run sessions on sits behind home or office NAT (with no public IP address) and you want to reach it safely over SSH without handing traffic to a third-party relay.

`simstim` runs no relay, tunnel or rendezvous service ([decision 0031](../contributing/decisions/0031-the-egress-process-is-not-a-relay.md)). Every SSH host is reached through your own OpenSSH client and machines you own or already use.

![Your laptop connects over your own SSH through Tailscale or Headscale, ProxyJump via a jump host, or a hardened reverse tunnel on your own rendezvous server, with no central relay.](../images/nat-and-two-locations.svg)

Pick the first path below that fits your network. All examples use documentation names (`example.com`, `example-tailnet.ts.net`) and `192.0.2.0/24` addresses.

## 1. Direct, with a firewall

If the host has a public address, connect directly and restrict inbound TCP port 22 in its firewall to your known IP addresses.

```sshconfig
Host direct-box
  HostName 192.0.2.10
  User dev
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
```

Then add the host with its SSH key fingerprint:

<!-- test: help (needs a reachable host and fingerprint) -->
```sh
simstim host add direct-box --host-key SHA256:3f9a…c1 --yes
```

`simstim host doctor direct-box` reports `route: direct`.

## 2. Your own overlay network: Tailscale or Headscale

Tailscale (or self-hosted Headscale) is the best path for machines behind home or office NAT. It keeps port 22 closed to the public internet, roams cleanly when your laptop switches networks, and connects directly on the same LAN.

- Tag server hosts in your tailnet policy so their node keys do not expire after 180 days, and limit access with Tailscale grants.
- If someone else owns the machine, have them share the node with your tailnet instead of joining it as your own device. A Tailscale share lets you connect to that machine without letting it start connections back into your tailnet.

Add an entry in `~/.ssh/config` using the full MagicDNS name (or its `100.64/10` tailnet address):

```sshconfig
Host tailnet-box
  HostName work-box.example-tailnet.ts.net
  User dev
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
```

Then add the host:

<!-- test: help (needs a reachable tailnet host) -->
```sh
simstim host add tailnet-box --yes
```

Pass `--trusted` only when you control root on the machine ([trusted hosts](add-a-host.md#trusted-hosts)). `simstim host doctor tailnet-box` reports `route: tailnet`.

## 3. `ProxyJump` through a reachable host

If a machine on your office or home network is already reachable — directly or on your tailnet — jump through it. The hosts behind it need no public address and no overlay client of their own.

```sshconfig
Host jump-box
  HostName jump.example.com
  User dev
  ServerAliveInterval 15
  ServerAliveCountMax 3

Host office-box
  HostName 192.0.2.20
  User dev
  ProxyJump jump-box
```

Then add the destination host:

<!-- test: help (needs a reachable jump host) -->
```sh
simstim host add office-box --yes
```

OpenSSH authenticates end to end from your laptop to `office-box`, so the jump host never needs agent forwarding. simstim pins `office-box`'s SSH host key and clears agent, X11 and port forwarding on every jump hop too ([security](../explanation/security.md)). `simstim host doctor office-box` reports `route: jump via jump-box`.

## 4. A hardened reverse SSH tunnel on a machine you own

Use this path last, only when neither an overlay network nor a jump host can reach the machine, and **only with the machine owner's consent**. The rendezvous server must be an always-on machine that you own — never a third-party relay.

### Step 1: lock down a dedicated account on your rendezvous machine

Create a dedicated user (for example `tunnel`) on `rendezvous.example.com` and restrict its `sshd` settings in `/etc/ssh/sshd_config.d/simstim-tunnel.conf`:

```sshdconfig
Match User tunnel
  AllowTcpForwarding remote
  AllowStreamLocalForwarding no
  X11Forwarding no
  AllowAgentForwarding no
  PermitTTY no
```

Reload `sshd` after checking the file with `sudo sshd -t`.

Generate a dedicated key pair on the NAT-ed host, and add its public key to `~tunnel/.ssh/authorized_keys` on `rendezvous.example.com` with strict options:

```text
restrict,port-forwarding,permitlisten="localhost:2222",command="/bin/false" ssh-ed25519 AAAA... nat-box-tunnel
```

With these settings, the tunnel key can hold only the single loopback port `localhost:2222`. It cannot run any command, open a shell, allocate a PTY, or bind a Unix socket with `-R /path`.

### Step 2: hold the reverse tunnel from the NAT-ed host

On the host behind NAT, start the tunnel with `-N` (no remote command) and `ExitOnForwardFailure=yes`:

<!-- test: skip (connects to an example rendezvous server) -->
```sh
ssh -N \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -i ~/.ssh/id_ed25519_tunnel \
  -R localhost:2222:127.0.0.1:22 \
  tunnel@rendezvous.example.com
```

Run it under a systemd user service or `autossh` if you want it to reconnect after network drops.

### Step 3: connect from your laptop with `ProxyJump` and a pinned host key

On your laptop, add both the rendezvous server and the tunnelled host to `~/.ssh/config`. Set `HostKeyAlias` so `nat-box`'s key stays separate from other loopback ports:

```sshconfig
Host rendezvous
  HostName rendezvous.example.com
  User dev
  ServerAliveInterval 15
  ServerAliveCountMax 3

Host nat-box
  HostName 127.0.0.1
  Port 2222
  User dev
  HostKeyAlias nat-box
  ProxyJump rendezvous
```

Read the host key fingerprint on the NAT-ed machine (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and pin it when you add the host:

<!-- test: help (needs a reachable tunnel and fingerprint) -->
```sh
simstim host add nat-box --host-key SHA256:3f9a…c1 --yes
```

`simstim host doctor nat-box` reports `route: jump via rendezvous`.

## Check the route

`host doctor` inspects your resolved OpenSSH config with `ssh -G` (without making an extra connection) and prints the route:

<!-- test: help (needs a saved host) -->
```sh
simstim host doctor office-box
```

Possible values:

| Route | Meaning |
| --- | --- |
| `route: direct` | Direct SSH connection to the host's address |
| `route: tailnet` | Host address in `100.64/10` (or Tailscale IPv6) or a name under `ts.net` |
| `route: jump via <alias>` | Connected through `ProxyJump <alias>` |
| `route: proxy command` | Connected through an OpenSSH `ProxyCommand` (such as GCP IAP or AWS SSM) |

The launcher's host details line and host details sheet show the same route.

To check the live link itself — jitter, loss, upload speed, the full `ProxyJump` chain, proxy tools such as GCP IAP or AWS SSM, and whether a Tailscale peer is direct or relayed when `tailscale` is installed — run `host test`:

<!-- test: help (needs a saved host) -->
```sh
simstim host test office-box --samples 50 --speed
```

Real output from `host test` shows the resolved SSH path, latency spread and verdict:

```text
office-box answers: connect 118ms, round trip 4ms
Path: jump via jump-box
Samples (50 pings): median 4ms, p95 6ms, max 7ms, loss 0%
Verdict: steady link.
```

## Next steps

- Combine a homelab and office machines over Tailscale in [run hosts in two locations](hosts-in-two-locations.md).
- Pin a machine's SSH key from its own keyboard in [join a machine from its own keyboard](join-a-machine.md).
