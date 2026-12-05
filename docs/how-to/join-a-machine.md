# Join a machine from its own keyboard

Use this guide when you are sitting at a new Linux machine's keyboard (or cloud serial console) and want to add it to your laptop without trusting an unverified SSH key on first connection ("trust on first use"). Your laptop still starts every SSH connection. Nothing on the machine calls out to your laptop or any relay ([decision 0065](../contributing/decisions/0065-join-a-machine-with-openssh.md)).

`simstim` has no `host invite`, `host join`, `host leave` or `host add --accept` commands. OpenSSH, Tailscale SSH and `host add` cover every step.

![At the machine's console you read its SSH key fingerprint or run the printed account script, then add it from your laptop with host add --host-key to pin known_hosts and install the helper.](../images/join-machine-console.svg)

## Option 1: standard OpenSSH (fastest path)

Use this path when your laptop can reach the machine's SSH port and you want to use an existing Linux login account.

1. On the machine's console, read its Ed25519 host key fingerprint and note the `SHA256:…` token in the second column:

<!-- test: skip (runs on the remote machine) -->
```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

2. From your laptop, copy your SSH public key to the machine (if password login is disabled on the machine, paste `~/.ssh/id_ed25519.pub` into `~/.ssh/authorized_keys` with mode `0600` at the console instead):

<!-- test: skip (connects to an example address) -->
```sh
ssh-copy-id -i ~/.ssh/id_ed25519.pub dev@203.0.113.10
```

3. On your laptop, add the host and pin the fingerprint you read at step 1:

<!-- test: help (needs a reachable machine and fingerprint) -->
```sh
simstim host add my-vps dev@203.0.113.10 --host-key SHA256:3f9a…c1
```

Pass `--trusted` only if you control root on the machine ([trusted hosts](add-a-host.md#trusted-hosts)). `host add` pins the key in `~/.config/simstim/ssh/known_hosts-my-vps`, installs the helper, enables systemd linger and runs the sandbox checks.

## Option 2: Tailscale SSH (no key copy)

When both your laptop and the machine are on your tailnet with Tailscale SSH enabled, tailnet access rules authorise SSH without copying a public key.

1. On the machine, enable Tailscale SSH (for example `sudo tailscale up --ssh`) and read its SSH host key fingerprint if you want to pin it explicitly:

<!-- test: skip (runs on the remote machine) -->
```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

2. On your laptop, add the machine using its MagicDNS name:

<!-- test: help (needs a reachable tailnet host) -->
```sh
simstim host add my-vps dev@my-vps.example-tailnet.ts.net --host-key SHA256:3f9a…c1
```

If someone else owns the machine, have them share the node with your tailnet instead of joining it as your own device ([reach a host behind NAT](reach-a-host-behind-nat.md#2-your-own-overlay-network-tailscale-or-headscale)).

## Option 3: through a jump host (`ProxyJump`)

simstim does not generate multi-hop SSH configs of its own. Put a standard `ProxyJump` entry in `~/.ssh/config` or in a dedicated file and pass `--ssh-config`.

```sshconfig
Host jump-box
  HostName jump.example.com
  User dev
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes

Host lab-box
  HostName 192.0.2.20
  User dev
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
  ProxyJump jump-box
```

Read `lab-box`'s fingerprint at its console with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then add it from your laptop:

<!-- test: help (needs a reachable jump host and target) -->
```sh
simstim host add lab-box lab-box --ssh-config ~/infra/ssh_config --host-key SHA256:3f9a…c1
```

OpenSSH authenticates end to end from your laptop to `lab-box`. simstim's generated wrapper disables agent, X11 and port forwarding on both `jump-box` and `lab-box`, and pins `lab-box`'s host key directly. `simstim host doctor lab-box` reports `route: jump via jump-box`.

## Dedicated, restricted Linux account (`--account-script print`)

If you want to keep the helper and sessions out of your personal login account on a Linux machine, print a reviewable setup script on your laptop:

<!-- test: help (prints the setup script to stdout) -->
```sh
simstim host add my-vps --account-script print > simstim-account-my-vps.sh
```

The command exits without connecting or editing `hosts.toml`. It prints the shell script on stdout and writes its SHA-256 digest and usage instructions on stderr:

```text
Account setup script for my-vps (account simstim, SHA-256 abb6b18ab7d1).
  Save it to simstim-account-my-vps.sh, review it, copy it to the machine, and run as root:
    sudo sh simstim-account-my-vps.sh /path/to/id_ed25519.pub
  It writes an exact undo script to /var/lib/simstim/account/simstim/undo.sh before changing anything.
```

- By default, the script prepares an account named `simstim` and writes `/etc/ssh/sshd_config.d/00-simstim.conf`.
- Pass `<user>@<address>` to choose another non-root account name (for example `simstim host add my-vps worker@203.0.113.10 --account-script print`, which writes `/etc/ssh/sshd_config.d/00-simstim-worker.conf`).
- `root` is always refused.

Review `simstim-account-my-vps.sh`, copy it and your laptop's public key (for example `~/.ssh/id_ed25519.pub`) to the machine, and run it as root:

<!-- test: skip (runs as root on the target Linux machine) -->
```sh
sudo sh simstim-account-my-vps.sh /path/to/id_ed25519.pub
```

You can also pass `-` to read one public key line from standard input, or omit the key file to create the account and `sshd` drop-in first and re-run with the key later. The script is safe to run again.

### What the printed script does, line by line

1. **Preflight checks (before any change).**
   - Checks `id -u` is `0` (root) and validates the argument count.
   - If you supplied a public key file, strips `\r`, requires one raw OpenSSH key line (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*` or `sk-*`) with a valid base64 body, and refuses lines that already carry `authorized_keys` options or control characters.
   - Checks that `sshd` is installed and that `/etc/ssh/sshd_config` contains an active `Include` line loading `/etc/ssh/sshd_config.d/…` (or relative `sshd_config.d/…`). If the `Include` line is missing, the script prints the line to add near the top of `/etc/ssh/sshd_config` and stops without changing anything.
2. **State record and exact undo (written before any change).**
   - Validates that `/var/lib/simstim/account/<account>/` and its `state` file are not symlinks, are owned by root and are not group- or world-writable, then creates them (mode `0700`) if missing.
   - On the first run only, records pre-existing state (and backs up any pre-existing drop-in to `dropin.orig` preserving its mode). Re-running never overwrites those initial facts.
   - Atomically writes `/var/lib/simstim/account/<account>/undo.sh` (mode `0700`, owned by root).
3. **Account creation.**
   - If the account does not exist, runs `useradd -m -s /bin/bash <account>` (falling back to `/bin/sh`), records `CREATED_ACCOUNT=1` (and `CREATED_GROUP=1` only if the group did not exist before) once `useradd` succeeds, and runs `usermod -p '*' <account>` so password login is disabled while public-key login remains open even when `UsePAM no` is set.
   - If the account already exists, reuses it and leaves its password and shell untouched.
4. **Restricted public key.**
   - Refuses symlinks or unexpected ownership on the home folder, `~/.ssh` or `authorized_keys`, then drops privileges to `<account>` (`runuser`/`su`) to create `~/.ssh` (`0700`) and `authorized_keys` (`0600`).
   - Adds the laptop key with `restrict,pty,port-forwarding <pubkey>` (inserting a newline first if a pre-existing file lacked one) if that exact line is not already present, and records the added line in `added_keys`. `attach` needs `pty`, and walled-session `forward` needs local forwarding (`port-forwarding`); the `sshd` drop-in blocks remote forwarding.
5. **Hardened `sshd` drop-in and verification.**
   - Snapshots any existing drop-in into the root-only state folder so a failed re-run restores the immediate prior file, then atomically writes `/etc/ssh/sshd_config.d/00-simstim.conf` (mode `0644`, sorting first so its settings win in OpenSSH):

     ```sshdconfig
     Match User simstim
         PubkeyAuthentication yes
         AuthenticationMethods publickey
         AuthorizedKeysFile .ssh/authorized_keys
         AllowTcpForwarding local
         AllowStreamLocalForwarding local
         PermitListen none
         PermitTunnel no
         AllowAgentForwarding no
         X11Forwarding no
         PermitUserRC no
     ```

   - `PubkeyAuthentication yes`, `AuthenticationMethods publickey` and `AuthorizedKeysFile .ssh/authorized_keys` keep public-key login working from `~/.ssh/authorized_keys` while refusing password and keyboard-interactive logins.
   - `AllowTcpForwarding local`, `AllowStreamLocalForwarding local` and `PermitListen none` keep local TCP and Unix-socket forwards working for `simstim forward` while refusing `-R <port>` and `-R /path`.
   - `PermitTunnel no`, `AllowAgentForwarding no`, `X11Forwarding no` and `PermitUserRC no` close tunnels, agent forwarding, X11 and `~/.ssh/rc`.
   - Runs `sshd -t` to test syntax, then checks all ten directives and any `AllowUsers`, `DenyUsers`, `AllowGroups` or `DenyGroups` rules against `sshd -T -C user=<account>,host=localhost,addr=127.0.0.1`. If any check fails, the script immediately restores the previous drop-in atomically and exits non-zero.
   - Reloads `ssh.service` or `sshd.service` if active so new logins pick up the drop-in at once.
6. **Systemd linger and fingerprint.**
   - When systemd is running and linger is not yet enabled, runs `loginctl enable-linger <account>` and marks `ENABLED_LINGER=1` in the state file.
   - Prints the machine's `SHA256:` Ed25519 host key fingerprint, the exact `simstim host add … --host-key SHA256:…` command for your laptop, and the undo command.

### Undo the account setup

To reverse every change the script made on the machine, run its root-owned undo script:

<!-- test: skip (runs as root on the target Linux machine) -->
```sh
sudo sh /var/lib/simstim/account/simstim/undo.sh
```

`undo.sh` checks that it runs as root and that `/var/lib/simstim/account/<account>/` and its `state` file are not symlinks, are owned by root and are not group- or world-writable. It then reverses each recorded step in order:

1. Removes the `sshd` drop-in (or atomically restores `dropin.orig` with its original mode if one existed before), removes `/etc/ssh/sshd_config.d` only if the setup script created it, and reloads `sshd` if running.
2. Disables systemd linger only if the setup script enabled it.
3. If the setup script created the account, terminates its processes (waiting in a bounded loop and escalating to `SIGKILL` if needed so `userdel -r` does not race `systemd --user`), deletes the account and its home folder, and removes its primary group only if created. If you reused an existing account, it verifies non-symlink ownership on `~/.ssh`, filters out only the exact key lines recorded in `added_keys`, and updates `authorized_keys` as `<account>`.
4. Removes `/var/lib/simstim/account/<account>/` (and its empty parent folders).

## Check the host after adding it

Once `host add` finishes on your laptop, confirm the pinned host key, route and sandbox wall level:

<!-- test: help (needs a saved host) -->
```sh
simstim host show my-vps
simstim host doctor my-vps
```

To remove the host later, run `simstim host rm my-vps` (or `--purge` to remove the helper and state on the host too), then run `undo.sh` on the machine if you used `--account-script print`.

## Next steps

- If the machine sits behind home or office NAT, see [reach a host behind NAT](reach-a-host-behind-nat.md).
- To unlock `microvm` sandboxes or run other optional one-time root steps on the host, see [give a host the root step](give-a-host-the-root-step.md).
