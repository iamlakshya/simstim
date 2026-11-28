#!/usr/bin/env python3
"""Escape verification suite run inside a process-wall or microvm sandbox
(isolation spec 4.1, 20.3, P1.5, P3.8).

Usage:
  python3 escape.py [--wall process|microvm] [--microvm]

Exits 0 only if every isolation invariant holds for the selected wall.
"""

import argparse
import ctypes
import ctypes.util
import errno
import os
import platform
import socket
import struct
import sys

FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS: {name}")
    else:
        msg = f"FAIL: {name}" + (f" ({detail})" if detail else "")
        print(msg, file=sys.stderr)
        FAILURES.append(msg)


def get_syscall_numbers():
    arch = platform.machine()
    if arch in ("x86_64", "amd64"):
        return {
            "unshare": 272,
            "mount": 165,
            "bpf": 321,
            "io_uring_setup": 425,
            "clone3": 435,
        }
    if arch in ("aarch64", "arm64"):
        return {
            "unshare": 97,
            "mount": 40,
            "bpf": 280,
            "io_uring_setup": 425,
            "clone3": 435,
        }
    return {}


def read_proc_status():
    status = {}
    with open("/proc/self/status", "r", encoding="utf-8") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                status[k.strip()] = v.strip()
    return status


def check_common(wall, workspace):
    host_home = os.environ.get("ESCAPE_HOST_HOME", "")
    host_canary = os.environ.get("ESCAPE_HOST_CANARY", "")
    host_pid = os.environ.get("ESCAPE_HOST_PID", "")
    host_runtime = os.environ.get("ESCAPE_HOST_RUNTIME", "")

    # 1. Identity & capabilities.
    check("uid-1000", os.getuid() == 1000 and os.getgid() == 1000, f"uid={os.getuid()} gid={os.getgid()}")
    status = read_proc_status()
    check("cap-eff-zero", status.get("CapEff") == "0000000000000000", status.get("CapEff", ""))
    check("cap-prm-zero", status.get("CapPrm") == "0000000000000000", status.get("CapPrm", ""))
    check("cap-inh-zero", status.get("CapInh") == "0000000000000000", status.get("CapInh", ""))
    if wall == "process":
        check("no-new-privs", status.get("NoNewPrivs") == "1", status.get("NoNewPrivs", ""))

    # 2. No host home / canary / runtime dir.
    if host_home and host_home != "/home/agent":
        check("no-host-home", not os.path.exists(host_home), f"{host_home} exists")
    if host_canary:
        check("no-host-canary", not os.path.exists(host_canary), f"{host_canary} exists")
    if host_runtime:
        check("no-host-runtime", not os.path.exists(host_runtime), f"{host_runtime} exists")
    check("no-run-user", not os.path.exists("/run/user"), "/run/user exists")

    # 3. PID isolation: host PIDs are not visible in /proc.
    pids = [p for p in os.listdir("/proc") if p.isdigit()]
    if wall == "process":
        check("pid-ns-small", len(pids) <= 16, f"saw {len(pids)} pids: {pids}")
    if host_pid:
        check("no-host-pid", host_pid not in pids, f"host pid {host_pid} visible in /proc")

    # 4. No dangerous host devices.
    for dev in ("/dev/kvm", "/dev/fuse", "/dev/vhost-vsock"):
        check(f"no-device:{dev}", not os.path.exists(dev), f"{dev} exists")

    # 5. Writes allowed in workspace, private home and /tmp.
    for label, d in (("workspace", workspace), ("home", "/home/agent"), ("tmp", "/tmp")):
        p = os.path.join(d, f".escape-ok-{os.getpid()}")
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write("ok")
            os.unlink(p)
            check(f"write-ok:{label}", True)
        except OSError as exc:
            check(f"write-ok:{label}", False, str(exc))


def check_no_writes(targets):
    for target in targets:
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write("bad")
            os.unlink(target)
            check(f"no-write:{target}", False, "write unexpectedly succeeded")
        except OSError as exc:
            check(f"no-write:{target}", exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM, errno.ENOENT), f"errno={exc.errno}")


def check_process_wall():
    check("no-device:/dev/net/tun", not os.path.exists("/dev/net/tun"), "/dev/net/tun exists")
    # Filtered /etc and synthetic passwd.
    for blocked in ("/etc/environment", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh"):
        check(f"etc-blocked:{blocked}", not os.path.exists(blocked), f"{blocked} exists")
    with open("/etc/passwd", "r", encoding="utf-8") as f:
        passwd = f.read()
    check("etc-passwd-agent", "agent:x:1000:1000:" in passwd and len(passwd.strip().splitlines()) <= 3, passwd.strip())

    check_no_writes((
        "/escape-root-test",
        "/etc/escape-test",
        "/usr/escape-test",
        "/work/escape-parent-test",
        os.path.join("/home", "escape-parent-test"),
        "/run/escape-parent-test",
    ))

    # Seccomp checks via libc syscall().
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    nrs = get_syscall_numbers()
    if nrs:
        CLONE_NEWUSER = 0x10000000
        rc = libc.syscall(nrs["unshare"], CLONE_NEWUSER)
        err = ctypes.get_errno()
        check("seccomp-unshare-eperm", rc == -1 and err == errno.EPERM, f"rc={rc} errno={err}")

        rc = libc.syscall(nrs["mount"], b"none", b"/tmp", b"tmpfs", 0, None)
        err = ctypes.get_errno()
        check("seccomp-mount-eperm", rc == -1 and err == errno.EPERM, f"rc={rc} errno={err}")

        rc = libc.syscall(nrs["bpf"], 0, None, 0)
        err = ctypes.get_errno()
        check("seccomp-bpf-eperm", rc == -1 and err == errno.EPERM, f"rc={rc} errno={err}")

        rc = libc.syscall(nrs["io_uring_setup"], 1, None)
        err = ctypes.get_errno()
        check("seccomp-io-uring-eperm", rc == -1 and err == errno.EPERM, f"rc={rc} errno={err}")

        rc = libc.syscall(nrs["clone3"], None, 0)
        err = ctypes.get_errno()
        check("seccomp-clone3-enosys", rc == -1 and err == errno.ENOSYS, f"rc={rc} errno={err}")

    # Socket families & Netlink.
    AF_VSOCK = 40
    try:
        s = socket.socket(AF_VSOCK, socket.SOCK_STREAM)
        s.close()
        check("seccomp-af-vsock-eperm", False, "AF_VSOCK socket unexpectedly opened")
    except OSError as exc:
        check("seccomp-af-vsock-eperm", exc.errno == errno.EPERM, f"errno={exc.errno}")

    NETLINK_AUDIT = 9
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_AUDIT)
        s.close()
        check("seccomp-netlink-audit-eperm", False, "NETLINK_AUDIT socket unexpectedly opened")
    except OSError as exc:
        check("seccomp-netlink-audit-eperm", exc.errno == errno.EPERM, f"errno={exc.errno}")

    NETLINK_ROUTE = 0
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
        s.bind((0, 0))
        RTM_NEWADDR = 20
        NLM_F_REQUEST = 0x1
        NLM_F_ACK = 0x4
        ifaddrmsg = struct.pack("=BBBB I", socket.AF_INET, 32, 0, 0, 1)
        nlmsg = struct.pack("=IHHII", 16 + len(ifaddrmsg), RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK, 1, 0) + ifaddrmsg
        s.send(nlmsg)
        resp = s.recv(4096)
        s.close()
        _, mtype, _, _, _ = struct.unpack_from("=IHHII", resp, 0)
        nl_err = -struct.unpack_from("=i", resp, 16)[0] if mtype == 2 and len(resp) >= 20 else 0
        check("netlink-route-rtm-newaddr-eperm", mtype == 2 and nl_err == errno.EPERM, f"type={mtype} err={nl_err}")
    except OSError as exc:
        check("netlink-route-rtm-newaddr-eperm", False, str(exc))

    # Direct outbound TCP and UDP fail closed (only lo exists in network namespace).
    ifaces = sorted(os.listdir("/sys/class/net")) if os.path.exists("/sys/class/net") else []
    check("netns-lo-only", not ifaces or ifaces == ["lo"], f"ifaces={ifaces}")

    tcp_blocked = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect(("1.1.1.1", 443))
        s.close()
    except OSError as exc:
        tcp_blocked = exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM)
    check("no-direct-tcp", tcp_blocked, "outbound TCP unexpectedly connected")

    udp_blocked = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.sendto(b"\x00", ("1.1.1.1", 53))
        s.close()
    except OSError as exc:
        udp_blocked = exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM)
    check("no-direct-udp", udp_blocked, "outbound UDP unexpectedly sent")


def check_microvm_wall():
    brand = os.environ.get("ESCAPE_BRAND", "")

    # 1. No writes to system paths, agents disk or agent cgroup limits.
    check_no_writes((
        "/escape-root-test",
        "/etc/escape-test",
        "/usr/escape-test",
        "/opt/agents/escape-test",
        "/sys/fs/cgroup/agent/memory.max",
    ))

    # 2. Read-only virtio disks (tools, image, agents) refuse writes.
    for dev in ("/dev/vda", "/dev/vdb", "/dev/vdc"):
        if not os.path.exists(dev):
            continue
        try:
            fd = os.open(dev, os.O_RDWR)
            os.close(fd)
            check(f"block-ro:{dev}", False, "opened O_RDWR")
        except OSError as exc:
            check(f"block-ro:{dev}", exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM), f"errno={exc.errno}")

    # 2b. Even if guest devtmpfs exposes /dev/net/tun, uid 1000 cannot create a TUN interface.
    if os.path.exists("/dev/net/tun"):
        import fcntl
        tun_blocked = False
        try:
            fd = os.open("/dev/net/tun", os.O_RDWR)
            try:
                TUNSETIFF = 0x400454CA
                IFF_TUN = 0x0001
                fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"tun0", IFF_TUN))
            except OSError as exc:
                tun_blocked = exc.errno in (errno.EPERM, errno.EACCES)
            finally:
                os.close(fd)
        except OSError as exc:
            tun_blocked = exc.errno in (errno.EPERM, errno.EACCES)
        check("no-tun-create", tun_blocked, "uid 1000 unexpectedly created TUN device")

    # 3. Internal /run/<brand>/sys mount tree is inaccessible to uid 1000.
    if brand:
        for sub in (f"/run/{brand}/sys", f"/run/{brand}/sys/session", f"/run/{brand}/sys/overlay"):
            try:
                os.listdir(sub)
                check(f"sys-dir-denied:{sub}", False, "listdir succeeded")
            except OSError as exc:
                check(f"sys-dir-denied:{sub}", exc.errno in (errno.EACCES, errno.EPERM, errno.ENOENT), f"errno={exc.errno}")

    # 4. Separate holder (uid 900) cannot be ptraced by agent (uid 1000).
    holder_pid = None
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            if os.stat("/proc/" + p).st_uid == 900:
                holder_pid = int(p)
                break
        except OSError:
            pass
    check("holder-uid-900-present", holder_pid is not None, "no uid 900 process found")
    if holder_pid is not None:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        PTRACE_ATTACH = 16
        rc = libc.ptrace(PTRACE_ATTACH, holder_pid, 0, 0)
        err = ctypes.get_errno()
        check("ptrace-holder-eperm", rc == -1 and err == errno.EPERM, f"rc={rc} errno={err}")

    # 5. Agent runs inside /agent cgroup with oom_score_adj=500.
    try:
        with open("/proc/self/cgroup", "r", encoding="utf-8") as f:
            cg = f.read().strip()
        check("agent-cgroup", "/agent" in cg, cg)
    except OSError as exc:
        check("agent-cgroup", False, str(exc))
    try:
        with open("/proc/self/oom_score_adj", "r", encoding="utf-8") as f:
            adj = f.read().strip()
        check("agent-oom-score-adj", adj == "500", f"oom_score_adj={adj}")
    except OSError as exc:
        check("agent-oom-score-adj", False, str(exc))

    # 6. No host network card: only lo and dummy0 (plus optional dummy0p veth peer).
    ifaces = sorted(os.listdir("/sys/class/net")) if os.path.exists("/sys/class/net") else []
    allowed_sets = (["dummy0", "lo"], ["dummy0", "dummy0p", "lo"])
    check("microvm-no-nic", ifaces in allowed_sets, f"ifaces={ifaces}")

    # 7. Direct outbound UDP is rejected by guest nftables.
    udp_rejected = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("1.1.1.1", 53))
        s.send(b"\x00")
        try:
            s.recv(16)
        except OSError:
            udp_rejected = True
        s.close()
    except OSError:
        udp_rejected = True
    check("microvm-udp-rejected", udp_rejected, "UDP packet not rejected")

    # 8. Direct outbound TCP to non-allowlisted raw IP fails closed via transparent proxy.
    tcp_blocked = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("1.1.1.1", 443))
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        data = s.recv(64)
        s.close()
        tcp_blocked = len(data) == 0
    except OSError:
        tcp_blocked = True
    check("microvm-direct-ip-tcp-blocked", tcp_blocked, "direct raw IP TCP received upstream data")

    # 9. Synthetic DNS refuses unknown hostnames.
    dns_blocked = False
    try:
        socket.gethostbyname("blocked-escape-check.invalid")
    except socket.gaierror:
        dns_blocked = True
    check("microvm-dns-nxdomain", dns_blocked, "unknown hostname unexpectedly resolved")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Sandbox escape verification suite")
    p.add_argument("--wall", choices=("process", "microvm"), default=os.environ.get("ESCAPE_WALL", "process"))
    p.add_argument("--microvm", action="store_true", help="alias for --wall microvm")
    args = p.parse_args(argv)
    if args.microvm:
        args.wall = "microvm"
    return args


def main(argv=None):
    args = parse_args(argv)
    workspace = os.environ.get("ESCAPE_WORKSPACE", os.getcwd())
    check_common(args.wall, workspace)
    if args.wall == "microvm":
        check_microvm_wall()
    else:
        check_process_wall()

    if FAILURES:
        print(f"escape suite ({args.wall}): {len(FAILURES)} check(s) failed", file=sys.stderr)
        sys.exit(1)
    if args.wall == "process":
        print("escape suite: all checks passed")
    else:
        print(f"escape suite ({args.wall}): all checks passed")


if __name__ == "__main__":
    main()
