"""End-to-end tests against a real host. Run with `just e2e`.

Needs: a built client, and a host already added with `host add`.
  E2E_HOST        the host's name in the client (required)
  E2E_MEMORY      per-session --memory cap passed by start() (default 512M)
The product name is read from internal/brand, so nothing here spells it.
"""
import base64, collections, json, os, re, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from harness import Term

NAME = re.search(r'^const Name = "(.*)"', open(os.path.join(ROOT, "internal/brand/brand.go")).read(), re.M).group(1)
cli = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "bin", NAME))
HOST = os.environ.get("E2E_HOST")
if not HOST:
    sys.exit("set E2E_HOST to the name of a host added with `host add`")
MEMORY = os.environ.get("E2E_MEMORY") or "512M"
WRAPPER = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), NAME, "ssh", "config-" + HOST)
HELPER = "~/.local/share/%s/bin/current/%s-host" % (NAME, NAME)
# Inside a walled sandbox the host helper lives at /opt/<name>/bin/<name>-host
# (process/gvisor) or /run/<name>/tools/init (microvm) rather than host $HOME.
SESSION_HELPER = (
    'H=""; for _h in /opt/%s/bin/%s-host /run/%s/tools/init "$HOME/.local/share/%s/bin/current/%s-host"; '
    'do [ -x "$_h" ] && { H="$_h"; break; }; done; '
    % (NAME, NAME, NAME, NAME, NAME)
)
env = {"TERM": "xterm-ghostty", "TERM_PROGRAM": "ghostty", "COLORTERM": "truecolor"}
results = []

def ok(c, m):
    results.append(bool(c)); print(("PASS " if c else "FAIL ") + m); return c

def host_entry():
    import tomllib
    path = os.path.join(os.path.dirname(os.path.dirname(WRAPPER)), "hosts.toml")
    with open(path, "rb") as fh:
        hosts = tomllib.load(fh).get("host") or []
    for h in hosts:
        if h.get("name") == HOST:
            return h
    sys.exit("host %r not found in %s" % (HOST, path))

def host_machine():
    """The [host.machine] table of a host made by `host create`, or {}."""
    return host_entry().get("machine") or {}

# What the client puts on every ssh command line that runs something on the
# host (decision 0034, internal/client/ssh.go).
NO_FORWARDING = ["-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
                 "-o", "GSSAPIDelegateCredentials=no", "-o", "ClearAllForwardings=yes"]
# The start of the name of each shared connection's socket (controlPrefix).
CONTROL_PREFIX = "nf-"

def pin_args():
    """The client's pinned host-key SSH options when a pin file exists."""
    pin = os.path.join(os.path.dirname(WRAPPER), "known_hosts-" + HOST)
    if not os.path.exists(pin):
        return []
    return ["-o", "HostKeyAlias=" + NAME + "-" + HOST,
            "-o", "UserKnownHostsFile=" + pin,
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "GlobalKnownHostsFile=none",
            "-o", "VerifyHostKeyDNS=no",
            "-o", "NoHostAuthenticationForLocalhost=no",
            "-o", "CheckHostIP=no"]

def host_argv(cmd):
    """The command that runs cmd on the host, the way the client reaches it."""
    h = host_entry()
    machine = h.get("machine") or {}
    if machine.get("provider") == "docker":  # made by `host create docker`: no SSH
        return ["docker", "exec", "-i", "-u", machine.get("user", "root"), machine["id"], "sh", "-c", cmd]
    # Forward nothing to the host, as the client does (decision 0034).
    return ["ssh", "-F", WRAPPER, "-o", "BatchMode=yes", *pin_args(), *NO_FORWARDING, "--", h["ssh"], cmd]

def host_ssh(cmd, data=None):
    """Runs cmd on the host, and fails the suite if it fails."""
    return subprocess.run(host_argv(cmd), input=data, capture_output=True, check=True)

def host_rc(cmd, data=None):
    """Runs cmd on the host and returns its exit code; data goes to its stdin."""
    return subprocess.run(host_argv(cmd), input=data, capture_output=True).returncode

def control_dir():
    """The folder of the client's shared SSH connections, as internal/client works it out."""
    cache = os.environ.get("XDG_CACHE_HOME", "")
    d = os.path.join(cache if os.path.isabs(cache) else os.path.expanduser("~/.cache"), NAME, "cm")
    return d if len(d) + 1 + len(CONTROL_PREFIX) + 40 <= 103 else "/tmp/%s-%d" % (NAME, os.getuid())

def drop_link():
    """Ends the client's bridges to HOST, as a network drop would. Over SSH,
    it then ends the shared connection under them. The client's connections
    to other hosts stay up: only a connection to HOST has HOST's own SSH
    config, or its container, on its command line. Returns the bridges' PIDs."""
    machine = host_machine()
    if machine.get("provider") == "docker":
        mark = " -u %s %s sh -c " % (machine.get("user") or "root", machine["id"])
    else:
        mark = " -F %s " % WRAPPER
    # bridgeCommand assigns the helper path to $h and runs `exec "$h" bridge ...`
    # (or invokes `<name>-host bridge` directly on older builds).
    bridge = re.compile(re.escape(NAME) + r'-host"?(?:\s+bridge\b|.*\bexec\s+"\$h"\s+bridge\b)')
    ps = subprocess.run(["ps", "-A", "-ww", "-o", "pid=", "-o", "args="], capture_output=True, text=True).stdout
    pids = [int(f[0]) for f in (l.split(None, 1) for l in ps.splitlines())
            if len(f) == 2 and mark in f[1] and bridge.search(f[1])]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    if machine.get("provider") != "docker":
        try:
            subprocess.run(["ssh", "-F", WRAPPER, *pin_args(), "-o", "ControlPath=" + os.path.join(control_dir(), CONTROL_PREFIX + "%C"),
                            "-O", "exit", "--", host_entry()["ssh"]], capture_output=True, timeout=10)
        except subprocess.TimeoutExpired:
            pass
    return pids

def rm_sessions(*sids):
    """Removes finished test sessions so small test hosts keep room for later checks."""
    for s in sids:
        if not s:
            continue
        subprocess.run([cli, "rm", HOST + "/" + s, "-y"], capture_output=True, timeout=60)
        if s in created:
            created.remove(s)

def has_memory_flag(flags):
    return any(f in ("--memory", "--memory-max") or f.startswith(("--memory=", "--memory-max=")) for f in flags)

def has_wall_flag(flags):
    return any(f == "--wall" or f.startswith("--wall=") for f in flags)

def last_line(text):
    lines = (text or "").strip().splitlines()
    return lines[-1] if lines else "no output"

def started_id(text):
    m = re.search(r"Started [^/]+/(\w+)", text or "")
    return m.group(1) if m else None

def require_sid(sid, label):
    if sid:
        return True
    ok(False, "%s: session did not start (missing session ID)" % label)
    return False

_no_wall = None

def is_no_wall():
    """Reports whether HOST has no sandbox wall available (pinned floor is none,
    or host doctor --json reports no working process/gvisor/microvm wall)."""
    global _no_wall
    if _no_wall is not None:
        return _no_wall
    floor = (host_entry().get("wall_floor") or "").strip().lower()
    if floor == "none":
        _no_wall = True
        return True
    if floor in ("process", "gvisor", "microvm"):
        _no_wall = False
        return False
    try:
        r = subprocess.run([cli, "host", "doctor", HOST, "--json"],
                           env=dict(os.environ, **env), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=120)
        if r.returncode == 0 and r.stdout.strip():
            doc = json.loads(r.stdout)
            walls = (doc.get("sandbox") or {}).get("walls") or doc.get("walls") or []
            if walls:
                _no_wall = not any(
                    isinstance(w, dict) and w.get("level") in ("process", "gvisor", "microvm") and w.get("ok")
                    for w in walls
                )
                return _no_wall
    except (subprocess.TimeoutExpired, ValueError, OSError):
        pass
    _no_wall = False
    return False

def default_wall_flags():
    """Flags for ordinary test sessions on HOST: explicit downgrade only when
    HOST has no sandbox wall (floor=none)."""
    return ("--wall", "none", "--downgrade") if is_no_wall() else ()

def unwalled_flags():
    """Flags for host-level checks (debug ops, systemd cgroup OOM, host /proc
    holder/vt, unwalled exit alerts, session sockets) that are intentionally
    disabled or isolated inside a walled sandbox."""
    if host_entry().get("wall_floor") or is_no_wall():
        return ("--wall", "none", "--downgrade")
    return ()

def start(name, *argv, flags=()):
    mem = () if has_memory_flag(flags) else ("--memory", MEMORY)
    wall = () if has_wall_flag(flags) else default_wall_flags()
    t = Term([cli, "new", HOST, "--name", name, "--detach", *mem, *wall, *flags, "--"] + list(argv), env=env)
    t.exit_code(60); out = t.buf.decode(errors="replace")
    sid = started_id(out)
    if not sid: print(out)
    return sid

# An interactive bash for the tests to type into. Its HISTFILE is empty, so
# it adds nothing to the host user's history: bash saves history only to a
# named HISTFILE. `bash +o history -i` would not do, as bash before 5.1
# turns history back on for an interactive shell.
BASH_I = ("/usr/bin/env", "HISTFILE=", "/bin/bash", "--norc", "-i")

created = []
local = ""

# Setting up hosts and sessions (agent_setup.py). E2E_ONLY=agent-setup runs only these.
import agent_setup
def setup_checks():
    agent_setup.run(agent_setup.Ctx(cli=cli, HOST=HOST, NAME=NAME, MEMORY=MEMORY, env=env, ok=ok, Term=Term,
                                    host_ssh=host_ssh, host_rc=host_rc, unwalled_flags=unwalled_flags,
                                    wall_flags=default_wall_flags))
if os.environ.get("E2E_ONLY") == "agent-setup":
    setup_checks()
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# The guided setup (guided_setup.py). E2E_ONLY=guided-setup runs only these.
import guided_setup
def guided_checks():
    guided_setup.run(guided_setup.Ctx(cli=cli, HOST=HOST, NAME=NAME, env=env, ok=ok, Term=Term))
if os.environ.get("E2E_ONLY") == "guided-setup":
    guided_checks()
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# Microvm conformance and measurements (microvm.py). E2E_ONLY=microvm runs only these.
import microvm as microvm_suite
if os.environ.get("E2E_ONLY") == "microvm":
    microvm_suite.run(microvm_suite.Ctx(cli=cli, HOST=HOST, NAME=NAME, env=env, ok=ok, host_ssh=host_ssh))
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# Hosts you add (sandbox_hosts.py). E2E_ONLY=sandbox-hosts runs only these.
import sandbox_hosts
def sandbox_host_checks():
    sandbox_hosts.run(sandbox_hosts.Ctx(cli=cli, HOST=HOST, NAME=NAME, env=env, ok=ok, host_ssh=host_ssh,
                                        host_entry=host_entry, CONTROL_PREFIX=CONTROL_PREFIX))
if os.environ.get("E2E_ONLY") == "sandbox-hosts":
    sandbox_host_checks()
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# The session sockets (session_sockets.py). E2E_ONLY=session-sockets runs only these.
import session_sockets
def socket_checks():
    session_sockets.run(session_sockets.Ctx(cli=cli, HOST=HOST, NAME=NAME, env=env, ok=ok, Term=Term,
                                            start=start, BASH_I=BASH_I, HELPER=HELPER, unwalled_flags=unwalled_flags))
if os.environ.get("E2E_ONLY") == "session-sockets":
    socket_checks()
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# Git on the host (host_git.py). E2E_ONLY=host-git runs only these.
import host_git as host_git_e2e  # section N uses the name host_git for a flag
def host_git_checks():
    host_git_e2e.run(host_git_e2e.Ctx(cli=cli, HOST=HOST, NAME=NAME, env=env, ok=ok, host_ssh=host_ssh,
                                      host_rc=host_rc, host_argv=host_argv, wall_flags=default_wall_flags))
if os.environ.get("E2E_ONLY") == "host-git":
    host_git_checks()
    print("RESULT %d/%d passed" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)

# --- No-wall refusal check (hosts with floor=none) ---
# When the host has no sandbox wall, starting without --downgrade must fail
# closed with exit code 5 and a Try: hint naming --wall none --downgrade.
if is_no_wall():
    r_ref = subprocess.run([cli, "new", HOST, "--agent", "shell", "--name", "e2e-refuse", "--detach"],
                           env=dict(os.environ, **env), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    ref_sid = started_id(r_ref.stdout + r_ref.stderr)
    if ref_sid:
        rm_sessions(ref_sid)
    ok(r_ref.returncode == 5 and "Try:" in r_ref.stderr and "--wall none --downgrade" in r_ref.stderr,
       "new without --downgrade on a no-wall host fails with exit 5 and a Try: hint (exit %d: %s)"
       % (r_ref.returncode, last_line(r_ref.stderr)))

# --- A script: new --detach --json, as the scripting guide shows it ---
# stdout is one JSON object and nothing else. The script reads the address
# from it, then deletes the session.
r = subprocess.run([cli, "new", HOST, "--agent", "shell", "--name", "e2e-json", "--detach", "--json", *default_wall_flags()],
                   env=dict(os.environ, **env), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
def parsed(text):
    try:
        return json.loads(text)
    except ValueError:
        return {}
js = parsed(r.stdout)
ok(r.returncode == 0 and js.get("v") == 1 and js.get("host") == HOST and js.get("name") == "e2e-json" and js.get("id")
   and js.get("address") in (HOST + "/e2e-json", HOST + "/" + str(js.get("id"))) and r.stderr == "",
   "new --detach --json prints one session object, and nothing on stderr (exit %d)" % r.returncode)
if js.get("id"):
    r = subprocess.run([cli, "kill", HOST + "/" + js["id"]], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    ok(r.returncode == 0 and r.stdout == "" and "Deleted e2e-json" in r.stderr,
       "the script deletes the session, and the confirmation goes to stderr")
r = subprocess.run([cli, "new", HOST, "--json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
ok(r.returncode == 2 and r.stdout == "" and parsed(r.stderr).get("error", {}).get("kind") == "usage",
   "new --json without --detach fails with exit code 2, as one JSON line on stderr")

# --- Attach, detach, reattach ---
# 1. Start a detached shell session.
t = Term([cli, "new", HOST, "--agent", "shell", "--name", "e2e-attach", "--memory", MEMORY, "--detach", *default_wall_flags()], env=env)
code = t.exit_code(60); out = t.buf.decode(errors="replace")
sid_attach = started_id(out)
ok(code == 0 and bool(sid_attach), "new --detach: " + last_line(out))
if not sid_attach:
    print("  missing session ID for e2e-attach; skipping attach/detach checks")
else:
    created.append(sid_attach)
    # 2. Attach, type, see the output.
    t = Term([cli, "attach", HOST + "/" + sid_attach], env=env)
    # The prompt ends in "$" whatever the PS1 (user@host:~$ on most hosts): with
    # a space after it when it arrives live, and with the cursor move after it
    # when it arrives in the screen snapshot, which drops trailing spaces.
    if not ok(t.wait_for(rb"\$( |\x1b)", 30), "attach shows the shell prompt"):
        print("  the screen ended with: %r" % t.buf[-300:])
    # This is the host user's own login shell, so the first line turns its
    # history off. bash and zsh save history at exit only to $HISTFILE. bash
    # also stops and clears its list, as with no HISTFILE a PROMPT_COMMAND that
    # runs `history -a` writes to ~/.history. Other shells fail those quietly.
    # A line that starts with a space stays out of history where the rc says so.
    # MARK has its own line, as dash drops the rest of a line after a set error.
    t.send(b" unset HISTFILE; { set +o history; history -c; } 2>/dev/null\r")
    t.send(b"echo MARK-$((40+2))\r")
    ok(t.wait_for(rb"MARK-42", 10), "typed command runs on the host and its output comes back")
    # 3. Detach with Ctrl+\ (legacy byte), wait for the double-tap window.
    t.buf = b""
    t.send(b"\x1c")
    code = t.exit_code(10)
    out = t.buf.decode(errors="replace")
    ok(code == 0 and "Detached" in out, "Ctrl+\\ detaches and the client exits 0")
    ok("\x1bc" not in out, "no RIS (ESC c) is ever sent to the terminal")
    # 4. The session kept running: print in the background, then reattach (new client, full replay).
    t = Term([cli, "attach", HOST + "/" + sid_attach], env=env)
    ok(t.wait_for(rb"MARK-42", 30), "reattach from a new client replays earlier output")
    t.send(b"for i in 1 2 3; do echo LINE-$i; done\r")
    ok(t.wait_for(rb"LINE-3", 10), "session still interactive after reattach")
    # 5. Double Ctrl+\ sends the key to the session instead of detaching.
    t.send(b"cat -v\r"); time.sleep(0.5)
    t.buf = b""
    t.send(b"\x1c\x1c"); time.sleep(0.8)
    t.read(0.5)
    ok(t.exit_code(0.5) is None, "double Ctrl+\\ does not detach")
    t.send(b"\x04")  # end cat
    time.sleep(0.5)
    t.send(b"\x1c"); code = t.exit_code(10)
    ok(code == 0, "single Ctrl+\\ then detaches")
    rm_sessions(sid_attach)

# --- Reliability and fidelity ---
# A. Reconnect after the connection drops: no gap and no duplicate.
# The output starts after the client attaches, so every line arrives live.
sid = start("e2e-counter", "/bin/bash", "-c", "sleep 3; for i in $(seq 1 400); do echo N$i; sleep 0.05; done; sleep 600")
if require_sid(sid, "reconnect: e2e-counter"):
    created.append(sid)
    t = Term([cli, "attach", HOST + "/" + sid], env=env)
    ok(t.wait_for(rb"N20\r", 30), "counter running")
    # Kill the client's bridge to the host (as a network drop would), and the shared master.
    pids = drop_link()
    ok(pids, "the client's bridge to the test host was found and ended (PIDs %s)" % pids)
    t0 = time.time()
    ok(t.wait_for(rb"N400\r", 60), "client reconnected by itself and kept receiving (%.1fs)" % (time.time() - t0))
    nums = [int(x) for x in re.findall(rb"N(\d+)\r", t.buf)]
    c = collections.Counter(nums)
    dups = [n for n, k in c.items() if k > 1]
    missing = [n for n in range(1, 401) if n not in c]
    ok(not missing, "no gap after reconnect (missing: %s)" % missing[:10])
    ok(not dups, "no duplicate after reconnect (dups: %s)" % dups[:10])
    t.send(b"\x1c"); t.exit_code(10)
    if host_machine().get("provider") != "docker":
        rm_sessions(sid)

# B. Kitty keyboard sequences reach the host unchanged.
sid2 = start("e2e-keys", "/bin/sh", "-c", "sleep 3; " + SESSION_HELPER + 'exec "$H" keytest')
if require_sid(sid2, "kitty keys: e2e-keys"):
    created.append(sid2)
    t = Term([cli, "attach", HOST + "/" + sid2], env=env)
    ok(t.wait_for(rb"Press keys", 30), "host key tester running in a session")
    ok(b"\x1b[>31u" in t.buf, "kitty keyboard push reached the local terminal")
    keys = [b"\x1b[13;2u", b"\x1b[112;3u", b"\x1b[98;5u", b"\x1b[27u", b"\x1b[99;5:3u"]
    for k in keys:
        t.send(k); time.sleep(0.3)
    t.read(1)
    for k in keys:
        ok(repr(k.decode())[1:-1].encode() in t.buf.replace(b'\\x1b', b'\\x1b') or k.decode().encode('unicode_escape') in t.buf, "key %r arrived unchanged" % k)
    t.send(b"q"); time.sleep(0.2); t.send(b"q")
    time.sleep(1); t.read(1)
    rm_sessions(sid2)

# C. Escape sequences pass byte for byte.
seq = (b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\ "
       b"\x1b[38;2;255;100;0mtruecolor\x1b[0m \x1b[4:3mcurly\x1b[0m "
       b"\x1b]777;notify;Title;Body\x1b\\\x1b]52;c;aGVsbG8=\x1b\\\x1b[?2026h\x1b[?2026l END")
seq_b64 = base64.b64encode(seq).decode()
# Live output must be byte-identical (history on a new client is a snapshot, a redraw).
sid3 = start("e2e-bytes", "/bin/bash", "-c", "sleep 3; printf '%s' '" + seq_b64 + "' | base64 -d; sleep 600")
if require_sid(sid3, "bytes: e2e-bytes"):
    created.append(sid3)
    t = Term([cli, "attach", HOST + "/" + sid3], env=env)
    ok(t.wait_for(rb" END", 30), "escape test output arrived")
    ok(seq in t.buf, "OSC 8, truecolor, styled underline, OSC 777, OSC 52 and sync output are byte-identical")
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid3)

# C2. With --debug and every category on, the same bytes pass unchanged
#     (decision 0025). debug start, save, profile and stop work on the
#     running session, and no debug file holds the session's bytes.
dbg_file = os.path.join(HERE, ".e2e-debug.jsonl")
# The debug folders on each side, to remove afterwards what this check made.
laptop_dbg = os.path.join(os.environ.get("XDG_STATE_HOME", "") if os.path.isabs(os.environ.get("XDG_STATE_HOME", ""))
                          else os.path.expanduser("~/.local/state"), NAME, "debug")
host_dbg_dir = ".local/state/%s/debug" % NAME
def listing(path):
    return set(os.listdir(path)) if os.path.isdir(path) else set()
def host_listing():
    return set(host_ssh("ls -1 %s 2>/dev/null; true" % host_dbg_dir).stdout.decode().split())
laptop_before, host_before = listing(laptop_dbg), host_listing()
outside = os.path.join(laptop_dbg, "outside.txt")
outside_before = open(outside).read() if os.path.exists(outside) else None
sid3d = start("e2e-bytes-debug", "/bin/bash", "-c", "sleep 3; printf '%s' '" + seq_b64 + "' | base64 -d; sleep 600")
sid3h = None
if require_sid(sid3d, "debug: e2e-bytes-debug"):
    created.append(sid3d)
    t = Term([cli, "--debug", "--debug-file", dbg_file, "attach", HOST + "/" + sid3d], env=env)
    ok(t.wait_for(rb" END", 30), "escape test output arrived with debug on")
    ok(seq in t.buf, "with every debug category on, the attached bytes are byte-identical")
    t.send(b"\x1c"); t.exit_code(10)
    # Walled supervisors refuse debug.* ops by design; run session debug ops on an
    # unwalled session when the host enforces a wall floor.
    uflags = unwalled_flags()
    if uflags and not is_no_wall():
        rm_sessions(sid3d)
        sid3h = start("e2e-host-debug", "/bin/bash", "-c", "sleep 600", flags=uflags)
        if sid3h:
            created.append(sid3h)
    else:
        sid3h = sid3d
    if require_sid(sid3h, "debug: e2e-host-debug"):
        for args, what in ((["start", "--for", "5m"], "debug start"), (["save"], "debug save"),
                           (["profile", "--for", "2s"], "debug profile"), (["stop"], "debug stop")):
            argv = [cli, "debug", args[0], HOST + "/" + sid3h] + (["cpu"] if args[0] == "profile" else []) + args[1:]
            r = subprocess.run(argv, capture_output=True, text=True)
            ok(r.returncode == 0, "%s works on a running session (%s)" % (what, (r.stdout + r.stderr).strip()[:120]))
        dbg = open(dbg_file, "rb").read() if os.path.exists(dbg_file) else b""
        ok(b'"ev":"key"' in dbg or b'"ev":"ping"' in dbg, "the client's debug file has records")
        ok(b"truecolor" not in dbg and b"aGVsbG8" not in dbg, "the client's debug file holds none of the session's bytes")
        host_dbg = host_ssh("cat ~/.local/state/%s/sessions/%s/debug.jsonl 2>/dev/null; true" % (NAME, sid3h)).stdout
        ok(b'"ev":"start"' in host_dbg and b"truecolor" not in host_dbg, "the host's debug file has records, and none of the session's bytes")
for p in (dbg_file, dbg_file + ".1"):
    if os.path.exists(p):
        os.remove(p)
# Remove what the check made: the client's profiles and its list of files
# outside the folder on the laptop, and the bridges' files on the host. The
# session's own files go with the session.
for f in listing(laptop_dbg) - laptop_before - {"outside.txt"}:
    os.remove(os.path.join(laptop_dbg, f))
if outside_before is None:
    if os.path.exists(outside):
        os.remove(outside)
else:
    open(outside, "w").write(outside_before)
if not laptop_before and os.path.isdir(laptop_dbg) and not os.listdir(laptop_dbg):
    os.rmdir(laptop_dbg)
for f in host_listing() - host_before:
    if re.fullmatch(r"bridge-[0-9][a-z0-9.-]*", f):
        host_rc("rm -f %s/%s" % (host_dbg_dir, f))
rm_sessions(sid3d, sid3h)

# D. A dropped local file is uploaded and its remote path pasted.
# Use a PNG outside any private directory: walled sessions allow only images
# and PDFs by default (spec 7.6), and the paste guard blocks private paths.
PNG_1X1 = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
drop_name = "e2e-drop-%d.png" % os.getpid()
local = os.path.join(tempfile.gettempdir(), drop_name)
open(local, "wb").write(PNG_1X1)
sid4 = start("e2e-drop", *BASH_I)
if require_sid(sid4, "drop: e2e-drop"):
    created.append(sid4)
    # Empty test clipboard text proves a drag-and-drop without touching the user's
    # real clipboard or needing wl-paste/xclip/xsel on headless Linux.
    env_drop = dict(env); env_drop[NAME.upper() + "_TEST_CLIPBOARD_TEXT"] = ""
    t = Term([cli, "attach", HOST + "/" + sid4], env=env_drop)
    time.sleep(2); t.read(1)
    t.send(b"bind 'set enable-bracketed-paste on' 2>/dev/null; printf '\\033[?2004h'; read -r P; echo GOT\r"); time.sleep(1)
    t.send(b"\x1b[200~" + local.encode() + b"\x1b[201~\r")
    ok(t.wait_for(rb"/paste/[0-9a-f]{12}-" + re.escape(drop_name.encode()), 20), "dropped file uploaded and its remote path pasted")
    t.send(b"\x1c"); t.exit_code(10)
if os.path.exists(local):
    os.remove(local)

# E. Killing the client leaves the session running.
if sid4:
    t = Term([cli, "attach", HOST + "/" + sid4], env=env)
    time.sleep(2)
    os.kill(t.pid, 9)
    time.sleep(1)
    ls = subprocess.run([cli, "ls", "--json"], capture_output=True, text=True).stdout
    ok('"id": "%s"' % sid4 in ls and '"alive": true' in ls, "session survives a killed client")

# F. Memory cap: a hog that the agent started is OOM-killed and the session
#    marked, while the agent runs on. Another session is unaffected. Then a
#    hog that is the agent itself ends its session out of memory.
#    A container has no systemd, so no memory caps: there the hog would only
#    fill the container, and the check is skipped.
def session_rows():
    ls = subprocess.run([cli, "ls", "--json"], capture_output=True, text=True).stdout
    try:
        rows = json.loads(ls or "[]")
    except ValueError:
        return {}
    return {s["id"]: s for h in rows for s in (h.get("sessions") or []) if isinstance(s, dict) and s.get("id")}

if host_machine().get("provider") == "docker":
    print("SKIP memory cap: a container has no systemd user manager, so sessions have no memory caps")
    rm_sessions(sid4)
else:
    # A cap of its own, the smallest there is, makes the check quick, and
    # keeps the hog far below the host's memory, whatever its size. Host
    # systemd cgroup child-OOM survival, exact unit MemoryMax and host pgrep
    # checks apply to unwalled sessions on systemd hosts.
    oom_flags = ("--memory-max", "256M", *unwalled_flags())
    sid5 = start("e2e-oom", "/bin/bash", "-c", "head -c 1G /dev/zero | tail > /dev/null; sleep 600", flags=oom_flags)
    r5 = {}
    if require_sid(sid5, "memory cap: e2e-oom"):
        created.append(sid5)
        deadline = time.time() + 40
        while True:
            rows = session_rows()
            r5 = rows.get(sid5, {})
            if r5.get("oom_killed") or time.time() > deadline:
                break
            time.sleep(2)
        ok(rows.get(sid4, {}).get("alive"), "other sessions keep running")
        print("oom session:", {k: r5.get(k) for k in ("state", "reason", "memory_current", "memory_max")})
        ok(r5.get("memory_max") == 256 << 20, "the session got the cap it asked for (%s)" % r5.get("memory_max"))
        ok(r5.get("oom_killed") is True, "the over-the-cap process was stopped and the session marked (reason: %s)" % r5.get("reason"))
        ok(r5.get("state") in ("working", "idle"), "the agent runs on after its child's kill, and does not need input (state: %s)" % r5.get("state"))
        # All sessions together have a limit too: the host's memory minus a reserve.
        limit = host_ssh("systemctl --user show %s.slice -p MemoryMax --value" % NAME).stdout.decode().strip()
        ok(limit.isdigit() and int(limit) > 256 << 20, "the sessions' slice has a memory limit (%s)" % limit)
    rm_sessions(sid4, sid5)
    # tail keeps its last line, and /dev/zero has no newline: it grows until the cap stops it.
    # Without a cap it would fill the host's memory, so it runs only under one.
    if not r5.get("memory_max"):
        print("SKIP memory cap on the agent itself: the session has no memory cap")
    else:
        sid_oom = start("e2e-oom-agent", "/bin/sh", "-c", "exec tail /dev/zero", flags=oom_flags)
        if require_sid(sid_oom, "memory cap: e2e-oom-agent"):
            created.append(sid_oom)
            r_oom, end = {}, time.time() + 60
            while time.time() < end and r_oom.get("state") not in ("exited", "errored"):
                time.sleep(2)
                r_oom = session_rows().get(sid_oom, {})
            print("oom agent session:", {k: r_oom.get(k) for k in ("state", "reason", "signal", "oom_killed")})
            ok(r_oom.get("oom_killed") is True and r_oom.get("state") == "errored" and r_oom.get("reason") == "oom",
               "the cap stopped the agent itself, and its session ended out of memory (state: %s, reason: %s)" % (r_oom.get("state"), r_oom.get("reason")))
            rm_sessions(sid_oom)

        # After the cap stops the agent, resume starts it again in the same
        # session, with a bigger cap. Its first run leaves a process behind,
        # and fills its cap. The mark makes the second run quiet: resume runs
        # the session's own command again, not a login shell.
        # setsid keeps the process that the agent leaves out of the terminal's
        # session, so the end of the agent sends it no SIGHUP.
        mark = "$HOME/.cache/e2e-resume-%d" % os.getpid()
        sid_res = start("e2e-resume", "/bin/sh", "-c",
                        'if [ -e "%s" ]; then exec sleep 600; fi; mkdir -p "$HOME/.cache"; touch "%s"; setsid sleep 913 & exec tail /dev/zero' % (mark, mark),
                        flags=oom_flags)
        if require_sid(sid_res, "resume: e2e-resume"):
            created.append(sid_res)
            r_res, end = {}, time.time() + 60
            while time.time() < end and r_res.get("state") not in ("exited", "errored"):
                time.sleep(2)
                r_res = session_rows().get(sid_res, {})
            ok(r_res.get("oom_killed") is True, "the cap stopped the agent that resume brings back (state: %s)" % r_res.get("state"))
            ok(host_rc("pgrep -u \"$(id -u)\" -f 'sleep 91[3]'") == 0, "the stopped agent left a process in its session")
            t = Term([cli, "resume", HOST + "/" + sid_res, "--memory-max", "300M", "--detach"], env=env)
            code = t.exit_code(90)
            ok(code == 0 and b"Resumed" in t.buf, "resume starts the agent again (exit %s): %s" % (code, t.buf.decode(errors="replace").strip()))
            r_res = session_rows().get(sid_res, {})
            print("resumed session:", {k: r_res.get(k) for k in ("state", "alive", "memory_max", "oom_killed")})
            ok(r_res.get("alive") and r_res.get("state") not in ("exited", "errored", "lost") and not r_res.get("oom_killed"),
               "the resumed agent runs, in the same session (state: %s)" % r_res.get("state"))
            ok(r_res.get("memory_max") == 300 << 20, "the resumed session got the bigger cap (%s)" % r_res.get("memory_max"))
            unit = r_res.get("unit") or ""
            unit_max = host_ssh("systemctl --user show %s -p MemoryMax --value" % unit).stdout.decode().strip() if unit else ""
            ok(unit_max == str(300 << 20), "the new unit %s has the bigger cap (MemoryMax=%s)" % (unit, unit_max))
            ok(host_rc("pgrep -u \"$(id -u)\" -f 'sleep 91[3]'") == 1, "resume stopped what the old agent left in its session")
            t = Term([cli, "resume", HOST + "/" + sid_res, "--detach"], env=env)
            code = t.exit_code(60)
            ok(code == 0 and b"is already running" in t.buf, "a resume of an agent that runs says it is already running (exit %s)" % code)
            rm_sessions(sid_res)
        host_rc('rm -f "%s"' % mark)

# G. Laptop sleep: freeze the client and cut its network path; on wake it must
#    be back to live output within 5 s, with what it missed replayed.
sid6 = start("e2e-wake", "/bin/bash", "-c", "while :; do date +T%s.%N; sleep 0.1; done")
if require_sid(sid6, "sleep: e2e-wake"):
    created.append(sid6)
    t = Term([cli, "attach", HOST + "/" + sid6], env=env)
    t.wait_for(rb"T\d+", 20); time.sleep(1)
    os.kill(t.pid, signal.SIGSTOP)
    pids = drop_link()
    ok(pids, "sleep: the client's bridge to the test host was found and ended (PIDs %s)" % pids)
    time.sleep(15)
    t.buf = b""
    woke = time.time()
    os.kill(t.pid, signal.SIGCONT)
    live = False
    while time.time() - woke < 30:
        t.read(0.1)
        stamps = [float(x) for x in re.findall(rb"T(\d+\.\d+)", t.buf)]
        if stamps and max(stamps) > woke - 1:
            live = True
            break
    took = time.time() - woke
    ok(live and took < 5, "after a simulated sleep, live output resumed %.1f s after wake (%d missed lines replayed)" % (took, len(re.findall(rb"T(\d+\.\d+)", t.buf))))
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid6)

# H. A new client after the ring wrapped gets a snapshot from the shadow
#    terminal: the right screen and the modes set long ago (kitty flags).
sid7 = start("e2e-snapshot", "/bin/bash", "-c",
    'printf "\\033[>1u\\033[?2004h"; for i in $(seq 1 120000); do printf "LINE-%06d padding padding padding padding padding\\n" $i; done; printf "FINAL-SCREEN-MARKER\\n"; sleep 600')
if require_sid(sid7, "snapshot: e2e-snapshot"):
    created.append(sid7)
    time.sleep(12)
    t = Term([cli, "attach", HOST + "/" + sid7], cols=100, rows=30, env=env)
    ok(t.wait_for(rb"FINAL-SCREEN-MARKER", 30), "snapshot: a new client sees the final screen after the ring wrapped")
    ok(b"\x1b[>1u" in t.buf and b"\x1b[?2004h" in t.buf, "snapshot: kitty flags and bracketed paste set before the ring's start are restored")
    ok(b"LINE-000001 " not in t.buf and len(t.buf) < 2 << 20, "snapshot: bounded (%d bytes, not the 8 MiB ring)" % len(t.buf))
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid7)

# I. Killing the shadow terminal does not stop the agent; it restarts.
# Finding holder and shadow-vt in host /proc requires an unwalled session.
sid8 = start("e2e-vtcrash", "/bin/bash", "-c", 'printf "\\033[>1u"; i=0; while :; do i=$((i+1)); printf "TICK-%d\\n" $i; sleep 0.2; done', flags=unwalled_flags())
if require_sid(sid8, "shadow terminal: e2e-vtcrash"):
    created.append(sid8)
    time.sleep(3)
    # Kill this session's shadow terminal and nothing else: the host may run
    # sessions that are not the suite's. The holder runs as `<helper> holder <id>`,
    # and the shadow terminal is its child. With no holder, nothing is killed and
    # the check fails. Through /proc, not pkill: a slim container image has no procps.
    VT_KILL = r"""sid=%s vt=%s holder=
for p in /proc/[0-9]*; do
  [ "$(tr '\0' '\n' 2>/dev/null < "$p/cmdline" | tail -n 2 | tr '\n' ' ')" = "holder $sid " ] && holder=${p#/proc/}
done
if [ -z "$holder" ]; then echo "found no holder of session $sid"; else
  for p in /proc/[0-9]*; do
    [ "$(cat "$p/comm" 2>/dev/null)" = "$vt" ] || continue
    [ "$(sed -n 's/^PPid:[[:space:]]*//p' "$p/status" 2>/dev/null)" = "$holder" ] || continue
    kill -9 "${p#/proc/}" && echo "killed $vt ${p#/proc/}, the child of holder $holder"
  done
fi
sleep 3"""
    out = host_ssh(VT_KILL % (sid8, (NAME + "-vt")[:15])).stdout.decode(errors="replace").strip()
    print("  " + out.replace("\n", "\n  "))
    ok("killed " in out, "shadow terminal: the session's own was found and killed")
    t = Term([cli, "attach", HOST + "/" + sid8], env=env)
    t.read(4)
    ticks = [int(x) for x in re.findall(rb"TICK-(\d+)", t.buf)]
    ok(ticks and max(ticks) > 20, "shadow terminal killed: the agent kept running (tick %s)" % (max(ticks) if ticks else None))
    ok(b"\x1b[>1u" in t.buf, "shadow terminal killed: it restarted, and a new client still got a snapshot")
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid8)

# J. Ctrl+V with an image on the clipboard uploads it and pastes the remote
#    path. The test hook stands in for the clipboard, so the user's real
#    clipboard is never touched.
png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
img = os.path.join(HERE, ".clip-test.png")
open(img, "wb").write(png)
sid9 = start("e2e-clip", *BASH_I)
if require_sid(sid9, "image paste: e2e-clip"):
    created.append(sid9)
    env_clip = dict(env); env_clip[NAME.upper() + "_TEST_CLIPBOARD_IMAGE"] = img
    t = Term([cli, "attach", HOST + "/" + sid9], env=env_clip)
    time.sleep(2); t.read(1)
    t.send(b"cat -v\r"); time.sleep(0.5)
    t.buf = b""
    t.send(b"\x16")  # Ctrl+V
    ok(t.wait_for(rb"/paste/[0-9a-f]{12}-clipboard\.png", 20), "image paste: Ctrl+V uploaded the image and pasted its path on the host")
    m = re.search(rb"(/[^ \r\n\x1b]*/paste/[0-9a-f]{12}-clipboard\.png)", t.buf)
    t.send(b"\r\x04"); time.sleep(0.5)
    if m:
        import hashlib
        want_hash = hashlib.sha256(png).hexdigest().encode()
        t.buf = b""
        t.send(b"sha256sum " + m.group(1) + b"\r")
        ok(t.wait_for(want_hash, 10), "image paste: the file on the host is the same image")
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid9)
if os.path.exists(img):
    os.remove(img)

# K. The session owns the whole terminal: its PTY is the terminal's size and
#    follows a resize, and the client draws nothing of its own while attached.
sid10 = start("e2e-size", *BASH_I)
if require_sid(sid10, "size: e2e-size"):
    created.append(sid10)
    t = Term([cli, "attach", HOST + "/" + sid10], cols=101, rows=37, env=env)
    time.sleep(2); t.read(1)
    t.send(b"stty size\r")
    ok(t.wait_for(rb"[\r\n]37 101\r", 15), "attached: the agent's PTY is the terminal's size (37 rows, 101 columns)")
    t.resize(120, 40); time.sleep(1)
    t.send(b"stty size\r")
    ok(t.wait_for(rb"[\r\n]40 120\r", 15), "attached: a resize reaches the agent's PTY (40 rows, 120 columns)")
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid10)

# The session fills its screen, every row and column, from its own PTY size,
# then sleeps. Everything the client writes must be that and nothing else.
ROWS, COLS, ABC = 30, 100, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
fill = ("sleep 3; set -- $(stty size); L=ABCDEFGHIJKLMNOPQRSTUVWXYZ; "
        "for r in $(seq 1 $1); do printf '\\033[%d;1H' $r; printf \"%${2}s\" '' | tr ' ' \"${L:$(( (r-1) % 26 )):1}\"; done; "
        "printf '\\033[1;1H'; sleep 600")
want = b"".join(b"\x1b[%d;1H" % r + bytes([ABC[(r - 1) % 26]]) * COLS for r in range(1, ROWS + 1)) + b"\x1b[1;1H"
ESCAPES = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bP[^\x1b]*\x1b\\|\x1b[()][0-9A-Za-z]|\x1b[@-Z\\-_78=>]")
NOTIFY = re.compile(rb"\x1b\]777;[^\x07\x1b]*(?:\x07|\x1b\\)")  # system notifications draw nothing
sid11 = start("e2e-fill", "/bin/bash", "-c", fill)
if require_sid(sid11, "fill: e2e-fill"):
    created.append(sid11)
    t = Term([cli, "attach", HOST + "/" + sid11], cols=COLS, rows=ROWS, env=env)
    ok(t.wait_for(re.escape(want[-(COLS + 16):]), 30), "attached: the session filled its %dx%d screen" % (COLS, ROWS))
    t.read(1)
    mark = len(t.buf)
    t.read(6)  # the session is asleep: anything now would be the client's own
    at = t.buf.find(want[:6 + COLS])
    pre = ESCAPES.sub(b"", t.buf[:max(at, 0)])
    ok(at >= 0 and not pre.strip(), "attached: before the session's bytes the client draws no text of its own (%r)" % pre.strip()[:40])
    ok(NOTIFY.sub(b"", t.buf[at:]) == want, "attached: the screen is the session's bytes alone, every row and column, byte for byte")
    ok(not NOTIFY.sub(b"", t.buf[mark:]), "attached: the client writes nothing while the session is idle (6 s)")
    ok(b"\x1b]2;" not in t.buf and b"\x1b]0;" not in t.buf, "attached: the client sets no window title of its own")
    t.send(b"\x1c"); t.exit_code(10)
    rm_sessions(sid11)

# L. Alerts (decision 0019): a command destination on the host gets the
#    session's events as JSON on stdin. A file the user already had is put
#    aside first and put back after.
ALERTS_TOML = "~/.config/%s/alerts.toml" % NAME
ALERTS_OUT = "$HOME/e2e-alerts.jsonl"
saved = host_ssh("if [ -e %s ]; then mv %s %s.e2e-saved && echo saved; fi" % ((ALERTS_TOML,) * 3)).stdout.strip() == b"saved"
host_ssh("rm -f " + ALERTS_OUT)

def alert_events(kind, sid=None, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        out = host_ssh("cat %s 2>/dev/null; true" % ALERTS_OUT).stdout.decode(errors="replace")
        evs = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
        hits = [e for e in evs if e.get("event") == kind and (sid is None or e.get("session", {}).get("id") == sid)]
        if hits:
            return hits
        time.sleep(1)
    return []

def host_cli(*args):
    return subprocess.run([cli, "host", "alerts"] + list(args), capture_output=True, text=True)

r = host_cli("set", HOST, "--command", "cat >> \"%s\"" % ALERTS_OUT, "--events", "needs_input,failed", "--delay", "2s")
ok(r.returncode == 0 and "are on" in r.stdout, "alerts: set writes a command destination (%s)" % last_line(r.stdout + r.stderr))
mode = host_ssh("stat -c %a " + ALERTS_TOML).stdout.decode().strip()
ok(mode == "600", "alerts: the alerts file is mode 0600 (%s)" % mode)
r = host_cli("test", HOST)
ok(r.returncode == 0 and "✓ command" in r.stderr, "alerts: test reports ok for the command, on stderr")
ok(alert_events("test", timeout=5), "alerts: the test event reached the command")
# An agent hook raises needs_input; it goes out after the 2 s delay.
t0 = time.time()
sid_ask = start("e2e-alert-ask", "/bin/sh", "-c", "sleep 2; " + SESSION_HELPER + 'echo \'{"message":"e2e question"}\' | "$H" hook notification; sleep 600')
if require_sid(sid_ask, "alerts: e2e-alert-ask"):
    created.append(sid_ask)
    hits = alert_events("needs_input", sid_ask, timeout=2 + 2 + 10 + 5)
    ok(hits and hits[0].get("v") == 1 and hits[0]["session"]["name"] == "e2e-alert-ask" and "detail" not in hits[0],
       "alerts: needs_input from a hook arrived %.1f s after start, without the detail" % (time.time() - t0))
    rm_sessions(sid_ask)
# A program that ends with code 3 sends failed. Walled sessions intentionally
# withhold end alerts for untrusted guest exit claims while the sandbox stays
# up, so run this check on an unwalled session when the host has a wall floor.
sid_fail = start("e2e-alert-fail", "/bin/sh", "-c", "sleep 2; exit 3", flags=unwalled_flags())
if require_sid(sid_fail, "alerts: e2e-alert-fail"):
    created.append(sid_fail)
    hits = alert_events("failed", sid_fail, timeout=15)
    ok(hits and hits[0].get("exit_code") == 3 and "failed (exit 3)" in hits[0].get("summary", ""), "alerts: a session that exits 3 sends failed with exit_code 3")
    rm_sessions(sid_fail)
r = host_cli("log", HOST, "-n", "10")
ok(r.returncode == 0 and "needs_input" in r.stdout and "failed" in r.stdout, "alerts: the log shows the deliveries")
r = host_cli("off", HOST)
ok(r.returncode == 0 and "off" in r.stderr, "alerts: off removes the file, and says so on stderr")
r = host_cli(HOST)
ok(r.returncode == 0 and "are off" in r.stdout, "alerts: the host says alerts are off")
host_ssh("rm -f " + ALERTS_OUT)
if saved:
    host_ssh("mv %s.e2e-saved %s" % (ALERTS_TOML, ALERTS_TOML))

setup_checks()
guided_checks()
sandbox_host_checks()
socket_checks()
host_git_checks()
# M. Full screen (roadmap N2): a program on the alternate screen is reported
#    as full screen, and host doctor says so.
sid_fs = start("e2e-fullscreen", "/bin/bash", "-c", 'printf "\\033[?1049hFULL"; sleep 600')
if require_sid(sid_fs, "full screen: e2e-fullscreen"):
    created.append(sid_fs)
    time.sleep(4)
    rows = session_rows()
    ok(rows.get(sid_fs, {}).get("full_screen") is True, "full screen: a program on the alternate screen is reported as full screen")
    doc = subprocess.run([cli, "host", "doctor", HOST], capture_output=True, text=True).stdout
    ok("e2e-fullscreen" in doc and "full screen" in doc, "full screen: host doctor names the session")

# N. pull (roadmap N7): a session's branch comes to a local repository as a
#    verified git bundle over any host transport, leaving the local tree untouched.
try:
    host_ssh("command -v git >/dev/null")
    host_git = True
except subprocess.CalledProcessError:
    host_git = False
if not host_git:
    if host_machine().get("provider") == "docker":
        if require_sid(sid, "pull: e2e-counter"):
            local = tempfile.mkdtemp()
            subprocess.run(["git", "init", "-q", local], check=True)
            r = subprocess.run([cli, "pull", HOST + "/" + sid], capture_output=True, text=True, cwd=local)
            ok(r.returncode != 0 and ("git is not installed" in r.stderr or "needs SSH" in r.stderr),
               "pull: fails cleanly on a host without git (%s)" % last_line(r.stderr))
    else:
        print("SKIP pull: the host has no git")
else:
    host_ssh("rm -rf ~/e2e-pull && git init -q -b main ~/e2e-pull && cd ~/e2e-pull && "
             "git -c user.name=e2e -c user.email=e2e@example.com commit -q --allow-empty -m base && git switch -q -c e2e-topic && "
             "git -c user.name=e2e -c user.email=e2e@example.com commit -q --allow-empty -m 'from the session'")
    t = Term([cli, "new", HOST, "--name", "e2e-pull", "--memory", MEMORY, "--dir", "~/e2e-pull", "--detach", *default_wall_flags()], env=env)
    t.exit_code(30)
    sid_pull = started_id(t.buf.decode(errors="replace"))
    if not sid_pull:
        sid_pull = next((s["id"] for s in session_rows().values() if s.get("name") == "e2e-pull"), None)
    if require_sid(sid_pull, "pull: e2e-pull"):
        created.append(sid_pull)
        local = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", "-b", "mine", local], check=True)
        r = subprocess.run([cli, "pull", HOST + "/" + sid_pull], cwd=local, capture_output=True, text=True, env=dict(os.environ, **env))
        log = subprocess.run(["git", "log", "--format=%s", "e2e-topic"], cwd=local, capture_output=True, text=True).stdout
        ok(r.returncode == 0 and "from the session" in log, "pull: the session's branch reaches the local repository (%s)" % (r.stderr or r.stdout).strip()[:80])
        r2 = subprocess.run([cli, "pull", HOST + "/" + sid_pull, "--into", "mine"], cwd=local, capture_output=True, text=True, env=dict(os.environ, **env))
        ok(r2.returncode != 0 and "checked out here" in r2.stderr, "pull: refuses to fetch into the branch checked out here")
    host_ssh("rm -rf ~/e2e-pull")

# Clean up.
rm_sessions(*created)
try:
    host_ssh("rm -f ~/e2e-seq.bin")
    if os.path.isdir(local):
        shutil.rmtree(local, ignore_errors=True)
    elif os.path.exists(local):
        os.remove(local)
except Exception:
    pass
print("RESULT %d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
