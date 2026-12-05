"""Runs the shell commands in the tutorials and how-to guides, so the docs
cannot drift from the tool.

Each ```sh block in docs/tutorials/ and docs/how-to/ is tested. A comment
just before a block says how:

    <!-- test: skip (why) -->   not run: it installs or removes something
    <!-- test: help (why) -->   each command is checked with --help instead:
                                 it opens a session, or needs something we lack

A block with no comment is run for real when DOCS_HOST names a test host
(and its SSH target in DOCS_HOST_TARGET, its SSH config in
DOCS_HOST_SSH_CONFIG), in a throwaway config folder. Before running any
documented command against DOCS_HOST, the script snapshots the host's session
IDs; in its finally block (also on failure or SIGINT/SIGTERM/SIGHUP) it removes
every session the run created strictly by ID (never by name, never others'),
removes its temporary folder, and prints what it removed. Without DOCS_HOST,
every block is checked with --help: the commands, subcommands and flags must
exist.

    python3 scripts/test-docs-commands.py bin/<name>
"""
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

BLOCK_RE = re.compile(r"(?:<!-- test: (\w+)[^>]*-->\n)?```sh\n(.*?)```", re.S)
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RUN_TIMEOUT = 180
HELP_TIMEOUT = 30
CONTROL_TIMEOUT = 60
CLEANUP_LIST_ATTEMPTS = 3


class InterruptedRun(BaseException):
    """Raised by the signal handler so finally cleanup runs on interruption."""

    def __init__(self, signum):
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


def say(msg, stream=None):
    """Prints msg, ignoring EPIPE/EIO if the terminal closed on SIGHUP."""
    try:
        print(msg, file=stream or sys.stdout, flush=True)
    except OSError:
        pass


def read_brand_name(repo_root, docs_root):
    for base in (docs_root, repo_root):
        brand_go = os.path.join(base, "internal", "brand", "brand.go")
        if os.path.isfile(brand_go):
            with open(brand_go, encoding="utf-8") as fh:
                m = re.search(r'^const Name = "(.*)"', fh.read(), re.M)
            if m:
                return m.group(1)
    raise RuntimeError("cannot read product name from internal/brand/brand.go. Try: run from the repository root")


def commands(text):
    """Joins continued lines and drops comments and blank lines."""
    out, cur = [], ""
    for line in text.splitlines():
        line = line.rstrip()
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        cur += line
        cmd = re.sub(r"\s+#.*$", "", cur).strip()
        cur = ""
        if cmd and not cmd.startswith("#"):
            out.append(cmd)
    return out


def ours(cmd, name):
    parts = cmd.split()
    return bool(parts) and parts[0] == name


def host_add_args(binary, host, target, sshcfg):
    args = [binary, "host", "add", host]
    if target and target != host:
        args.append(target)
    if sshcfg:
        args.extend(["--ssh-config", sshcfg])
    args.append("--yes")
    return args


def rewrite_host_args(args, host, target, sshcfg):
    out = [host if a == "my-server" else a.replace("my-server/", host + "/") for a in args]
    if out[1:3] == ["host", "add"] and len(out) >= 4:
        extra = []
        has_target = len(out) > 4 and not out[4].startswith("-")
        if target and target != host and not has_target:
            extra.append(target)
        if sshcfg and "--ssh-config" not in out:
            extra.extend(["--ssh-config", sshcfg])
        if extra:
            out = out[:4] + extra + out[4:]
    return out


def run(cmd, env, binary, host, target, sshcfg):
    args = shlex.split(cmd)
    args[0] = binary
    if host:
        args = rewrite_host_args(args, host, target, sshcfg)
    return subprocess.run(
        args,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=RUN_TIMEOUT,
    )


def help_args(args):
    """Puts --help where this tool reads it. `run` passes every word after the
    agent's name to the agent, and `--` ends this tool's flags, so --help goes
    right after `run`, or before `--`."""
    if len(args) > 1 and args[1] == "run":
        return args[:2] + ["--help"] + args[2:]
    if "--" in args:
        i = args.index("--")
        return args[:i] + ["--help"] + args[i:]
    return args + ["--help"]


def check_help(cmd, env, binary):
    args = shlex.split(cmd)
    args[0] = binary
    return subprocess.run(
        help_args(args),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=HELP_TIMEOUT,
    )


def list_host_sessions(binary, host, env, attempts=1):
    """Returns the JSON session list for host from `<binary> ls --host <host> --json`."""
    last_err = ""
    for attempt in range(attempts):
        try:
            r = subprocess.run(
                [binary, "ls", "--host", host, "--json"],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=CONTROL_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            last_err = str(err)
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        if r.returncode != 0:
            last_err = (r.stderr or r.stdout).strip()[-300:] or f"exit code {r.returncode}"
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        try:
            parsed = json.loads(r.stdout)
        except json.JSONDecodeError as err:
            last_err = f"invalid JSON from ls --json: {err}"
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        if not isinstance(parsed, list) or not parsed:
            last_err = "ls --json returned an empty or non-list payload"
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        entry = next((item for item in parsed if isinstance(item, dict) and item.get("host") == host), None)
        if entry is None:
            last_err = f"ls --json output did not include host {host}"
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        if entry.get("error"):
            last_err = str(entry["error"])
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        sessions = entry.get("sessions")
        if not isinstance(sessions, list):
            last_err = "ls --json sessions field is not a list"
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        out = []
        bad = False
        for item in sessions:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
                last_err = "ls --json session entry is missing a string id"
                bad = True
                break
            out.append(item)
        if bad:
            if attempt + 1 < attempts:
                time.sleep(1)
            continue
        return out
    raise RuntimeError(last_err or "failed to list sessions")


def cleanup_host_sessions(binary, name, host, cleanup_env, before_ids):
    """Removes every session on host whose ID was not present in before_ids.

    Always deletes by host/ID (never by name, never pre-existing sessions).
    Returns True if cleanup completed cleanly, False otherwise.
    """
    try:
        after_sessions = list_host_sessions(binary, host, cleanup_env, attempts=CLEANUP_LIST_ATTEMPTS)
    except RuntimeError as err:
        say(
            f"docs cleanup: failed to list sessions on {host}: {err}. "
            f"Try: run `{name} ls --host {host}` and remove leftover test sessions with `{name} rm -y {host}/<id>`.",
            stream=sys.stderr,
        )
        return False

    created = [s for s in after_sessions if s["id"] not in before_ids]
    # Remove primary sessions before child sessions in the same sandbox so
    # sandbox teardown handles children cleanly and avoids races.
    created.sort(key=lambda s: (bool(s.get("sandbox_of")), s["id"]))

    removed = []
    failed_rm = []
    for sess in created:
        sid = sess["id"]
        if not SAFE_ID_RE.match(sid):
            failed_rm.append((sid, "refusing malformed session ID"))
            continue
        addr = f"{host}/{sid}"
        try:
            r = subprocess.run(
                [binary, "rm", "-y", addr],
                env=cleanup_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=CONTROL_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            failed_rm.append((sid, str(err)))
            continue
        if r.returncode == 0:
            removed.append(sid)
            continue
        # A child session may already have been deleted with its primary sandbox.
        still_present = True
        try:
            live = list_host_sessions(binary, host, cleanup_env, attempts=2)
            still_present = any(item["id"] == sid for item in live)
        except RuntimeError:
            still_present = True
        if not still_present:
            removed.append(sid)
        else:
            err_msg = (r.stderr or r.stdout).strip()[-300:] or f"exit code {r.returncode}"
            failed_rm.append((sid, err_msg))

    if removed:
        say(f"docs cleanup: removed {len(removed)} session(s) on {host}: {', '.join(removed)}")
    elif not failed_rm:
        say(f"docs cleanup: removed 0 sessions on {host}")

    for sid, err_msg in failed_rm:
        say(
            f"docs cleanup: failed to remove {host}/{sid}: {err_msg}. "
            f"Try: run `{name} rm -y {host}/{sid}`.",
            stream=sys.stderr,
        )
    return not failed_rm


def trapped_signals():
    sigs = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGHUP"):
        sigs.append(signal.SIGHUP)
    return sigs


def collect_doc_files(docs_root):
    files = []
    for d in ("docs/tutorials", "docs/how-to"):
        full = os.path.join(docs_root, d)
        if not os.path.isdir(full):
            continue
        for f in sorted(os.listdir(full)):
            if f.endswith(".md"):
                files.append(os.path.join(d, f))
    return files


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    docs_root = os.path.abspath(os.environ.get("DOCS_ROOT", repo_root))
    name = read_brand_name(repo_root, docs_root)
    binary = os.path.abspath(argv[0] if argv else os.path.join(repo_root, "bin", name))
    host = os.environ.get("DOCS_HOST", "").strip()
    target = os.environ.get("DOCS_HOST_TARGET", host).strip() or host
    sshcfg = os.environ.get("DOCS_HOST_SSH_CONFIG", "").strip()

    trapped = trapped_signals()
    prev_handlers = {}
    interrupted_sig = None

    def on_signal(signum, _frame):
        nonlocal interrupted_sig
        interrupted_sig = signum
        raise InterruptedRun(signum)

    for sig in trapped:
        prev_handlers[sig] = signal.signal(sig, on_signal)

    tmp = None
    cleanup_env = None
    before_ids = None
    ran = helped = skipped = 0
    failed = []
    setup_failed = False
    cleanup_failed = False

    try:
        tmp = tempfile.mkdtemp(prefix="test-docs-")
        env = dict(
            os.environ,
            XDG_CONFIG_HOME=os.path.join(tmp, "config"),
            XDG_CACHE_HOME=os.path.join(tmp, "cache"),
            XDG_STATE_HOME=os.path.join(tmp, "state"),
        )

        if host:
            add_cmd = host_add_args(binary, host, target, sshcfg)
            try:
                add_res = subprocess.run(
                    add_cmd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=RUN_TIMEOUT,
                )
            except (OSError, subprocess.TimeoutExpired) as err:
                setup_failed = True
                say(
                    f"FAIL setup: host add {host} failed: {err}. "
                    f"Try: check SSH access to {target}.",
                    stream=sys.stderr,
                )
                return 1
            if add_res.returncode != 0:
                setup_failed = True
                detail = (add_res.stderr or add_res.stdout).strip()[-300:] or f"exit code {add_res.returncode}"
                say(
                    f"FAIL setup: host add {host} failed: {detail}. "
                    f"Try: check `{name} host test {host}` and SSH access to {target}.",
                    stream=sys.stderr,
                )
                return 1

            cleanup_cfg = os.path.join(tmp, "cleanup-config")
            src_cfg = os.path.join(tmp, "config")
            if os.path.isdir(src_cfg):
                shutil.copytree(src_cfg, cleanup_cfg)
            else:
                os.makedirs(cleanup_cfg, exist_ok=True)
            cleanup_env = dict(env, XDG_CONFIG_HOME=cleanup_cfg)

            try:
                before_sessions = list_host_sessions(binary, host, cleanup_env, attempts=2)
            except RuntimeError as err:
                setup_failed = True
                say(
                    f"FAIL setup: could not snapshot sessions on {host} before running docs: {err}. "
                    f"Try: check `{name} ls --host {host} --json` before running test-docs.",
                    stream=sys.stderr,
                )
                return 1
            before_ids = {s["id"] for s in before_sessions}

        for f in collect_doc_files(docs_root):
            with open(os.path.join(docs_root, f), encoding="utf-8") as fh:
                text = fh.read()
            for mode, body in BLOCK_RE.findall(text):
                mode = mode or ("run" if host else "help")
                if mode == "skip":
                    skipped += 1
                    continue
                for cmd in commands(body):
                    if not ours(cmd, name):
                        # Plain shell (git clone, cd, ssh): only the tool's own commands are checked.
                        continue
                    try:
                        if mode == "run":
                            r = run(cmd, env, binary, host, target, sshcfg)
                            ran += 1
                        else:
                            r = check_help(cmd, env, binary)
                            helped += 1
                    except subprocess.TimeoutExpired as err:
                        failed.append((f, cmd, mode, f"timed out after {err.timeout}s"))
                        continue
                    if r.returncode != 0:
                        failed.append((f, cmd, mode, (r.stderr or r.stdout).strip()[-300:]))
    except InterruptedRun as exc:
        interrupted_sig = exc.signum
        say(f"docs commands: interrupted by signal {exc.signum}; running cleanup", stream=sys.stderr)
    finally:
        # Shield cleanup from a second Ctrl+C or SIGTERM so sessions and tmp
        # are always removed cleanly.
        blocked = False
        if hasattr(signal, "pthread_sigmask"):
            try:
                signal.pthread_sigmask(signal.SIG_BLOCK, trapped)
                blocked = True
            except OSError:
                blocked = False
        if not blocked:
            for sig in trapped:
                signal.signal(sig, signal.SIG_IGN)

        if host and before_ids is not None and cleanup_env is not None:
            if not cleanup_host_sessions(binary, name, host, cleanup_env, before_ids):
                cleanup_failed = True

        if tmp and os.path.exists(tmp):
            try:
                shutil.rmtree(tmp)
                say(f"docs cleanup: removed temporary folder {tmp}")
            except OSError as err:
                cleanup_failed = True
                say(
                    f"docs cleanup: failed to remove temporary folder {tmp}: {err}. "
                    f"Try: remove it with `rm -rf {tmp}`.",
                    stream=sys.stderr,
                )

        for sig, prev in prev_handlers.items():
            signal.signal(sig, prev)
        if blocked:
            try:
                signal.pthread_sigmask(signal.SIG_UNBLOCK, trapped)
            except OSError:
                pass

    if not setup_failed:
        for f, cmd, mode, err in failed:
            say(f"FAIL {f}: {cmd} ({mode})\n  {err}")
        say(f"docs commands: {ran} run, {helped} checked with --help, {skipped} blocks skipped, {len(failed)} failed")

    if interrupted_sig is not None:
        return 128 + interrupted_sig
    return 1 if (setup_failed or failed or cleanup_failed) else 0


if __name__ == "__main__":
    sys.exit(main())
