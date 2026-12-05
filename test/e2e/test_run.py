"""Offline tests for test/e2e/run.py, agent_setup.py and host_git.py.

Runs test/e2e/run.py end to end against a fake client binary and a fake
docker binary in a temporary directory, checking:
  1. Hosts with wall_floor = "none" verify that `new` without --downgrade is
     refused (exit 5 + Try: hint), then pass `--wall none --downgrade` for
     test sessions.
  2. Hosts with no pinned wall_floor fall back to `host doctor --json` to
     detect no-wall hosts.
  3. Hosts with a working wall (wall_floor = "process") keep ordinary session
     starts walled and do not pass `--wall none --downgrade`.
  4. Missing session IDs produce clean FAIL lines and never a Python traceback.
"""
import json, os, re, stat, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
with open(os.path.join(ROOT, "internal/brand/brand.go"), encoding="utf-8") as _fh:
    NAME = re.search(r'^const Name = "(.*)"', _fh.read(), re.M).group(1)

sys.path.insert(0, HERE)
import agent_setup


FAKE_CLI = r'''#!/usr/bin/env python3
import json, os, signal, sys

log_path = os.environ["FAKE_LOG"]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")

args = sys.argv[1:]
mode = os.environ.get("FAKE_MODE", "no_wall_fail")

if not args:
    sys.exit(0)

if args[0] == "new":
    if "--json" in args and "--detach" not in args:
        sys.stderr.write(json.dumps({"error": {"code": "usage", "kind": "usage", "message": "needs --detach"}}) + "\n")
        sys.exit(2)
    if "--wall" not in args and "--downgrade" not in args and mode in ("no_wall_fail", "doctor_no_wall_fail"):
        sys.stderr.write('ci can run only wall "none"; running without a sandbox needs --downgrade\n')
        sys.stderr.write("Try: %s new ci --wall none --downgrade (records a downgrade)\n" % os.environ["FAKE_BRAND"])
        sys.exit(5)
    if "--wall" in args and "process" in args:
        sys.stderr.write("host is draining\n")
        sys.exit(1)
    sys.stderr.write("simulated start failure\n")
    sys.exit(1)

if args[:2] == ["host", "doctor"] and "--json" in args:
    if mode == "doctor_no_wall_fail":
        doc = {
            "checks": [
                {"name": "session sockets", "ok": False, "detail": "weak (no systemd)", "fix": "use systemd"},
                {"name": "systemd user manager", "ok": False},
            ],
            "agent_checks": [{"kind": "claude", "installed": False, "on_path": False, "login": "unknown"}],
            "health": [{"id": "drain", "severity": "blocks_new"}],
            "walls": [{"driver": "bwrap", "level": "process", "ok": False, "reason": "not installed"}],
        }
    elif mode == "walled_fail":
        doc = {
            "checks": [
                {"name": "session sockets", "ok": False, "detail": "weak (no systemd)", "fix": "use systemd"},
                {"name": "systemd user manager", "ok": False},
            ],
            "agent_checks": [{"kind": "claude", "installed": False, "on_path": False, "login": "unknown"}],
            "health": [{"id": "drain", "severity": "blocks_new"}],
            "walls": [{"driver": "bwrap", "level": "process", "ok": True}],
        }
    else:
        doc = {
            "checks": [
                {"name": "session sockets", "ok": False, "detail": "weak (no systemd)", "fix": "use systemd"},
                {"name": "systemd user manager", "ok": False},
            ],
            "agent_checks": [{"kind": "claude", "installed": False, "on_path": False, "login": "unknown"}],
            "health": [{"id": "drain", "severity": "blocks_new"}],
            "walls": [{"driver": "bwrap", "level": "process", "ok": False}],
        }
    sys.stdout.write(json.dumps(doc) + "\n")
    sys.exit(0)

if args[:2] == ["host", "set"]:
    sys.exit(0)

if args[:2] == ["host", "alerts"]:
    sub = args[2] if len(args) > 2 else ""
    if sub == "set":
        sys.stdout.write("Alerts are on.\n")
    elif sub == "test":
        sys.stderr.write("✓ command\n")
    elif sub == "log":
        sys.stdout.write("needs_input\nfailed\n")
    elif sub == "off":
        sys.stderr.write("Alerts are off.\n")
    else:
        sys.stdout.write("Alerts are off.\n")
    sys.exit(0)

if args[0] == "ls":
    sys.stdout.write(json.dumps([{"host": "ci", "sessions": []}]) + "\n")
    sys.exit(0)

if args[0] == "setup":
    if args == ["setup"]:
        if sys.stdin.isatty():
            sys.stdout.write("Pick one [1-3]: ")
            sys.stdout.flush()
            try:
                b = sys.stdin.read(1)
                if b == "\x03":
                    sys.stdout.write("\nCancelled. Nothing changed.\n")
                    sys.exit(130)
            except KeyboardInterrupt:
                sys.stdout.write("\nCancelled. Nothing changed.\n")
                sys.exit(130)
            sys.exit(130)
        sys.stderr.write("needs a terminal\nTry: pass --yes\n")
        sys.exit(4)
    if "no-such-agent" in args:
        sys.stderr.write('no agent called "no-such-agent"\n')
        sys.exit(3)
    sys.stderr.write("simulated setup skip\n")
    sys.exit(1)

if args[0] in ("kill", "rm"):
    sys.exit(0)

sys.exit(0)
'''


FAKE_DOCKER = r'''#!/bin/sh
# Minimal fake docker for offline run.py tests.
# Args look like: exec -i [-u user] <container> sh -lc "<cmd>"
cmd=""
for a in "$@"; do
    cmd="$a"
done
case "$cmd" in
    *"command -v git"*) exit 1 ;;
    *"command -v python3"*) exit 1 ;;
    *"stat -c %a"*) echo "600"; exit 0 ;;
    *"drain.log"*)
        printf '{"action":"drain","reason":"e2e"}\n{"action":"undrain","previous_reason":"e2e"}\n'
        exit 0 ;;
    *"e2e-alerts.jsonl"*)
        printf '{"event":"test"}\n'
        exit 0 ;;
    *) exit 0 ;;
esac
'''


class RunPyOfflineTest(unittest.TestCase):
    def _run_suite(self, wall_floor, mode):
        tmp = tempfile.mkdtemp(prefix="e2e-run-test-")
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", tmp], check=False))
        bindir = os.path.join(tmp, "bin")
        cfgdir = os.path.join(tmp, "config", NAME)
        statedir = os.path.join(tmp, "state")
        os.makedirs(bindir)
        os.makedirs(cfgdir)
        os.makedirs(statedir)

        fake_cli = os.path.join(bindir, "fake-cli")
        with open(fake_cli, "w", encoding="utf-8") as fh:
            fh.write(FAKE_CLI)
        os.chmod(fake_cli, os.stat(fake_cli).st_mode | stat.S_IXUSR)

        fake_docker = os.path.join(bindir, "docker")
        with open(fake_docker, "w", encoding="utf-8") as fh:
            fh.write(FAKE_DOCKER)
        os.chmod(fake_docker, os.stat(fake_docker).st_mode | stat.S_IXUSR)

        hosts_toml = os.path.join(cfgdir, "hosts.toml")
        lines = ['[[host]]', 'name = "ci"']
        if wall_floor is not None:
            lines.append('wall_floor = %s' % json.dumps(wall_floor))
        lines += ['[host.machine]', 'provider = "docker"', 'id = "fake-ci"', 'user = "dev"']
        with open(hosts_toml, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

        log_path = os.path.join(tmp, "calls.jsonl")
        env = dict(os.environ)
        env.update({
            "PATH": bindir + os.pathsep + env.get("PATH", ""),
            "XDG_CONFIG_HOME": os.path.join(tmp, "config"),
            "XDG_STATE_HOME": statedir,
            "E2E_HOST": "ci",
            "FAKE_LOG": log_path,
            "FAKE_MODE": mode,
            "FAKE_BRAND": NAME,
        })
        env.pop("E2E_ONLY", None)
        r = subprocess.run([sys.executable, os.path.join(HERE, "run.py"), fake_cli],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        calls = []
        if os.path.exists(log_path):
            with open(log_path, encoding="utf-8") as fh:
                calls = [json.loads(line) for line in fh if line.strip()]
        return r, calls

    def test_no_wall_floor_checks_refusal_adds_downgrade_and_no_traceback(self):
        r, calls = self._run_suite("none", "no_wall_fail")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback (most recent call last):", r.stdout + r.stderr)
        self.assertIn("PASS new without --downgrade on a no-wall host fails with exit 5 and a Try: hint", r.stdout)
        self.assertIn("FAIL reconnect: e2e-counter: session did not start (missing session ID)", r.stdout)
        self.assertIn("RESULT ", r.stdout)

        new_calls = [c for c in calls if c and c[0] == "new"]
        # Refusal check ran without --downgrade.
        refuse = [c for c in new_calls if "e2e-refuse" in c]
        self.assertEqual(len(refuse), 1)
        self.assertNotIn("--downgrade", refuse[0])
        # Ordinary starts on a no-wall host pass --wall none --downgrade.
        for name in ("e2e-json", "e2e-attach", "e2e-counter", "e2e-fullscreen"):
            matched = [c for c in new_calls if name in c]
            self.assertTrue(matched, f"expected new call for {name}, got {new_calls}")
            self.assertIn("--wall", matched[0], f"{name}: {matched[0]}")
            self.assertIn("none", matched[0], f"{name}: {matched[0]}")
            self.assertIn("--downgrade", matched[0], f"{name}: {matched[0]}")

    def test_unpinned_no_wall_falls_back_to_host_doctor(self):
        r, calls = self._run_suite(None, "doctor_no_wall_fail")
        self.assertNotIn("Traceback (most recent call last):", r.stdout + r.stderr)
        self.assertIn("PASS new without --downgrade on a no-wall host fails with exit 5 and a Try: hint", r.stdout)
        new_calls = [c for c in calls if c and c[0] == "new"]
        json_calls = [c for c in new_calls if "e2e-json" in c]
        self.assertEqual(len(json_calls), 1)
        self.assertIn("--downgrade", json_calls[0])

    def test_walled_host_keeps_starts_walled(self):
        r, calls = self._run_suite("process", "walled_fail")
        self.assertNotIn("Traceback (most recent call last):", r.stdout + r.stderr)
        self.assertNotIn("new without --downgrade on a no-wall host", r.stdout)
        new_calls = [c for c in calls if c and c[0] == "new"]
        self.assertFalse(any("e2e-refuse" in c for c in new_calls))
        for name in ("e2e-json", "e2e-attach", "e2e-counter", "e2e-fullscreen"):
            matched = [c for c in new_calls if name in c]
            self.assertTrue(matched, f"expected new call for {name}")
            self.assertNotIn("--downgrade", matched[0], f"walled host start should not downgrade: {matched[0]}")


class AgentSetupWallFlagsTest(unittest.TestCase):
    def test_wall_flags_skipped_when_explicit_wall_present(self):
        c = agent_setup.Ctx(wall_flags=lambda: ("--wall", "none", "--downgrade"))
        self.assertEqual(agent_setup._wall_flags(c, ["--name", "x"]), ("--wall", "none", "--downgrade"))
        self.assertEqual(agent_setup._wall_flags(c, ["--wall", "process"]), ())
        self.assertEqual(agent_setup._wall_flags(c, ["--wall=none"]), ())
        self.assertEqual(agent_setup._wall_flags(agent_setup.Ctx(), ["--name", "x"]), ())


if __name__ == "__main__":
    unittest.main()
