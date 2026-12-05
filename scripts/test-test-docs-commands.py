"""Offline tests of scripts/test-docs-commands.py with a fake host binary.

Runs scripts/test-docs-commands.py as a real subprocess against tiny temporary
docs trees and a stateful fake client binary (no SSH, no network).
"""
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "test-docs-commands.py"


def brand_name():
    text = (ROOT / "internal" / "brand" / "brand.go").read_text(encoding="utf-8")
    m = re.search(r'^const Name = "(.*)"', text, re.M)
    if not m:
        raise RuntimeError("brand name not found")
    return m.group(1)


FAKE_CLIENT = """#!{python}
import json
import os
from pathlib import Path
import sys
import time

state_path = Path(os.environ["FAKE_STATE"])
log_path = Path(os.environ["FAKE_LOG"])
cfg_dir = Path(os.environ["XDG_CONFIG_HOME"])
hosts_file = cfg_dir / "hosts.json"


def load_state():
    return json.loads(state_path.read_text(encoding="utf-8"))


def save_state(st):
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(st), encoding="utf-8")
    tmp.replace(state_path)


def load_hosts():
    if not hosts_file.exists():
        return []
    return json.loads(hosts_file.read_text(encoding="utf-8"))


def save_hosts(hosts):
    hosts_file.parent.mkdir(parents=True, exist_ok=True)
    hosts_file.write_text(json.dumps(hosts), encoding="utf-8")


def record(args):
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(args) + "\\n")


def main():
    args = sys.argv[1:]
    record(args)
    if "--help" in args:
        print("usage ok")
        return 0

    st = load_state()

    if args[:2] == ["host", "add"]:
        host = args[2]
        hosts = load_hosts()
        if host not in hosts:
            hosts.append(host)
            save_hosts(hosts)
        return 0

    if args[:2] == ["host", "rm"]:
        host = args[2]
        hosts = [h for h in load_hosts() if h != host]
        save_hosts(hosts)
        return 0

    if args[:1] == ["ls"] and "--json" in args:
        host = args[args.index("--host") + 1]
        if st.get("fail_ls"):
            print("error: ls failed", file=sys.stderr)
            return 1
        if host not in load_hosts():
            print(f"error: no host named {{host}}", file=sys.stderr)
            return 1
        print(json.dumps([{{"host": host, "sessions": st["sessions"]}}]))
        return 0

    if args[:1] == ["new"]:
        name = "unnamed"
        if "--name" in args:
            name = args[args.index("--name") + 1]
        if name == "fail-now":
            print("error: simulated failure", file=sys.stderr)
            return 1
        if name == "wait-signal":
            ready = os.environ.get("FAKE_READY_FILE")
            if ready:
                Path(ready).write_text("ready\\n", encoding="utf-8")
            time.sleep(30)
            return 0
        seq = st["next_id"]
        st["next_id"] = seq + 1
        sid = f"new{{seq:05d}}"
        st["sessions"].append({{"id": sid, "name": name}})
        if name == "with-child":
            cseq = st["next_id"]
            st["next_id"] = cseq + 1
            st["sessions"].append({{"id": f"cld{{cseq:05d}}", "name": "child", "sandbox_of": sid}})
        save_state(st)
        print(f"Started {{sid}}")
        return 0

    if args[:1] == ["rm"]:
        if "-y" not in args:
            print("error: rm requires -y", file=sys.stderr)
            return 4
        if st.get("fail_rm"):
            print("error: simulated rm failure", file=sys.stderr)
            return 1
        addr = [a for a in args[1:] if not a.startswith("-")][0]
        if "/" not in addr:
            print("error: expected host/id", file=sys.stderr)
            return 2
        _, ref = addr.split("/", 1)
        # Strict ID matching: only match session['id'], never session['name'].
        match = next((s for s in st["sessions"] if s["id"] == ref), None)
        if match is None:
            print(f"error: session {{ref}} not found", file=sys.stderr)
            return 3
        st["sessions"] = [
            s for s in st["sessions"]
            if s["id"] != ref and s.get("sandbox_of") != ref
        ]
        save_state(st)
        print(f"Deleted {{ref}}")
        return 0

    return 0


sys.exit(main())
"""


class TestDocsCommandsCleanup(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="test-docs-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.name = brand_name()
        self.docs_root = self.root / "repo"
        (self.docs_root / "docs" / "tutorials").mkdir(parents=True)
        (self.docs_root / "docs" / "how-to").mkdir(parents=True)
        self.state_path = self.root / "state.json"
        self.log_path = self.root / "calls.jsonl"
        self.log_path.write_text("", encoding="utf-8")
        self.fake_bin = self.root / self.name
        self.fake_bin.write_text(FAKE_CLIENT.format(python=sys.executable), encoding="utf-8")
        self.fake_bin.chmod(stat.S_IRWXU)

    def write_doc(self, rel, body):
        p = self.docs_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")

    def write_state(self, sessions, fail_ls=False, fail_rm=False):
        self.state_path.write_text(
            json.dumps({"sessions": sessions, "next_id": 1, "fail_ls": fail_ls, "fail_rm": fail_rm}),
            encoding="utf-8",
        )

    def read_state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def read_calls(self):
        lines = [line for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [json.loads(line) for line in lines]

    def base_env(self, host=None, extra=None):
        env = dict(os.environ)
        for key in ("DOCS_HOST", "DOCS_HOST_TARGET", "DOCS_HOST_SSH_CONFIG"):
            env.pop(key, None)
        env["DOCS_ROOT"] = str(self.docs_root)
        env["FAKE_STATE"] = str(self.state_path)
        env["FAKE_LOG"] = str(self.log_path)
        if host is not None:
            env["DOCS_HOST"] = host
        if extra:
            env.update(extra)
        return env

    def extract_removed_tmp(self, output):
        m = re.search(r"docs cleanup: removed temporary folder (\S+)", output)
        self.assertIsNotNone(m, f"missing temp folder cleanup line in:\n{output}")
        return Path(m.group(1))

    def test_help_mode_removes_temp_folder(self):
        self.write_state([])
        self.write_doc("docs/tutorials/a.md", f"# A\n\n```sh\n{self.name} version\n```\n")
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists(), f"temp folder leaked: {removed_tmp}")

    def test_removes_only_created_sessions_by_id_and_preserves_others(self):
        preexisting = [
            {"id": "orig1111", "name": "auth-fix"},
            {"id": "orig2222", "name": "owner-work"},
        ]
        self.write_state(preexisting)
        self.write_doc(
            "docs/tutorials/a.md",
            "# A\n\n```sh\n"
            f"{self.name} new my-server --name auth-fix --detach\n"
            f"{self.name} new my-server --name first --detach\n"
            "```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read_state()["sessions"], preexisting)

        rm_calls = [c for c in self.read_calls() if c[:1] == ["rm"]]
        self.assertEqual(
            rm_calls,
            [
                ["rm", "-y", "fake-host/new00001"],
                ["rm", "-y", "fake-host/new00002"],
            ],
        )
        self.assertIn("docs cleanup: removed 2 session(s) on fake-host: new00001, new00002", r.stdout)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())

    def test_cleanup_runs_when_doc_command_fails(self):
        preexisting = [{"id": "orig1111", "name": "keep-me"}]
        self.write_state(preexisting)
        self.write_doc(
            "docs/tutorials/a.md",
            "# A\n\n```sh\n"
            f"{self.name} new my-server --name auth-fix --detach\n"
            f"{self.name} new my-server --name fail-now --detach\n"
            "```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.read_state()["sessions"], preexisting)
        self.assertIn("docs cleanup: removed 1 session(s) on fake-host: new00001", r.stdout)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())

    def test_cleanup_runs_on_sigterm_interrupt(self):
        preexisting = [{"id": "orig1111", "name": "keep-me"}]
        self.write_state(preexisting)
        ready_file = self.root / "ready"
        self.write_doc(
            "docs/tutorials/a.md",
            "# A\n\n```sh\n"
            f"{self.name} new my-server --name auth-fix --detach\n"
            f"{self.name} new my-server --name wait-signal --detach\n"
            "```\n",
        )
        proc = subprocess.Popen(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host", extra={"FAKE_READY_FILE": str(ready_file)}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            while not ready_file.exists():
                self.assertIsNone(proc.poll(), "script exited before reaching wait-signal")
                if time.monotonic() > deadline:
                    self.fail("timed out waiting for fake command to start")
                time.sleep(0.05)
            proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
        self.assertEqual(self.read_state()["sessions"], preexisting)
        self.assertIn("docs cleanup: removed 1 session(s) on fake-host: new00001", stdout)
        removed_tmp = self.extract_removed_tmp(stdout)
        self.assertFalse(removed_tmp.exists())

    def test_cleanup_survives_host_rm_in_docs(self):
        preexisting = [{"id": "orig1111", "name": "keep-me"}]
        self.write_state(preexisting)
        self.write_doc(
            "docs/tutorials/a.md",
            "# A\n\n```sh\n"
            f"{self.name} new my-server --name auth-fix --detach\n"
            f"{self.name} host rm my-server\n"
            "```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read_state()["sessions"], preexisting)
        self.assertIn("docs cleanup: removed 1 session(s) on fake-host: new00001", r.stdout)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())

    def test_cleanup_deletes_primary_before_child_and_tolerates_cascaded_child(self):
        self.write_state([])
        self.write_doc(
            "docs/tutorials/a.md",
            f"# A\n\n```sh\n{self.name} new my-server --name with-child --detach\n```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read_state()["sessions"], [])
        self.assertIn("new00001", r.stdout)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())

    def test_fails_closed_if_baseline_ls_fails(self):
        self.write_state([], fail_ls=True)
        self.write_doc(
            "docs/tutorials/a.md",
            f"# A\n\n```sh\n{self.name} new my-server --name should-not-run --detach\n```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        new_calls = [c for c in self.read_calls() if c[:1] == ["new"]]
        self.assertEqual(new_calls, [], "must not run doc commands if baseline snapshot fails")
        self.assertIn("could not snapshot sessions on fake-host", r.stderr)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())

    def test_cleanup_failure_exits_nonzero_with_try_hint(self):
        self.write_state([], fail_rm=True)
        self.write_doc(
            "docs/tutorials/a.md",
            f"# A\n\n```sh\n{self.name} new my-server --name stuck --detach\n```\n",
        )
        r = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.fake_bin)],
            env=self.base_env(host="fake-host"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("failed to remove fake-host/new00001", r.stderr)
        self.assertIn("Try:", r.stderr)
        removed_tmp = self.extract_removed_tmp(r.stdout)
        self.assertFalse(removed_tmp.exists())


class TestHelpArgs(unittest.TestCase):
    """--help goes where the client reads it: right after `run`, whose words
    after the agent's name are the agent's, or before `--`."""

    def load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("docs_commands", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_help_args(self):
        help_args = self.load().help_args
        self.assertEqual(help_args(["b", "ls", "--host", "box"]), ["b", "ls", "--host", "box", "--help"])
        self.assertEqual(help_args(["b", "run", "--host", "box", "claude", "-p", "x"]),
                         ["b", "run", "--help", "--host", "box", "claude", "-p", "x"])
        self.assertEqual(help_args(["b", "new", "box", "--", "htop"]), ["b", "new", "box", "--help", "--", "htop"])


if __name__ == "__main__":
    unittest.main()
