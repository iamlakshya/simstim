"""End-to-end checks for the guided setup (`setup`): a run with flags and no
terminal against the test host, the refusals that come before anything
changes, and Ctrl+C at a question.

run.py calls run() with its helpers; `E2E_ONLY=guided-setup just e2e` runs
only these. They use a throwaway client config with a copy of hosts.toml, so
the user's own files are never changed. They install no agent and start no
login: `--agents shell` installs nothing.
"""
import json, os, re, shutil, subprocess, tempfile


class Ctx:
    """What the checks need from run.py."""
    def __init__(self, **kw):
        self.__dict__.update(kw)


def run(c):
    tmp = tempfile.mkdtemp(prefix="e2e-guided-")
    cfg = os.path.join(tmp, "config", c.NAME)
    os.makedirs(cfg)
    real_dir = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), c.NAME)
    shutil.copy(os.path.join(real_dir, "hosts.toml"), cfg)
    pin = os.path.join(real_dir, "ssh", "known_hosts-" + c.HOST)
    if os.path.exists(pin):
        os.makedirs(os.path.join(cfg, "ssh"), exist_ok=True)
        shutil.copy(pin, os.path.join(cfg, "ssh"))
    envx = dict(os.environ, **c.env)
    envx.update(XDG_CONFIG_HOME=os.path.join(tmp, "config"), XDG_STATE_HOME=os.path.join(tmp, "state"))
    try:
        with_flags(c, envx, tmp)
        refusals(c, envx)
        stop(c, envx)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def names(c, envx):
    r = subprocess.run([c.cli, "ls", "--json", "--host", c.HOST], env=envx, capture_output=True, text=True, timeout=60)
    return {s["name"] for h in json.loads(r.stdout or "[]") for s in (h.get("sessions") or [])}


def with_flags(c, envx, tmp):
    before = names(c, envx)
    r = subprocess.run([c.cli, "setup", "--host", c.HOST, "--agents", "shell", "--yes", "--no-login"],
                       cwd=tmp, env=envx, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    out = r.stdout + r.stderr  # the setup talks on stderr
    if not c.ok(r.returncode == 0 and ("Done. %s is ready." % c.HOST) in out,
                "guided: setup --host --agents shell --yes --no-login finishes (exit %d)" % r.returncode):
        print(out[-1500:], r.stderr[-500:])
        return
    c.ok("Connecting to %s" % c.HOST in out and "Agents on %s" % c.HOST in out,
         "guided: it connects the host, then shows the agent checklist")
    is_walled = "Walled sessions (floor:" in out
    if is_walled:
        c.ok(re.search(r"  [✓!?✕] Claude Code ", out) and "no host install is needed." in out,
             "guided: the checklist shows pinned walled agents with no host install needed")
        c.ok("no host install is needed." in out and "Installing " not in out,
             "guided: --agents shell installs nothing")
    else:
        c.ok(re.search(r"\[[x ]\] Claude Code", out) and "Best effort, kept working by contributors:" in out,
             "guided: the checklist has the first-class agents, and the best-effort ones marked")
        c.ok("Nothing to install." in out and "Install" not in out.split("Nothing to install.")[1].split("Done.")[0],
             "guided: --agents shell installs nothing")
    c.ok("Log in now?" not in out and "Type the numbers" not in out and "[y/N]" not in out,
         "guided: with flags and no terminal it asks nothing")
    c.ok(re.search(r"Start your first session:\n\n    %s (?:run --host|new) %s" % (re.escape(c.NAME), re.escape(c.HOST)), out),
         "guided: it ends with the command for the first session")
    summary_area = out.split("Agents on")[1] if "Agents on" in out else out
    c.ok(re.search(r"  [✓!?✕] Claude Code ", summary_area),
         "guided: the summary gives Claude Code's state on the host")
    new = [n for n in names(c, envx) - before if n.startswith(("install-", "login-"))]
    c.ok(not new, "guided: no installer or login session was started (%s)" % ", ".join(sorted(new)))


def refusals(c, envx):
    r = subprocess.run([c.cli, "setup"], env=envx, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    c.ok(r.returncode == 4 and "Try:" in r.stderr and "--yes" in r.stderr,
         "guided: with no terminal and no flags, setup refuses with exit code 4 and says which flags to pass")
    r = subprocess.run([c.cli, "setup", "--host", c.HOST, "--agents", "no-such-agent", "--yes"],
                       env=envx, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    c.ok(r.returncode == 3 and 'no agent called "no-such-agent"' in r.stderr and "Connecting" not in r.stdout + r.stderr,
         "guided: an unknown agent is refused before anything runs")


def stop(c, envx):
    t = c.Term([c.cli, "setup"], env=envx)
    asked = t.wait_for(rb"Pick one \[1-\d\]: ", 60)
    t.send(b"\x03")  # Ctrl+C, as the terminal sends it
    code = t.exit_code(30)
    c.ok(asked and code == 130 and b"Cancelled. Nothing changed." in t.buf,
         "guided: Ctrl+C at the first question stops, and says nothing was changed (exit %s)" % code)
