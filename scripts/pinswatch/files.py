"""The files that the pins watch reads: the pins, and the verdicts (spec 19.5)."""
import re

from pinswatch.transport import Problem, clean

try:
    import tomllib
except ImportError:  # Python before 3.11
    tomllib = None

ZON = "vt/build.zig.zon"
LOCK = "guest/supply.lock"
AGENTS = "internal/agents/releases.toml"
REVIEWED = "scripts/pins-watch-reviewed.toml"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
SRI512 = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
HTTPS = re.compile(r"https://[^\s]+")
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
NPM_PKG = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
TAG_FORM = re.compile(r"[A-Za-z0-9._/-]*\{version\}[A-Za-z0-9._/-]*")
REF = re.compile(r"[!-~]{1,200}")  # printable ASCII with no space, as a tag name is
# How the packages of Ghostty's advisories map to its release tags (spec 19.5, the tag rule).
GHOSTTY_TAGS = {"ghostty": "v{version}", "libghostty-vt": "vt-{version}"}
NOT_UTF8 = "Save the file as UTF-8"


class Pin:
    def __init__(self, name, commit, repo, watch, source, ref=None, tags=None,
                 package=None, version=None, upstream_url=None):
        self.name, self.commit, self.repo, self.watch, self.source = name, commit, repo, watch, source
        self.ref, self.tags = ref, tags or {}
        self.package, self.version, self.upstream_url = package, version, upstream_url
        self.short = commit[:8] if commit else (version or "")
        self.verdict_key = commit or version or ""

    def move(self, fix):
        where = "(vt/README.md)" if self.source == ZON else f"in {self.source}"
        return f"Move the pin past {fix} {where}"

    def tag_form(self, package):
        """The form of the release tags of an advisory's package, such as "v{version}", or None."""
        return self.tags.get(package.lower(), self.tags.get("*"))


def read_toml(root, name):
    if tomllib is None:
        raise Problem("pins-watch needs Python 3.11 or later, for tomllib.", "Install Python 3.11 or later")
    try:
        with open(root / name, "rb") as source:
            return tomllib.load(source)
    except OSError as error:
        raise Problem(f"{name}: cannot read it: {clean(error.strerror or error)}.",
                      "Restore the file from git, with its header (spec 19.5)") from None
    except UnicodeDecodeError:
        raise Problem(f"{name}: cannot read it: it is not UTF-8 text.", NOT_UTF8) from None
    except tomllib.TOMLDecodeError as error:
        raise Problem(f"{name}: not valid TOML: {clean(error)}.", "Fix the line that the message names") from None


def zig_code(text):
    """Zig source without its // comments. A // inside a string stays."""
    out, i, in_string = [], 0, False
    while i < len(text):
        if in_string:
            step = 2 if text[i] == "\\" else 1
            in_string = text[i] not in '"\n'
            out.append(text[i:i + step])
            i += step
        elif text.startswith("//", i) or text.startswith("\\\\", i):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            if text[i] == "\\":  # a line of a multi-line string, which keeps its text
                out.append(text[i:end])
            i = end
        else:
            in_string = text[i] == '"'
            out.append(text[i])
            i += 1
    return "".join(out)


def ghostty_pin(root):
    """The Ghostty commit, from the URL of the active .ghostty dependency."""
    problem = Problem(f"Could not find the Ghostty commit in {ZON}.",
                      "Keep the dependency's URL in the form …/archive/<commit>.tar.gz")
    try:
        code = zig_code((root / ZON).read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise Problem(f"{ZON}: cannot read it: it is not UTF-8 text.", NOT_UTF8 + ", as Zig needs") from None
    except OSError:
        raise problem from None
    start = code.find(".dependencies")
    block = re.search(r"\.ghostty\s*=\s*\.\{(.*?)\}", code[max(start, 0):], re.DOTALL)
    url = block and re.search(r'\.url\s*=\s*"([^"]*)"', block.group(1))
    commit = url and re.search(r"/archive/([0-9a-f]{40})\.tar\.gz$", url.group(1))
    if not commit:
        raise problem
    return Pin("ghostty", commit.group(1), "ghostty-org/ghostty", "github", ZON, tags=GHOSTTY_TAGS)


def lock_pin(entry, index):
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise Problem(f"{LOCK}: pin {index} has no name.", 'Add a short name, such as name = "cloud-hypervisor"')
    if not NAME.fullmatch(name):
        raise Problem(f'{LOCK}: the pin name "{clean(name, 64)}" is not a short name.',
                      'Use lower-case letters, digits, dots and dashes, such as name = "cloud-hypervisor"')
    label = f'{LOCK}: the pin "{name}"'
    for key, hint in (("ref", 'Add the tag of its commit, such as ref = "v54.0"'),
                      ("commit", "Add the 40-character commit of its ref")):
        if not isinstance(entry.get(key), str) or not entry[key]:
            raise Problem(f"{label} has no {key}.", hint)
    if not REF.fullmatch(entry["ref"]):
        raise Problem(f"{label} has a ref with a space, or a character that is not printable ASCII.",
                      "Set ref to the tag name, as git shows it")
    if not HEX40.fullmatch(entry["commit"]):
        raise Problem(f"{label} has a commit that is not 40 lower-case hex characters.",
                      "Add the 40-character commit of its ref")
    watch = entry.get("watch", "github")
    if watch not in ("github", "osv"):
        raise Problem(f"{label} has watch = {clean(repr(watch), 40)}.", 'Use watch = "github" or watch = "osv"')
    repo = entry.get("repo")
    if watch == "github" and (not isinstance(repo, str) or not REPO.fullmatch(repo)):
        raise Problem(f"{label} has no repo.", 'Add its GitHub repository, such as repo = "owner/name", or set watch = "osv"')
    tag = entry.get("tag", "v{version}")
    if not isinstance(tag, str) or not TAG_FORM.fullmatch(tag):
        raise Problem(f"{label} has a tag form that is not a tag name with {{version}} in it.",
                      'Use a form such as tag = "v{version}", or leave tag out')
    return Pin(name, entry["commit"], repo if watch == "github" else None, watch, LOCK,
               ref=entry["ref"], tags={"*": tag})


def lock_pins(root):
    """The pins of guest/supply.lock, and a Problem for each bad one."""
    data = read_toml(root, LOCK)
    if data.get("version") != 1:
        raise Problem(f"{LOCK}: version {clean(repr(data.get('version')), 40)} is not known.",
                      "Set version = 1, or update scripts/pins-watch.py")
    entries = data.get("pin", [])
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise Problem(f"{LOCK}: pin is not a list of [[pin]] tables.", "Write each pin as a [[pin]] table (spec 19.5)")
    pins, problems, taken = [], [], {"ghostty"}
    for index, entry in enumerate(entries, 1):
        try:
            pin = lock_pin(entry, index)
            if pin.name in taken:
                raise Problem(f'{LOCK}: two pins are named "{pin.name}".', "Give each pin its own name")
            taken.add(pin.name)
            pins.append(pin)
        except Problem as problem:
            problems.append(problem)
    return pins, problems


def _check_agent_asset(label, target, asset, fmt):
    if not isinstance(asset, dict):
        raise Problem(f"{label} has no {target} table.", f"Add url, sha256 and size for {target}")
    url = asset.get("url")
    if not isinstance(url, str) or not HTTPS.fullmatch(url):
        raise Problem(f"{label} ({target}) has a URL that is not HTTPS.", "Use an https:// release URL")
    sha = asset.get("sha256")
    if not isinstance(sha, str) or not HEX64.fullmatch(sha):
        raise Problem(f"{label} ({target}) has a sha256 that is not 64 lower-case hex characters.",
                      "Set sha256 to the artefact's 64-character lower-case SHA-256 hex digest")
    size = asset.get("size")
    if type(size) is not int or size <= 0:
        raise Problem(f"{label} ({target}) has an invalid size.", "Set size to the artefact's exact byte length")
    integrity = asset.get("integrity")
    if fmt == "npm" and (not isinstance(integrity, str) or not SRI512.fullmatch(integrity)):
        raise Problem(f"{label} ({target}) has no valid sha512 integrity.",
                      'Set integrity to the npm tarball\'s "sha512-..." SRI digest')
    if integrity is not None and (not isinstance(integrity, str) or not SRI512.fullmatch(integrity)):
        raise Problem(f"{label} ({target}) has an invalid integrity digest.",
                      'Set integrity to a valid "sha512-..." base64 digest, or remove it')
    if fmt == "tar.gz":
        member = asset.get("archive_member")
        if not isinstance(member, str) or not member.strip():
            raise Problem(f"{label} ({target}) has no archive_member.", "Set archive_member to the binary path inside the tar.gz")
    if fmt == "npm":
        entry = asset.get("entrypoint")
        if not isinstance(entry, str) or not entry.startswith("package/") or len(entry) <= len("package/"):
            raise Problem(f"{label} ({target}) has an invalid entrypoint.", 'Set entrypoint to the executable inside package/, such as "package/bundle/gemini.js"')


def agent_pin(entry, index):
    kind = entry.get("kind")
    if not isinstance(kind, str) or not kind:
        raise Problem(f"{AGENTS}: agent {index} has no kind.", 'Add kind = "claude" matching internal/agents.Table')
    if not NAME.fullmatch(kind):
        raise Problem(f'{AGENTS}: the agent kind "{clean(kind, 64)}" is not a short name.',
                      'Use lower-case letters, digits, dots and dashes matching internal/agents.Table')
    label = f'{AGENTS}: the agent "{kind}"'
    version = entry.get("version")
    if not isinstance(version, str) or not version or not REF.fullmatch(version):
        raise Problem(f"{label} has no valid version.", 'Set version to the pinned upstream release, such as version = "2.1.326"')
    fmt = entry.get("format")
    if fmt not in ("binary", "tar.gz", "npm"):
        raise Problem(f"{label} has format = {clean(repr(fmt), 40)}.", 'Use format = "binary", "tar.gz" or "npm"')
    binary = entry.get("binary")
    if not isinstance(binary, str) or not binary or not REF.fullmatch(binary):
        raise Problem(f"{label} has no binary name.", 'Set binary to the executable name, such as binary = "claude"')
    if fmt == "npm":
        _check_agent_asset(label, "tarball", entry.get("tarball"), fmt)
    else:
        platforms = entry.get("platforms")
        if not isinstance(platforms, dict):
            raise Problem(f"{label} has no platforms table.", 'Add [agent.platforms."linux/amd64"] and [agent.platforms."linux/arm64"]')
        for arch in ("linux/amd64", "linux/arm64"):
            _check_agent_asset(label, arch, platforms.get(arch), fmt)

    watch = entry.get("watch", "github")
    if watch not in ("github", "npm", "osv"):
        raise Problem(f"{label} has watch = {clean(repr(watch), 40)}.", 'Use watch = "github", "npm" or "osv"')
    pkg = entry.get("package")
    if pkg is not None and (not isinstance(pkg, str) or not NPM_PKG.fullmatch(pkg)):
        raise Problem(f"{label} has an invalid package name.", 'Set package to the npm package name, such as "@google/gemini-cli"')
    upstream = entry.get("upstream_url")
    if upstream is not None and (not isinstance(upstream, str) or not HTTPS.fullmatch(upstream)):
        raise Problem(f"{label} has an upstream_url that is not HTTPS.", "Set upstream_url to an https:// URL or omit it")
    repo, ref, commit, tag = None, None, None, "v{version}"
    if watch == "github":
        repo = entry.get("repo")
        if not isinstance(repo, str) or not REPO.fullmatch(repo):
            raise Problem(f"{label} has no repo.", 'Add repo = "owner/name", or set watch = "npm"')
        for key, hint in (("ref", 'Add the release tag, such as ref = "v1.0.0"'),
                          ("commit", "Add the 40-character commit of its ref")):
            if not isinstance(entry.get(key), str) or not entry[key]:
                raise Problem(f"{label} has no {key}.", hint)
        ref, commit = entry["ref"], entry["commit"]
        if not REF.fullmatch(ref):
            raise Problem(f"{label} has a ref with a space, or a character that is not printable ASCII.",
                          "Set ref to the tag name, as git shows it")
        if not HEX40.fullmatch(commit):
            raise Problem(f"{label} has a commit that is not 40 lower-case hex characters.",
                          "Add the 40-character commit of its ref")
        tag = entry.get("tag", "v{version}")
        if not isinstance(tag, str) or not TAG_FORM.fullmatch(tag):
            raise Problem(f"{label} has a tag form that is not a tag name with {{version}} in it.",
                          'Use a form such as tag = "v{version}", or leave tag out')
    elif watch == "npm":
        if not pkg:
            raise Problem(f"{label} has no package.", 'Set package to the npm package name, such as package = "@anthropic-ai/claude-code"')
    else:
        commit = entry.get("commit")
        if not isinstance(commit, str) or not HEX40.fullmatch(commit):
            raise Problem(f"{label} has a commit that is not 40 lower-case hex characters.",
                          "Add the 40-character commit, or set watch = \"npm\"")
    return Pin(kind, commit, repo, watch, AGENTS, ref=ref, tags={"*": tag},
               package=pkg, version=version, upstream_url=upstream)


def agent_pins(root, taken=None):
    """The pinned agent releases of internal/agents/releases.toml, and a Problem for each bad one."""
    data = read_toml(root, AGENTS)
    if data.get("version") != 1:
        raise Problem(f"{AGENTS}: version {clean(repr(data.get('version')), 40)} is not known.",
                      "Set version = 1, or update scripts/pins-watch.py")
    entries = data.get("agent", [])
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise Problem(f"{AGENTS}: agent is not a list of [[agent]] tables.",
                      "Write each agent pin as an [[agent]] table (decision 0061)")
    pins, problems, seen = [], [], set(taken or {"ghostty"})
    for index, entry in enumerate(entries, 1):
        try:
            pin = agent_pin(entry, index)
            if pin.name in seen:
                raise Problem(f'{AGENTS}: two pins are named "{pin.name}".', "Give each pin its own name")
            seen.add(pin.name)
            pins.append(pin)
        except Problem as problem:
            problems.append(problem)
    return pins, problems


def load_verdicts(root):
    """The verdicts, keyed by (advisory, pin, commit_or_version), and a Problem for each bad one."""
    if not (root / REVIEWED).exists():
        return {}, []
    entries = read_toml(root, REVIEWED).get("verdict", [])
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        return {}, [Problem(f"{REVIEWED}: verdict is not a list of [[verdict]] tables.",
                            "Write each verdict as a [[verdict]] table (spec 19.5)")]
    verdicts, problems = {}, []
    for index, entry in enumerate(entries, 1):
        label = f"{REVIEWED}: verdict {index}"
        missing = [key for key in ("advisory", "pin", "verdict", "why")
                   if not isinstance(entry.get(key), str) or not entry[key].strip()]
        has_commit = isinstance(entry.get("commit"), str) and bool(entry["commit"].strip())
        has_version = isinstance(entry.get("version"), str) and bool(entry["version"].strip())
        if missing:
            problems.append(Problem(f"{label} has no {missing[0]}.", "Give each verdict an advisory, a pin, a commit, a verdict and why"))
        elif not has_commit and not has_version:
            problems.append(Problem(f"{label} has no commit.", "Give each verdict an advisory, a pin, a commit (or version), a verdict and why"))
        elif has_commit and not HEX40.fullmatch(entry["commit"]):
            problems.append(Problem(f"{label} has a commit that is not 40 lower-case hex characters.",
                                    f"Name the pin's whole commit, as {ZON}, {LOCK} or {AGENTS} has it"))
        elif has_version and not REF.fullmatch(entry["version"]):
            problems.append(Problem(f"{label} has an invalid version.",
                                    f"Name the pin's exact version, as {AGENTS} has it"))
        elif entry["verdict"] not in ("fixed", "not-affected"):
            problems.append(Problem(f'{label} says verdict = "{clean(entry["verdict"], 40)}".', 'Use "fixed" or "not-affected"'))
        else:
            key = entry["commit"] if has_commit else entry["version"]
            verdicts[(entry["advisory"].upper(), entry["pin"], key)] = (entry["verdict"], clean(entry["why"]))
    return verdicts, problems
