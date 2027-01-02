"""The checker: runs Betterleaks safely, adds the agent-risk rules, and tracks decisions.

Security rules for this file (docs/HOW-IT-WORKS.md gives the reasons):
- Never print or save a secret value. Values stay in memory only.
- Do not trust the project: no project config, ignore file, comment or hook may
  change the result.
- Fail closed: if a part of the check did not run, the result is "incomplete".
"""
import collections
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from . import advice, inside, integrity, judge, learn, live, readers, rules

CONFIG = Path(__file__).with_name("scanner.toml").resolve()
# The checker does not read these folders, except for files that Git tracks.
DEPENDENCY_DIRS = {"node_modules", ".venv", "venv", "__pycache__"}
SKIP_DIRS = {".git", *DEPENDENCY_DIRS}
ARCHIVES = {b"\x1f\x8b": ".gz", b"PK\x03\x04": ".zip", b"BZh": ".bz2", b"\xfd7zXZ": ".xz", b"\x28\xb5\x2f\xfd": ".zst"}
MAX_FILE = 100_000_000
GIT_SECONDS = 600
# These win over the settings of the project. Each one can start a program or hide a part of the history.
SAFE_GIT = [x for setting in ("core.fsmonitor=false", "core.hooksPath=/dev/null", "log.showRoot=true", "log.showSignature=false", "log.mailmap=false", "log.follow=false", "diff.renames=false",
                              "i18n.logOutputEncoding=UTF-8", "core.commitGraph=false", "core.quotePath=true", "diff.orderFile=/dev/null", "diff.relative=false") for x in ("-c", setting)]
FILE_SECONDS = 120  # for one file
LONG_LIST = 50  # from this number, the random texts of one file are one finding
READ_SECONDS = 1800  # the reader stops after this time, and the result is "incomplete"
GO_CHECKSUM = re.compile(r"h1:[A-Za-z0-9+/]{43}=")
ALLOWED = {
    "secret": {"revoked", "false-positive", "dev-only"},
    "secret-file": {"false-positive"},
    "secret-file-history": {"revoked", "false-positive"},
    "risk": {"reviewed", "false-positive"},
}


MESSAGES = {
    "sure": "A secret value was found.",
    "possible": "This looks like a secret. A person must examine it.",
    "weak": "A test password, or a password that anybody can guess. No real system must use it.",
    "settings": "This settings file has public or simple values only. The checker looked at each line.",
}


class Incomplete(Exception):
    """A part of the check could not run. The result is not "clean"."""


def home():
    return Path(os.environ.get("AGENT_SAFE_HOME") or Path.home() / ".local/share/agent-safe")


def clean(value):
    """Remove control characters, so a file name cannot change the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


MEMORY, MEMORY_DAYS = "read.bin", 7


class _Memory:
    """The memory has no names, only their IDs."""

    def __init__(self, checker, rows):
        self.checker, self.rows = checker, rows

    def get(self, name):
        return self.rows.get(bytes.fromhex(self.checker.ident("read", os.fsencode(name))))


class Checker:
    def __init__(self, project, name=None, decisions_of=None, work=None):
        self.work = work or live.Work()  # it records the steps, and can show them
        self.work.checker = self
        self.root = Path(project).resolve()
        if not self.root.is_dir():
            raise Incomplete("The project folder does not exist.")
        self.state = home() / "projects" / hashlib.sha256(str(self.root).encode()).hexdigest()[:16]
        if home().resolve().is_relative_to(self.root):
            raise Incomplete("The checker's own folder is inside the project.")
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.key = self._key()
        self.decisions = self.state / "decisions.json"
        if decisions_of:  # a room has a copy of the project, and the decisions of the project count for the copy
            original = hashlib.sha256(str(Path(decisions_of).resolve()).encode()).hexdigest()[:16]
            self.decisions = home() / "projects" / original / "decisions.json"
        team = os.environ.get("AGENT_SAFE_TEAM_DIR")
        if team and name:
            # Decisions of the team: a separate private repository that agents cannot write to.
            folder = Path(team).resolve()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
                raise Incomplete("The project name can have letters, numbers, dots, lines and underscores only.")
            if not folder.is_dir() or folder.is_relative_to(self.root):
                raise Incomplete("The team decision folder does not exist, or it is inside the project.")
            self.decisions = folder / f"{name}.json"
        self.found = {}
        self.problems = []
        self.values = set()
        self.seen = set()
        self.labels = []  # places of texts that were put aside
        self.quiet = set()  # their values: not secrets, but the report must not show them
        self.settings = {}  # for each old settings file: True if all its versions have public values only
        self.public = {}  # for each old .pem or .key file: True if all its versions have public keys or certificates only
        self.read_time = 0
        self.value_of = {}
        self.nested = []
        self.apart = False  # True: a repository in a subfolder gets its own check, and its findings come here
        self.children = []
        self.copies = {}  # linked worktrees of repositories in subfolders: {folder: (the repository, its store)}
        self.also = {}  # linked worktrees of this repository that are outside its folder, found by the check of the project around it
        self.worktrees = {}  # linked worktrees of this repository in the project: {folder: its store in .git/worktrees}
        self.skipped = []
        self.index = None
        self.store = None  # git() works in this store of a worktree, or in the project
        self.path = integrity.safe_path(self.root)
        self.not_text = 0  # files such as pictures: only the scanner reads them
        self.gone = 0  # files that another program deleted during the check
        self.same = {}  # name of a file that is not text: other names with exactly the same content
        self.contents = {}
        self.linked = {}
        self.text_file = True  # the last file that check_content() read
        self.checked = {}  # {file: hash of the bytes that were read}, so that a clean copy does not read the same bytes again
        self.flagged = set()  # files with a secret finding, also a decided one
        self.known_good = {}  # like `checked`, from an earlier check: the reader and the scanner leave out a file with exactly these bytes
        self.memory_time = 0  # when the first check of the memory was
        self.reused = 0  # files that this check did not read again
        self.lines_of = {}  # {ID: [(file, line)]}, for a clean copy only: a file name can have a secret in it
        self.read_old = {}  # like `checked`, for the old versions of files
        self.known_old = {}  # like `known_good`, for the old versions. A clean copy uses it: its commit has one version of each file
        self.only = None  # the names of the files to read, or None for all
        self.listed = {}  # value in a long list: the ID of the list

    # ---- the memory of the last check: which files had no finding ----------------------------
    def _memory_head(self):
        """The memory is only for exactly this version of the tool, with its rules and its scanner."""
        return hashlib.sha256((integrity.ROOT / "SHA256SUMS").read_bytes() + (integrity.ROOT / "VERSION").read_bytes()).digest()

    def use_memory(self):
        """Do not read a file again if the last check read exactly these bytes in it, and found nothing. The risk rules still look at each file.
        A file with a finding is always read again. After some days, all files are read again."""
        try:
            data = (self.state / MEMORY).read_bytes()
        except OSError:
            return
        begin = int.from_bytes(data[32:40]) if len(data) >= 40 else 0
        if data[:32] != self._memory_head() or not 0 <= time.time() - begin < MEMORY_DAYS * 86400 or (len(data) - 40) % 40:
            return
        self.memory_time = begin
        self.known_good = _Memory(self, {data[at:at + 8]: data[at + 8:at + 40] for at in range(40, len(data), 40)})

    def save_memory(self):
        """Hashes only: no name and no value. Nothing is saved after a check that did not run fully."""
        if any(not p.startswith("Not a Git repository") for p in self.problems) or self.only is not None:
            return
        bad = self.flagged | {p["file"] for p in self.labels}
        bad |= {n.rpartition("!")[0] for n in bad if "!" in n}
        out = [self._memory_head(), (self.memory_time or int(time.time())).to_bytes(8)]
        out += [bytes.fromhex(self.ident("read", os.fsencode(n))) + digest for n, digest in self.checked.items() if clean(n) not in bad]
        fd, new = tempfile.mkstemp(dir=self.state, prefix=".new-")
        with os.fdopen(fd, "wb") as f:
            f.write(b"".join(out))
        os.replace(new, self.state / MEMORY)

    # ---- identity and decisions -------------------------------------------------
    def _key(self):
        team = os.environ.pop("AGENT_SAFE_TEAM_KEY", "")  # removed, so that no other program gets it
        if team:
            if not re.fullmatch(r"[0-9a-f]{64}", team):
                raise Incomplete("AGENT_SAFE_TEAM_KEY must have 64 hexadecimal characters.")
            return bytes.fromhex(team)
        path = home() / "id.key"
        if not path.exists():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
        return path.read_bytes()

    def ident(self, *parts):
        """An ID bound to the value. Without the local key, nobody can test guesses against it."""
        data = b"\0".join(p if isinstance(p, bytes) else str(p).encode("utf-8", "surrogatepass") for p in parts)
        return hmac.new(self.key, data, hashlib.sha256).hexdigest()[:16]

    def add(self, fid, kind, rule, severity, message, place, sure=True):
        item = self.found.setdefault(fid, dict(
            id=fid, kind=kind, rule=rule, severity=severity, sure=sure, message=message, places=[]))
        # One value can be a weak hit in one place and a strong hit in another. The strong hit counts.
        # And a name such as "github-pat" says more than "text-setting".
        rank = lambda block, certain, name: (block == "block", certain, not name.startswith("text-"), name != "text-random")  # noqa: E731
        if rank(severity, sure, rule) > rank(item["severity"], item["sure"], item["rule"]):
            item.update(rule=rule, severity=severity, sure=sure, message=message)
        key = (fid, place["file"], place.get("line"), place.get("commit"))
        if kind == "secret":
            self.flagged.add(place["file"])
        if key not in self.seen:
            self.seen.add(key)
            item["places"].append(place)

    @staticmethod
    def valid(decision, kind):
        """A decision counts only if it is complete and its end date is in the next year."""
        try:
            until, today = dt.date.fromisoformat(decision["until"]), dt.date.today()
            return bool(decision["status"] in ALLOWED[kind] and decision["owner"].strip() and decision["reason"].strip()
                        and today <= until <= today + dt.timedelta(days=366))
        except (KeyError, TypeError, ValueError, AttributeError):
            return False

    def _json(self, name):
        path = self.state / name
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text())
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise Incomplete(f"The state file {path.name} is damaged. A person must examine it.")
        return data

    def _save(self, name, data):
        path = self.state / name
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        tmp.replace(path)

    def decide(self, ids, status, owner, reason, days):
        """One decision for one or more findings. All IDs must be correct, or nothing is saved."""
        known = self._json("known.json")
        for fid in ids:
            kind = known.get(fid)
            if not kind:
                raise Incomplete("Unknown ID. Run a check first.")
            if status not in ALLOWED[kind]:
                raise Incomplete(f"Status '{status}' is not permitted for {kind}. Use: {', '.join(sorted(ALLOWED[kind]))}")
        if not owner.strip() or not reason.strip() or not 1 <= days <= 365:
            raise Incomplete("Give an owner, a reason, and 1 to 365 days.")
        data = self._json(self.decisions)
        before = {fid: data[fid].get("status") for fid in ids if isinstance(data.get(fid), dict)}
        until = (dt.date.today() + dt.timedelta(days=days)).isoformat()
        data.update({fid: dict(status=status, owner=owner, reason=reason, until=until) for fid in ids})
        self._save(self.decisions, data)
        try:
            shapes = self._json(learn.SHAPES)
            learn.remember(home(), {fid: shapes[fid] for fid in ids if isinstance(shapes.get(fid), str)}, status, before)
        except (OSError, Incomplete):
            pass  # the decision is saved. The lessons are only a help

    # ---- safe git ---------------------------------------------------------------
    def git(self, *args, ok=(0,), stdin=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
                   GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", PATH=self.path)
        if self.index:
            env["GIT_INDEX_FILE"] = self.index
        try:
            run = subprocess.run(
                ["git", *SAFE_GIT, *(["--git-dir", str(self.store)] if self.store else []), *args],
                cwd=self.root, env=env, input=stdin if stdin is not None else b"", capture_output=True, timeout=GIT_SECONDS)
        except subprocess.TimeoutExpired:
            raise Incomplete(f"git {args[0]} needed too much time.") from None
        if run.returncode not in ok:
            raise Incomplete(f"git {args[0]} failed.")
        return run.stdout

    def git_in(self, store, *args):
        """git() in the store of a worktree: it has its own index, HEAD and refs."""
        self.store = store
        try:
            return self.git(*args)
        finally:
            self.store = None

    @staticmethod
    def git_link(path, head=""):
        """The place that a small file of Git names, such as .git or commondir. None if it is not a real file with one line."""
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                return None
            with open(path, "rb") as f:
                line = re.fullmatch(re.escape(head.encode()) + rb"([^\0\r\n]+)\n?", f.read(5000))
            return (path.parent / os.fsdecode(line.group(1))).resolve() if line else None
        except (OSError, RuntimeError, ValueError):
            return None

    def own_worktree(self, folder):
        """The store of a linked worktree of THIS repository, or None. The project is not trusted, so all three links must agree:
        the .git file names a folder in our .git/worktrees, and this folder names our .git and the same .git file."""
        gd, link = self.root / ".git", folder / ".git"
        store = self.git_link(link, "gitdir: ")
        if not store or gd.is_symlink() or not gd.is_dir() or store.parent != gd / "worktrees":
            return None
        back = self.git_link(store / "gitdir")
        if self.git_link(store / "commondir") != gd or back != link or self.git_dir().resolve() != gd:
            return None
        return store

    def child_worktree(self, folder):
        """(the repository, the store) of a linked worktree of a repository in a subfolder of this project, or None. An AI works in such a copy.
        It has no history of its own: the check of that repository reads all of it. The same three links must agree as in own_worktree."""
        link = folder / ".git"
        store = self.git_link(link, "gitdir: ")
        if not store or store.parent.name != "worktrees" or store.parent.parent.name != ".git":
            return None
        gd = store.parent.parent
        home, root = gd.parent, self.root.resolve()
        if home == root or not home.is_relative_to(root) or not self.own_repository(home) or store.is_symlink() or store.parent.is_symlink():
            return None
        if self.git_link(store / "commondir") != gd or self.git_link(store / "gitdir") != link.resolve():
            return None
        return home, store

    def worktree_refs(self):
        """[type, ID, name] of the refs that only a worktree has. "git log --all" in the project does not read them."""
        return [row.split(b" ", 2) for store in self.worktrees.values()
                for row in self.git_in(store, "for-each-ref", "--format=%(objecttype) %(objectname) %(refname)", "refs/worktree", "refs/bisect", "refs/rewritten").splitlines()]

    def worktree_config(self, store):
        """The settings that only this worktree has, also if Git does not use them now."""
        path = store / "config.worktree"
        if not path.is_file():
            return []
        out = self.git("config", "--file", str(path), "--list", "--includes", "-z").split(b"\0")
        return [entry.decode("utf-8", "replace").partition("\n")[::2] for entry in out if entry]

    def git_config(self):
        """The Git settings of the project. Git reads them, so hidden forms (include files, one-line
        sections, worktree settings) are found too. A list command does not start a program."""
        out = self.git("config", "--list", "--show-scope", "--includes", "-z").split(b"\0")
        pairs = []
        for scope, entry in zip(out[::2], out[1::2]):
            if scope != b"command":  # our own safety options
                key, _, value = entry.decode("utf-8", "replace").partition("\n")
                pairs.append((key, value))
        return pairs

    def hooks_path(self):
        """The hooks folder that the project sets, or None. The last value counts."""
        return next((v for k, v in reversed(self.git_config()) if k.lower() == "core.hookspath"), None)

    def git_dir(self):
        if not (self.root / ".git").exists():
            return None
        return Path(os.fsdecode(self.git("rev-parse", "--path-format=absolute", "--git-common-dir")).strip())

    # ---- secret scanner ---------------------------------------------------------
    def scan(self, args):
        exe = os.environ.get("AGENT_SAFE_SCANNER") or str(home() / "bin/betterleaks")
        if not os.path.isabs(exe):
            raise Incomplete("AGENT_SAFE_SCANNER must be a full path.")
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("BETTERLEAKS_", "GITLEAKS_", "GIT_"))}
        env.update(GIT_NO_REPLACE_OBJECTS="1", PATH=self.path, GIT_CONFIG_COUNT=str(len(SAFE_GIT) // 2))  # the scanner starts Git too
        for n, setting in enumerate(SAFE_GIT[1::2]):
            env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = setting.split("=", 1)
        try:
            correct = integrity.scanner_is_correct(exe)
        except FileNotFoundError:
            raise Incomplete("The scanner is not installed. Run ./install.sh") from None
        except OSError:
            correct = False
        if not correct:
            raise Incomplete("The scanner is not the program that we fixed: its SHA-256 is different. Somebody or something changed it. Do not use it. Run ./install.sh")
        with tempfile.TemporaryDirectory() as empty:
            try:
                run = subprocess.run(
                    [exe, *args, "-c", str(CONFIG), "--ignore-gitleaks-allow", "--no-banner", "-l", "error",
                     "-f", "json", "-r", "-"], cwd=empty, env=env, capture_output=True, timeout=1800)
            except FileNotFoundError:
                raise Incomplete("The scanner is not installed. Run ./install.sh") from None
            except subprocess.TimeoutExpired:
                raise Incomplete("Betterleaks timed out.") from None
        # Do not print stderr or stdout here: they can contain a value.
        try:
            hits = json.loads(run.stdout or b"null")
        except ValueError:
            raise Incomplete("Betterleaks gave an unreadable report.") from None
        if run.returncode not in (0, 1) or (run.returncode == 1 and not hits):
            raise Incomplete(f"Betterleaks failed with exit status {run.returncode}.")
        return hits or []

    def add_secrets(self, hits, place_of):
        for h in hits:
            place = place_of(h)
            if h.get("Commit"):
                place = dict(place, commit=h["Commit"][:12], date=h.get("Date"), author=clean(h.get("Author")))
            value, match, rule = h.get("Secret") or h.get("Match") or "", h.get("Match") or "", h.get("RuleID") or ""
            if rule == "generic-api-key" and place["file"].endswith(".sum") and GO_CHECKSUM.search(match):
                continue  # a checksum in go.sum, not a secret
            if judge.MARK.fullmatch(value.strip("\"'`;, ")):
                continue  # the place of a value in a clean copy
            level = judge.check_hit(rule, match, value, place["file"])
            if level is None:
                self.quiet.add(value)
                self.labels.append(dict(place, rule=rule))
            else:
                self.add_secret(rule, value, level, place)

    def add_secret(self, rule, value, level, place):
        if level == "weak":
            if not judge.is_weak(value):
                self.quiet.add(value)
            self.add(self.ident("secret", value), "secret", "weak-password", "note", MESSAGES[level], place)
            return
        self.values.add(value)
        self.value_of[self.ident("secret", value)] = value
        self.add(self.ident("secret", value), "secret", rule, "block", MESSAGES[level], place, level == "sure")

    def read(self, name, data, extra=None, group=None, count=True, also=()):
        """Find secrets from the context: sentences, tables, login calls and encoded values.
        `group` is a random mark for the old versions of files: a line that was there before is not read again."""
        limit = min(FILE_SECONDS, max(0, READ_SECONDS - self.read_time))
        many = self.work.readers

        def done(found, seconds):
            if found is None:
                self.problems.append(f"The reader needed too much time for: {clean(name)}")
            for v in found or []:
                for one, more in ((name, extra), *also):  # `also`: the same bytes with other names of the same class
                    self.add_secret(v.rule, v.value, v.level, dict(file=clean(one), line=v.line + 1, **(more or {})))
            if count:
                self.work.tick(1 + len(also), len(data) * (1 + len(also)))
            self.read_time += seconds / (many.count if many else 1)
            if self.read_time > READ_SECONDS:
                raise Incomplete("The project has too much text for the reader. It stopped.")
        if many:
            many.give(name, data, group, limit, done)
        else:
            done(*readers.read(name, data, group, limit))

    def wait_for_readers(self):
        if self.work.readers:
            self.work.readers.wait()

    def scan_items(self, items, read=True, count=True):
        """Scan clean copies of (name, data). The scanner never sees the project folder. Reasons:

        - It obeys an ignore file in the folder that it reads.
        - It skips a file that starts like a PDF or a program, also if the rest is text.
          An empty first line in the copy prevents this.
        - It skips files with NUL bytes, such as UTF-16 text.
        - One folder is about 100 times faster than many file names.
        """
        base = os.environ.get("XDG_RUNTIME_DIR")  # a memory folder, if the system has one
        batch, size, items = {}, 0, iter(items)
        done = False
        while not done:
            with tempfile.TemporaryDirectory(prefix="agent-safe-", dir=base if base and os.path.isdir(base) else None) as tmp:
                batch, size = {}, 0
                for name, data in items:
                    if read:
                        self.read(name, data, count=count)
                    key = str(len(batch))
                    batch[key] = name
                    size += len(data)
                    parts = [q for q in name.split("/")[-2:] if q not in ("", ".", "..")] or ["x"]
                    self.put(Path(tmp, key, *parts), b"\n" + data.replace(b"\0", b""))
                    kind = next((k for magic, k in ARCHIVES.items() if data.startswith(magic)), None)
                    at = 0 if kind else data.find(b"PK\x03\x04")  # a zip can have text before it
                    if kind or at > 0:
                        self.put(Path(tmp, key, "archive" + (kind or ".zip")), data[at:])
                    if size > 64_000_000 or len(batch) >= 4000:
                        break
                else:
                    done = True
                self.wait_for_readers()
                if batch:
                    self.work.note(f"Betterleaks looks for known key shapes in {len(batch):,} copies")
                    def place_of(h, tmp=tmp, batch=batch):
                        inner = os.path.relpath(h["File"], tmp)
                        name = batch[inner.split("/")[0]]
                        copy = "/archive." not in inner
                        return dict(file=clean(name), line=max(1, (h.get("StartLine") or 2) - 1) if copy else None)
                    self.add_secrets(self.scan(["dir", tmp]), place_of)
                    self.work.note()

    @staticmethod
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def scan_text(self, lines, places):
        """Scan text that is not a file, such as file names. `places` has one entry for each line."""
        if not lines:
            return
        with tempfile.TemporaryDirectory(prefix="agent-safe-") as tmp:
            self.put(Path(tmp, "text.txt"), ("\n" + "\n".join(lines) + "\n").encode("utf-8", "replace"))
            self.add_secrets(self.scan(["dir", tmp]),
                             lambda h: places[max(0, min((h.get("StartLine") or 2) - 2, len(places) - 1))])
        for v in judge.read("\n".join(lines), "(text)"):
            self.add_secret(v.rule, v.value, v.level, places[v.line])

    def objects(self, oids):
        """The raw content of Git objects: (type, data), in the same order."""
        for start in range(0, len(oids), 500):
            out = self.git("cat-file", "--batch", stdin="\n".join(oids[start:start + 500]).encode() + b"\n")
            at = 0
            while at < len(out):
                end = out.index(b"\n", at)
                head = out[at:end].split()
                if len(head) != 3:
                    raise Incomplete("The Git history is not complete.")
                size = int(head[2])
                yield head[1].decode(), out[end + 1:end + 1 + size]
                at = end + 2 + size

    @staticmethod
    def words_of(raw):
        """All text of a commit or tag, with its names and extra headers. A signature is random text, so it goes out if it is a real one."""
        out = []
        for text in judge.views(raw.replace(b"\0", b"\n"), True):
            # A real signature has full rows of base64, a last short row, and a checksum. A sentence in it stays.
            text = re.sub(r"-----BEGIN (PGP|SSH) SIGNATURE-----\n(?: ?\n| ?[A-Za-z0-9+/]{60,76}\n| ?[A-Za-z0-9+/]{1,76}={0,2}\n(?= ?=| ?-----END)| ?=[A-Za-z0-9+/]{4}\n){2,200} ?-----END \1 SIGNATURE-----", "", text)
            head, gap, rest = text.partition("\n\n")  # only the header has these lines
            out.append(re.sub(r"(?m)^(?:tree|parent|object) [0-9a-f]{40,64}$", "", head) + gap + rest)
        return "\n".join(out)

    def messages(self, log_range):
        """Betterleaks does not read commit messages. We read the raw commit: a false encoding, a zero byte or an extra header hides nothing."""
        out = self.git("log", *log_range.split(), "-z", "--no-show-signature", "--format=%H%x02%aI%x02%an").decode("utf-8", "replace")
        meta = [(e.split("\x02") + ["", ""])[:3] for e in out.split("\0") if e.strip()]
        lines, places = [], []
        for (commit, date, author), (_, raw) in zip(meta, self.objects([m[0].strip() for m in meta]), strict=True):
            place = dict(file="(commit message)", line=None, commit=commit.strip()[:12], date=date, author=clean(author))
            body = [*self.words_of(raw).splitlines(), ""]  # the empty line: two messages are not one text
            lines += body
            places += [place] * len(body)
            self.work.tick()
        self.scan_text(lines, places)

    def old_versions(self, log_range):
        """Read each old version of each file, one time, for two reasons. The reader needs the text around a word.
        And the scanner skips old files that start like a PDF or a program."""
        names, wanted = {}, []
        mark = secrets.token_hex(16)  # random, so that no file name can look like it
        listing = iter(os.fsdecode(self.git(
            "log", *log_range.split(), "--reverse", f"--format={mark}%H%x02%aI%x02%an", "--raw", "--no-abbrev", "-z", "--no-renames",
            "--diff-merges=first-parent", "--no-ext-diff", "--no-textconv", "--no-show-signature")).split("\0"))
        meta = {}
        for token in listing:
            head = token
            if mark in token:
                head, _, more = token.partition(mark)[2].partition("\n")
                commit, date, author = (head.split("\x02") + ["", ""])[:3]
                meta, head = dict(commit=commit[:12], date=date, author=clean(author)), more
            fields = head.split()
            if len(fields) == 5 and fields[0].startswith(":"):
                name = next(listing)
                if fields[1] != "160000" and set(fields[3]) != {"0"}:
                    names.setdefault(fields[3], {}).setdefault(name, meta)  # one content can have many names
        if not names:
            return
        self.work.note("Git lists the old versions")
        sizes = self.git("cat-file", "--batch-check=%(objectname) %(objectsize)", stdin="\n".join(names).encode() + b"\n")
        weight = 0
        for row in sizes.decode().splitlines():
            oid, size = row.split()
            if size == "missing":
                raise Incomplete("The Git history is not complete.")
            if int(size) <= MAX_FILE:
                wanted.append(oid)
                weight += int(size) * len(names[oid])
            else:
                self.settings.update(dict.fromkeys(names[oid], False))
                self.public.update(dict.fromkeys(names[oid], False))
                name, meta = next(iter(names[oid].items()))
                self.add(self.ident("large-old", oid), "risk", "large-file-not-read", "block",
                         "An old version of this file is larger than 100 MB, so the checker did not read it.", dict(file=clean(name), **meta))

        self.work.step("history-context", sum(len(names[o]) for o in wanted), "old versions", weight)

        versions = collections.Counter(n for o in wanted for n in names[o])  # the reader skips a line that an older version of the file had, so only files with one version share a reading

        def blobs():
            for start in range(0, len(wanted), 500):
                out = self.git("cat-file", "--batch", stdin="\n".join(wanted[start:start + 500]).encode() + b"\n")
                at = 0
                while at < len(out):
                    end = out.index(b"\n", at)
                    oid, _, size = out[at:end].split()
                    data = out[end + 1:end + 1 + int(size)]
                    at = end + 2 + int(size)
                    groups = {}
                    for name, meta in names[oid.decode()].items():
                        if rules.is_secret_file(name) and rules.is_settings_file(name):
                            self.settings[name] = self.settings.get(name, True) and not self.unknown_settings(data)
                        elif rules.is_secret_file(name):
                            self.public[name] = self.public.get(name, True) and rules.is_public_key(name, data.decode("latin-1"))
                        self.read_old[name] = hashlib.sha256(data).digest()
                        if self.known_old.get(name) == self.read_old[name]:
                            self.work.tick(1, len(data))
                        else:
                            groups.setdefault(judge.name_class(name) if versions[name] == 1 else name, []).append((name, meta))
                    for (one, more), *others in groups.values():
                        self.read(one, data, more, mark, also=others)
                    if b"PK\5\6" in data[-66_000:]:
                        self.check_zip(name, data, dict(file=clean(name), **meta))
                    if b"\0" in data or rules.starts_like_binary(data):
                        yield f"{name} (old version)", data
        self.scan_items(blobs(), read=False)
        self.wait_for_readers()

    def refs(self):
        """Scan branch names, tag names and tag messages. A tag can also point to a file, to a folder or to another tag."""
        rows = [r.split(b" ", 2) for r in self.git("for-each-ref", "--format=%(objecttype) %(objectname) %(refname)").splitlines()] + self.worktree_refs()
        lines, places, files, seen = [], [], [], set()
        for kind, oid, raw in rows:
            name = raw.decode("utf-8", "replace")
            place = dict(file=f"(branch or tag) {clean(name)}", line=None)
            lines += [name, ""]
            places += [place] * 2
            kind, oid = kind.decode(), oid.decode()
            while kind == "tag" and oid not in seen:
                seen.add(oid)
                _, data = next(self.objects([oid]))
                body = [*self.words_of(data).splitlines(), ""]
                lines += body
                places += [place] * len(body)
                head = data.split(b"\n", 2)
                oid, kind = head[0].split()[-1].decode(), head[1].split()[-1].decode()
            if oid in seen or kind == "commit":  # git log reads each commit
                continue
            seen.add(oid)
            if kind == "blob":
                files.append((f"(tag) {name}", oid))
            else:
                for entry in self.git("ls-tree", "-r", "-z", "--full-tree", oid).split(b"\0"):
                    if entry and entry.split()[1] == b"blob":
                        head, _, path = entry.partition(b"\t")
                        files.append((os.fsdecode(path), head.split()[2].decode()))
        self.scan_text(lines, places)
        if files:
            sizes = self.git("cat-file", "--batch-check=%(objectsize)", stdin="\n".join(o for _, o in files).encode() + b"\n").split()

            def items():
                for (name, oid), size in zip(files, sizes, strict=True):
                    if not size.isdigit():
                        raise Incomplete("The Git history is not complete.")
                    if int(size) > MAX_FILE:
                        self.add(self.ident("large-old", oid), "risk", "large-file-not-read", "block",
                                 "A tag points to a file that is larger than 100 MB, so the checker did not read it.", dict(file=clean(name)))
                        continue
                    data = self.git("cat-file", "blob", oid)
                    self.check_content(name, data)
                    yield name, data
            self.scan_items(items(), count=False)
        # git log starts from commits only. Each one that a branch or tag reaches must be in it.

    def cache_is_true(self, log_range):
        """Git keeps a list of commits as a cache. A false one hides commits, also from the scanner. So compare it with the real commits."""
        ask = ("log", *log_range.split(), "--no-show-signature", "--format=%H %P %T %ct")
        real = self.git(*ask)
        try:
            return real == self.git("-c", "core.commitGraph=true", *ask)
        except Incomplete:
            return False

    def history(self, log_range):
        self.work.end()
        gd = self.git_dir()
        if not gd:
            # A bare repository has a history that no step reads. A repository in a subfolder is a finding of its own.
            if (self.root / "HEAD").is_file() and (self.root / "objects").is_dir() and (self.root / "refs").is_dir():
                self.problems.append("Not a Git repository: no history was checked.")
            else:
                self.skipped.append("no Git history: this folder is not a Git repository")
            return
        if self.git("rev-parse", "--is-shallow-repository").strip() == b"true":
            raise Incomplete("This is a shallow clone. Fetch the full history first.")
        if "--all" in log_range:
            log_range = " ".join([log_range, *sorted({oid.decode() for _, oid, _ in self.worktree_refs()})])
        for name in (".betterleaksignore", ".gitleaksignore"):
            if (gd / name).exists():
                raise Incomplete(f"{name} is inside the Git folder. It can hide secrets.")
        self.work.step("history-shapes", unit="commits")
        self.work.tick(int(self.git("rev-list", "--count", *log_range.split())))
        self.work.note("Betterleaks gives no count while it reads")
        if not self.cache_is_true(log_range):
            raise Incomplete("The commit list that Git keeps as a cache is false. It can hide a part of the history. Delete .git/objects/info/commit-graph, and check again.")
        # Without --diff-merges, a secret that was added in a merge commit is missed.
        self.add_secrets(self.scan(["git", f"--log-opts={log_range} --diff-merges=first-parent", str(gd)]),
                         lambda h: dict(file=clean(h.get("File") or "?"), line=h.get("StartLine")))
        self.work.step("history-context", unit="old versions")
        self.old_versions(log_range)
        self.work.step("messages", unit="commits")
        self.messages(log_range)
        if "--all" in log_range:
            self.refs()
        self.work.step("history-files")
        mark = secrets.token_hex(16)  # random, so that no file name can look like it
        out = self.git("log", *log_range.split(), "--no-show-signature", f"--format={mark}%H%x02%aI%x02%an", "--name-only", "-z", "--no-renames",
                       "--diff-filter=AR", "--diff-merges=first-parent", "--no-ext-diff", "--no-textconv")
        meta = ("", "", "")
        for token in os.fsdecode(out).replace("\n", "\0").split("\0"):
            if token.startswith(mark):
                meta = (token[len(mark):].split("\x02") + ["", ""])[:3]
            elif token and rules.is_secret_file(token) and self.settings.get(token):
                self.add(self.ident("history-settings", token), "secret-file-history", "settings-file", "note", MESSAGES["settings"],
                         dict(file=clean(token), commit=meta[0][:12], date=meta[1], author=clean(meta[2])))
            elif token and rules.is_secret_file(token) and not self.public.get(token):
                self.add(self.ident("history-file", token), "secret-file-history", "secret-file-in-history",
                         "block", "A secret file is in the Git history. Cancel its keys.",
                         dict(file=clean(token), commit=meta[0][:12], date=meta[1], author=clean(meta[2])))

    # ---- repositories in subfolders ----------------------------------------------
    @staticmethod
    def own_repository(folder):
        """True for a normal repository: a real .git folder that does not borrow from a different place."""
        gd = folder / ".git"
        return gd.is_dir() and not gd.is_symlink() and (gd / "HEAD").is_file() and not (gd / "commondir").exists()

    @staticmethod
    def joined(rel, name):
        """The name of a file of a child, from this project. A work copy of the child is beside it: "sub/../copy/a" is "copy/a"."""
        return os.path.normpath(f"{rel}/{name}") if "../" in name else f"{rel}/{name}"

    def child(self, rel, point):
        """Check a repository in a subfolder as its own project: files, history, settings and hooks.
        The decisions of this project apply to its findings."""
        inner = Checker(self.root / rel)
        inner.also = {folder: store for folder, (home, store) in self.copies.items() if home == inner.root.resolve()}
        start = clean(rel)
        inner.steps(point)
        # Git looks in the folders above if a .git folder is broken. Then the history is of a different project.
        if inner.git_dir() is None or inner.git_dir().resolve() != inner.root / ".git":
            raise Incomplete(f"{start}: this Git folder is broken. Its history was not checked.")
        inner.mark_builds()
        # The files were read here also. A finding about a file has the file name in its ID, so it would come two times.
        here = {(i["rule"], p["file"], p.get("line")) for i in self.found.values() if i["kind"] != "secret"
                for p in i["places"] if not p.get("commit")}
        for fid, item in inner.found.items():
            for place in item["places"]:
                if item["kind"] != "secret" and not place.get("commit") and (item["rule"], self.joined(rel, place["file"]), place.get("line")) in here:
                    continue
                self.add(fid, item["kind"], item["rule"], item["severity"], item["message"],
                         dict(place, file=self.joined(rel, place["file"])), item["sure"])
            if item.get("build") and fid in self.found:
                self.found[fid]["build"] = item["build"]
        self.values |= inner.values
        self.quiet |= inner.quiet
        self.value_of.update(inner.value_of)
        self.labels += [dict(p, file=f"{rel}/{p['file']}") for p in inner.labels]
        self.problems += [f"{start}: {p}" for p in inner.problems]
        self.skipped += [f"{rel}/{d}" for d in inner.skipped]
        self.not_text += inner.not_text
        self.gone += inner.gone

    # ---- files ------------------------------------------------------------------
    def files(self):
        self.nested, self.children, self.worktrees, self.skipped, self.copies = [], [], dict(self.also), [], {}

        def fail(err):
            self.problems.append(f"Cannot read folder: {clean(os.path.relpath(err.filename, self.root))}")
        for folder, dirs, names in os.walk(self.root, onerror=fail):
            bare = "HEAD" in names and "objects" in dirs and "refs" in dirs
            if Path(folder) != self.root and (".git" in dirs or ".git" in names or bare):
                store = None if bare else self.own_worktree(Path(folder))
                if store:
                    self.worktrees[Path(folder)] = store
                elif self.apart and not bare and self.own_repository(Path(folder)):
                    # Its files are also read here: a rule such as ".claude/settings.json" needs the full path.
                    self.children.append(os.path.relpath(folder, self.root))
                elif self.apart and not bare and (copy := self.child_worktree(Path(folder))):
                    self.copies[Path(folder)] = copy
                else:
                    self.nested.append(os.path.relpath(folder, self.root))
            for d in list(dirs):
                if (Path(folder) / d).is_symlink():
                    names.append(d)
            self.skipped += [os.path.relpath(Path(folder) / d, self.root) for d in dirs if d in DEPENDENCY_DIRS]
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(folder) / d).is_symlink())
            for n in sorted(names):
                yield Path(folder) / n
        if self.git_dir():
            for folder, store in [(self.root, None), *self.worktrees.items()]:
                for raw in self.git_in(store, "ls-files", "-z").split(b"\0"):
                    path = Path(os.fsdecode(raw))
                    if DEPENDENCY_DIRS & set(path.parts[:-1]) and os.path.lexists(folder / path):
                        yield folder / path

    def check_file(self, path, rel):
        """Risk rules for one file. Returns its data if the secret scanner must read it."""
        self.text_file = True
        if path.is_symlink():
            if not path.resolve().is_relative_to(self.root):
                self.add(self.ident("link", rel, os.readlink(path)), "risk", "link-outside-project", "block",
                         "A link points outside the project.", dict(file=clean(rel)))
            return None
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                return None
            if info.st_size > MAX_FILE:
                self.add(self.ident("large", rel, info.st_size), "risk", "large-file-not-read", "block",
                         "The file is larger than 100 MB, so the checker did not read it.", dict(file=clean(rel)))
                return None
            data = path.read_bytes()
        except OSError:
            try:
                info = path.lstat()
                there = not (stat.S_ISREG(info.st_mode) and info.st_size == 0)  # an empty file has no content to hide
                if not there:
                    return b""
            except FileNotFoundError:
                there = False
            except OSError:  # a closed folder: the file can be there
                there = True
            if there:
                self.problems.append(f"Cannot read file: {clean(rel)}")
            else:
                self.gone += 1  # another program, such as a build, deleted it. The report names the number
            return None
        self.check_content(rel, data)
        return data

    @staticmethod
    def unknown_settings(data):
        text = judge.text_of(data)
        return [(1, "(not text)")] if text is None else judge.check_settings(text)

    def check_zip(self, rel, data, place):
        """The scanner believes the last list of a zip. A part that is not in this list is not read."""
        if inside.not_read(data):
            self.add(self.ident("zip", rel, data), "risk", "archive-not-read", "block", "This archive is damaged, or it has a part that is not in its list. The checker did not read all of it.", place)

    def check_content(self, rel, data):
        if rules.is_secret_file(rel) and rules.is_settings_file(rel):
            unknown = self.unknown_settings(data)
            if unknown:
                lines = ", ".join(str(n) for n, _ in unknown[:12]) + (" and more" if len(unknown) > 12 else "")
                self.add(self.ident("file", rel, data), "secret-file", "secret-file", "block",
                         f"An agent can read this secret file. Move it out of the project. Lines to examine: {lines}.", dict(file=clean(rel)))
            else:
                self.add(self.ident("file", rel, data), "secret-file", "settings-file", "note", MESSAGES["settings"], dict(file=clean(rel)))
        elif rules.is_secret_file(rel) and not rules.is_public_key(rel, data.decode("latin-1")):
            self.add(self.ident("file", rel, data), "secret-file", "secret-file", "block",
                     "An agent can read this secret file. Move it out of the project.", dict(file=clean(rel)))
        texts = judge.views(data, rules.must_be_text(rel))
        is_text = self.text_file = bool(texts)  # a picture has random bytes that look like invisible characters
        if not is_text:
            self.not_text += 1
            self.check_zip(rel, data, dict(file=clean(rel)))
            text = data[:65536].decode("utf-8", "replace")
        elif all(t.isascii() for t in texts):
            text = "\n".join(texts)
        else:
            text = "\n".join([*texts, data.decode("utf-8", "replace")])  # an AI tool reads UTF-8, also if the bytes look like old Japanese text
        for rule, severity, message in rules.content_findings(rel, text, is_text):
            line = rules.line_of(rule, rel, texts[0]) if texts and rule in ("hidden-text", "agent-orders") else None
            place = dict(file=clean(rel), line=line) if line else dict(file=clean(rel))
            self.add(self.ident(rule, rel, data), "risk", rule, severity, message, place, rule != "agent-orders")

    def tree(self):
        names = []
        self.work.step("files", unit="files")
        self.work.note("Count the files")
        paths, inside = (list(self.files()), list(self.git_texts())) if self.only is None else ([self.root / n for n in sorted(self.only)], [])
        weight = 0
        for path in [*paths, *inside]:
            try:
                info = path.lstat()
                weight += info.st_size if stat.S_ISREG(info.st_mode) and info.st_size <= MAX_FILE else 0
            except OSError:
                pass  # the reader below makes the message
        self.work.step("files", len(paths) + len(inside), "files", weight)

        def items():
            for path in paths:
                rel = path.relative_to(self.root).as_posix()
                names.append(rel)
                link = self.link_of(path, rel)
                first = self.linked.get(link)
                if first is not None:  # the same file with a second name, as in many backups
                    self.not_text += 1
                    self.same.setdefault(first, []).append(rel)
                    self.work.tick(1, link[2])
                    continue
                data = self.check_file(path, rel)
                if data is None:
                    self.work.tick()  # a link, or a file with a note in the report
                    continue
                self.checked[rel] = hashlib.sha256(data).digest()
                if self.known_good.get(rel) == self.checked[rel]:
                    self.reused += 1
                    self.work.tick(1, len(data))
                    continue
                first = self.contents.setdefault((self.checked[rel], judge.name_class(rel)), rel)
                if link and not self.text_file:
                    self.linked[link] = first
                if first != rel:  # many projects have the same file in many folders
                    self.same.setdefault(first, []).append(rel)
                    self.work.tick(1, len(data))
                    continue
                yield rel, data
            for path in inside:
                try:
                    data = path.read_bytes()
                except FileNotFoundError:  # Git cleans its folder in the background. The history steps read what it packed
                    self.gone += 1
                    self.work.tick()
                    continue
                yield os.path.relpath(path, self.root), data
        self.scan_items(items())
        self.same_findings()
        self.work.step("names", unit="names")
        self.work.tick(len(names))
        self.work.note("Read the names and the Git settings")
        self.scan_names(names)
        homes = {(self.root / rel).resolve() for rel in self.children}
        self.nested += [os.path.relpath(folder, self.root) for folder, (home, _store) in self.copies.items() if home not in homes]  # its repository gets no check here
        for rel in self.nested:
            self.add(self.ident("nested", rel), "risk", "nested-repository", "block",
                     "This folder has its own Git history. Check it as a separate project.", dict(file=clean(rel)))
        self.git_settings()

    @staticmethod
    def link_of(path, rel):
        """The identity of a file on the disk, if it has more than one name. None for a file that a rule reads by its name."""
        try:
            info = path.lstat()
        except OSError:
            return None
        if info.st_nlink < 2 or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE or rules.is_secret_file(rel) or rules.is_watched(rel) or rules.must_be_text(rel) or rel.endswith(".pyc"):
            return None
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, *rel.split("/")[-2:], bool(judge.TEST_FOLDER.search(rel)), bool(judge.TRANSLATION.search(rel))

    def same_findings(self):
        """The scanner reads equal pictures and backups one time. Each finding goes to all their names."""
        names = {}
        for first, more in self.same.items():
            names.setdefault(clean(first), []).extend(more)
        for item in list(self.found.values()):
            if item["kind"] != "secret":
                continue  # each file had its own look for the other rules
            for place in [p for p in item["places"] if p["file"] in names and not p.get("commit")]:
                for name in names[place["file"]]:
                    self.add(item["id"], item["kind"], item["rule"], item["severity"], item["message"], dict(place, file=clean(name)), item["sure"])
        self.labels += [dict(p, file=clean(n)) for p in self.labels if p["file"] in names and not p.get("commit") for n in names[p["file"]]]

    def scan_names(self, names):
        names = [n.replace("\n", " ") for n in names]
        self.scan_text(names, [dict(file=clean(n), line=None) for n in names])

    def git_texts(self):
        """Small text files in the Git folder, such as logs. An agent can read them, and Git can write a token there."""
        gd = self.git_dir()
        if not gd:
            return
        for folder, dirs, names in os.walk(gd):
            if Path(folder) == gd:
                if "modules" in dirs and any((gd / "modules").iterdir()):
                    self.nested.append(".git/modules")
                dirs[:] = [d for d in dirs if d != "modules"]
            inside = Path(folder).relative_to(gd).as_posix()
            for n in names:
                path = Path(folder) / n
                own = n == "index" and (inside == "." or re.fullmatch(r"worktrees/[^/]+", inside)) and self.starts_with(path, b"DIRC")
                # Git's own store. The history steps read what is in it.
                own = own or inside.startswith("objects") and (re.fullmatch(r"objects/[0-9a-f]{2}", inside) and re.fullmatch(r"[0-9a-f]{38}|[0-9a-f]{62}", n) and self.starts_with(path, b"\x78")
                                                               or re.fullmatch(r"objects/pack", inside) and re.fullmatch(r"(?:multi-pack-index|(?:pack|multi-pack-index)-[0-9a-f]{40,64}\.(?:pack|idx|rev|bitmap|mtimes))", n)
                                                               or re.fullmatch(r"objects/info(?:/commit-graphs)?", inside) and re.fullmatch(r"commit-graph|graph-[0-9a-f]{40,64}\.graph", n) and self.starts_with(path, b"CGPH"))
                if path.is_symlink() and not path.resolve().is_relative_to(self.root):
                    rel = os.path.relpath(path, self.root)
                    self.add(self.ident("link", rel, os.readlink(path)), "risk", "link-outside-project", "block", "A link points outside the project.", dict(file=clean(rel)))
                if own or path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
                if size > MAX_FILE:
                    rel = os.path.relpath(path, self.root)
                    self.add(self.ident("large", rel, size), "risk", "large-file-not-read", "block",
                             "The file is larger than 100 MB, so the checker did not read it.", dict(file=clean(rel)))
                else:
                    yield path

    @staticmethod
    def starts_with(path, head):
        try:
            with open(path, "rb") as f:
                return f.read(len(head)) == head
        except OSError:
            return False

    def git_settings(self):
        gd = self.git_dir()
        if not gd:
            return
        if not gd.resolve().is_relative_to(self.root):
            self.add(self.ident("git-dir", gd), "risk", "git-folder-elsewhere", "block",
                     "The Git folder is outside the project. The checked history can be from a different project.",
                     dict(file=".git"))
        self.git_pairs(self.git_config(), ".git/config")
        for store in self.worktrees.values():
            self.git_pairs(self.worktree_config(store), f"{store.relative_to(self.root).as_posix()}/config.worktree")
        for hook in sorted((gd / "hooks").glob("*")):
            if hook.is_file() and hook.suffix != ".sample":
                data = hook.read_bytes()
                if data != HOOK.encode():
                    self.add(self.ident("hook", hook.name, data), "risk", "git-hook", "block",
                             "A Git hook runs on the laptop.", dict(file=f".git/hooks/{clean(hook.name)}"))

    def git_pairs(self, pairs, file):
        lines, bad, place = [], [], dict(file=clean(file))
        for key, value in pairs:
            lines += [f"{key} = {part}" for part in value.splitlines() or [""]]
            if not rules.git_setting_is_known(key, value):
                bad.append(key)
            if rules.URL_PASSWORD.search(key + " " + value):
                self.values.update(m.group(1) or m.group(2) for m in rules.URL_PASSWORD.finditer(key + " " + value))
                self.add(self.ident("git-url", key, value), "secret", "git-url-password", "block",
                         "A Git address contains a password or token.", place)
        self.scan_text(lines, [dict(place, line=None)] * len(lines))
        if bad:
            self.add(self.ident("git-config", *lines), "risk", "git-config-runs-code", "block",
                     f"Unusual Git settings. They can start a program or send data to a different place: {clean(', '.join(sorted(set(bad))))}. Read them with cat.",
                     place)

    # ---- before and after an agent run --------------------------------------------
    def watched(self):
        seen = {}
        gd = self.git_dir()
        files = list(self.files())  # it also finds the worktrees
        custom = {v for pairs in (self.git_config(), *map(self.worktree_config, self.worktrees.values())) for k, v in pairs if k.lower() == "core.hookspath" and v} if gd else ()
        hooks = [folder / c for c in sorted(custom) for folder in (self.root, *self.worktrees)]  # Git starts a relative path at the folder of the worktree
        more = [q for h in hooks if h.is_dir() for q in h.rglob("*") if not q.is_dir()]
        more += [store / "config.worktree" for store in self.worktrees.values()]
        extra = [*more, gd / "config", gd / "config.worktree", gd / "info/attributes",
                 gd / "objects/info/alternates", *sorted((gd / "hooks").glob("*"))] if gd else []
        for path in [*files, *extra]:
            rel = os.path.relpath(path, self.root)
            if path in extra or rules.is_watched(rel):
                data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes() if path.is_file() else b""
                run = bool(not path.is_symlink() and path.exists() and path.stat().st_mode & 0o111)
                seen[rel] = self.ident("watched", rel, data, run)
        for rel in self.skipped:
            seen[rel + "/"] = self.folder_state(self.root / rel)
        return seen

    def folder_state(self, folder):
        """A quick state of a dependency folder. A program cannot set the change time (ctime) of a file."""
        state = hashlib.sha256()
        for base, dirs, names in os.walk(folder):
            dirs.sort()
            for n in sorted([*names, *dirs]):
                path = os.path.join(base, n)
                info = os.lstat(path)
                link = os.readlink(path) if stat.S_ISLNK(info.st_mode) else ""
                times = "" if stat.S_ISDIR(info.st_mode) else f"{info.st_size}\0{info.st_ctime_ns}"
                state.update(os.fsencode(f"{path}\0{times}\0{link}\0"))
        return state.hexdigest()

    def snapshot(self):
        self._save("snapshot.json", self.watched_safely())

    def watched_safely(self):
        """The watched files, but a name that contains a secret is replaced by an ID."""
        seen = self.watched()
        self.learn(seen)
        self.prepare_hiding()
        return {rel if self.hide(rel) == rel[:300] else "name-" + self.ident("name", rel): v for rel, v in seen.items()}

    def learn(self, texts):
        """Find secrets in names that the report will show, so that they can be hidden."""
        texts = sorted({t.replace("\n", " ") for t in texts if t})
        self.scan_text(texts, [dict(file="(a name in the project)", line=None)] * len(texts))

    def compare(self):
        if not (self.state / "snapshot.json").exists():
            raise Incomplete("There is no snapshot. Run 'snapshot' before the agent starts.")
        old, new = self._json("snapshot.json"), self.watched_safely()
        for rel in sorted(old.keys() | new.keys()):
            if old.get(rel) != new.get(rel):
                what = "added" if rel not in old else "deleted" if rel not in new else "changed"
                if rel.endswith("/"):
                    self.add(self.ident("changed", rel, new.get(rel, "")), "risk", f"dependency-folder-{what}",
                             "block",
                             "Programs in this folder can be changed. Delete it and install it again outside the room.",
                             dict(file=clean(rel)))
                    continue
                self.add(self.ident("changed", rel, new.get(rel, "")), "risk", f"run-later-file-{what}", "block",
                         "The agent run touched a file that can run code later.", dict(file=clean(rel)))

    # ---- staged files --------------------------------------------------------------
    def staged(self):
        self.staged_in(self.root, None)
        for folder, store in self.worktrees.items():
            self.staged_in(folder, store)

    def staged_in(self, folder, store):
        start = "" if folder == self.root else Path(os.path.relpath(folder, self.root)).as_posix() + "/"
        names = [n for n in self.git_in(store, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT",
                                     "--no-ext-diff", "--no-textconv").split(b"\0") if n]
        # In a merge conflict, Git keeps two or three versions of a file.
        conflict = [row.split(b"\t", 1) for row in self.git_in(store, "ls-files", "-u", "-z").split(b"\0") if row]
        self.work.step("staged", len(names) + len(conflict), "files")

        def items():
            for head, raw in conflict:
                mode, oid, _ = head.split()
                if mode == b"160000":
                    self.work.tick()
                    continue
                data = self.git("cat-file", "blob", oid.decode())
                self.check_content(start + os.fsdecode(raw), data)
                yield start + os.fsdecode(raw), data
            for raw in names:
                rel = os.fsdecode(raw)
                rows = self.git_in(store, "ls-files", "-s", "-z", "--", ":(literal)" + rel).split(b"\0")
                row = next((r.split(b"\t")[0].split() for r in rows if r.split(b"\t", 1)[-1] == raw), None)
                if row is None:
                    raise Incomplete("A staged file could not be read.")
                if row[0] == b"160000":  # a submodule has no content here
                    self.work.tick()
                    continue
                # Read by object ID. With ":NAME", Git reads the name "0:a.py" as a different file.
                data = self.git("cat-file", "blob", row[1].decode())  # raw content: no filter program runs
                self.check_content(start + rel, data)
                yield start + rel, data
        self.scan_items(items())
        self.scan_names([start + os.fsdecode(n) for n in names])

    # ---- result -------------------------------------------------------------------
    def run(self, point, base=None):
        self.steps(point, base)
        self.apart = False
        self.work.step("judge", unit="findings")
        try:
            result = self.result(point)
            self.work.tick(len(result["findings"]))
            self.work.end()
            return dict(result, work=self.work.summary())
        except Exception as err:
            self.work.end(ok=False)
            text = str(err) if isinstance(err, Incomplete) else "The state folder cannot be used."
            return dict(checkpoint=point, verdict="incomplete", problems=[*self.problems, text], not_read=[], labels=[], findings=[], work=self.work.summary())

    def steps(self, point, base=None):
        self.apart = point in ("join", "night", "room")
        try:
            past = ["history-shapes", "history-context", "messages", "history-files"] if self.git_dir() else []
            tree = ["files", "names"]
            self.work.plan = {"join": [*tree, *(["staged"] if past else []), *past], "night": [*tree, *(["staged"] if past else []), *past], "room": tree,
                              "agent": ["changes", *tree], "commit": ["staged"], "pr": [*tree, *past]}[point] + ["judge"]
            if point in ("join", "night"):
                self.tree()
                if self.git_dir():
                    self.staged()
                self.history("--all --reflog")
            elif point == "room":
                self.tree()
            elif point == "agent":
                self.work.step("changes")
                self.compare()
                self.tree()
            elif point == "commit":
                # "git commit -a" and "git commit FILE" use a temporary index. Git names it here.
                index = os.environ.get("GIT_INDEX_FILE")
                self.index = os.path.abspath(index) if index else None
                self.staged()
            elif point == "pr":
                commit = self.git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
                self.tree()
                self.history(f"{commit}..HEAD")
            for rel in list(self.children):
                self.child(rel, point)
        except Incomplete as err:
            self.work.end(ok=False)
            self.problems.append(str(err))
        except Exception as err:  # each surprise is "incomplete", never a crash or "clean"
            self.work.end(ok=False)
            self.problems.append(f"The check stopped: {type(err).__name__}")

    def prepare_hiding(self):
        real = {v for v in self.values | self.quiet if len(v) >= 6 and (not v.isalpha() or len(v) >= 16)}
        self.to_hide = sorted(real | {clean(v) for v in real}, key=len, reverse=True)
        self.shown = {}

    def hide(self, value):
        """Remove each found value from project text: file names, author names and setting names.

        Plain words stay, because a test password such as "secret" is also part of normal names.
        """
        if isinstance(value, str):
            if value not in self.shown:
                text = value
                for v in self.to_hide:
                    if v in text:
                        text = text.replace(v, "[hidden]")
                self.shown[value] = text[:300]
            return self.shown[value]
        if isinstance(value, dict):
            return {k: self.hide(v) for k, v in value.items()}
        return [self.hide(v) for v in value] if isinstance(value, list) else value

    def long_lists(self):
        """A data file can have thousands of random texts, such as the IDs of fonts. One question for a person is enough.
        The ID of the list has all its values, so a new value needs a new decision. Each value stays hidden, and a clean copy blanks it."""
        lists = {}
        for fid, item in self.found.items():
            files = {p["file"] for p in item["places"]}
            if item.get("build") and item["rule"] == "text-random" and not item["sure"] and fid in self.value_of:
                lists.setdefault((advice.BUILD.search(item["places"][0]["file"]).group(1), 4), []).append(fid)
            elif item["rule"] == "text-random" and not item["sure"] and len(files) == 1 and fid in self.value_of:
                lists.setdefault((files.pop(), LONG_LIST), []).append(fid)
        for (where, least), fids in lists.items():
            if len(fids) < least:
                continue
            new, folder = self.ident("list", where, *sorted(fids)), least != LONG_LIST
            places = [p for f in fids for p in self.found.pop(f)["places"]]
            self.listed.update(dict.fromkeys(fids, new))
            text = f"This {'build folder' if folder else 'file'} has {'' if folder else 'a list of '}{len(fids):,} random texts. A person must examine {'them' if folder else 'it'} one time."
            for place in places if folder else places[:1]:
                self.add(new, "secret", "random-list", "block", text, place, False)
            if folder:
                self.found[new]["build"] = True

    def large_files(self):
        """Four or more large files in one folder, such as backups, are one finding. They still stop the answer.
        The ID has the name and size of each file, so a new or changed file needs a new decision."""
        folders = {}
        for fid, item in self.found.items():
            if item["rule"] == "large-file-not-read" and len(item["places"]) == 1 and not item["places"][0].get("commit") and "/" in item["places"][0]["file"]:
                folders.setdefault(item["places"][0]["file"].split("/", 1)[0], []).append(fid)
        for folder, fids in folders.items():
            if len(fids) < 4:
                continue
            new = self.ident("large-list", folder, *sorted(fids))
            places = [self.found.pop(f)["places"][0] for f in fids]
            for place in sorted(places, key=lambda p: p["file"]):
                self.add(new, "risk", "large-file-not-read", "block",
                         f"This folder has {len(fids):,} files that are larger than 100 MB, so the checker did not read them.", place)

    def mark_builds(self):
        """Findings that are only in a build folder that Git does not have. They stay findings, but the repair is different: delete the folder."""
        if not self.git_dir() or not any(advice.BUILD.search(p["file"]) for i in self.found.values() for p in i["places"]):
            return
        ours = {advice.BUILD.search(n).group(1) for raw in self.git("ls-files", "-z").split(b"\0") if advice.BUILD.search(n := clean(os.fsdecode(raw)))}
        for item in self.found.values():
            folders = [advice.BUILD.search(p["file"]) for p in item["places"]]
            if item["kind"] == "secret" and item["places"] and all(m and not p.get("commit") and m.group(1) not in ours for m, p in zip(folders, item["places"])):
                item["build"] = True

    def merge(self, decided):
        """Two readers can find one secret: the address with the password in it, and the password alone.
        A finding goes out only if another finding, with an overlapping value, has each of its places.
        A decision for one value never hides a different open value. A place without a line proves nothing."""
        spots = {}
        place = lambda p: (p["file"], p.get("line"), p.get("commit"))  # noqa: E731
        for fid in self.value_of.keys() & self.found.keys():
            for p in self.found[fid]["places"]:
                spots.setdefault(place(p), set()).add(fid)
        def rank(fid):  # the best one stays
            item = self.found[fid]
            return item["sure"], not item["rule"].startswith("text-"), len(item["places"]), len(self.value_of[fid]), fid
        for fid in sorted(self.value_of.keys() & self.found.keys(), key=rank):
            mine = self.value_of[fid]
            if any(p.get("line") is None for p in self.found[fid]["places"]):
                continue
            others = set.intersection(*(spots[place(p)] for p in self.found[fid]["places"])) - {fid}
            if any(self.found[o]["severity"] == "block" and (o not in decided or fid in decided) and (mine in self.value_of[o] or self.value_of[o] in mine) for o in others):
                for p in self.found.pop(fid)["places"]:
                    spots[place(p)].discard(fid)

    def safe_name(self, name):
        """The name of the project folder for a report. Use it after run()."""
        self.learn([name])
        self.prepare_hiding()
        return self.hide(clean(name))

    def result(self, point):
        shown = [p[k] for places in [self.labels, *(i["places"] for i in self.found.values())] for p in places for k in ("file", "author") if p.get(k)]
        self.learn([*shown, *self.problems, *map(clean, self.skipped)])
        self.prepare_hiding()
        decisions = self._json(self.decisions)
        self.mark_builds()
        self.long_lists()
        self.large_files()
        self.merge({i for i, item in self.found.items() if i in decisions and self.valid(decisions[i], item["kind"])})
        known, shapes = self._json("known.json"), self._json(learn.SHAPES)
        for item in self.found.values():
            shapes[item["id"]] = learn.form(item)  # before a name is hidden
            known[item["id"]] = item["kind"]
            d = decisions.get(item["id"])
            valid = d is not None and self.valid(d, item["kind"])
            item["status"] = d["status"] if valid else "expired" if d else "open"
            item["owner"] = clean(d["owner"]) if valid else None
            item["blocks"] = item["severity"] == "block" and not valid
        self._save("known.json", known)
        self._save(learn.SHAPES, shapes)
        self.lines_of = {fid: [(p["file"], p.get("line")) for p in item["places"]] for fid, item in self.found.items()}  # before a name is hidden
        for item in self.found.values():
            item["places"].sort(key=lambda p: (bool(p.get("commit")), p.get("date") or "", p["file"], p.get("line") or 0, p.get("commit") or ""))
            item["places"] = self.hide(item["places"])
            if item["id"] in self.value_of:
                item["mask"] = judge.mask(self.value_of[item["id"]])
            if item["rule"] == "git-config-runs-code":
                item["message"] = self.hide(item["message"])
        items = sorted(self.found.values(), key=lambda i: (not i["blocks"], i["rule"] or "", i["id"]))
        verdict = "incomplete" if self.problems else "blocked" if any(i["blocks"] for i in items) else "clean"
        return dict(checkpoint=point, verdict=verdict, problems=self.hide(self.problems),
                    not_read=self.hide([clean(d) for d in self.skipped]) + ([f"{self.gone} file(s) that another program deleted during the check"] if self.gone else [])
                    + ([f"{self.not_text} file(s) that are not text, such as pictures (only a search for known key shapes)"] if self.not_text else []),
                    labels=self.hide(self.labels), findings=items)


HOOK = """#!/bin/sh
# agent-safe: check staged files before each commit.
exec agent-safe check . --at commit
"""
