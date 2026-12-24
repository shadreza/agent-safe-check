"""The checker: runs Betterleaks safely, adds the agent-risk rules, and tracks decisions.

Security rules for this file (docs/HOW-IT-WORKS.md gives the reasons):
- Never print or save a secret value. Values stay in memory only.
- Do not trust the project: no project config, ignore file, comment or hook may
  change the result.
- Fail closed: if a part of the check did not run, the result is "incomplete".
"""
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

from . import rules
from . import judge

CONFIG = Path(__file__).with_name("scanner.toml").resolve()
# The checker does not read these folders, except for files that Git tracks.
DEPENDENCY_DIRS = {"node_modules", ".venv", "venv", "__pycache__"}
SKIP_DIRS = {".git", *DEPENDENCY_DIRS}
ARCHIVES = {b"\x1f\x8b": ".gz", b"PK\x03\x04": ".zip", b"BZh": ".bz2", b"\xfd7zXZ": ".xz", b"\x28\xb5\x2f\xfd": ".zst"}
MAX_FILE = 100_000_000
GIT_SECONDS = 600
FILE_SECONDS = 120  # for one file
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


class Checker:
    def __init__(self, project, name=None, decisions_of=None):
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
        self.read_time = 0
        self.value_of = {}
        self.nested = []
        self.skipped = []
        self.index = None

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
        if (severity == "block", sure, not rule.startswith("text-")) > (item["severity"] == "block", item["sure"], not item["rule"].startswith("text-")):
            item.update(rule=rule, severity=severity, sure=sure, message=message)
        key = (fid, place["file"], place.get("line"), place.get("commit"))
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
        until = (dt.date.today() + dt.timedelta(days=days)).isoformat()
        data.update({fid: dict(status=status, owner=owner, reason=reason, until=until) for fid in ids})
        self._save(self.decisions, data)

    # ---- safe git ---------------------------------------------------------------
    def git(self, *args, ok=(0,), stdin=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
                   GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
        if self.index:
            env["GIT_INDEX_FILE"] = self.index
        try:
            run = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
                cwd=self.root, env=env, input=stdin if stdin is not None else b"", capture_output=True, timeout=GIT_SECONDS)
        except subprocess.TimeoutExpired:
            raise Incomplete(f"git {args[0]} needed too much time.") from None
        if run.returncode not in ok:
            raise Incomplete(f"git {args[0]} failed.")
        return run.stdout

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
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("BETTERLEAKS_", "GITLEAKS_", "GIT_"))}
        env["GIT_NO_REPLACE_OBJECTS"] = "1"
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

    def read(self, name, data, extra=None, old=None):
        """Find secrets from the context: sentences, tables, login calls and encoded values."""
        start = time.monotonic()
        text = judge.text_of(data)
        if text is None:
            return  # a program or a picture. The scanner reads it
        try:
            found = judge.read(text, name, old, start + min(FILE_SECONDS, max(0, READ_SECONDS - self.read_time)))
        except judge.TooSlow:
            self.problems.append(f"The reader needed too much time for: {clean(name)}")
            found = []
        for v in found:
            self.add_secret(v.rule, v.value, v.level, dict(file=clean(name), line=v.line + 1, **(extra or {})))
        self.read_time += time.monotonic() - start
        if self.read_time > READ_SECONDS:
            raise Incomplete("The project has too much text for the reader. It stopped.")

    def scan_items(self, items, read=True):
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
                        self.read(name, data)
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
                if batch:
                    def place_of(h, tmp=tmp, batch=batch):
                        inner = os.path.relpath(h["File"], tmp)
                        name = batch[inner.split("/")[0]]
                        copy = "/archive." not in inner
                        return dict(file=clean(name), line=max(1, (h.get("StartLine") or 2) - 1) if copy else None)
                    self.add_secrets(self.scan(["dir", tmp]), place_of)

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

    def messages(self, log_range):
        """Betterleaks does not read commit messages."""
        out = self.git("log", *log_range.split(), "-z", "--no-show-signature", "--format=%H%x02%aI%x02%an%x02%ae %cn %ce%n%B")
        lines, places = [], []
        for entry in out.decode("utf-8", "replace").split("\0"):
            commit, date, author, body = (entry.split("\x02", 3) + ["", "", ""])[:4]
            for line in body.splitlines():
                lines.append(line)
                places.append(dict(file="(commit message)", line=None, commit=commit[:12], date=date, author=clean(author)))
            lines.append("")  # so that two messages are not one text
            places.append(dict(file="(commit message)", line=None, commit=commit[:12], date=date, author=clean(author)))
        self.scan_text(lines, places)

    def old_versions(self, log_range):
        """Read each old version of each file, one time, for two reasons. The reader needs the text around a word.
        And the scanner skips old files that start like a PDF or a program."""
        names, wanted, before = {}, [], {}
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
        sizes = self.git("cat-file", "--batch-check=%(objectname) %(objectsize)", stdin="\n".join(names).encode() + b"\n")
        for row in sizes.decode().splitlines():
            oid, size = row.split()
            if size == "missing":
                raise Incomplete("The Git history is not complete.")
            if int(size) <= MAX_FILE:
                wanted.append(oid)
            else:
                self.settings.update(dict.fromkeys(names[oid], False))

        def blobs():
            for start in range(0, len(wanted), 500):
                out = self.git("cat-file", "--batch", stdin="\n".join(wanted[start:start + 500]).encode() + b"\n")
                at = 0
                while at < len(out):
                    end = out.index(b"\n", at)
                    oid, _, size = out[at:end].split()
                    data = out[end + 1:end + 1 + int(size)]
                    at = end + 2 + int(size)
                    for name, meta in names[oid.decode()].items():
                        if rules.is_secret_file(name) and rules.is_settings_file(name):
                            self.settings[name] = self.settings.get(name, True) and not self.unknown_settings(data)
                        self.read(name, data, meta, before.setdefault(name, set()))
                    if b"\0" in data or rules.starts_like_binary(data):
                        yield f"{name} (old version)", data
        self.scan_items(blobs(), read=False)

    def refs(self):
        """Scan branch names, tag names and tag messages."""
        out = self.git("for-each-ref", "--format=%(refname)%0a%(contents)%00")
        lines, places = [], []
        for entry in out.decode("utf-8", "replace").split("\0"):
            body = entry.strip().splitlines()
            lines += body
            places += [dict(file=f"(branch or tag) {clean(body[0])}", line=None)] * len(body) if body else []
        self.scan_text(lines, places)

    def history(self, log_range):
        gd = self.git_dir()
        if not gd:
            self.problems.append("Not a Git repository: no history was checked.")
            return
        if self.git("rev-parse", "--is-shallow-repository").strip() == b"true":
            raise Incomplete("This is a shallow clone. Fetch the full history first.")
        for name in (".betterleaksignore", ".gitleaksignore"):
            if (gd / name).exists():
                raise Incomplete(f"{name} is inside the Git folder. It can hide secrets.")
        # Without --diff-merges, a secret that was added in a merge commit is missed.
        self.add_secrets(self.scan(["git", f"--log-opts={log_range} --diff-merges=first-parent", str(gd)]),
                         lambda h: dict(file=clean(h.get("File") or "?"), line=h.get("StartLine")))
        self.old_versions(log_range)
        self.messages(log_range)
        if "--all" in log_range:
            self.refs()
        mark = secrets.token_hex(16)  # random, so that no file name can look like it
        out = self.git("log", *log_range.split(), "--no-show-signature", f"--format={mark}%H%x02%aI%x02%an", "--name-only", "-z",
                       "--diff-filter=AR", "--diff-merges=first-parent", "--no-ext-diff", "--no-textconv")
        meta = ("", "", "")
        for token in os.fsdecode(out).replace("\n", "\0").split("\0"):
            if token.startswith(mark):
                meta = (token[len(mark):].split("\x02") + ["", ""])[:3]
            elif token and rules.is_secret_file(token) and self.settings.get(token):
                self.add(self.ident("history-settings", token), "secret-file-history", "settings-file", "note", MESSAGES["settings"],
                         dict(file=clean(token), commit=meta[0][:12], date=meta[1], author=clean(meta[2])))
            elif token and rules.is_secret_file(token):
                self.add(self.ident("history-file", token), "secret-file-history", "secret-file-in-history",
                         "block", "A secret file is in the Git history. Cancel its keys.",
                         dict(file=clean(token), commit=meta[0][:12], date=meta[1], author=clean(meta[2])))

    # ---- files ------------------------------------------------------------------
    def files(self):
        self.nested, self.skipped = [], []

        def fail(err):
            self.problems.append(f"Cannot read folder: {clean(os.path.relpath(err.filename, self.root))}")
        for folder, dirs, names in os.walk(self.root, onerror=fail):
            bare = "HEAD" in names and "objects" in dirs and "refs" in dirs
            if Path(folder) != self.root and (".git" in dirs or ".git" in names or bare):
                self.nested.append(os.path.relpath(folder, self.root))
            for d in list(dirs):
                if (Path(folder) / d).is_symlink():
                    names.append(d)
            self.skipped += [os.path.relpath(Path(folder) / d, self.root) for d in dirs if d in DEPENDENCY_DIRS]
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(folder) / d).is_symlink())
            for n in sorted(names):
                yield Path(folder) / n
        if self.git_dir():
            for raw in self.git("ls-files", "-z").split(b"\0"):
                path = Path(os.fsdecode(raw))
                if DEPENDENCY_DIRS & set(path.parts[:-1]) and os.path.lexists(self.root / path):
                    yield self.root / path

    def check_file(self, path, rel):
        """Risk rules for one file. Returns its data if the secret scanner must read it."""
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
            self.problems.append(f"Cannot read file: {clean(rel)}")
            return None
        self.check_content(rel, data)
        return data

    @staticmethod
    def unknown_settings(data):
        text = judge.text_of(data)
        return [(1, "(not text)")] if text is None else judge.check_settings(text)

    def check_content(self, rel, data):
        if rules.is_secret_file(rel) and rules.is_settings_file(rel):
            unknown = self.unknown_settings(data)
            if unknown:
                lines = ", ".join(str(n) for n, _ in unknown[:12]) + (" and more" if len(unknown) > 12 else "")
                self.add(self.ident("file", rel, data), "secret-file", "secret-file", "block",
                         f"An agent can read this secret file. Move it out of the project. Lines to examine: {lines}.", dict(file=clean(rel)))
            else:
                self.add(self.ident("file", rel, data), "secret-file", "settings-file", "note", MESSAGES["settings"], dict(file=clean(rel)))
        elif rules.is_secret_file(rel):
            self.add(self.ident("file", rel, data), "secret-file", "secret-file", "block",
                     "An agent can read this secret file. Move it out of the project.", dict(file=clean(rel)))
        for rule, severity, message in rules.content_findings(rel, judge.text_of(data) or data.decode("utf-8", "replace")):
            self.add(self.ident(rule, rel, data), "risk", rule, severity, message, dict(file=clean(rel)))

    def tree(self):
        names = []

        def items():
            for path in self.files():
                rel = path.relative_to(self.root).as_posix()
                names.append(rel)
                data = self.check_file(path, rel)
                if data is not None:
                    yield rel, data
            yield from self.git_texts()
        self.scan_items(items())
        self.scan_names(names)
        for rel in self.nested:
            self.add(self.ident("nested", rel), "risk", "nested-repository", "block",
                     "This folder has its own Git history. Check it as a separate project.", dict(file=clean(rel)))
        self.git_settings()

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
                dirs[:] = [d for d in dirs if d not in ("objects", "modules", "lfs", "worktrees", "refs")]
            for n in names:
                path = Path(folder) / n
                if n != "index" and not path.is_symlink() and path.is_file() and path.stat().st_size < 5_000_000:
                    yield os.path.relpath(path, self.root), path.read_bytes()

    def git_settings(self):
        gd = self.git_dir()
        if not gd:
            return
        if not gd.resolve().is_relative_to(self.root):
            self.add(self.ident("git-dir", gd), "risk", "git-folder-elsewhere", "block",
                     "The Git folder is outside the project. The checked history can be from a different project.",
                     dict(file=".git"))
        lines, bad = [], []
        for key, value in self.git_config():
            lines += [f"{key} = {part}" for part in value.splitlines() or [""]]
            if not rules.git_setting_is_known(key, value):
                bad.append(key)
            if rules.URL_PASSWORD.search(key + " " + value):
                self.values.update(m.group(1) or m.group(2) for m in rules.URL_PASSWORD.finditer(key + " " + value))
                self.add(self.ident("git-url", key, value), "secret", "git-url-password", "block",
                         "A Git address contains a password or token.", dict(file=".git/config"))
        self.scan_text(lines, [dict(file=".git/config", line=None)] * len(lines))
        if bad:
            self.add(self.ident("git-config", *lines), "risk", "git-config-runs-code", "block",
                     f"Unusual Git settings. They can start a program or send data to a different place: {clean(', '.join(sorted(set(bad))))}. Read them with cat.",
                     dict(file=".git/config"))
        for hook in sorted((gd / "hooks").glob("*")):
            if hook.is_file() and hook.suffix != ".sample":
                data = hook.read_bytes()
                if data != HOOK.encode():
                    self.add(self.ident("hook", hook.name, data), "risk", "git-hook", "block",
                             "A Git hook runs on the laptop.", dict(file=f".git/hooks/{clean(hook.name)}"))

    # ---- before and after an agent run --------------------------------------------
    def watched(self):
        seen = {}
        gd = self.git_dir()
        custom = self.hooks_path() if gd else None
        hooks = self.root / custom if custom else None
        more = [q for q in hooks.rglob("*") if not q.is_dir()] if hooks and hooks.is_dir() else []
        extra = [*more, gd / "config", gd / "config.worktree", gd / "info/attributes",
                 gd / "objects/info/alternates", *sorted((gd / "hooks").glob("*"))] if gd else []
        for path in [*self.files(), *extra]:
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
        names = [n for n in self.git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT",
                                     "--no-ext-diff", "--no-textconv").split(b"\0") if n]
        def items():
            for raw in names:
                rel = os.fsdecode(raw)
                rows = self.git("ls-files", "-s", "-z", "--", ":(literal)" + rel).split(b"\0")
                row = next((r.split(b"\t")[0].split() for r in rows if r.split(b"\t", 1)[-1] == raw), None)
                if row is None:
                    raise Incomplete("A staged file could not be read.")
                if row[0] == b"160000":  # a submodule has no content here
                    continue
                # Read by object ID. With ":NAME", Git reads the name "0:a.py" as a different file.
                data = self.git("cat-file", "blob", row[1].decode())  # raw content: no filter program runs
                self.check_content(rel, data)
                yield rel, data
        self.scan_items(items())
        self.scan_names([os.fsdecode(n) for n in names])

    # ---- result -------------------------------------------------------------------
    def run(self, point, base=None):
        try:
            if point in ("join", "night"):
                self.tree()
                if self.git_dir():
                    self.staged()
                self.history("--all --reflog")
            elif point == "room":
                self.tree()
            elif point == "agent":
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
        except Incomplete as err:
            self.problems.append(str(err))
        except Exception as err:  # each surprise is "incomplete", never a crash or "clean"
            self.problems.append(f"The check stopped: {type(err).__name__}")
        try:
            return self.result(point)
        except Exception as err:
            text = str(err) if isinstance(err, Incomplete) else "The state folder cannot be used."
            return dict(checkpoint=point, verdict="incomplete", problems=[*self.problems, text], not_read=[], labels=[], findings=[])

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

    def merge(self, decided):
        """Two readers can find one secret: the address with the password in it, and the password alone.
        A finding goes out only if another finding, with an overlapping value, has each of its places.
        A decision for one value never hides a different open value. A place without a line proves nothing."""
        spots = {}
        place = lambda p: (p["file"], p.get("line"), p.get("commit"))  # noqa: E731
        for fid in self.value_of:
            for p in self.found[fid]["places"]:
                spots.setdefault(place(p), set()).add(fid)
        def rank(fid):  # the best one stays
            item = self.found[fid]
            return item["sure"], not item["rule"].startswith("text-"), len(item["places"]), len(self.value_of[fid]), fid
        for fid in sorted(self.value_of, key=rank):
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
        self.merge({i for i, item in self.found.items() if i in decisions and self.valid(decisions[i], item["kind"])})
        known = self._json("known.json")
        for item in self.found.values():
            known[item["id"]] = item["kind"]
            d = decisions.get(item["id"])
            valid = d is not None and self.valid(d, item["kind"])
            item["status"] = d["status"] if valid else "expired" if d else "open"
            item["owner"] = clean(d["owner"]) if valid else None
            item["blocks"] = item["severity"] == "block" and not valid
        self._save("known.json", known)
        for item in self.found.values():
            item["places"] = self.hide(item["places"])
            if item["id"] in self.value_of:
                item["mask"] = judge.mask(self.value_of[item["id"]])
            if item["rule"] == "git-config-runs-code":
                item["message"] = self.hide(item["message"])
        items = sorted(self.found.values(), key=lambda i: (not i["blocks"], i["rule"] or "", i["id"]))
        verdict = "incomplete" if self.problems else "blocked" if any(i["blocks"] for i in items) else "clean"
        return dict(checkpoint=point, verdict=verdict, problems=self.hide(self.problems),
                    not_read=self.hide([clean(d) for d in self.skipped]), labels=self.hide(self.labels), findings=items)


HOOK = """#!/bin/sh
# agent-safe: check staged files before each commit.
exec agent-safe check . --at commit
"""
