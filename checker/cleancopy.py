"""Make a clean copy of a project for an AI agent: no Git history, no secret files, and each found secret is blanked.

The full checker decides if the copy is clean.

1. Check the project fully, with its history. This gives the values that must not be in the copy.
2. Take the committed files of one version. Links, submodules and files that Git does not track stay out.
   A project without Git has no version, so take its files as they are now. Folders such as node_modules stay out.
3. Leave out the secret files. A settings file with public values only can stay.
4. Replace each found value with REDACTED. Check each file that changed, and repeat this until nothing is found.
   A file with the same name and the same bytes as in step 1, and without a finding, is not read again here.
5. Search all files and names for each value, also in other written forms. If one is there, or a check did not run, delete the copy.
   With leave_out, a file that cannot be cleaned is left out, and then all is checked again.
6. Make a new Git repository with one commit, and check the copy again. This check reads all files in the commit.

A value with a decision of a person stays, and the command says how many.
The project is only read. No value is printed or saved.
A clean copy does not cancel a key. The old key still works until a person cancels it at the provider.
"""
import base64
import hashlib
import html
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

from . import inside, integrity, judge, rules
from .core import MAX_FILE, Checker, Incomplete, clean

BLANK = "REDACTED"
ROUNDS = 12  # a round after the first one reads only the files that changed, so it is quick
PREFIX = ".agent-safe-copy-"
# The scanner can stop too early in a password such as "abc;def". These signs after a value belong to it, if more text follows.
MORE = rb"(?:[,;'`(!#$%^*+=|~:)\]}][^\s\"'<>`@/&\\]{3,}){0,5}"
MORE_IN_TABLE = rb"(?:['`(!#$%^*+=|~:)\]}][^\s\"'<>`@/&\\,;|]{3,}){0,5}"


def contents(checker, listing):
    """(row, data) of each file of a version. Git gives many files at one time: one Git program for each file is slow."""
    some, size = [], 0
    for row in [*listing, None]:
        if some and (row is None or size > 64_000_000 or len(some) >= 500):
            yield from ((r, data) for r, (_, data) in zip(some, checker.objects([r[1] for r in some]), strict=True))
            some, size = [], 0
        if row is not None:
            some.append(row)
            size += row[3]


def committed(checker, ref):
    """(mode, object ID, name, size) of each file in the version."""
    commit = checker.git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    out = []
    for row in checker.git("ls-tree", "-r", "-z", "-l", "--full-tree", commit).split(b"\0"):
        if row:
            info, name = row.split(b"\t", 1)
            mode, _, oid, size = info.split()
            out.append((mode.decode(), oid.decode(), os.fsdecode(name), int(size) if size.isdigit() else 0))
    return commit, out


def on_disk(checker):
    """(file, name) of each file of a project without Git, and the number of links and other things that stay out."""
    if os.path.lexists(checker.root / "HEAD") and (checker.root / "objects").is_dir():
        raise Incomplete("This folder is a Git store without files. Clone it first, and use the clone.")
    paths, skipped = list(checker.files()), 0
    # A Git store without a working folder is compressed, so no reader sees a secret in it.
    stores = [checker.root / n for n in checker.nested if (checker.root / n / "HEAD").exists() and (checker.root / n / "objects").is_dir()]
    out = []
    for path in paths:
        parts = path.relative_to(checker.root).parts
        if path.is_symlink() or not path.is_file() or ".git" in [p.lower() for p in parts] or any(path.is_relative_to(s) for s in stores):
            skipped += 1
        else:
            out.append((path, "/".join(parts)))
    if checker.problems:
        raise Incomplete("A folder of the project cannot be read.")
    return out, skipped


def read_inside(root, name):
    """(data, information) of a file. Each part of the path is opened without links, because a folder can be a link now.
    Data is None if the file is too large for the readers."""
    *folders, last = name.split("/")
    at = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for folder in folders:
            old, at = at, os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at)
            os.close(old)
        with open(os.open(last, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at), "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise Incomplete("A file changed during the check. Try again.")
            return (f.read() if info.st_size <= MAX_FILE else None), info
    except OSError:
        raise Incomplete("A file or folder of the project changed during the check, or cannot be read. Try again.") from None
    finally:
        os.close(at)


def open_values(checker):
    """The found values with no decision of a person."""
    return {v for fid, v in checker.value_of.items() if checker.found.get(checker.listed.get(fid, fid), {}).get("blocks", True)}


def common(value):
    """A short value with letters only can be a normal word. It is blanked only in its own line."""
    return len(value) < 8 and (value.isalpha() or len(value) < 5)


def forms(value):
    """The value as a file can have it: text, in an address, in JSON, in HTML, base64 and UTF-16."""
    texts = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote(value), urllib.parse.quote_plus(value), json.dumps(value)[1:-1],
             json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value), html.escape(value, quote=False), value.replace("/", "\\/")}
    raw = value.encode("utf-8", "surrogatepass")
    if len(value) >= 8:
        texts |= {base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip("="), raw.hex()}
    out = {t.encode("utf-8", "surrogatepass"): BLANK.encode() for t in texts}
    out.update({value.encode(code, "surrogatepass"): BLANK.encode(code) for code in ("utf-16-le", "utf-16-be")})
    return out


class Finder:
    """Which of many texts can be in a file? It reads the file one time, and looks at the first letters of each text only.
    To look for each text in each file takes hours in a large project. The caller must look for the full text."""
    SIZE = 4

    def __init__(self, words):
        self.words, self.starts = list(words), {}
        for w in self.words:
            raw = self.raw(w)
            if len(raw) < self.SIZE:
                raise ValueError("too short")  # it would be missed, so stop
            self.starts.setdefault(int.from_bytes(raw[:4], sys.byteorder), []).append(w)

    @staticmethod
    def raw(text):
        return text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass")

    def near(self, text):
        if len(self.words) * (300 + len(text) / 4) < 40 * len(text):  # nanoseconds. For a few texts, the direct way is faster
            return {w for w in self.words if w in text}
        data, seen, wanted = memoryview(self.raw(text)), set(), set(self.starts)
        for at in range(self.SIZE):  # four bytes are one number. Compare all numbers that start at 0, 4, 8, then at 1, 5, 9, and so on
            part = data[at:]
            seen |= wanted.intersection(part[:len(part) // 4 * 4].cast("I"))  # one after the other, so that a large file does not fill the memory
        return {w for n in seen for w in self.starts[n]}


def files_of(root):
    return sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(root).parts)


def spread(work, function, names, *args):
    """The results of function(names, *args), from several readers if they are there."""
    if work is not None and work.readers:
        for result, count in work.readers.spread(function, names, *args):
            work.tick(count)
            yield result
    else:
        yield function(names, *args)
        if work is not None:
            work.tick(len(names))


def blank(root, checker, values, new=None, again=(), work=None):
    """Replace each value. Returns {file: number of places}.
    With `new`, only these values are replaced in all files, and all values in the files of `again`: the old ones are not in the other files."""
    own_line = {}
    for fid, v in checker.value_of.items():
        if v in values and common(v) and fid in checker.found:
            for p in checker.found[fid]["places"]:
                own_line.setdefault(p["file"], []).append((p.get("line"), v))
    names = [p.relative_to(root).as_posix() for p in files_of(root)]
    changed = {}
    for some, wanted in (names, values if new is None else new), ([n for n in names if n in again], values):
        if some and (wanted or own_line):
            for result in spread(work, blank_some, some, root, wanted, own_line):
                for name, n in result.items():
                    changed[name] = changed.get(name, 0) + n
    return changed


def blank_some(names, root, values, own_line):
    changed = {}
    table = {f: r for v in values if not common(v) for f, r in forms(v).items()}
    finder = Finder(table)
    for rel in names:
        path = root / rel
        old = data = path.read_bytes()
        count = 0
        more = MORE_IN_TABLE if rel.lower().endswith((".csv", ".tsv", ".sql")) else MORE
        for v in sorted(finder.near(data), key=len, reverse=True):
            if v in data:
                short = len(v) < 8
                pattern = (rb"(?<!\w)" if short else b"") + re.escape(v) + (rb"(?!\w)" if short else b"") + (b"" if b"\0" in v else more)
                data, n = re.subn(pattern, lambda m, v=v: table[v] + b"\n" * m.group().count(b"\n"), data)  # the line numbers stay
                count += n
        if clean(rel) in own_line:
            lines = data.split(b"\n")
            for line, value in own_line[clean(rel)]:
                v = value.encode("utf-8", "surrogatepass")
                if line and line <= len(lines) and v in lines[line - 1]:
                    lines[line - 1] = lines[line - 1].replace(v, BLANK.encode())
                    count += 1
            data = b"\n".join(lines)
        if data != old:
            path.write_bytes(data)
            changed[rel] = count
    return changed


def left(root, values, work=None):
    """Two lists: the files that still have a value, in their content, in their name or in an archive, and the archives that cannot be read.
    It also reads escapes such as %40 and \\u0040."""
    bad, closed = [], []
    for some_bad, some_closed in spread(work, left_some, [p.relative_to(root).as_posix() for p in files_of(root)], root, values):
        bad += some_bad
        closed += some_closed
    return sorted(bad), sorted(closed)


def left_some(names, root, values):
    values = [v for v in values if not common(v)]
    known = Finder({f for v in values for f in forms(v) if len(f) >= 8})
    texts = Finder(values)
    short = {v.encode(): v for v in values if v.isascii() and len(v) < 8}
    both = Finder({*known.words, *short})

    def is_in(v, view):
        return v in view if len(v) >= 8 else bool(re.search(r"(?<!\w)" + re.escape(v) + r"(?!\w)", view))

    def shows(view):
        return any(is_in(v, view) for v in texts.near(view))

    def has(data):
        text = judge.text_of(data) or data.decode("latin-1")
        simple = data.isascii() and b"\0" not in data  # then the bytes and the text are the same, so one search is enough
        if simple and any(is_in(short[k], text) if k in short else k in data for k in both.near(data)):
            return True
        views = [] if simple else [text]
        for view in (rules.plain(text), urllib.parse.unquote(text), html.unescape(text)):
            if view != text:
                views.append(view)
        return not simple and any(k in data for k in known.near(data)) or any(map(shows, views))

    def named(name):
        raw = name.encode("utf-8", "surrogateescape")
        return any(k in raw for k in known.near(raw)) or shows(name) or shows(urllib.parse.unquote(name))
    bad, closed = [], []
    for rel in names:
        data = (root / rel).read_bytes()
        if named(rel) or has(data):
            bad.append(rel)
            continue
        try:
            for name, part in inside.parts(data):
                # An office program can cut a word into parts with tags between them.
                if named(name.encode("utf-8", "replace").decode()) or has(part) or part[:1] == b"<" and has(re.sub(rb"<[^<>]*>", b"", part)):
                    bad.append(rel)
                    break
                if inside.is_store(name, part):
                    raise inside.Closed  # old history in an archive
        except inside.Closed:
            closed.append(rel)
    return bad, closed


def raw_names(root, place):
    """The files of the copy with this name in a finding, before the names are hidden."""
    place = place.removesuffix(" (old version)")
    return [place] if (root / place).is_file() else []


def real_names(root, checker, place):
    """The files of the copy that a finding means. The finding hides each secret in a name, and a place in an archive is b.zip!conf.py."""
    real = {}
    for path in files_of(root):
        rel = path.relative_to(root).as_posix()
        for name in {clean(rel), clean(os.fsencode(rel).decode("utf-8", "replace"))}:
            real.setdefault(checker.hide(name), []).append(rel)
    place = place if place in real else place.removesuffix(" (old version)")  # the history step gives this name to a file that is not text
    while place not in real and "!" in place:
        place = place.rpartition("!")[0]
    return real.get(place, [])


def git(root, *args):
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TEMPLATE_DIR": "", "PATH": integrity.safe_path()}
    # With many files, Git starts a clean-up in the background after a commit. It deletes files while our last check reads them.
    quiet = ["-c", "gc.auto=0", "-c", "maintenance.auto=false"]
    try:
        run = subprocess.run(["git", *quiet, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
                              "-c", "core.safecrlf=false", *args], cwd=root, env=env, capture_output=True, timeout=600)
    except subprocess.TimeoutExpired:
        raise Incomplete("Git needed too much time.") from None
    if run.returncode:
        raise Incomplete("Git could not save the copy.")


def repository(root):
    shutil.rmtree(root / ".git", ignore_errors=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.name", "agent-safe")
    git(root, "config", "user.email", "agent-safe@localhost.invalid")
    # This file wins over .gitattributes, so the project cannot change how Git saves a file.
    (root / ".git/info").mkdir(exist_ok=True)
    (root / ".git/info/attributes").write_text("* -working-tree-encoding -filter -ident -text\n")


def remove(root, names):
    """Delete files of the copy, and the folders that are empty after it: the name of a folder can have a secret too."""
    for name in names:
        path = root / name
        path.unlink()
        for folder in path.parents:
            if folder == root or any(folder.iterdir()):
                break
            folder.rmdir()


def make(project, out=None, ref="HEAD", work=None, leave_out=False):
    """Returns a dict with the result. The folder exists only if no secret was found in it at the end."""
    source = Checker(project, work=work)
    work = source.work
    has_git = bool(source.git_dir())
    if not has_git and ref != "HEAD":
        raise Incomplete("The project is not a Git repository, so it has no branch or commit. Do not use --ref.")
    final = Path(out) if out else source.root.with_name(source.root.name + "-clean")
    final = final.parent.resolve() / final.name
    if final.is_relative_to(source.root) or source.root.is_relative_to(final):
        raise Incomplete("The copy must be outside the project.")
    if final.exists() or final.is_symlink():
        raise Incomplete("The folder for the copy exists. Move it first, or use --out.")
    if any(final.parent.glob(PREFIX + "*")):
        raise Incomplete(f"An old copy that was not finished is beside the project. It can have secrets. Delete the folders with the name {PREFIX}* first.")
    if has_git:
        commit, listing = committed(source, ref)
    work.stage("1. Check the project, with its history" if has_git else "1. Check the project. It has no Git history")
    point = "join" if has_git else "room"
    if source.run(point)["verdict"] == "incomplete":
        raise Incomplete(f"The check of the project did not run fully. Run agent-safe check --at {point}, and read the reason.")
    values = open_values(source)
    skipped, not_copied = 0, []
    if not has_git:
        commit = ""
        listing, skipped = on_disk(source)
        not_copied = [clean(n) for n in source.skipped]
    names = [clean(row[2] if has_git else row[1]) for row in listing] + not_copied
    source.learn(names)

    ready = [None]

    def shown(name):
        """A name for the terminal, without a secret, also if the secret has a different form, such as %40 for @."""
        size = len(source.values) + len(values)
        if ready[0] != size:
            ready[0] = size
            source.quiet |= {f.decode("utf-8", "ignore") for v in values for f in forms(v) if len(f) >= 8 and b"\0" not in f}
            source.prepare_hiding()
        return source.hide(clean(name))
    hidden = Path(tempfile.mkdtemp(prefix=PREFIX, dir=final.parent))  # only this user can read it
    states = []

    def check(point, only=None):
        checker = Checker(root, decisions_of=project, work=work)
        checker.only = only
        checker.known_good = {} if only else good
        states.append(checker.state)
        result = checker.run(point)
        if result["verdict"] == "incomplete":
            raise Incomplete("The check of the copy did not run fully. The copy was deleted.")
        source.values |= checker.values
        source.quiet |= checker.quiet
        return checker, result
    try:
        root = hidden / "copy"
        root.mkdir(mode=0o700)
        left_out, dirty, large, history, opaque = [], [], [], [], []
        work.stage("2. Write the copy")
        work.step("copy-files", len(listing), "files")
        if has_git:
            files = [r for r in listing if r[0] in ("100644", "100755")]
            skipped = len(listing) - len(files)
            large = [r[2] for r in files if r[3] > MAX_FILE and leave_out]  # no reader can say if it has a secret
            work.tick(skipped + len(large))
            source_files = contents(source, [r for r in files if not (r[3] > MAX_FILE and leave_out)])
        else:
            source_files = ((row, None) for row in listing)
        for row, data in source_files:
            work.tick()
            mode, name = (row[0], row[2]) if has_git else ("", row[1])
            parts = name.split("/")
            if ".." in parts or ".git" in [p.lower() for p in parts] or name.startswith("/"):
                raise Incomplete("The project has a file with a dangerous name.")
            if not has_git:
                data, info = read_inside(source.root, name)
                mode = "100755" if info.st_mode & 0o100 else "100644"
            if data is None:
                large.append(name)
                continue
            if inside.is_store(name, data):
                history.append(name)
                continue
            if rules.is_secret_file(name) and (not rules.is_settings_file(name) or source.unknown_settings(data)):
                left_out.append(name)
                continue
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o700 if mode == "100755" else 0o600)
        blanked = {}

        def wipe(checker, new=None, again=()):
            """Blank the values. Returns the names of the files that changed."""
            work.step("copy-blank", unit="files")
            changed = blank(root, checker, values, new, again, work)
            work.end()
            for name, n in changed.items():
                blanked[name] = blanked.get(name, 0) + n
            return changed

        def search():
            work.step("copy-search", unit="files")
            found = left(root, values, work)
            work.end()
            return found

        good = {}  # {file: hash} of all bytes that a check read, with no secret finding in the file

        def learn(checker):
            bad = checker.flagged | {n.rpartition("!")[0] for n in checker.flagged if "!" in n}
            good.update((n, h) for n, h in checker.checked.items() if clean(n) not in bad)

        def drop(names, closed=()):
            """Leave files out. Without leave_out, there is no copy."""
            if names and not leave_out:
                raise Incomplete("A secret is still in the copy, or in the name of a file, so the copy was deleted. Look at: " + ", ".join(sorted({shown(n) for n in names})[:5]))
            dirty.extend(sorted(names))
            if leave_out:
                names = {*names, *closed}
                opaque.extend(sorted({*closed} - {*dirty}))
            remove(root, sorted(names))
        # The first check read the same files in the project. So only a file with a finding, or with other bytes, must be read again.
        learn(source)
        work.stage("3. Blank each secret, and check each file that changed")
        changed = wipe(source)
        todo = {n for p in files_of(root) if good.get(n := p.relative_to(root).as_posix()) != hashlib.sha256(p.read_bytes()).digest()}
        for turn in range(ROUNDS):
            if not todo:
                break
            work.stage(f"3. Round {turn + 1}: check {len(todo):,} files that changed or had a finding")
            checker, result = check("room", only=todo)
            learn(checker)
            new = open_values(checker) - values
            values |= new
            changed = wipe(checker, new, todo)
            todo = {*changed}
        bad, closed = search()
        if not leave_out:
            opaque.extend(closed)
        drop({*changed, *bad}, closed)
        for turn in range(ROUNDS):
            work.stage("4. Check the finished copy again" + (f". Round {turn + 1}" if turn else ""))
            repository(root)
            git(root, "add", "-A", "-f")
            git(root, "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Clean copy of commit {commit}" if has_git else "Clean copy of a folder without Git")
            checker, result = check("join")
            not_text = checker.not_text
            learn(checker)
            secret = [f for f in result["findings"] if f["blocks"] and f["kind"] != "risk"]
            new = open_values(checker) - values
            if not secret and not new:
                break
            # This check reads more than the first one, so it can find a new value. The value can be in other files too.
            values |= new
            changed = wipe(checker, new, {n for p in checker.flagged for n in raw_names(root, p)})
            bad, _ = search()
            if changed or bad:
                drop({*bad})
                continue
            if not secret:
                break
            found = {p["file"] for f in secret for p in f["places"]}
            places = {p: real_names(root, checker, p) for p in found}
            if not leave_out or not all(places.values()):
                raise Incomplete("A secret is still in the copy, so the copy was deleted. Look at: " + ", ".join(sorted(map(shown, found))[:5]))
            drop({n for names in places.values() for n in names})
        else:
            raise Incomplete("A secret is still in the copy, so the copy was deleted.")
        os.rename(root, final)
        decided = sum(1 for f in result["findings"] if f["kind"] == "secret" and f["severity"] == "block" and not f["blocks"])
        return dict(values=source.values | values, place=final, folder=shown(str(final)), commit=commit[:12], left_out=[shown(n) for n in left_out], skipped=skipped, decided=decided,
                    dirty=[shown(n) for n in dirty], large=[shown(n) for n in large], not_copied=[shown(n) for n in not_copied],
                    history=[shown(n) for n in history], closed=[shown(n) for n in opaque], closed_stay=not leave_out, not_text=not_text,
                    nested=[] if has_git else [shown(clean(n)) for n in source.nested],
                    blanked={shown(n): c for n, c in blanked.items() if n not in dirty},
                    risks=[(shown(f["places"][0]["file"]), f["message"]) for f in result["findings"] if f["blocks"]])
    finally:
        shutil.rmtree(hidden, ignore_errors=True)
        for state in states:
            shutil.rmtree(state, ignore_errors=True)
