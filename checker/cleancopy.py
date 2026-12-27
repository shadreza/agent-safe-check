"""Make a clean copy of a project for an AI agent: no Git history, no secret files, and each found secret is blanked.

The full checker decides if the copy is clean.

1. Check the project fully, with its history. This gives the values that must not be in the copy.
2. Take the committed files of one version. Links, submodules and files that Git does not track stay out.
   A project without Git has no version, so take its files as they are now. Folders such as node_modules stay out.
3. Leave out the secret files. A settings file with public values only can stay.
4. Check the copy, and replace each found value with REDACTED. Repeat this until nothing is found.
5. Search all files and names for each value, also in other written forms. If one is there, or a check did not run, delete the copy.
   With leave_out, a file that cannot be cleaned is left out, and then all is checked again.
6. Make a new Git repository with one commit, and check the copy again.

A value with a decision of a person stays, and the command says how many.
The project is only read. No value is printed or saved.
A clean copy does not cancel a key. The old key still works until a person cancels it at the provider.
"""
import base64
import html
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

from . import inside, integrity, judge, rules
from .core import MAX_FILE, Checker, Incomplete, clean

BLANK = "REDACTED"
ROUNDS = 5
PREFIX = ".agent-safe-copy-"
# The scanner can stop too early in a password such as "abc;def". These signs after a value belong to it, if more text follows.
MORE = rb"(?:[,;'`(!#$%^*+=|~:)\]}][^\s\"'<>`@/&\\]{3,}){0,5}"
MORE_IN_TABLE = rb"(?:['`(!#$%^*+=|~:)\]}][^\s\"'<>`@/&\\,;|]{3,}){0,5}"


def committed(checker, ref):
    """(mode, object ID, name) of each file in the version."""
    commit = checker.git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    out = []
    for row in checker.git("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
        if row:
            info, name = row.split(b"\t", 1)
            mode, _, oid = info.split()
            out.append((mode.decode(), oid.decode(), os.fsdecode(name)))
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
    SIZE, PART = 5, 1 << 18

    def __init__(self, words):
        self.starts = {}
        for w in words:
            if len(w) < self.SIZE:
                raise ValueError("too short")  # it would be missed, so stop
            self.starts.setdefault(w[:self.SIZE], []).append(w)

    def near(self, data):
        seen, n = set(), self.SIZE
        words = [w for some in self.starts.values() for w in some]
        if len(words) * (300 + len(data) / 4) < 270 * len(data):  # nanoseconds. For a few texts, the direct way is faster
            return {w for w in words if w in data}
        if self.starts:
            for at in range(0, len(data), self.PART):  # in parts, so that a large file does not fill the memory
                part = data[at:at + self.PART + n - 1]
                seen |= self.starts.keys() & {part[i:i + n] for i in range(len(part) - n + 1)}
        return {w for s in seen for w in self.starts[s]}


def files_of(root):
    return sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(root).parts)


def blank(root, checker, values):
    """Replace each value. Returns {file: number of places}."""
    changed = {}
    table = {f: r for v in values if not common(v) for f, r in forms(v).items()}
    finder = Finder(table)
    own_line = {}
    for fid, v in checker.value_of.items():
        if v in values and common(v) and fid in checker.found:
            for p in checker.found[fid]["places"]:
                own_line.setdefault(p["file"], []).append((p.get("line"), v))
    for path in files_of(root):
        rel = path.relative_to(root).as_posix()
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


def left(root, values):
    """Two lists: the files that still have a value, in their content, in their name or in an archive, and the archives that cannot be read.
    It also reads escapes such as %40 and \\u0040."""
    values = [v for v in values if not common(v)]
    known = Finder({f for v in values for f in forms(v) if len(f) >= 8})
    texts = Finder(values)

    def shows(view):
        return any(v in view if len(v) >= 8 else re.search(r"(?<!\w)" + re.escape(v) + r"(?!\w)", view) for v in texts.near(view))

    def has(data):
        text = judge.text_of(data) or data.decode("latin-1")
        views = [text]
        for view in (rules.plain(text), urllib.parse.unquote(text), html.unescape(text)):
            if view != text:
                views.append(view)
        return any(k in data for k in known.near(data)) or any(map(shows, views))

    def named(name):
        raw = name.encode("utf-8", "surrogateescape")
        return any(k in raw for k in known.near(raw)) or shows(name) or shows(urllib.parse.unquote(name))
    bad, closed = [], []
    for path in files_of(root):
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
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
    try:
        run = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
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
    names = [clean(row[-1]) for row in listing] + not_copied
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

    def check(point):
        checker = Checker(root, decisions_of=project, work=work)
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
        for row in listing:
            work.tick()
            if has_git:
                mode, oid, name = row
                if mode not in ("100644", "100755"):
                    skipped += 1
                    continue
            else:
                _, name = row
            parts = name.split("/")
            if ".." in parts or ".git" in [p.lower() for p in parts] or name.startswith("/"):
                raise Incomplete("The project has a file with a dangerous name.")
            if has_git:
                data = source.git("cat-file", "blob", oid)
            else:
                data, info = read_inside(source.root, name)
                mode = "100755" if info.st_mode & 0o100 else "100644"
            if data is None or len(data) > MAX_FILE and leave_out:  # no reader can say if it has a secret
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

        def wipe(checker):
            """Blank all known values. Returns the names of the files that changed."""
            work.step("copy-blank", unit="values")
            changed = blank(root, checker, values)
            work.tick(sum(changed.values()))
            work.end()
            for name, n in changed.items():
                blanked[name] = blanked.get(name, 0) + n
            return changed

        def drop(names, closed=()):
            """Leave files out. Without leave_out, there is no copy."""
            if names and not leave_out:
                raise Incomplete("A secret is still in the copy, or in the name of a file, so the copy was deleted. Look at: " + ", ".join(sorted({shown(n) for n in names})[:5]))
            dirty.extend(sorted(names))
            if leave_out:
                names = {*names, *closed}
                opaque.extend(sorted({*closed} - {*dirty}))
            remove(root, sorted(names))
        for turn in range(ROUNDS):
            work.stage(f"3. Check the copy, and blank each secret. Round {turn + 1}")
            repository(root)
            # Git must know the files, or the checker does not read folders such as venv/. With -N, Git saves no content.
            git(root, "add", "-A", "-f", "-N")
            checker, result = check("room")
            values |= open_values(checker)
            not_text = checker.not_text
            changed = wipe(checker)
            if not changed:
                break
        bad, closed = left(root, values)
        if not leave_out:
            opaque.extend(closed)
        drop({*changed, *bad}, closed)
        for turn in range(ROUNDS):
            work.stage("4. Check the finished copy again" + (f". Round {turn + 1}" if turn else ""))
            repository(root)
            git(root, "add", "-A", "-f")
            git(root, "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Clean copy of commit {commit}" if has_git else "Clean copy of a folder without Git")
            checker, result = check("join")
            secret = [f for f in result["findings"] if f["blocks"] and f["kind"] != "risk"]
            new = open_values(checker) - values
            if not secret and not new:
                break
            # This check reads more than the first one, so it can find a new value. The value can be in other files too.
            values |= new
            changed = wipe(checker)
            bad, _ = left(root, values)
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
