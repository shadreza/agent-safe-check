"""Bring the work of an agent from a clean copy back to the real project.

A clean copy keeps the number of lines of each file. So this needs no secret value, and none is saved:

- A line that the agent did not change comes from the real project, with the real value in it.
- A line that the agent wrote comes from the copy.

The agent wrote the copy, also its .git folder, so nothing in it is trusted:

- The tool has its own list with a hash of each file of the first version. It is in the folder of the tool, not in the copy.
- A mark in a line that the agent wrote is never changed to a value. The agent could put a mark in a line that sends the value away. A person looks at these lines,
  and at each change directly beside a real value.
- Only a file that is certainly a simple source file goes back without a person. Each other file is in the list for a person, and needs --all.
- Before the work, each line of the first version must be the same as in the project, or have a mark. If not, the file stays as it is.
- No link is followed, and no file goes out of the project. The old files go to a folder beside the project. If something fails, the old files come back.
- Without --apply, nothing is written. --apply writes only what the last list showed.
"""
import collections
import difflib
import gzip
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path

from . import cleancopy, inside, judge, rules
from .core import MAX_FILE, SKIP_DIRS, Incomplete, clean

MOST_LINES = 60_000  # more lines need too much time to compare
MOST_WORK = 5_000_000  # pairs of equal lines
# A list of what is simple, not of what is dangerous: nobody knows each file name that some program starts or reads.
SIMPLE = {"php", "ctp", "twig", "py", "js", "mjs", "cjs", "jsx", "ts", "tsx", "vue", "svelte", "css", "scss", "sass", "less", "html", "htm", "java", "kt", "go", "rs", "rb", "erb", "c", "h", "cc", "cpp", "hpp",
          "cs", "swift", "dart", "ex", "scala", "md", "rst"}
CONFIG_WORD = re.compile(r"(?i)(?:^|[._-])(?:config|conf|rc|setup|settings|hooks?|tasks?|plugins?|autoload|bootstrap|conftest|sitecustomize|usercustomize|gulpfile|gruntfile|webpack|rollup|vite|babel|jest|karma|noxfile|fabfile|dodo|build|install)(?:[._-]|$)")


UNSEEN = re.compile("[\u2800" + rules.INVISIBLE + "]")


def can_see(c):
    """Python says that some letters are printable, but the screen shows nothing."""
    return c.isprintable() and not UNSEEN.match(c)


def visible(text):
    """Each sign that a person cannot see has a form that they can see."""
    return "".join(c if can_see(c) else "→" if c == "\t" else chr(0x2400 + ord(c)) if ord(c) < 32 else f"<{ord(c):04x}>" for c in text)


def merge(base, now, real):
    """(the new file for the project, the numbers of its lines that a person must look at). A text says why the files do not fit together."""
    b, n, r = (x.split(b"\n") for x in (base, now, real))
    if len(b) != len(r):
        return "the file in the project changed after the copy"
    if max(len(b), len(n)) > MOST_LINES:
        return "it has too many lines to compare"
    head, first = [None] * len(b), None  # for each line with a real value: the line with its mark. A key with many lines is one mark, and then empty lines
    for i, (old, true) in enumerate(zip(b, r)):
        if old == true:
            first = None
        elif has_mark(old):
            first = i
        elif first is None or not true.endswith(old):  # the last row can have more text behind the key
            return "the file in the project changed after the copy"
        head[i] = first
    start = next((i for i, (x, y) in enumerate(zip(b, n)) if x != y), min(len(b), len(n)))
    end = next((i for i in range(min(len(b), len(n)) - start) if b[-1 - i] != n[-1 - i]), min(len(b), len(n)) - start)
    mine, theirs = b[start:len(b) - end], n[start:len(n) - end]
    many = collections.Counter(theirs)
    if sum(many[x] for x in mine) > MOST_WORK:
        return "it has too many equal lines to compare"
    parts = [("equal", 0, start, 0, start), *((w, start + b1, start + b2, start + n1, start + n2) for w, b1, b2, n1, n2 in difflib.SequenceMatcher(None, mine, theirs, autojunk=False).get_opcodes()),
             ("equal", len(b) - end, len(b), len(n) - end, len(n))]
    out, look = [], set()
    kept = {}  # line of the first version: line of the result, for each real value that comes back
    for what, b1, b2, n1, n2 in parts:
        if what == "equal":
            for i, line in zip(range(b1, b2), n[n1:n2]):
                whole = head[i] is None or head[i] == i or all(kept.get(j) == len(out) - (i - j) for j in range(head[i], i))
                if whole:
                    out.append(r[i])  # a row of a key comes back only behind all its rows before it
                    if head[i] is not None:
                        kept[i] = len(out) - 1
                else:
                    out.append(line)
                    look.add(len(out))
            continue
        for line in n[n1:n2]:
            out.append(line)
            if has_mark(line):
                look.add(len(out))
        if any(h is not None for h in head[b1:b2]):
            look.add(max(1, len(out)))  # a real value goes away
        near = [i for i in (b1 - 1, b2) if 0 <= i < len(b) and head[i] is not None]
        if near:
            look.add(max(1, len(out)))  # a change beside a real value can use it
    return b"\n".join(out), sorted(look)


def has_mark(line):
    return bool(judge.MARK.search(line.replace(b"\0", b"").decode("latin-1")))


def git_id(data, size=40):
    h = hashlib.sha1(usedforsecurity=False) if size == 40 else hashlib.sha256()
    h.update(b"blob %d\0" % len(data) + data)
    return h.hexdigest()


def good_name(name):
    parts = name.split("/")
    return name and not name.startswith("/") and not any(p in ("", ".", "..") or p.lower().rstrip(". ") in (".git", "git~1") for p in parts) and "\0" not in name


def open_folder(root, folders, make=None):
    """The folder as a number. Each part is opened without links. `make`: a list that gets the path of each new folder."""
    at = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, folder in enumerate(folders):
            if make is not None:
                try:
                    os.mkdir(folder, 0o755, dir_fd=at)
                    make.append("/".join(folders[:i + 1]))
                except FileExistsError:
                    pass
            old, at = at, os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at)
            os.close(old)
        return at
    except OSError:
        os.close(at)
        raise


def read(root, name):
    """(data, can it start) of a normal file, or None if there is no file. Incomplete for a link or a different thing."""
    *folders, last = name.split("/")
    try:
        at = open_folder(root, folders)
    except FileNotFoundError:
        return None
    except OSError:
        raise Incomplete("a part of its path is a link or a file, or cannot be read") from None
    try:
        with open(os.open(last, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at), "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                raise Incomplete("it is not a normal file, or it is too large")
            return f.read(), bool(info.st_mode & 0o111)
    except FileNotFoundError:
        return None
    except OSError:
        raise Incomplete("it is a link, or it cannot be read") from None
    finally:
        os.close(at)


# ---- the first version of the copy ----------------------------------------------------
def list_path(checker, folder):
    return checker.state / f"copy-{checker.ident('copy', str(folder))}.json.gz"


def save_list(checker, folder, files):
    """{name: [ID in Git, SHA-256]} of the first version, in the folder of the tool. The names have no found secret."""
    path = list_path(checker, folder)
    temp = path.with_suffix(".tmp")
    with gzip.open(temp, "wt", encoding="utf-8", errors="surrogateescape", compresslevel=3) as f:
        json.dump(files, f)
    temp.replace(path)


def load_list(checker, folder):
    try:
        with gzip.open(list_path(checker, folder), "rt", encoding="utf-8", errors="surrogateescape") as f:
            files = json.load(f)
        if isinstance(files, dict) and all(isinstance(v, list) and len(v) == 2 and re.fullmatch(r"[0-9a-f]{40,64}", str(v[0])) for v in files.values()):
            return files
    except (OSError, ValueError, EOFError):
        pass
    raise Incomplete("There is no clean copy of this project that can come back. Version 0.16.0 or later must make it.")


class First:
    """The files of the first version. They are in the Git store of the copy, but its settings are not used, and each file must have the hash of our own list."""

    def __init__(self, copy, files):
        self.files, self.store = files, Path(copy) / ".git/objects"
        self.temp = tempfile.TemporaryDirectory(prefix="agent-safe-")
        cleancopy.git(self.temp.name, "init", "-q", "--bare")
        if "\n" in str(self.store) or self.store.is_symlink() or not self.store.is_dir() or os.path.lexists(self.store / "info/alternates"):
            raise Incomplete("The Git store of the copy is not normal. The work cannot come back.")
        for folder, dirs, names in os.walk(self.store):
            for n in (*dirs, *names):
                mode = os.lstat(os.path.join(folder, n)).st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):  # a pipe stops Git forever
                    raise Incomplete("The Git store of the copy is not normal. The work cannot come back.")
        (Path(self.temp.name) / "objects/info/alternates").write_text(f"{self.store}\n")

    def data(self, name):
        try:
            data = cleancopy.git(self.temp.name, "cat-file", "blob", self.files[name][0], seconds=60)
        except Incomplete:
            data = None
        if data is None or hashlib.sha256(data).hexdigest() != self.files[name][1]:
            raise Incomplete("its first version in the copy is damaged or false")
        return data

    def close(self):
        self.temp.cleanup()


# ---- what did the agent do? -----------------------------------------------------------
def reasons(name, old, new, starts):
    """Why must a person look at this file? An empty list: it is a simple source file."""
    parts, out = name.split("/"), []
    last = parts[-1]
    ending = last.rsplit(".", 1)[-1] if "." in last else ""
    if ending not in SIMPLE or any(p.startswith(".") for p in parts) or not all(c.isalnum() and can_see(c) or c in "._-/ ()+@[]" for c in name) or name != name.strip():
        out.append("its type or name is not a simple source file")
    elif rules.is_watched(name) or rules.is_watched(name.lower()) or rules.is_instruction(name) or rules.is_instruction(name.lower()) or CONFIG_WORD.search(last):
        out.append("a program or an AI tool can read it at its start")
    if old is None and new is not None and not out:
        out.append("it is a new file. A program can start or read it because of its name")
    if starts or new is not None and new.startswith(b"#!"):
        out.append("it can start as a program")
    if new is not None:
        text = as_text(new)
        if text is None:
            out.append("it is not text")
        else:
            before = set((as_text(old) or "").split("\n")) if old is not None else set()
            if any(not can_see(c) and c != "\t" for line in text.split("\n") if line not in before for c in line.removesuffix("\r")):
                out.append("it has signs that a person cannot see")
            if not out and any(level == "block" for _, level, _ in rules.content_findings(name, text, True)):
                out.append("it has an order for an AI tool, or a setting that starts a program")
    return out


def as_text(data):
    try:
        return data.decode("utf-8") if b"\0" not in data else None
    except UnicodeDecodeError:
        return judge.text_of(data) if b"\0" not in data else None


def in_store(copy, name):
    """Is this file in a folder that is a Git store? Git reads the settings in it when a person enters the folder."""
    folders = name.split("/")[:-1]
    return any((path := Path(copy, *folders[:i + 1])) and os.path.lexists(path / "HEAD") and (os.path.lexists(path / "objects") or os.path.lexists(path / "refs") or os.path.lexists(path / "commondir")) for i in range(len(folders)))


def plan(project, copy, files, guide=cleancopy.GUIDE, work=None):
    """What did the agent do? A list of dicts: name, what (changed, new, deleted), data, before, lines, why, problem, and old and now for the difference."""
    project, copy = Path(project).resolve(), Path(copy).resolve()
    first = First(copy, files)
    if work:
        work.step("bring-look", len(files), "files")
    out, there = [], set()

    def add(name, what, data=None, before=None, lines=(), why=(), problem=None, old=None, now=None):
        out.append(dict(name=name, what=what, data=data, before=before, lines=list(lines), why=list(why), problem=problem, old=old, now=now))

    def look(name, packages=False):
        known, data = files.get(name), None
        try:
            if not good_name(name):
                raise Incomplete("its name is not permitted")
            got = read(copy, name)
            if got is None:
                return
            data, starts = got
            if known and hashlib.sha256(data).hexdigest() == known[1]:
                return
            if packages:
                raise Incomplete("it is in a folder with packages. Install the packages again")
            if in_store(copy, name) or inside.is_store(name, data):
                raise Incomplete("it is a part of a Git store. Git can start a program from it")
            real = read(project, name)
            if not known:
                if real is not None:
                    raise Incomplete("the project has a file with this name that is not in the copy")
                add(name, "new", data, None, [i for i, line in enumerate(data.split(b"\n"), 1) if has_mark(line)], reasons(name, None, data, starts), now=data)
                return
            if real is None:
                raise Incomplete("the file is not in the project now")
            old = first.data(name)
            done = merge(old, data, real[0])
            if isinstance(done, str):
                raise Incomplete(done)
            add(name, "changed", done[0], real[0], done[1], reasons(name, old, data, starts or real[1]), old=old, now=data)
        except Incomplete as err:
            add(name, "changed" if known else "new", problem=str(err), now=data)
    try:
        for folder, dirs, names in os.walk(copy):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            names += [d for d in dirs if (Path(folder) / d).is_symlink()]
            for n in sorted(names):
                name = os.path.relpath(os.path.join(folder, n), copy)
                if work:
                    work.tick(name in files)
                there.add(name)
                if name == guide:
                    data = read(copy, name) if not os.path.islink(copy / name) else None
                    if data is None or hashlib.sha256(data[0]).hexdigest() != files.get(name, ["", ""])[1]:
                        add(name, "changed", problem="this is the page for the agent. It is not a part of the project, but the agent changed it")
                    continue
                look(name)
        for name in sorted(files.keys() - there - {guide}):
            packages = bool(SKIP_DIRS & set(name.split("/")[:-1]))
            if packages and os.path.lexists(copy / name):
                look(name, True)
                if work:
                    work.tick()
                continue
            try:
                real = read(project, name) if good_name(name) else None
            except Incomplete as err:
                add(name, "deleted", problem=str(err))
                continue
            if real is not None:
                add(name, "deleted", None, real[0], why=["it deletes a file"])
    finally:
        first.close()
    if work:
        work.end()
    return sorted(out, key=lambda x: x["name"])


def simple(item):
    """Can this go back without a person?"""
    return not item["problem"] and not item["lines"] and not item["why"]


def fingerprint(items):
    """One hash for all that the list showed, so that --apply writes the same."""
    h = hashlib.sha256()
    for i in items:
        row = [i["name"], i["what"], i["lines"], i["why"], i["problem"], *(hashlib.sha256(i[k]).hexdigest() if i[k] is not None else None for k in ("now", "before"))]
        h.update(json.dumps(row).encode() + b"\n")
    return h.hexdigest()


def difference(item):
    """The change as text, for a person. Both sides come from the copy, so a real value is never in it. Each invisible sign has a form that a person can see."""
    if item["what"] == "deleted":
        return ["(the agent deleted this file)"]
    sides = [as_text(d) if d is not None else "" for d in (item["old"], item["now"])]
    if None in sides:
        size = lambda d: f"{len(d):,} bytes, SHA-256 {hashlib.sha256(d).hexdigest()[:16]}" if d is not None else "no file"  # noqa: E731
        return [f"(not text. Before: {size(item['old'])}. After: {size(item['now'])})"]
    old, now = (s.split("\n") if s else [] for s in sides)
    if len(old) + len(now) > MOST_LINES:
        return [f"(too long to show: {len(now):,} lines. Open the file in the copy)"]
    return [visible(x) for x in difflib.unified_diff(old, now, "before", "after", lineterm="", n=2)]


# ---- write ------------------------------------------------------------------------------
def write(project, name, data, mode, made, *expect):
    *folders, last = name.split("/")
    at = open_folder(project, folders, make=made)
    try:
        temp = f".agent-safe-{secrets.token_hex(6)}"
        try:
            with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at), "wb") as f:
                f.write(data)
                os.fchmod(f.fileno(), mode)
            if expect and (now := read(project, name)) != expect[0] and (now[0] if now else None) != expect[0]:
                raise Incomplete("a file changed during the work")  # the owner saved it a moment ago
            os.rename(temp, last, src_dir_fd=at, dst_dir_fd=at)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=at)
            except OSError:
                pass
            raise
    finally:
        os.close(at)


def unlink(project, name):
    *folders, last = name.split("/")
    at = open_folder(project, folders)
    try:
        os.unlink(last, dir_fd=at)
    finally:
        os.close(at)


def apply(project, items):
    """Write the files. The old ones go to a folder beside the project first. Returns that folder, or None. If something fails, all is as before."""
    project = Path(project).resolve()
    keep = project.with_name(f".{project.name}-before-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}")
    modes = {}
    for item in items:  # look at all files first, so that a problem stops the work before the first change
        real = read(project, item["name"])  # it also stops if a file is in the place of a folder
        if (real[0] if real else None) != item["before"]:
            raise Incomplete("The project changed during the work. Nothing was written. Try again.")
        if real:
            modes[item["name"]] = stat.S_IMODE(os.lstat(project / item["name"]).st_mode)
    if any(i["before"] is not None for i in items):
        keep.mkdir(mode=0o700)
        for item in items:
            if item["before"] is not None:
                path = keep / item["name"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(item["before"])
                path.chmod(0o600)
    done, made = [], []
    try:
        for item in items:
            done.append(item)
            if item["what"] == "deleted":
                unlink(project, item["name"])
            else:
                write(project, item["name"], item["data"], modes.get(item["name"], 0o644), made, item["before"])
    except BaseException as err:
        bad = []
        for item in reversed(done):
            try:
                now = read(project, item["name"])
                if item["before"] is not None:
                    if (now[0] if now else None) == (None if item["what"] == "deleted" else item["data"]):
                        write(project, item["name"], item["before"], modes[item["name"]], [])
                elif (now := read(project, item["name"])) and now[0] == item["data"]:
                    unlink(project, item["name"])
            except (OSError, Incomplete):
                bad.append(item["name"])
        for folder in reversed(made):
            try:
                os.rmdir(project / folder)
            except OSError:
                pass
        if isinstance(err, (OSError, Incomplete)):
            raise Incomplete(f"A file could not be written, so the work stopped. {'All files are as before.' if not bad else f'{len(bad)} files are not as before: ' + ', '.join(clean(n) for n in bad[:5]) + '.'}"
                             + (f" The old files are in the folder {clean(keep.name)} beside the project. They can have secrets." if keep.exists() else "")) from None
        raise
    return keep if keep.exists() else None
