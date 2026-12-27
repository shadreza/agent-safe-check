"""Bring the work of an agent from a clean copy back to the real project.

A clean copy keeps the number of lines of each file. So this needs no secret value, and none is saved:

- A line that the agent did not change comes from the real project, with the real value in it.
- A line that the agent wrote comes from the copy.

The agent wrote the copy, so nothing in it is trusted:

- A mark in a line that the agent wrote is never changed to a value by this tool. The agent could put a mark in a line that sends the value away. A person looks at these lines.
- Before the work, each line of the first version of the copy must be the same as in the project, or have a mark. If not, somebody changed the project or the copy, and the file stays as it is.
- A file that can start a program, a file with a mark in a new line, and a deleted file are in their own list. They need --all.
- No link is followed, and no file goes out of the project. The old files go to a folder beside the project.
- Without --apply, nothing is written.
"""
import difflib
import hashlib
import os
import secrets
import stat
import time
from pathlib import Path

from . import cleancopy, judge, rules
from .core import MAX_FILE, SKIP_DIRS, Checker, Incomplete, clean

MOST_LINES = 60_000  # more lines need too much time to compare


def merge(base, now, real):
    """(the new file for the project, the numbers of its lines with a mark that the agent wrote). None if the files do not fit together."""
    b, n, r = (x.split(b"\n") for x in (base, now, real))
    if len(b) != len(r) or max(len(b), len(n)) > MOST_LINES:
        return None
    marked = False
    for old, true in zip(b, r):
        if old != true:
            if not (has_mark(old) or marked and not old.strip()):  # a key with many lines is one mark and empty lines
                return None
            marked = True
        else:
            marked = False
    out, open_lines = [], []
    for what, b1, b2, n1, n2 in difflib.SequenceMatcher(None, b, n, autojunk=False).get_opcodes():
        if what == "equal":
            out += r[b1:b2]
            continue
        for line in n[n1:n2]:
            out.append(line)
            if has_mark(line):
                open_lines.append(len(out))
        if not n[n1:n2] and any(old != true for old, true in zip(b[b1:b2], r[b1:b2])):
            open_lines.append(len(out) + 1)  # the agent deleted a line with a real value
    return b"\n".join(out), open_lines


def has_mark(line):
    return bool(judge.MARK.search(line.replace(b"\0", b"").decode("latin-1")))


def git_id(data, size=40):
    h = hashlib.sha1(usedforsecurity=False) if size == 40 else hashlib.sha256()
    h.update(b"blob %d\0" % len(data) + data)
    return h.hexdigest()


def good_name(name):
    parts = name.split("/")
    return name and not name.startswith("/") and not any(p in ("", ".", "..") or p.lower().rstrip(". ") in (".git", "git~1") for p in parts) and "\0" not in name


def open_folder(root, folders, make=False):
    """The folder as a number. Each part is opened without links."""
    at = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for folder in folders:
            if make:
                try:
                    os.mkdir(folder, 0o755, dir_fd=at)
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
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        raise Incomplete("a folder of its path is a link, or cannot be read") from None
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


def plan(project, copy, base, guide=cleancopy.GUIDE, work=None):
    """What did the agent do? A list of dicts: name, what (changed, new, deleted), data, lines, risky, problem."""
    project, copy = Path(project).resolve(), Path(copy).resolve()
    git = Checker(copy, work=work)
    first = {}
    for row in git.git("ls-tree", "-r", "-z", "--full-tree", base).split(b"\0"):
        if row:
            info, name = row.split(b"\t", 1)
            first[os.fsdecode(name)] = info.split()[2].decode()
    if work:
        work.step("bring-look", len(first), "files")
    out, now = [], set()

    def add(name, what, data=None, before=None, lines=(), risky=False, problem=None):
        out.append(dict(name=name, what=what, data=data, before=before, lines=list(lines), risky=risky or rules.is_watched(name), problem=problem))
    for folder, dirs, names in os.walk(copy):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        names += [d for d in dirs if (Path(folder) / d).is_symlink()]
        for n in sorted(names):
            name = os.path.relpath(os.path.join(folder, n), copy)
            if name == guide:
                continue
            if work:
                work.tick(name in first)
            now.add(name)
            try:
                if not good_name(name):
                    raise Incomplete("its name is not permitted")
                data, starts = read(copy, name)
                if name in first and git_id(data, len(first[name])) == first[name]:
                    continue
                real = read(project, name)
                if name not in first:
                    if real is not None:
                        raise Incomplete("the project has a file with this name that is not in the copy")
                    add(name, "new", data, None, [i for i, line in enumerate(data.split(b"\n"), 1) if has_mark(line)], starts)
                    continue
                if real is None:
                    raise Incomplete("the file is not in the project now")
                old = next(git.objects([first[name]]))[1]
                got = merge(old, data, real[0])
                if got is None:
                    raise Incomplete("the file in the project changed after the copy, or it is too large to compare")
                add(name, "changed", got[0], real[0], got[1])
            except (Incomplete, TypeError) as err:
                add(name, "changed" if name in first else "new", problem=str(err) if isinstance(err, Incomplete) else "it cannot be read")
    for name in sorted(first.keys() - now - {guide}):
        if in_packages(name):
            continue
        try:
            real = read(project, name) if good_name(name) else None
        except Incomplete as err:
            add(name, "deleted", problem=str(err))
            continue
        if real is not None:
            add(name, "deleted", None, real[0])
    if work:
        work.end()
    return sorted(out, key=lambda x: x["name"])


def in_packages(name):
    return bool(SKIP_DIRS & set(name.split("/")[:-1]))


def simple(item):
    """Can this go back without a question?"""
    return not item["problem"] and not item["lines"] and not item["risky"] and item["what"] != "deleted"


def difference(copy, base, item, git):
    """The change as text, for a person. Both sides come from the copy, so a real value is never in it."""
    def lines(data):
        return [clean(x.replace("\t", "    ")) for x in (judge.text_of(data) or "(not text)").split("\n")]
    row = git.git("ls-tree", "-z", "--full-tree", base, "--", ":(literal)" + item["name"]).split(b"\t")[0].split()
    old = next(git.objects([row[2].decode()]))[1] if len(row) == 3 else b""
    now = (read(copy, item["name"]) or (b"",))[0] if item["what"] != "deleted" else b""
    return list(difflib.unified_diff(lines(old) if old else [], lines(now) if now else [], "before", "after", lineterm="", n=2))


def apply(project, items):
    """Write the files. The old ones go to a folder beside the project first. Returns that folder, or None."""
    project = Path(project).resolve()
    keep = project.with_name(f".{project.name}-before-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}")
    for item in items:  # look at all files first, so that a problem stops the work before the first change
        real = read(project, item["name"])
        if (real[0] if real else None) != item["before"]:
            raise Incomplete("The project changed during the work. Nothing was written. Try again.")
    saved = False
    for item in items:
        if item["before"] is not None:
            path = keep / item["name"]
            if not saved:
                keep.mkdir(mode=0o700)
                saved = True
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(item["before"])
            path.chmod(0o600)
    for item in items:
        *folders, last = item["name"].split("/")
        at = open_folder(project, folders, make=item["what"] == "new")
        try:
            if item["what"] == "deleted":
                os.unlink(last, dir_fd=at)
                continue
            mode = stat.S_IMODE(os.stat(last, dir_fd=at, follow_symlinks=False).st_mode) if item["what"] == "changed" else 0o644
            temp = f".agent-safe-{secrets.token_hex(6)}"
            with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at), "wb") as f:
                f.write(item["data"])
                os.fchmod(f.fileno(), mode)
            os.rename(temp, last, src_dir_fd=at, dst_dir_fd=at)
        finally:
            os.close(at)
    return keep if saved else None
