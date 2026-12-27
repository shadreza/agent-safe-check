"""Where are we with this project, and what is the next step?

After a check, the tool remembers the answer, the place of the report, and a mark of the state of the project.
So a person can stop, come back later, and continue. The mark shows if the project changed after the check.

- No secret value is saved. The clean copy needs the values, so it always reads the project again. It never trusts an old report.
- The mark is one hash of names, sizes and times. It does not contain a name.
- A path that contains a found secret is not saved.
"""
import hashlib
import json
import os
import pwd
import re
import shlex
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

from . import advice, core, integrity, judge, live

PROGRAM = Path(__file__).resolve().parent.parent / "agent-safe"
FILE = "last.json"
LEFTOVERS = {"tmp", "temp", ".cache", "graphify-out"}  # in small letters only: "Cache" is often a folder with code
PORT = 47600  # the first port for the page, if the browser is on a different computer


def mark(checker):
    """One hash for the state of the project: each file, the commits, the staged files, the decisions and the version of the tool.
    Empty if Git cannot read the project. An empty mark always counts as a change."""
    try:
        return _mark(checker)
    except core.Incomplete:
        return ""


def _mark(checker):
    problems = checker.problems[:]
    h = hashlib.sha256((integrity.ROOT / "VERSION").read_bytes())
    for path in checker.files():
        try:
            i = path.lstat()
            h.update(os.fsencode(f"{path}\0{i.st_size}\0{i.st_mode}\0{i.st_mtime_ns}\0{i.st_ctime_ns}\0"))
        except OSError:
            h.update(os.fsencode(f"{path}\0gone\0"))
    if checker.git_dir():
        h.update(checker.git("rev-parse", "HEAD", ok=(0, 128)) + checker.git("for-each-ref") + checker.git("ls-files", "-s", "-z"))
        h.update(checker.git("config", "--list", "--includes", "-z"))
        for folder, dirs, names in os.walk(checker.git_dir()):  # hooks, logs of lost commits, settings, and texts that an agent can read
            if Path(folder) == checker.git_dir():
                dirs[:] = [d for d in dirs if d != "objects"]  # the commits are above
                names = [n for n in names if n != "index"]  # Git writes it again at each "git status". Its content is above
            dirs.sort()
            for n in sorted(names):
                if not n.endswith(".lock"):
                    path = os.path.join(folder, n)
                    try:
                        i = os.lstat(path)
                        h.update(os.fsencode(f"{path}\0{i.st_size}\0{i.st_mode}\0{i.st_mtime_ns}\0"))
                    except OSError:
                        pass
    h.update(os.fsencode("\0".join(sorted(checker.skipped))))
    path = checker.state / "decisions.json"
    h.update(path.read_bytes() if path.exists() else b"")
    kinds = checker._json("known.json")  # a decision ends at its date, also if no file changes
    h.update(json.dumps(sorted((fid, checker.valid(d, kinds.get(fid))) for fid, d in checker._json(checker.decisions).items())).encode())
    checker.problems[:] = problems  # the check itself says what it cannot read
    return h.hexdigest()


def load(checker):
    try:
        data = json.loads((checker.state / FILE).read_text())
        return {k: v for k, v in data.items() if k not in ("check", "copy", "copies") or isinstance(v, dict)} if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def remember(checker, **news):
    """Save the news of this project. Use it after a check, because it must know the secrets that can be in a path."""
    data = load(checker)
    data.update(news)
    data["root"] = safe_path(checker, checker.root)
    checker._save(FILE, data)


def times(checker, copy=False):
    """The seconds of the last run, so that the screen can say how long this one takes. Without it: nothing."""
    data = load(checker)
    good = lambda x: isinstance(x, (int, float)) and 0 <= x < 1e6  # noqa: E731
    if not copy:
        steps = (data.get("check") or {}).get("steps")
        return {k: v for k, v in steps.items() if good(v)} if isinstance(steps, dict) else {}
    parts, check = (data.get("copy") or {}).get("parts"), (data.get("check") or {}).get("seconds")
    if isinstance(parts, list) and len(parts) == 4 and all(map(good, parts)):
        return parts
    return []


def show_times(checker):
    """The times of the last check and the last copy, for a person who asks why it is slow. Numbers and our own words only, so it can be shared."""
    data = load(checker)
    out = []
    for key, title in (("check", "Last check"), ("copy", "Last clean copy")):
        d = data.get(key)
        if not d:
            continue
        good = lambda x: isinstance(x, (int, float))  # noqa: E731
        out.append(f"{title}, version {re.sub(r'[^0-9.]', '', str(d.get('version', ''))) or 'not known'}: {live.clock(d['seconds']) if good(d.get('seconds')) else 'not known'}")
        if key == "copy" and isinstance(d.get("parts"), list) and len(d["parts"]) == len(live.PARTS) and all(map(good, d["parts"])):
            out += [f"  part {n}  {name:<34}{live.clock(s)}" for n, (name, s) in enumerate(zip(live.PARTS, d["parts"]), 1)]
        steps = d.get("steps")
        rows = steps if isinstance(steps, list) else [[k, 1, 0, s] for k, s in steps.items()] if isinstance(steps, dict) else []
        for row in rows:
            if isinstance(row, list) and len(row) == 4 and row[0] in live.STEPS and all(map(good, row[1:])):
                out.append(f"  {live.STEPS[row[0]][0]:<34}{live.clock(row[3]):>8}   {row[1]} times" + (f", {row[2]:,} things" if row[2] else ""))
        rounds = d.get("rounds")
        for n, row in enumerate(rounds if isinstance(rounds, list) else [], 1):
            if isinstance(row, list) and len(row) == 6 and all(map(good, row)):
                out.append(f"  last check {n}, {'full copy' if row[0] else 'changed files only'}: {row[1]:,} files, {row[2]:,} findings, {row[3]:,} new values, {row[4]:,} files repaired, {row[5]:,} files left out")
    return out or ["There is no check of this project yet."]


def safe_path(checker, path):
    """The path, or None if a found secret is in it."""
    text = str(path)
    plain = urllib.parse.unquote(text)  # %40 is @
    return text if checker.safe_name(text) == text and checker.safe_name(plain) == core.clean(plain) else None


def state(checker):
    """What the menu and the page need to know. It runs in its own program, with the network closed."""
    data = load(checker)
    now = mark(checker) if data.get("check") or data.get("copy") else None
    for key in ("check", "copy"):
        if isinstance(data.get(key), dict):
            data[key]["changed"] = not now or data[key].pop("mark", None) != now
        else:
            data[key] = None
    if data["check"] and not Path(data["check"].get("page") or "/no/page").is_file():
        data["check"]["page"] = None
    if data["copy"] and not Path(data["copy"].get("folder") or "/no/folder").is_dir():
        data["copy"] = None
    checker.safe_name(checker.root.name)  # now hide() is ready
    leftover = any(checker.root.parent.glob(".agent-safe-copy-*"))
    number = lambda k: data[k] if isinstance(data.get(k), (int, float)) else 0  # noqa: E731
    copied = data["copy"]["time"] if data["copy"] else 0
    notes = dict(moved=number("moved"), left=int(number("left")), brought=number("brought"), tested=number("tested") >= number("moved") > 0, looked=number("looked") >= copied > 0,
                 worked=newer(Path(data["copy"]["folder"]), max(copied, number("brought"))) if data["copy"] and data["copy"].get("back") else 0)
    return dict(name=checker.safe_name(checker.root.name), path=checker.safe_name(str(checker.root)), git=bool(checker.git_dir()), leftover=leftover, leftovers=leftovers(checker), check=data["check"], copy=data["copy"], **notes)


def newer(folder, then):
    """How many files and folders of the copy changed after this time? It looks at times only, and opens no file."""
    count = 0
    for at, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in core.SKIP_DIRS and d != ".git"]
        for n in (*names, *dirs):
            try:
                i = os.lstat(os.path.join(at, n))
                count += max(i.st_mtime, i.st_ctime) > then + 1  # an agent can set the first time back, but not the second one
            except OSError:
                pass
    return count


def note(checker, what):
    """A person says: I looked at the list, the program works, or all work is back."""
    checker._save(FILE, {**load(checker), what: time.time()})


def leftovers(checker, most=8):
    """(folder, number of files) of folders that an agent often does not need. Only by their name, so a person must decide."""
    out = []
    for folder, dirs, _ in os.walk(checker.root):
        for d in [d for d in dirs if d in LEFTOVERS and not (Path(folder) / d).is_symlink()]:
            dirs.remove(d)
            path = os.path.join(folder, d)
            name, count = os.path.relpath(path, checker.root), sum(len(n) for _, _, n in os.walk(path))
            if count and not judge.TEST_FOLDER.search(name + "/") and checker.hide(core.clean(name)) == name:
                out.append((count, name))
        dirs[:] = [d for d in dirs if d not in core.SKIP_DIRS and not advice.VENDOR.search(f"{d}/")]
    return [(name, count) for count, name in sorted(out, reverse=True)[:most]]


def ask(root):
    """The state of a project, from a different program. This program has the network, so it does not read the project itself."""
    run = subprocess.run([str(PROGRAM), "state", str(root)], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    try:
        return json.loads(run.stdout)
    except ValueError:
        raise core.Incomplete((run.stderr.strip().removeprefix("STOP: ") or "The project cannot be read.")[:300]) from None


def recent(most=5):
    """The projects of the last checks, the newest first. It reads our own folder only."""
    out = []
    for path in core.home().glob(f"projects/*/{FILE}"):
        try:
            data = json.loads(path.read_text())
            root = data["root"]
            if root and path.parent.name == hashlib.sha256(root.encode()).hexdigest()[:16] and Path(root).is_dir() and data.get("check"):
                out.append((data["check"]["time"], root, data["check"]["answer"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    return sorted(out, reverse=True)[:most]


def ago(then):
    s = max(0, int(time.time() - then))
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= size:
            return f"{s // size} {word}{'s' if s // size > 1 else ''} ago"
    return "just now"


def free_name(root):
    """PROJECT-clean, or PROJECT-clean-2 if it exists."""
    for n in range(1, 1000):
        path = root.with_name(f"{root.name}-clean" + (f"-{n}" if n > 1 else ""))
        if not os.path.lexists(path):
            return path
    raise core.Incomplete("There are too many copies beside the project.")


# ---- a person on a different computer ----------------------------------------------------
def remote():
    """Is the person on a different computer, or is there no screen for a browser?"""
    if any(os.environ.get(k) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return True
    return sys.platform == "linux" and not any(os.environ.get(k) for k in ("DISPLAY", "WAYLAND_DISPLAY"))


def tunnel(port):
    """The command for the other computer. SSH makes a closed pipe, so the page does not need to be open to the network."""
    part = os.environ.get("SSH_CONNECTION", "").split()
    try:
        user = pwd.getpwuid(os.getuid()).pw_name  # not from a variable, because a project can set it
    except (OSError, KeyError):
        user = ""
    user = user if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}", user) else "USER"
    good = len(part) == 4 and part[3].isdigit() and all(c in "0123456789abcdefABCDEF.:%" or c.isalnum() for c in part[2])
    host, ssh_port = (part[2], part[3]) if good else ("THIS-COMPUTER", "22")
    return f"ssh -N -o ExitOnForwardFailure=yes -L {port}:127.0.0.1:{port}" + (f" -p {ssh_port}" if ssh_port != "22" else "") + f" {user}@{host}"


def fetch(path):
    """The command that gets a file to the computer with the browser. Empty if the person sits here."""
    if not os.environ.get("SSH_CONNECTION"):
        return ""
    who = tunnel(1).rsplit(" ", 1)[-1]
    port = re.search(r" -p (\d+) ", tunnel(1))
    return f"scp{f' -P {port.group(1)}' if port else ''} {who}:{shlex.quote(core.clean(str(path)))} ."


def can_break():
    """An SSH session without tmux or screen: if the connection breaks, the work stops."""
    return bool(os.environ.get("SSH_CONNECTION")) and not (os.environ.get("TMUX") or os.environ.get("STY"))
