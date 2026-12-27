"""Make a clean copy of a project for an AI agent: no Git history, no secret files, and each found secret is blanked.

The full checker decides if the copy is clean.

1. Check the project fully, with its history. This gives the values that must not be in the copy.
2. Take the committed files of one version. Links, submodules and files that Git does not track stay out.
   A project without Git has no version, so take its files as they are now. Folders such as node_modules stay out.
3. Leave out the secret files. A settings file with public values only can stay.
4. Replace each found value with a mark, such as REDACTED_TACEDRATECART. One value has the same mark in all files and in all copies,
   so an agent sees which places use the same key. The mark comes from the value and a random key on this computer. Nobody can go back from it.
   But a value that is easy to guess can be found: a person writes many guesses in the project, and the next copy marks the right one. docs/LIMITS.md says it. Check each file that changed, and repeat this until nothing is found.
   A file with the same name and the same bytes as in step 1, and without a finding, is not read again here.
5. Search all files and names for each value, also in other written forms. If one is there, or a check did not run, delete the copy.
   With leave_out, a file that cannot be cleaned is left out, and then all is checked again.
6. Make a new Git repository with one commit, and check the copy again. This check reads all files in the commit.

A value with a decision of a person stays, and the command says how many.
A text that only looks like a secret, and that the code declares as the name of a class, function or variable, stays too.
To blank such a name breaks the program in thousands of files. The command names each one, because a person must look at it.
The project is only read. No value is printed or saved.
A clean copy does not cancel a key. The old key still works until a person cancels it at the provider.
"""
import ast
import base64
import collections
import functools
import hashlib
import hmac
import html
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import urllib.parse
import warnings
from pathlib import Path

from . import advice, inside, integrity, judge, packages, review, rules
from .core import MAX_FILE, Checker, Incomplete, clean

BLANK = "REDACTED"
LETTERS = "REDACT"  # a mark with few different letters does not look like a random key to a scanner
GUIDE = "AGENT-SAFE.md"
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


CODED = re.compile(r"%[0-9A-Fa-f]{2}")


def with_decoded(values):
    """Also the plain form of each value that has signs such as %40."""
    return values | {d for v in values if CODED.search(v) and len(d := urllib.parse.unquote(v, errors="surrogateescape")) >= 5 and "\0" not in d}


def mark_of(key, value):
    """REDACTED_ and 13 letters. The same value always has the same mark.
    A value of 32 characters or more has a mark of 32 characters, because many programs stop if a key for encryption is shorter."""
    if CODED.search(value):
        value = urllib.parse.unquote(value, errors="surrogateescape")  # a%40b in an address and a@b in a different file are one password
    n, out = int.from_bytes(hmac.new(key, b"mark\0" + value.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()), ""
    for _ in range(22 if len(value) >= 32 else 13):
        n, at = divmod(n, len(LETTERS))
        out += LETTERS[at]
    out = f"{out[:10]}_{out[10:]}" if len(out) > 13 else out
    return f"{BLANK}_{out}"


def settings_form(data, key):
    """A settings file (.env) with all its names, so that an agent knows which settings the program needs. Each value that is not public is a mark.
    The number of lines stays. Returns (data, {mark: name}), or None if it is not text."""
    for code in ("utf-8", "euc_jp", "cp932"):  # the copy has the same encoding, or the work cannot come back
        try:
            text = data.decode(code)
            if text.encode(code) == data and b"\0" not in data:
                break
        except UnicodeError:
            pass
    else:
        return None
    lines, marks = text.split("\n"), {}
    for n, line in enumerate(lines):
        if public_line(line):
            continue
        m = SETTING.match(line)
        if m and COMMENT_BEHIND.search(m.group(3)) and public_line(kept := m.group(1) + COMMENT_BEHIND.sub("", m.group(3))):
            comment = COMMENT_BEHIND.search(m.group(3)).group()  # a public value with a comment that nobody can judge
            mark = mark_of(key, comment.strip())
            lines[n], marks[mark] = f"{kept} # {mark}" + ("\r" if line.endswith("\r") else ""), "a comment in a settings file"
            continue
        good = m and not any(judge.random_text(w, 12) or judge.invented(w) for w in re.split(r"[^A-Za-z0-9]+", m.group(2)))
        value = re.sub(r"\s+#\s.*$", "", m.group(3)).strip().strip("\"'") if good else line.strip()
        if not value:
            good, value = None, line.strip()  # a password with "=" at its end
        if good and (address := address_form(value, key)):
            lines[n] = m.group(1).replace("\r", "") + address[0] + ("\r" if line.endswith("\r") else "")
            marks.setdefault(address[1], f"the password in {m.group(2)}")
            continue
        mark = mark_of(key, value)
        lines[n] = (m.group(1).replace("\r", "") if good else "# ") + mark + ("\r" if line.endswith("\r") else "")
        marks[mark] = m.group(2) if good else "a line of a settings file"
    for n, line in enumerate(lines[:-1]):
        m = SETTING.match(line.removesuffix("\r"))
        if m and not m.group(3).strip(" \t\"'") and KEYWORD.search(m.group(2)) and re.match(r"[\w.=-]{10}", next((x for x in lines[n + 1:n + 5] if x.strip()), "")):
            # A common rule of other scanners reads over the end of a line: after an empty API_KEY= it takes the full next line as the key.
            # It permits five signs between them. Quotes and spaces are still an empty value for Node, Docker Compose, PHP and the shell. Spaces alone are not: Node then reads the next line.
            lines[n] = m.group(1).rstrip() + '""' + " " * 6 + ("\r" if line.endswith("\r") else "")
    return "\n".join(lines).encode(code), marks


def address_form(value, key):
    """The address of a database with a mark for the password only, so that a program can still read it: (address, mark). None if a different part can be secret."""
    parts = judge.address_parts(value)
    if not parts or judge.is_placeholder(parts[2]):
        return None
    start, user, password, rest = parts
    password = urllib.parse.unquote(password, errors="surrogateescape")
    if len(password) >= 4 and password.lower() in f"{user} {rest}".lower():
        return None  # the user or the database has the password as its name
    mark = mark_of(key, password)  # the same mark as in DB_PASSWORD
    return f"{start}{user}:{mark}@{rest}", mark


KEYWORD = re.compile(r"access|auth|api|cred|key|pass|secret|token", re.I)
COMMENT_BEHIND = re.compile(r"\s+#.*$")
CALM = re.compile(r"\s*#[#\sA-Za-z,.'()-]*")  # a comment with words only
SPEAKS = re.compile(judge.PASSWORD_WORD + "|" + judge.SHORT_WORD + "|" + judge.KEY_WORD + "|" + judge.ACCESS_WORD, re.I)


SCANNED = re.compile(r"access|auth|api|credential|creds|key|passw|secret|token|client|account|tenant|app", re.I)


def seems_random(name, value):
    """Other scanners stop at a random text behind a name such as AUTH_CLIENT_ID, also if it is public by design. A mark is as good for the agent."""
    if not SCANNED.search(name) or not re.fullmatch(r"[\w.=+/-]{10,200}", value) or not re.search(r"\d", value):
        return False
    counts = collections.Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values()) >= 3 and not re.fullmatch(r"[a-z]+(?:[._/-][a-z]+)*[._/-]?v?\d{0,3}", value)


def public_line(line):
    """Can this line of a settings file stay? This is stricter than the check, because the full file was left out before. What is not known as public is a mark."""
    line = line.removesuffix("\r")
    if not line.strip() or CALM.fullmatch(line) and not SPEAKS.search(line):
        return True
    m = SETTING.match(line)
    if m and not line.lstrip().startswith("#"):
        name, value = m.group(2), m.group(3).strip().strip("\"'")
        if judge.is_switch(name, value):
            return True  # a program stops if a number or a switch is a word
        if seems_random(name, value):
            return False
    if not m or judge.check_settings(line) or COMMENT_BEHIND.search(m.group(3)):
        return False
    value = m.group(3).strip().strip("\"'")
    if not value and not re.fullmatch(r"[A-Z][A-Z0-9_]*|[a-z][a-z_.-]*", m.group(2)):
        return False  # a password alone on a line, with a "=" at its end
    if re.search(r"://[^/]*@", value) and not (judge.address_parts(value) and judge.MARK.fullmatch(judge.address_parts(value)[2])):
        return False  # a name before the @ can be a password
    if ":" in value and re.search(r"login|user|admin|auth|account", m.group(2), re.I):
        return False
    return not re.search(r"\$\{[^}]*[:=?+-]", value) and not re.search(r":(?!//|\d{1,5}(?:/|$))", value)


SETTING = re.compile(r"(\s{0,20}#{0,5}\s{0,20}(?:export\s{1,5})?([A-Za-z_][\w.:/@-]{0,80})\s{0,20}=\s{0,20})(.*)$")


def forms(value, mark=BLANK):
    """The value as a file can have it: text, in an address, in JSON, in HTML, base64 and UTF-16."""
    texts = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote(value), urllib.parse.quote_plus(value), json.dumps(value)[1:-1],
             json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value), html.escape(value, quote=False), value.replace("/", "\\/")}
    raw = value.encode("utf-8", "surrogatepass")
    if len(value) >= 8:
        texts |= {base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip("="), raw.hex()}
    out = {t.encode("utf-8", "surrogatepass"): mark.encode() for t in texts}
    out.update({t.encode(code, "surrogatepass"): mark.encode(code) for t in texts for code in ("utf-16-le", "utf-16-be")})
    return out


NAME = re.compile(r"(?:x?\$|\^)?((?:\w+::)*(\w+))(?:-|\.\d)?", re.A)
SHORT_NAME = re.compile(r"[a-z]{4,}\d{1,3}")  # libssh2, error500
MANY_FILES = 20
# The name of a class can be longer: "ListItems" is a part of "class ApiV1ListItemsResponse". The last one is PHP: use A\B as Name;
DECLARED = (rb"\b(?:class|interface|trait)\s+\w{0,100}%s|(?:\b(?:enum|struct|function|func|fn|def|define)\s+|(?<!\w)\$|(?<=[\w)\]])->|(?<=\w)::)%s\b|\b%s\("
            rb"|\buse\s+[\w\\]{1,200}\s+as\s+%s;")


def name_in(value):
    """The name in a text that has the shape of a name in code, or None: Rfc4122FieldsInterface, $adminService-, Salsa20::createKey.
    It is made of words. A random text changes often between small letters, large letters and digits."""
    m = NAME.fullmatch(value)
    if not m or len(value) > 160 or judge.KNOWN_KEY.match(value):
        return None
    name = m.group(2)
    pieces = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)
    return name if pieces and len(name) >= 5 and not name.isdigit() and len(name) >= 2.5 * len(pieces) and max((len(p) for p in pieces if p.isdigit()), default=0) <= 5 else None


IN_COMMENT = re.compile(r"^\s*\*|//|/\*|(?:^|\s)#(?!define)")


def places_some(names, root, wanted):
    """{value: (file, line)} of the first place of each value in these files."""
    out = {}
    finder = Finder(wanted)
    for rel in names:
        data = (root / rel).read_bytes()
        for v in finder.near(data):
            place = rel, data.count(b"\n", 0, data.find(finder.raws[v])) + 1
            out[v] = min(out.get(v, place), place)
    return out


DOCUMENTED = re.compile(r"@(?:param|var|return|returns|throws|property(?:-read|-write)?|method|see|uses|type|extends|implements|template|mixin)\b")


def texts_some(names, root, wanted):
    """{value: (file, line)} of the first place where the value is not used as a name of the code: in a document, a settings file, a comment, or a text in quotes."""
    out = {}
    finder = Finder(wanted)
    for rel in names:
        data = (root / rel).read_bytes()
        code = judge.kind_of(rel) == "code" and not rel.lower().endswith(NO_PROGRAM)
        for v in finder.near(data):
            raw, at, tries = finder.raws[v], -1, 0
            while (at := data.find(raw, at + 1)) >= 0:
                tries += 1
                row = data[max(data.rfind(b"\n", 0, at) + 1, at - 400):at].decode("latin-1")
                whole = at - len(row) == 0 or data[at - len(row) - 1:at - len(row)] == b"\n"
                used = code and tries < 2000 and whole and (DOCUMENTED.search(row) or not judge.comment(row + "x") and not IN_COMMENT.search(row) and not any(row.count(q) % 2 for q in "\"'`"))
                if not used:
                    place = rel, data.count(b"\n", 0, at) + 1
                    out[v] = min(out.get(v, place), place)
                    break
    return out


NO_PROGRAM = (".json", ".xml", ".sql", ".svg", ".lock", ".map", ".plist", ".xlf", ".xliff", ".po", ".resx", ".tf", ".css")


def names_some(names, root, wanted):
    """{name: [the place where the code declares it, number of program files that have it]}. Only a program counts, not a document, a settings file or a comment."""
    out = {}
    finder = Finder([w.encode() for w in wanted])
    patterns = {w.encode(): re.compile(DECLARED.replace(b"%s", w.encode())) for w in wanted}
    for rel in names:
        data = (root / rel).read_bytes()
        code = judge.kind_of(rel) == "code" and not rel.lower().endswith(NO_PROGRAM)
        for w in finder.near(data):
            row = out.setdefault(w.decode(), [None, 0])
            row[1] += code
            at, tries = data.find(w) if code and not row[0] else -1, 0
            while at >= 0 and not row[0] and tries < 2000:  # look near the name only. A pattern over a large file is slow
                near, tries = data[max(0, at - 330):at + len(w) + 2], tries + 1
                for m in patterns[w].finditer(near):
                    line = near[near.rfind(b"\n", 0, m.start()) + 1:m.end()].decode("latin-1")
                    whole = at < 330 or b"\n" in near[:m.start()]  # is the start of the line here? If not, it can be in quotes
                    if m.end() >= len(near) - 2 and whole and not judge.comment(line) and not IN_COMMENT.search(line) and not any(line.count(q) % 2 for q in "\"'`"):
                        row[0] = rel, data.count(b"\n", 0, at) + 1
                at = data.find(w, at + len(w))
    return out


def program_names(root, checker, values, work=None, declared=None):
    """Two sets of the values that are names in the code of this project.
    stay: a possible secret only. It is not blanked.
    narrow: a certain secret with the name of a library or a page, such as password = "libssh2". It is blanked only where it was found."""
    wanted = {}
    for fid, v in checker.value_of.items():
        item = checker.found.get(checker.listed.get(fid, fid))
        if v in values and item and (name := name_in(v)) and (not item["sure"] and item["rule"].startswith(("text-", "random-list")) or item["sure"] and SHORT_NAME.fullmatch(v)):
            wanted[v] = name, item["sure"]
    if not wanted:
        return set(), set()
    seen = {}
    for part in spread(work, names_some, [p.relative_to(root).as_posix() for p in files_of(root)], root, sorted({n for n, _ in wanted.values()})):
        for name, (place, files) in part.items():
            row = seen.setdefault(name, [None, 0])
            seen[name] = [min((p for p in (row[0], place) if p), key=lambda p: (not packages.of(root, p[0]), p), default=None), row[1] + files]
    if declared is not None:
        declared.update({v: seen[name][0] for v, (name, _) in wanted.items() if seen.get(name, [None])[0]})
    stay = {v for v, (name, sure) in wanted.items() if not sure and seen.get(name, [False])[0]}
    return stay, {v for v, (name, sure) in wanted.items() if sure and seen.get(name, [False])[0] and seen[name][1] >= MANY_FILES}


class Finder:
    """Which of many texts are in a file? It reads the file one time, and looks at two groups of four letters of each text.
    Many keys of one provider start with the same letters. So it takes the groups that the fewest other texts have.
    It reads a large file in pieces, because a large file has almost each group somewhere. Two pieces share enough letters, so a text at the cut is not missed.
    To look for each text in each file takes hours in a large project."""
    SIZE = 4
    PIECE = 200_000

    def __init__(self, words):
        self.words, self.starts = list(words), {}
        self.raws, places, count = {}, {}, collections.Counter()
        for w in self.words:
            raw = self.raws[w] = self.raw(w)
            if len(raw) < self.SIZE:
                raise ValueError("too short")  # it would be missed, so stop
            last = len(raw) - self.SIZE
            places[w] = {raw[at:at + self.SIZE] for at in {last * n // 11 for n in range(12)}}
            count.update(places[w])
        self.cost = {four: n + 50 * four.isalpha() + 50 * (len(set(four)) < 3) for four, n in count.items()}  # normal words have letters only
        for w, some in places.items():
            best = sorted(some, key=lambda four: (self.cost[four], four))
            first, second = (int.from_bytes(four, sys.byteorder) for four in (best[0], best[min(1, len(best) - 1)]))
            self.starts.setdefault(first, []).append((w, second))
        self.cost = None
        self.wanted = frozenset(self.starts) | {second for some in self.starts.values() for _, second in some}
        self.longest = max(map(len, self.raws.values()), default=0)

    @staticmethod
    def raw(text):
        return text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass")

    def near(self, text):
        """The texts that are in this text."""
        data = self.raw(text)
        if len(self.words) * (300 + len(data) / 4) < 40 * len(data):  # nanoseconds. For a few texts, the direct way is faster
            return {w for w, raw in self.raws.items() if raw in data}
        out, step = set(), max(self.PIECE, 4 * self.longest)
        for begin in range(0, max(1, len(data)), step):
            piece = data[begin:begin + step + self.longest]
            part, seen = memoryview(piece), set()
            for at in range(self.SIZE):  # four bytes are one number. Compare all numbers that start at 0, 4, 8, then at 1, 5, 9, and so on
                some = part[at:]
                seen.update(self.wanted.intersection(some[:len(some) // 4 * 4].cast("I")))
            out.update(w for n in seen if n in self.starts for w, second in self.starts[n] if second in seen and w not in out and self.raws[w] in piece)
        return out


def plain_name(name):
    """A name for the page that the agent must read. A name with other signs can be a sentence with an order."""
    return name if re.fullmatch(r"[A-Za-z0-9_./@\[\]-]{1,120}", name) and all(len(p) <= 60 for p in name.split("/")) else "(a name with other signs)"


CODE_ENDS = {"php", "js", "mjs", "cjs", "ts", "jsx", "tsx", "py", "rb", "java", "go", "cs", "json", "toml"}
BARE = re.compile(rb"(?:[=(,]|:\s)\s{0,20}" + judge.MARK.pattern.encode() + rb"\s{0,20}[;,)]|^[^\n\"'`#/*]{0,200}=[ \t]{0,20}" + judge.MARK.pattern.encode() + rb"[ \t\r]{0,20}$", re.M)  # a mark without quotes


def valid(name, data):
    """Can a program read this file? None if we cannot say. The file is only read, never started."""
    end = name.lower().rpartition(".")[2]
    if len(data) > 1_000_000 or end not in ("json", "toml", "py"):
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if end == "py":
                ast.parse(data)
            else:
                (json.loads if end == "json" else tomllib.loads)(data.decode("utf-8"))
        return True
    except (ValueError, SyntaxError, RecursionError, MemoryError):
        return False


def is_broken(name, old, new):
    """Did a mark break this file? For example a number: PIN = 12345678 becomes a name that does not exist."""
    if name.lower().endswith(tuple("." + e for e in CODE_ENDS - {"json", "toml"})) and BARE.search(new) and not BARE.search(old):
        return True
    if name.lower().endswith((".php", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")) and any(old.count(q) != new.count(q) for q in (b"'", b'"')):
        return True  # a quote is gone, or it was in the value. A person can look
    return valid(name, new) is False and valid(name, old) is True


def guide_text(places, kinds, left_out, broken=(), without=()):
    rows = [f"| `{m}` | {kinds.get(m, 'a found value')} | {', '.join(f'`{p}`' for p in where[:4])}{f' and {len(where) - 4} more' if len(where) > 4 else ''} |" for m, where in sorted(places.items(), key=lambda x: (-len(x[1]), x[0]))]
    text = """# This project is a clean copy

A tool made this copy for work with an AI agent. The real secrets are not here.

- A text that starts with `REDACTED_` is a mark. It stands for a real value that the owner has. The same mark is always the same value.
- Keep each mark as it is. Do not guess the value, and do not put a new one in its place.
- Best: do not change a line that has a mark. Then the owner gets your work back with the real value in its place.
- New code that needs a secret must read it from a setting, such as an environment variable. Use the names in the settings files.
- Some files are not here. The list is below. The real project has them, so do not remove code that uses them.

## Run this copy

- The same value has the same mark in each file. So a database that the files of this copy start, for example with `docker compose`, has the mark as its password, and the program can use it. Start with a new, empty database.
- A service outside of this computer, such as mail, a cloud or a payment service, does not accept a mark. Use a false server, or a test key from the owner.
- Give a test value when you start the program, for example `NAME=value command`. Do not write it in a file in the place of a mark.
- A key file that is not here: make a new key for tests, and do not commit it.
- If a program still needs a real value, say so.
"""
    if broken:
        text += "\nIn these files a mark is in a place where the language needs a number or a different form, so they do not work now:\n\n" + "\n".join(f"- `{n}`" for n in broken[:100]) + "\n" + (f"\nAnd {len(broken) - 100} more files.\n" if len(broken) > 100 else "")
    if rows:
        text += "\n## Marks\n\n| Mark | What it is | Where |\n|---|---|---|\n" + "\n".join(rows[:300]) + "\n"
        if len(rows) > 300:
            text += f"\nAnd {len(rows) - 300} more marks.\n"
    if without:
        text += "\n## Folders that the owner left out\n\nMost of them have temporary files. If a program needs one of them, make it again as an empty folder. Do not remove code that uses them.\n\n" + "\n".join(f"- `{n}`" for n in without[:100]) + "\n"
    if left_out:
        text += "\n## Files that are not here\n\n" + "\n".join(f"- `{n}`" for n in left_out[:100]) + "\n" + (f"\nAnd {len(left_out) - 100} more files.\n" if len(left_out) > 100 else "")
    return text


def files_of(root):
    return sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(root).parts)


def by_size(root):
    """Equal files have an equal size. A large file counts alone."""
    def key(name):
        size = os.stat(root / name).st_size
        return size * 2654435761 >> 7
    return key


def spread(work, function, names, *args, key=None):
    """The results of function(names, *args), from several readers if they are there."""
    if work is not None and work.readers:
        for result, count in work.readers.spread(function, names, *args, key=key):
            work.tick(count)
            yield result
    else:
        yield function(names, *args)
        if work is not None:
            work.tick(len(names))


@functools.lru_cache(2)
def table_of(values, key):
    """{form: replacement} and its finder. Each reader makes it one time for the same values, because it is slow for thousands of them."""
    table = {f: r for v in sorted(values, key=len) for f, r in forms(v, mark_of(key, v)).items()}
    return table, Finder(table)


def blank(root, checker, values, new=None, again=(), work=None, narrow=frozenset()):
    """Replace each value. Returns {file: number of places}.
    With `new`, only these values are replaced in all files, and all values in the files of `again`: the old ones are not in the other files."""
    own_line = {}
    for fid, v in checker.value_of.items():
        if (v in narrow or v in values and common(v)) and fid in checker.found:
            for file, line in checker.lines_of.get(fid, ()):
                own_line.setdefault(file.removesuffix(" (old version)"), []).append((line, v))
    names = [p.relative_to(root).as_posix() for p in files_of(root)]
    changed, values = {}, values - narrow
    new = None if new is None else new - narrow
    jobs = (names, values if new is None else new), ([n for n in names if n in again], values)
    if work is not None:
        work.expect(sum(len(some) for some, wanted in jobs if some and (wanted or own_line)))
    for some, wanted in jobs:
        if some and (wanted or own_line):
            for result in spread(work, blank_some, some, root, wanted, own_line, checker.key, key=by_size(root)):
                for name, n in result.items():
                    changed[name] = changed.get(name, 0) + n
    return changed


def escaped(m):
    """In JSON, a key can start in the middle of a sign such as \\n or \\u003d. The rest of this sign stays, or the file is not valid."""
    before = m.string[max(0, m.start() - 12):m.start()]
    at = before.rfind(b"\\")
    if at < 0 or (len(before[:at + 1]) - len(before[:at + 1].rstrip(b"\\"))) % 2 == 0:
        return b""
    sign = re.match(rb"u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[nrtbf\"/]", before[at + 1:] + m.group()[:6])
    return m.group()[:max(0, sign.end() - len(before[at + 1:]))] if sign else b""


def blank_some(names, root, values, own_line, key):
    changed = {}
    table, finder = table_of(frozenset(v for v in values if not common(v)), key)
    empty = set()  # files with no value in them
    for rel in names:
        path = root / rel
        old = data = path.read_bytes()
        count = 0
        more = MORE_IN_TABLE if rel.lower().endswith((".csv", ".tsv", ".sql")) else MORE
        digest = hashlib.sha256(data).digest()
        near = () if digest in empty else finder.near(data)
        if not near:
            empty.add(digest)

        def put(m, v):
            text, at, string = m.group(), m.start(), m.string
            before, behind = string[max(0, at - 1):at], string[at + len(v):at + len(v) + 1]
            if before == behind and before in (b"'", b'"', b"`"):  # the value ends at its quote. What is behind it is code
                return escaped(m) + table[v] + b"\n" * v.count(b"\n") + text[len(v):].replace(v, table[v])  # the number of lines stays
            return escaped(m) + table[v] + b"\n" * text.count(b"\n")
        for v in sorted(near, key=len, reverse=True):
            if v in data:
                short = len(v) < 8
                pattern = (rb"(?<!\w)" if short else b"") + re.escape(v) + (rb"(?!\w)" if short else b"") + (b"" if b"\0" in v else more)
                data, n = re.subn(pattern, lambda m, v=v: put(m, v), data)  # the line numbers stay
                count += n
        if clean(rel) in own_line:
            lines = data.split(b"\n")
            for line, value in own_line[clean(rel)]:
                v = value.encode("utf-8", "surrogatepass")
                if line and line <= len(lines) and v in lines[line - 1]:
                    mark = mark_of(key, value).encode()
                    alone, n = re.subn(rb"(?<![\w])" + re.escape(v) + rb"(?![\w])", mark, lines[line - 1])  # not in a longer name
                    lines[line - 1] = alone if n else lines[line - 1].replace(v, mark)
                    count += 1
            data = b"\n".join(lines)
        if data != old:
            path.write_bytes(data)
            changed[rel] = count
    return changed


def left(root, values, work=None, names=None):
    """Two lists: the files that still have a value, in their content, in their name or in an archive, and the archives that cannot be read.
    It also reads escapes such as %40 and \\u0040. `names`: only these files."""
    bad, closed = [], []
    names = [n for p in files_of(root) if (n := p.relative_to(root).as_posix()) and (names is None or n in names)]
    if not names:
        return bad, closed
    if work is not None:
        work.expect(len(names))
    for some_bad, some_closed in spread(work, left_some, names, root, values, key=by_size(root)):
        bad += some_bad
        closed += some_closed
    return sorted(bad), sorted(closed)


@functools.lru_cache(4)
def finders_of(values):
    known = Finder({f for v in values for f in forms(v) if len(f) >= 8})
    short = {v.encode(): v for v in values if v.isascii() and len(v) < 8}
    return known, Finder(values), short, Finder({*known.words, *short})


def left_some(names, root, values):
    known, texts, short, both = finders_of(frozenset(v for v in values if not common(v)))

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
    bad, closed, results = [], [], {}

    def look(data):
        """bad, closed, or None. It depends on the bytes only."""
        if has(data):
            return bad
        try:
            for name, part in inside.parts(data):
                # An office program can cut a word into parts with tags between them.
                if named(name.encode("utf-8", "replace").decode()) or has(part) or part[:1] == b"<" and has(re.sub(rb"<[^<>]*>", b"", part)):
                    return bad
                if inside.is_store(name, part):
                    raise inside.Closed  # old history in an archive
        except inside.Closed:
            return closed
        return None
    for rel in names:
        data = (root / rel).read_bytes()
        digest = hashlib.sha256(data).digest()
        if digest not in results:
            results[digest] = look(data)
        out = bad if named(rel) else results[digest]
        if out is not None:
            out.append(rel)
    return bad, closed


def files_at(names, place):
    """The files that a place of a finding means. `names`: {the name as a finding writes it: [real names]}.
    A place in an archive is b.zip!conf.py, and the history step adds " (old version)". But a file can really have such a name, so the full name comes first, and both can be meant."""
    out = {*names.get(place, ()), *names.get(place.removesuffix(" (old version)"), ())}
    at = place.removesuffix(" (old version)")
    while not out and "!" in at:
        at = at.rpartition("!")[0]
        out = {*names.get(at, ())}
    return out


def real_names(root, checker, places):
    """{place: the files of the copy that a finding means}. The finding hides each secret in a name, and a place in an archive is b.zip!conf.py."""
    real, out = {}, {}
    for path in files_of(root):
        rel = path.relative_to(root).as_posix()
        for name in {clean(rel), clean(os.fsencode(rel).decode("utf-8", "replace"))}:
            real.setdefault(checker.hide(name), []).append(rel)
    for place in places:
        at = place if place in real else place.removesuffix(" (old version)")  # the history step gives this name to a file that is not text
        while at not in real and "!" in at:
            at = at.rpartition("!")[0]
        out[place] = real.get(at, [])
    return out


def git(root, *args, seconds=600):
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TEMPLATE_DIR": "", "PATH": integrity.safe_path()}
    # With many files, Git starts a clean-up in the background after a commit. It deletes files while our last check reads them.
    quiet = ["-c", "gc.auto=0", "-c", "core.fsync=none", "-c", "core.looseCompression=1", "-c", "maintenance.auto=false"]
    try:
        run = subprocess.run(["git", *quiet, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
                              "-c", "core.safecrlf=false", *args], cwd=root, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=seconds)
    except subprocess.TimeoutExpired:
        raise Incomplete("Git needed too much time.") from None
    if run.returncode:
        raise Incomplete("Git could not save the copy.")
    return run.stdout


def repository(root):
    if (root / ".git").is_symlink() or (root / ".git").is_file():
        (root / ".git").unlink()
    shutil.rmtree(root / ".git", ignore_errors=True)
    if os.path.lexists(root / ".git"):
        raise Incomplete("The old Git store of the copy could not be deleted.")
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


GIT_NAME = re.compile(r"(?i)^(?:\.git|git~\d+)[. ]*(?::.*)?$|(?:^|\\)(?:\.git|git~\d+)[. ]*(?:\\|:|$)")
UNSEEN = re.compile("[" + rules.INVISIBLE + "]")


def untouched(root, known):
    """Is each file of the copy as the tool made it? It uses our own list of hashes, not the Git store of the copy, because an agent can change that. No Git runs here."""
    seen = set()
    for folder, dirs, names in os.walk(root):
        if folder == str(root):
            dirs[:] = [d for d in dirs if d != ".git"]
        for n in (*dirs, *names):
            path = os.path.join(folder, n)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                continue
            name = os.path.relpath(path, root)
            if folder == str(root) and n == ".git" or not stat.S_ISREG(mode) or name not in known:
                return False
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != known[name][1]:
                    return False
            seen.add(name)
    return seen == set(known) and not (root / ".git").is_symlink()


def answer(project, folder, asks, bad, known):
    """A person looked at the questions. `bad`: the numbers of the secrets and of the files that must go out of the copy. `known`: our own list of the files.
    Returns (blanked files, files left out, the new list)."""
    source, root = Checker(project), Path(folder)
    if not bad:
        return {}, set(), known  # nothing changes
    if root.is_symlink() or not untouched(root, known):
        raise Incomplete("Somebody worked in this copy already, so the answer cannot change it. Make a new copy: the tool remembers your answer.")
    found = {n: review.value_at(source, folder, a) for n, a in enumerate(asks, 1) if n in bad and a["kind"] == "name"}
    if not all(found.values()):
        raise Incomplete("A file of the copy changed. Make a new copy: the tool remembers your answer.")
    values = {f[0] for f in found.values()}
    source.value_of = {asks[n - 1]["id"]: f[0] for n, f in found.items()}
    source.found = dict.fromkeys(source.value_of, {})
    source.lines_of = {asks[n - 1]["id"]: [(clean(asks[n - 1]["file"]), asks[n - 1]["line"])] for n in found}
    changed = blank(root, source, values) if values else {}
    out = set(left(root, values)[0]) if values else set()
    out |= {f for n, a in enumerate(asks, 1) if n in bad and a["kind"] == "file" for f in a["files"]}
    if not out <= set(known):
        raise Incomplete("A file of a question is not in the copy. Make a new copy.")
    remove(root, sorted(out))
    repository(root)  # it deletes the old store before Git starts
    git(root, "add", "-A", "-f")
    git(root, "commit", "-q", "--allow-empty", "--no-verify", "-m", "Clean copy, after the review of a person")
    rows = (row.split(b"\t", 1) for row in git(root, "ls-tree", "-r", "-z", "--full-tree", "HEAD").split(b"\0") if row)
    listing = {os.fsdecode(name): info.split()[2].decode() for info, name in rows}
    return changed, out, {n: known[n] if n not in changed else [oid, hashlib.sha256((root / n).read_bytes()).hexdigest()] for n, oid in listing.items()}


def chosen(folders):
    """The paths that a person leaves out, in the form of the names in the project."""
    out = []
    for text in folders:
        path = Path(text)
        if not text.strip() or path.is_absolute() or ".." in path.parts or not path.parts:
            raise Incomplete("Write each folder to leave out as a path in the project, such as app/tmp.")
        out.append(path.as_posix())
    return out


def make(project, out=None, ref="HEAD", work=None, leave_out=False, without=(), fresh_read=False):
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
    without = chosen(without)
    if final.exists() or final.is_symlink():
        raise Incomplete("The folder for the copy exists. Move it first, or use --out.")
    if any(final.parent.glob(PREFIX + "*")):
        raise Incomplete(f"An old copy that was not finished is beside the project. It can have secrets. Delete the folders with the name {PREFIX}* first.")
    work.doing("List the files")
    if has_git:
        commit, listing = committed(source, ref)
    work.stage("1. Check the project, with its history" if has_git else "1. Check the project. It has no Git history")
    point = "join" if has_git else "room"
    if not fresh_read:
        source.use_memory()  # the last check below reads each file of the copy, also the ones that this check leaves out
    if source.run(point)["verdict"] == "incomplete":
        raise Incomplete(f"The check of the project did not run fully. Run agent-safe check --at {point}, and read the reason.")
    work.doing("Collect the values that must go out, and look for them in the names of all files")
    source.save_memory()
    values = with_decoded(open_values(source))
    skipped, not_copied = 0, []
    if not has_git:
        commit = ""
        listing, skipped = on_disk(source)
        not_copied = [clean(n) for n in source.skipped]
    not_wanted = 0
    for folder in without:  # after the check: a value in this folder must go out of the other files too
        rest = [row for row in listing if (n := row[2] if has_git else row[1]) != folder and not n.startswith(folder + "/")]
        if len(rest) == len(listing) and not (source.root / folder).is_dir():  # Git can ignore the folder. Then it is not in the copy anyway
            raise Incomplete("One of the folders to leave out has no file in the project. Look at its name.")
        not_wanted += len(listing) - len(rest)
        listing = rest
    names = [clean(row[2] if has_git else row[1]) for row in listing] + not_copied
    source.learn(names)

    ready = [None]

    def shown(name):
        """A name for the terminal, without a secret, also if the secret has a different form, such as %40 for @."""
        size = len(source.values - stay) + len(values) + len(stay)
        if ready[0] != size:
            ready[0] = size
            source.values -= stay
            source.quiet -= stay
            source.quiet |= {f.decode("utf-8", "ignore") for v in values - narrow for f in forms(v) if len(f) >= 8 and b"\0" not in f}
            source.prepare_hiding()
        return source.hide(clean(name))
    hidden = Path(tempfile.mkdtemp(prefix=PREFIX, dir=final.parent))  # only this user can read it
    states = []
    declared = {}  # {value: (file, line)} of its class, function or variable
    answers = source._json("answers.json")  # what a person said about earlier questions
    stay, narrow = set(), set()  # names in the code of the project, see program_names()
    proved = {}  # {file: hash} of the files that a last check read in the commit, with no secret finding

    def fresh(checker):
        """The open values that are new. A name in the code is not one of them."""
        certain = {v for fid, v in checker.value_of.items() if v in stay and checker.found.get(checker.listed.get(fid, fid), {}).get("sure")}
        stay.difference_update(certain)  # a later check knows more
        new = with_decoded(open_values(checker)) - values - stay - narrow
        names, some = program_names(root, checker, new, work, declared)
        names = {v for v in names if answers.get(source.ident("secret", v)) != "secret"}
        stay.update(names)
        narrow.update(some)
        return new - names

    def is_name(checker, finding):
        """Is this finding only about names in the code that stay?"""
        ids = [f for f, listed in checker.listed.items() if listed == finding["id"]] or [finding["id"]]
        return all(checker.value_of.get(f) in stay for f in ids)

    def check(point, only=None):
        checker = Checker(root, decisions_of=project, work=work)
        checker.only = only
        checker.known_old = dict(proved)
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
        left_out, dirty, large, history, opaque, settings = [], [], [], [], [], []
        kinds, drop_names = {}, []  # kinds: {mark: what it is}, for the guide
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
            if any(GIT_NAME.search(UNSEEN.sub("", p)) for p in parts) and ".git" not in [p.lower() for p in parts]:
                drop_names.append(name)  # Git refuses a name that some systems read as ".git"
                if not leave_out:
                    raise Incomplete(f"Git cannot save a file with this name: {shown(name)}. Use --leave-out.")
                continue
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
            if rules.is_secret_file(name) and (rules.is_settings_file(name) or not rules.is_public_key(name, data.decode("latin-1"))):
                form = settings_form(data, source.key) if rules.is_settings_file(name) else None
                if form is None:
                    left_out.append(name)
                    continue
                data = form[0]
                if form[1]:
                    settings.append(name)
                kinds.update({m: f"the setting {n}" if re.fullmatch(r"[A-Za-z0-9_]{1,60}", n) and source.hide(n) == n else "a line of a settings file" for m, n in form[1].items()})
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o700 if mode == "100755" else 0o600)
        dirty.extend(drop_names)
        blanked = {}

        def wipe(checker, new=None, again=()):
            """Blank the values. Returns the names of the files that changed."""
            work.step("copy-blank", unit="files")
            changed = blank(root, checker, values, new, again, work, narrow)
            work.end()
            for name, n in changed.items():
                blanked[name] = blanked.get(name, 0) + n
            return changed

        def broken():
            """The files that worked before, and do not work with the marks."""
            out = []
            for name in sorted(blanked):
                path = root / name
                if path.is_file() and name.lower().rpartition(".")[2] in CODE_ENDS:
                    new = path.read_bytes()
                    if BARE.search(new) or valid(name, new) is not True:
                        old = source.git("cat-file", "blob", f"{commit}:{name}") if has_git else read_inside(source.root, name)[0]
                        if old is not None and is_broken(name, old, new):
                            out.append(name)
            return out

        def guide():
            """A page for the agent: the rules, and what each mark is. It has no value. It is a part of the copy, so the last check reads it too."""
            for checker_ in (source, *seen):
                for fid, v in checker_.value_of.items():
                    item = checker_.found.get(checker_.listed.get(fid, fid))
                    if item and v in values:
                        kinds.setdefault(mark_of(source.key, v), advice.name_of(item["rule"]).lower())
            places = {}
            for name in sorted({*blanked, *settings}):
                path = root / name
                if path.is_file() and not advice.VENDOR.search(name):
                    for n, line in enumerate(path.read_bytes().split(b"\n"), 1):
                        for m in judge.MARK.findall(line.decode("latin-1")):
                            places.setdefault(m, []).append(f"{plain_name(shown(name))}:{n}")
            (root / page).write_text(guide_text(places, kinds, sorted({plain_name(shown(n)) for n in left_out}), sorted({plain_name(shown(n)) for n in broken()}), sorted({plain_name(shown(n)) for n in without})), encoding="utf-8")
        page = next(n for n in (GUIDE, *(f"AGENT-SAFE-{i}.md" for i in range(2, 1000))) if not os.path.lexists(root / n))
        seen = []

        def search(new=None, again=()):
            """Look for all values in all files. Later, look for the new values only, and for all values in the files that changed."""
            work.step("copy-search", unit="files")
            if new is None:
                found = left(root, values - narrow, work)
            else:
                found, shut = left(root, new - narrow, work) if new - narrow else ([], [])
                more, shut_too = left(root, values - narrow, work, {*again})
                found = sorted({*found, *more}), sorted({*shut, *shut_too})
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
        work.doing("Look which of these texts are names in the code")
        found_stay, found_narrow = program_names(root, source, values, work, declared)
        stay |= {v for v in found_stay if answers.get(source.ident("secret", v)) != "secret"}
        narrow |= found_narrow
        values -= stay
        changed = wipe(source)
        work.doing("Compare each file with the project")
        todo = {n for p in files_of(root) if good.get(n := p.relative_to(root).as_posix()) != hashlib.sha256(p.read_bytes()).digest()}
        for turn in range(ROUNDS):
            if not todo:
                break
            work.stage(f"3. Round {turn + 1}: check {len(todo):,} files that changed or had a finding")
            checker, result = check("room", only=todo)
            learn(checker)
            new = fresh(checker)
            values |= new
            changed = wipe(checker, new, todo)
            todo = {*changed}
        bad, closed = search()
        if not leave_out:
            opaque.extend(closed)
        drop({*changed, *bad}, closed)
        # One check reads the full copy. After it, only files with other bytes are read, until nothing new is found.
        # The end is a proof: each file of the final commit, with exactly these bytes, was read by a last check that found no secret in it.
        read_now, late, touched, rounds, passed, risks, decided = None, set(), set(), [], {}, {}, set()

        def commit_all(only=None):
            """A new Git repository with one commit, of all files or only of these. Returns {name: ID of its bytes}."""
            work.doing("Save the copy as a new Git repository")
            repository(root)
            if only is None:
                git(root, "add", "-A", "-f")
            else:
                (hidden / "names").write_bytes(b"\0".join(os.fsencode(n) for n in sorted(only)))
                git(root, "--literal-pathspecs", "add", "-f", "--pathspec-from-file=" + str(hidden / "names"), "--pathspec-file-nul")
            git(root, "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Clean copy of commit {commit}" if has_git else "Clean copy of a folder without Git")
            rows = (row.split(b"\t", 1) for row in git(root, "ls-tree", "-r", "-z", "--full-tree", "HEAD").split(b"\0") if row)
            return {os.fsdecode(name): info.split()[2].decode() for info, name in rows}
        for turn in range(2 * ROUNDS):
            full = not rounds
            if full or read_now is None:
                if late or touched:
                    bad, closed = search(late, touched)
                    late, touched = set(), set()
                    drop({*bad}, closed)  # a mark in the raw bytes of an archive can close it
                    if not leave_out:
                        opaque.extend(n for n in closed if n not in opaque)
                work.stage("4. Check the finished copy again" if full else "4. Prove that each file of the copy was read")
                work.doing("Write the guide for the agent")
                guide()
                listing = commit_all()
                if not full:
                    read_now = {n for n, oid in listing.items() if passed.get(n) != oid}
                    if not read_now:
                        if git(root, "status", "--porcelain", "--ignored").strip():
                            raise Incomplete("The copy changed during the work, so it was deleted. Try again.")
                        break
            if not full:
                work.stage(f"4. Round {turn + 1}: check {len(read_now):,} files that changed or had a finding")
                listing = commit_all(read_now)
            checker, result = check("join", only=read_now)
            work.doing("Look at the result of the last check")
            seen.append(checker)
            if full:
                not_text = checker.not_text
            learn(checker)
            new = fresh(checker)
            secret = [f for f in result["findings"] if f["blocks"] and f["kind"] != "risk" and not is_name(checker, f)]
            names_now = {}
            for n in listing:
                for form in {clean(n), clean(os.fsencode(n).decode("utf-8", "replace"))}:
                    names_now.setdefault(form, []).append(n)

            def files_of_finding(f, checker=checker, names_now=names_now):
                """The files of a finding, and if there is a place that belongs to no file."""
                ids = [i for i, listed in checker.listed.items() if listed == f["id"]] + [f["id"]]
                places = [n for i in ids for n, _ in checker.lines_of.get(i, ())]
                got = [files_at(names_now, n) for n in places]
                return set().union(*got), not places or not all(got)
            open_files = set()
            for f in secret:
                some, lost = files_of_finding(f)
                if lost:
                    raise Incomplete("The last check found a secret, but not its file. The copy was deleted.")
                open_files |= some
            flagged = set().union(*(files_at(names_now, n) for n in checker.flagged))
            for n, digest in checker.read_old.items():
                passed.pop(n, None)
                proved.pop(n, None)
                risks.pop(n, None)
                if n not in open_files:
                    passed[n] = listing[n]
                    if n not in flagged:
                        proved[n] = digest
            for f in result["findings"]:
                if f["blocks"] and f["kind"] == "risk":
                    some, lost = files_of_finding(f)
                    if lost or not some:
                        raise Incomplete("The last check found a dangerous file, but not its name. The copy was deleted. Look at the report for: " + f["message"])
                    for n in some:
                        risks.setdefault(n, {})[f["id"]] = f["message"]
                if f["kind"] == "secret" and f["severity"] == "block" and not f["blocks"]:
                    decided.add(f["id"])
            rounds.append([int(full), len(checker.read_old), len(secret), len(new), 0, 0])
            read_now = None
            if not secret and not new:
                continue
            # This check reads more than the first one, so it can find a new value. The value can be in other files too.
            values |= new
            late |= new
            again = {n for n in flagged | open_files if (root / n).is_file()}
            changed = wipe(checker, new, again)
            touched |= {*changed}
            rounds[-1][4] = len(changed)
            if changed:
                read_now = {*changed, *again}
                continue
            if not secret:
                continue
            found = {p["file"] for f in secret for p in f["places"]}
            places = real_names(root, checker, found)
            if not leave_out or not all(places.values()):
                raise Incomplete("A secret is still in the copy, so the copy was deleted. Look at: " + ", ".join(sorted(map(shown, found))[:5]))
            gone = {n for names in places.values() for n in names}
            rounds[-1][5] = len(gone)
            drop(gone)
        else:
            raise Incomplete("A secret is still in the copy, so the copy was deleted.")
        work.doing("Write the lists for the result")
        not_valid = broken()
        # {name: [ID in Git, SHA-256]}, so that the work can come back without trust in the copy
        first = {name: [oid, (proved.get(name) or hashlib.sha256((root / name).read_bytes()).digest()).hex()] for name, oid in listing.items()}
        os.rename(root, final)
        kept = {}  # each value that stays, wherever a check found it: in the history, in a commit message or in a file that is not in the copy
        if stay | narrow:
            for part in spread(work, places_some, [p.relative_to(final).as_posix() for p in files_of(final)], final, stay | narrow):
                for v, place in part.items():
                    kept[v] = min(kept.get(v, place), place)
            for checker in seen:
                for fid, v in checker.value_of.items():  # the place that looks like a secret says more than the first one
                    kept.update({v: (file, line) for file, line in checker.lines_of.get(fid, ())[:1] if v in kept and line and (final / file).is_file()})
        asks, libraries = [], {}
        own = {}  # the first place outside of a library that is not a normal use of the name: then it is a question
        if stay:
            for part in spread(work, texts_some, [n for n in listing if not packages.of(final, n)], final, stay):
                for v, place in part.items():
                    own[v] = min(own.get(v, place), place)
        for v, (file, line) in sorted(kept.items(), key=lambda x: x[1]):
            known, place = source.ident("secret", v), declared.get(v)
            library = v in stay and v not in own and place and packages.of(final, place[0])
            file, line = own.get(v, (file, line)) if v in stay else (file, line)
            if library:
                libraries[library] = libraries.get(library, 0) + 1
            elif answers.get(known) != "fine":
                asks.append(dict(kind="name", id=known, file=file, line=line, size=len(v), declared=[*place] if place else None))
        groups = {}
        for name in sorted(listing):
            for message in sorted(set(risks.get(name, {}).values())):
                key = review.group(source, message, (final / name).read_bytes())
                if answers.get(source.ident("fine", key, os.fsencode(name))) != "fine":  # one answer for each place
                    groups.setdefault(key, dict(kind="file", id=key, message=message, files=[]))["files"].append(name)
        asks += groups.values()
        blanked.pop(page, None)
        others = sorted({(shown(p["file"].removesuffix(" (old version)")), p.get("line") or 0) for c in seen for p in c.labels if p["rule"].startswith("generic") and (final / p["file"].removesuffix(" (old version)")).is_file()})
        return dict(others=others, asks=asks, libraries={shown(n): c for n, c in libraries.items()}, first=first, rounds=rounds, broken=[shown(n) for n in not_valid], guide=page, settings=[shown(n) for n in settings], values=(source.values | values) - stay, place=final, folder=shown(str(final)), commit=commit[:12], left_out=[shown(n) for n in left_out], skipped=skipped, not_wanted=not_wanted, without=[shown(n) for n in without], decided=len(decided),
                    dirty=[shown(n) for n in dirty], large=[shown(n) for n in large], not_copied=[shown(n) for n in not_copied],
                    history=[shown(n) for n in history], closed=[shown(n) for n in opaque], closed_stay=not leave_out, not_text=not_text,
                    nested=[] if has_git else [shown(clean(n)) for n in source.nested],
                    blanked={shown(n): c for n, c in blanked.items() if n not in dirty},
                    names=[(shown(a["file"]), a["line"]) for a in asks if a["kind"] == "name"],
                    risks=[(shown(n), a["message"]) for a in asks if a["kind"] == "file" for n in a["files"]])
    finally:
        shutil.rmtree(hidden, ignore_errors=True)
        for state in states:
            shutil.rmtree(state, ignore_errors=True)
