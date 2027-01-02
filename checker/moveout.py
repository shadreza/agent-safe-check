"""Move the secrets out of the project, so that the code reads each one from an environment variable.

1. A check of the files finds the values. Only certain secrets are moved.
2. In code, a text in quotes that is exactly the value becomes a read of a variable: getenv('NAME') in PHP, os.environ['NAME'] in Python, process.env.NAME in Node.
3. The values go to the vault: a folder of this user, outside the project. "agent-safe run PROJECT -- COMMAND" starts a program with them.
4. What this file cannot change safely stays as it is, and a person gets a list with the reason.

The first run only shows the plan. Nothing here starts a program of the project. The old files go to the vault, so that a person can undo it.
Moving a secret does not cancel it. The old value is also still in the Git history.
"""
import ast
import hashlib
import json
import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path

from . import advice, bringback, cleancopy, judge, rules
from .core import MAX_FILE, Checker, Incomplete, clean, home

BROWSER_FOLDER = re.compile(r"(^|/)(webroot|public|static|assets|www|htdocs|dist|client|frontend|browser)/", re.I)
BROWSER_CODE = re.compile(r"\b(?:document|window)\s*[.\[]|\bjQuery\b|(?<![\w$])\$\s*\(|\bfrom\s+['\"]react", re.I)
DANGEROUS = re.compile(r"(?:LD_|JDK_|OPENSSL|GEM_|PIP_|CLASSPATH|GLIBC|UV_|CARGO_|DYLD_|PYTHON|NODE_|NPM_|PHP_|PHPRC|GIT_|BASH|PERL|RUBY|JAVA_TOOL|_JAVA|GCONV|MALLOC|SSH_|SUDO|DOCKER_|COMPOSE_|AGENT_SAFE)|(?:PATH|HOME|USER|SHELL|IFS|ENV|TERM|LANG|TMPDIR|EDITOR|PAGER|BROWSER|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|CDPATH|PS4)$", re.I)
TELLING = re.compile(judge.PASSWORD_WORD + "|" + judge.KEY_WORD + "|" + judge.ACCESS_WORD + "|pass|pwd|token|secret|key|salt|webhook|dsn", re.I)
COMPOSE = re.compile(r"(^|/)(?:docker-)?compose[\w.-]*\.ya?ml$", re.I)
SAMPLE = re.compile(r"\.(?:example|sample|dist|template|tpl)$", re.I)


# ---- the texts in quotes of a language: [(start, end, value, why not)] -----------------
def php_texts(text):
    """The texts in quotes of a PHP file. A property, a constant or a default of a parameter cannot call a function, so a person must change it."""
    out, i, size = [], 0, len(text)
    blocks, pending = [], "block"  # what each { opened
    parens, params, first, before = 0, [], "", ""
    open_tag = re.compile(r"<\?(?:php\b|=)", re.I)
    word = re.compile(r"[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff]*")
    here = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1\r?\n")
    m = open_tag.search(text)
    i = m.end() if m else size
    waits = False  # the word "function" waits for its (
    attribute = 0
    while i < size:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if text.startswith("?>", i):
            m = open_tag.search(text, i)
            i, first, before = (m.end() if m else size), "", ""
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = size if end < 0 else end + 2
            continue
        if text.startswith("//", i) or c == "#" and not text.startswith("#[", i):
            m = re.compile(r"\n|\?>").search(text, i)
            i = m.start() if m else size
            continue
        if text.startswith("#[", i):
            attribute, i = attribute + 1, i + 2
            continue
        if c in "'\"`":
            end = i + 1
            while end < size and text[end] != c:
                end += 2 if text[end] == "\\" else 1
            if end >= size:
                raise ValueError("a text without an end")
            inside = text[i + 1:end]
            if c == "'" and "\\" not in inside or c == '"' and "\\" not in inside and "$" not in inside:
                why = ""
                if blocks and blocks[-1] == "class" or first in ("const", "static") or params or attribute:
                    why = "PHP does not permit a function call in a property, a constant or a default value. Set it in the constructor"
                out.append((i, end + 1, inside, why))
            i, before = end + 1, c
            first = first or c
            continue
        m = here.match(text, i)
        if m:
            end = re.compile(r"^[ \t]*" + m.group(2) + r"\b", re.M).search(text, m.end())
            if not end:
                raise ValueError("a text without an end")
            i, before = end.end(), "x"
            continue
        m = word.match(text, i)
        if m:
            low = m.group().lower()
            if before not in ("::", "->", "$"):
                if low in ("class", "interface", "trait", "enum"):
                    pending = "class"
                elif low in ("function", "fn"):
                    pending, waits = "block", True
                first = first or low
            i, before = m.end(), "x"
            continue
        two = text[i:i + 2]
        if two in ("::", "->"):
            i, before = i + 2, two
            continue
        if text.startswith("?->", i):
            i, before = i + 3, "->"
            continue
        if c == "(":
            parens += 1
            if waits:
                params.append(parens)
                waits = False
        elif c == ")":
            if params and params[-1] == parens:
                params.pop()
            parens -= 1
        elif c == "]" and attribute:
            attribute -= 1
        elif c == "{":
            blocks.append(pending)
            pending, first = "block", ""
        elif c == "}":
            if blocks:
                blocks.pop()
            first = ""
        elif c == ";":
            first, waits, pending = "", False, "block"
        if c not in ";{}":
            first = first or c
        i, before = i + 1, c
    return out


def js_texts(text):
    out, i, size, before = [], 0, len(text), ""
    last = ""  # the last word
    while i < size:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = size if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = size if end < 0 else end + 2
            continue
        if c == "`":
            raise ValueError("a text with ` can have code in it")
        if c == "/" and (before in "=(,:[!&|?{};+-*%~^<>" or last in ("return", "typeof", "case", "in", "of")):
            end, group = i + 1, False
            while end < size and (text[end] != "/" or group):
                if text[end] == "\n":
                    raise ValueError("a pattern without an end")
                group = text[end] == "[" or group and text[end] != "]"
                end += 2 if text[end] == "\\" else 1
            i, before, last = end + 1, "x", ""
            continue
        if c in "'\"":
            end = i + 1
            while end < size and text[end] != c and text[end] != "\n":
                end += 2 if text[end] == "\\" else 1
            if end >= size or text[end] == "\n":
                raise ValueError("a text without an end")
            behind = re.compile(r"\s*(//|/\*)?(.?)", re.S).match(text, end + 1)
            good = (before in tuple("=(,:[?|&") or last == "return") and (behind.group(1) or behind.group(2) in tuple(";,)]}|&?") or "\n" in text[end + 1:behind.start(2)] or not behind.group(2))
            if "\\" not in text[i + 1:end]:
                out.append((i, end + 1, text[i + 1:end], "" if good else "the place of this text is not clear"))
            i, before, last = end + 1, c, ""
            continue
        m = re.compile(r"[\w$]+").match(text, i)
        if m:
            i, before, last = m.end(), "x", m.group()
            continue
        i, before, last = i + 1, c, ""
    return out


def py_texts(data):
    """The same for Python, from its own parser. The places are in bytes."""
    tree = ast.parse(data)
    starts, at = [0], 0
    for row in data.splitlines(True):
        at += len(row)
        starts.append(at)
    not_free = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.JoinedStr, ast.MatchValue)) or type(node).__name__ == "TemplateStr":
            not_free.update(map(id, ast.walk(node)))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            not_free.add(id(node.value))
    names = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "os" and not isinstance(n.ctx, ast.Load) or isinstance(n, ast.arg) and n.arg == "os"
             or isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and n.name == "os"
             or isinstance(n, (ast.Import, ast.ImportFrom)) and any((a.asname or a.name) == "os" and not (isinstance(n, ast.Import) and a.name == "os") for a in n.names)]
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            why = "the name os has a different meaning in this file" if names else "the text is a part of a larger text" if id(node) in not_free else "" if node.lineno == node.end_lineno else "the text has more than one line"
            out.append((starts[node.lineno - 1] + node.col_offset, starts[node.end_lineno - 1] + node.end_col_offset, node.value, why))
    has_os = any(isinstance(n, ast.Import) and any(a.name == "os" and not a.asname for a in n.names) for n in tree.body)
    place = None
    if not has_os:
        body = tree.body[:]
        while body and (isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str) or isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__"):
            body.pop(0)
        line = min([body[0].lineno, *(d.lineno for d in getattr(body[0], "decorator_list", []))])
        if body[0].col_offset and not getattr(body[0], "decorator_list", []):
            raise ValueError("no free line for the import")
        place = starts[line - 1]
    elif first := [n for n in tree.body if isinstance(n, ast.Import) and any(a.name == "os" and not a.asname for a in n.names)]:
        out = [(a, b, v, why or ("the import of os comes later" if a < starts[first[0].lineno - 1] else "")) for a, b, v, why in out]
    return out, place


# ---- names -------------------------------------------------------------------------------
class Names:
    """One name for each value. The same value has the same name in all files."""

    def __init__(self, known):
        self.of = {v: n for n, v in known.items()}
        self.value = dict(known)

    def give(self, value, wish="", rule=""):
        if value in self.of:
            return self.of[value]
        name = re.sub(r"[^A-Z0-9]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", wish).upper()).strip("_")[:50]
        bad = any(judge.random_text(w, 8) or judge.invented(w) for w in re.split(r"[^A-Za-z0-9]+", wish)) or value.lower() in wish.lower() or wish.lower() in value.lower()
        if not name or bad or not TELLING.search(name) or not name[0].isalpha() or DANGEROUS.match(name):
            name = re.sub(r"[^A-Z0-9]+", "_", rule.upper()).strip("_") if rule and not rule.startswith(("text-", "generic")) else "APP_SECRET"
            name = name if name[0].isalpha() and not DANGEROUS.match(name) else "APP_SECRET"
        full, n = name, 1
        while full in self.value:
            n += 1
            full = f"{name}_{n}"
        self.of[value], self.value[full] = full, value
        return full

    def exact(self, name, value):
        """The name is fixed, as in .env. False if it has a different value already."""
        if name == FOLDER or DANGEROUS.match(name) or not re.fullmatch(r"[A-Za-z_]\w{0,80}", name, re.A) or self.value.get(name, value) != value:
            return False
        self.value[name] = value
        self.of.setdefault(value, name)
        return True


WISH = re.compile(r"([A-Za-z_][\w-]{0,60})['\"]?\s{0,20}\]?\s{0,20}(?:=>|=|:|,)\s{0,20}(?:\w+\s{0,5}\()?$")


def wish_of(text, start):
    row = text[max(text.rfind("\n", 0, start) + 1, start - 200):start]
    m = WISH.search(row)
    return m.group(1) if m else ""


# ---- the plan ----------------------------------------------------------------------------
READS = {"php": "getenv('%s')", "js": "process.env.%s", "ts": "process.env.%s!", "py": "os.environ['%s']"}
KIND = {"php": "php", "ctp": "php", "inc": "php", "js": "js", "mjs": "js", "cjs": "js", "ts": "ts", "mts": "ts", "cts": "ts", "py": "py"}
ADVICE = {"key": "a key file. Move it out of the project, and give the program its path in a variable", "json": "JSON cannot read a variable. Let the code read this value from a variable, and delete it here",
          "page": "this file goes to the browser, so each visitor can read the secret. Move the call to the server", "doc": "a text or data file. Delete the value here",
          "other": "this tool cannot change this type of file safely", "place": "the value is a part of a larger text, or in a comment"}


def advice_for(name):
    end = name.lower().rpartition(".")[2]
    if rules.is_secret_file(name) and not rules.is_settings_file(name):
        return ADVICE["key"]
    if end in ("json", "jsonc", "lock"):
        return ADVICE["json"]
    if end in ("html", "htm", "vue", "svelte", "jsx", "tsx", "css"):
        return ADVICE["page"]
    if end in ("md", "txt", "csv", "tsv", "log", "sql", "rst", "bk", "bak", "old", "orig"):
        return ADVICE["doc"]
    return ADVICE["place"] if end in KIND or end in ("sh", "bash") else ADVICE["other"]


def change_code(kind, name, data, wanted, names, rule_of, wide_near=lambda text: ()):
    """(new data, lines that changed, {line: why not}). `wanted`: {value: None for each place, or the lines}."""
    text = data.decode("utf-8")
    if kind == "py":
        found, place = py_texts(data)
        whole, line_of = data, lambda at: data.count(b"\n", 0, at) + 1
        show = lambda a: data[:a].decode("utf-8")  # noqa: E731
    else:
        found, place = (php_texts if kind == "php" else js_texts)(text), None
        whole, line_of = text, lambda at: text.count("\n", 0, at) + 1
        show = lambda a: text[:a]  # noqa: E731
    page = kind in ("js", "ts") and (BROWSER_FOLDER.search(name) or BROWSER_CODE.search(text))
    out, at, done, not_done = [], 0, set(), {}
    for start, end, value, why in sorted(found):
        if start < at:
            continue
        inner = None
        if value not in wanted:  # "Bearer KEY" becomes ('Bearer ' + the variable)
            inner = next((v for v in sorted(wide_near(value), key=len, reverse=True) if v in value), None)
            source = whole[start:end] if kind != "py" else data[start:end].decode("utf-8")
            if inner is None or value.count(inner) > 1 or source[:1] not in "'\"" or source[1:-1] != value or any(v in value.replace(inner, "") for v in wide_near(value)):
                continue
            left, right = value.split(inner)
            quote, value = source[0], inner
        line = line_of(start)
        if wanted[value] is not None and line not in wanted[value]:
            continue
        if why or page:
            not_done[line] = ADVICE["page"] if page else why
            continue
        before = show(start)
        read = READS[kind] % names.give(value, wish_of(before, len(before)), rule_of.get(value, ""))
        if inner:
            plus = " . " if kind == "php" else " + "
            read = "(" + plus.join([*([quote + left + quote] if left else []), read, *([quote + right + quote] if right else [])]) + ")"
        out += [whole[at:start], read.encode() if kind == "py" else read]
        at = end
        done.add(line)
    if not done:
        return data, done, not_done
    out.append(whole[at:])
    new = (b"" if kind == "py" else "").join(out)
    if kind == "py" and place is not None:
        new = new[:place] + b"import os\n" + new[place:]
    return new if kind == "py" else new.encode("utf-8"), done, not_done


ROW = {"sh": re.compile(r"(\s*(?:export\s+|readonly\s+|local\s+)?([A-Za-z_]\w*)=)(['\"]?)([^\s'\"]+)\3(\s*(?:#.*)?)$"),
       "compose": re.compile(r"(\s*(?:-\s+)?([A-Za-z_][\w.-]*):\s+)(['\"]?)([^\s'\"]+)\3(\s*(?:#.*)?)$"),
       "list": re.compile(r"(\s*-\s+)(['\"]?)([A-Za-z_]\w*)=([^\s'\"]+)\2(\s*(?:#.*)?)$")}


def change_rows(kind, data, wanted, names, rule_of):
    rows, done, not_done = data.decode("utf-8").split("\n"), set(), {}
    if kind == "sh" and any("<<" in r for r in rows):
        return data, done, {}
    for n, row in enumerate(rows, 1):
        tail = "\r" if row.endswith("\r") else ""
        m = ROW[kind].fullmatch(row.removesuffix("\r"))
        pair = ROW["list"].fullmatch(row.removesuffix("\r")) if kind == "compose" and not m else None
        start, wish, value, end = (m.group(1), m.group(2), m.group(4), m.group(5)) if m else (pair.group(1), pair.group(3), pair.group(4), pair.group(5)) if pair else ("",) * 4
        if value not in wanted or wanted[value] is not None and n not in wanted[value]:
            continue
        if re.search(r"[$`\\]", value):
            not_done[n] = "the value has a sign with a special meaning"
            continue
        read = "${%s:?}" % names.give(value, wish, rule_of.get(value, ""))
        rows[n - 1] = (f'{start}"{read}"{end}' if m else f'{start}"{wish}={read}"{end}') + tail
        done.add(n)
    return "\n".join(rows).encode("utf-8"), done, not_done


def change_settings(data, names, blocked, to_file=False):
    """A .env file. Each value that is not public goes to the vault. The public lines stay, so the program still finds its file.
    `to_file`: docker compose gives this file to a container. Then the lines go to a second file in the vault, exactly as they are. Returns also these lines."""
    rows, done, not_done, moved = data.decode("utf-8").split("\n"), set(), {}, []
    if to_file and any((m := cleancopy.SETTING.match(r)) and not r.lstrip().startswith("#") and m.group(3).strip()[:1] in ("'", '"') and not re.match(r"""\s*(?:'[^']*'|"(?:[^"\\]|\\.)*")\s*(?:#.*)?$""", m.group(3).rstrip("\r")) for r in rows):
        to_file, blocked = False, "a value in this file has more than one line, so the lines cannot be moved one by one"
    for n, row in enumerate(rows, 1):
        row = row.removesuffix("\r")
        if cleancopy.public_line(row):
            continue
        m = cleancopy.SETTING.match(row)
        good = m and not any(judge.random_text(w, 12) or judge.invented(w) for w in re.split(r"[^A-Za-z0-9]+", m.group(2)))
        tail = "\r" if rows[n - 1].endswith("\r") else ""
        if row.lstrip().startswith("#"):
            rows[n - 1] = ("# " + (m.group(2) if good else "a comment") + ": removed by agent-safe") + tail
            done.add(n)
            continue
        raw = m.group(3).strip() if m else ""
        quoted = re.fullmatch(r"(['\"])([^'\"\\]*)\1(?:\s+#.*)?", raw)
        value = quoted.group(2) if quoted else re.sub(r"\s+#.*$", "", raw)
        clear = good and value and "$" not in value and (quoted or not re.search(r"['\"\\]", value))
        if blocked:
            not_done[n] = blocked
        elif to_file and good and re.fullmatch(r"\w+", m.group(2), re.A):
            if clear:
                names.exact(m.group(2), value)  # so that the code can use the same name. A second file can have a different value: its container gets it from its own file
            moved.append(row)
            rows[n - 1] = f"# {m.group(2)}: in the vault, see env_file in the compose file" + tail
            done.add(n)
        elif not clear:
            not_done[n] = "the form of this line is not clear"
        elif not names.exact(m.group(2), value):
            not_done[n] = "a different file has the same name with a different value, or the system uses this name"
        else:
            rows[n - 1] = f"# {m.group(2)}: agent-safe moved it out of the project" + tail
            done.add(n)
    return "\n".join(rows).encode("utf-8"), done, not_done, moved


NAMES_FILE = "agent-safe.names"  # in the project: which values a program needs. Names only
FOLDER = "SECRETS_DIR"  # docker compose finds the files of the vault with this variable
UNCLEAR = re.compile(r"[\[\]{}*&$|>]")


def env_files(text, folder, vault):
    """The env_file entries of a compose file. Behind each file of `vault` ({file: name in the vault}), its second file is added.
    Returns (new text, the files that it names, is something not clear)."""
    rows, out, named, n, unclear = text.split("\n"), [], set(), 0, False
    bare = lambda s: re.sub(r"\s+#.*$", "", s).strip().strip("\"'")  # noqa: E731
    entry = lambda name: '"${' + FOLDER + ":?start it with agent-safe run}/" + name + '"'  # noqa: E731

    def file_of(path):
        nonlocal unclear
        if not path or UNCLEAR.search(path):
            unclear = True
            return None
        rel = os.path.normpath(os.path.join(folder, path))
        named.add(rel)
        return vault.get(rel)
    while n < len(rows):
        row = rows[n]
        m = re.match(r"^(\s*)(-\s+)?env_file:(.*)$", row.rstrip("\r"))
        if not m:
            out.append(row)
            n += 1
            continue
        end = "\r" if row.endswith("\r") else ""
        pad, one = m.group(1) + " " * len(m.group(2) or ""), bare(m.group(3))
        if m.group(2) or "\t" in m.group(1):
            unclear = True
        if one:
            name = file_of(one)
            out += [row] if not name else [f"{pad}env_file:{end}", f"{pad}  - {one}{end}", f"{pad}  - {entry(name)}{end}"]
            n += 1
            continue
        out.append(row)
        n += 1
        while n < len(rows):
            item = re.match(r"^(\s*)-\s+(.*)$", rows[n].rstrip("\r"))
            if not rows[n].strip() or rows[n].lstrip().startswith("#"):
                out.append(rows[n])
                n += 1
                continue
            if not item or len(item.group(1)) < len(pad):
                break
            block, deep = [rows[n]], len(item.group(1))
            n += 1
            while n < len(rows) and rows[n].strip() and len(rows[n]) - len(rows[n].lstrip()) > deep:
                block.append(rows[n])
                n += 1
            long = re.match(r"path:\s*(.*)$", item.group(2))
            name = file_of(bare(long.group(1) if long else item.group(2)))
            out += block
            if name and entry(name) not in text:
                out.append(f"{item.group(1)}- " + ("path: " if long else "") + entry(name) + end)
    return "\n".join(out), named, unclear


def plan(checker, known, possible=False):
    """Read the project and make the plan. Nothing is written. Returns (items to write, names, places for a person, places in packages, {name in the vault: lines of a settings file})."""
    result = checker.run("room")
    if result["verdict"] == "incomplete":
        raise Incomplete("The check of the project did not run fully. Run agent-safe report, and read the reason.")
    checker.work.doing("Make the plan")
    names, wanted_in, rule_of, places = Names(known), {}, {}, {}
    for fid, value in checker.value_of.items():
        item = checker.found.get(checker.listed.get(fid, fid))
        if not item or not item["blocks"] or item["kind"] != "secret" or not (item["sure"] or possible) or fid in checker.listed:
            continue
        rule_of[value] = item["rule"]
        for file, line in checker.lines_of.get(fid, ()):
            places.setdefault(file, set()).add((line, value))
            wanted_in.setdefault(value, {}).setdefault(file, set()).add(line)
    wide = {v for v in wanted_in if len(v) >= 8 and not cleancopy.common(v) and not judge.is_weak(v)}  # these are looked for in each file
    files = {clean(rel): rel for p in checker.files() if not p.is_symlink() and p.is_file() for rel in [p.relative_to(checker.root).as_posix()]}
    ours = {c: r for c, r in files.items() if not advice.VENDOR.search(r) and ".git" not in r.split("/")}
    compose = {}  # {compose file: its text}, also if it has a different name
    for r in ours.values():
        if r.lower().endswith((".yml", ".yaml")) and (data := read(checker, r)) and (COMPOSE.search(r) or re.search(rb"(?m)^\s*(?:-\s+)?env_file:", data)):
            compose[r] = data.decode("utf-8")
    given, unclear, vault, envs = set(), False, {}, {}
    for r, text in compose.items():
        _, named, strange = env_files(text, os.path.dirname(r), {})
        given, unclear = given | named, unclear or strange
    blocked = "a compose file has an env_file in a form that this tool cannot read. Write it as a list of files" if unclear else ""
    items, person = [], []

    def one(shown, rel, work):
        data = read(checker, rel)
        if data is None:
            return
        try:
            new, done, not_done = work(data)
        except (ValueError, SyntaxError, RecursionError, MemoryError, IndexError):
            new, done, not_done = data, set(), {}
        if new != data:
            items.append(dict(name=rel, what="changed", before=data, data=new, count=len(done)))
        left = {line for line, _ in places.get(shown, ()) if line not in done} | set(not_done)
        person.extend((shown, line, not_done.get(line) or advice_for(rel)) for line in left)
        places.pop(shown, None)
    finder = cleancopy.Finder(wide)
    order = sorted(ours.items(), key=lambda x: (not rules.is_settings_file(x[1]), x[0]))  # .env first: its names are fixed
    for shown, rel in order:
        end = rel.lower().rpartition(".")[2]
        wanted = {v: None if v in wide else where.get(shown, set()) for v, where in wanted_in.items() if v in wide or shown in where}
        if rules.is_settings_file(rel) and not SAMPLE.search(rel):
            def settings(d, rel=rel):
                *out, moved = change_settings(d, names, blocked, rel in given)
                if moved:
                    safe = re.sub(r"[^A-Za-z0-9.]+", "_", rel) if not any(v in rel for v in wanted_in) else "settings"
                    vault[rel] = f"{safe[-60:]}-{checker.ident('env', rel)[:8]}.env"
                    envs[vault[rel]] = "".join(f"{row}\n" for row in moved)
                return out
            one(shown, rel, settings)
        elif end in KIND and wanted:
            one(shown, rel, lambda d, k=KIND[end], r=rel, w=wanted: change_code(k, r, d, w, names, rule_of, finder.near))
        elif rel in compose:  # the settings files are first in the order, so `vault` is complete here
            def both(d, w=wanted, rel=rel):
                new, done, not_done = change_rows("compose", d, w, names, rule_of)
                return env_files(new.decode("utf-8"), os.path.dirname(rel), vault)[0].encode("utf-8"), done, not_done
            one(shown, rel, both)
        elif wanted and end in ("sh", "bash"):
            one(shown, rel, lambda d, w=wanted: change_rows("sh", d, w, names, rule_of))
        elif wanted and end in ("md", "txt", "rst"):
            one(shown, rel, lambda d, w=wanted: change_document(d, w, names, rule_of))
    # A value can also be in a comment or in a file of a different type. No finding names each of these places.
    # A normal word, such as "new-password", is in many files for other reasons. So only texts that look like a secret count here.
    strong = {v for v in wide if judge.random_text(v, 10) or judge.invented(v)}
    finder, new_of, told = cleancopy.Finder({v.encode("utf-8", "surrogatepass") for v in strong}), {i["name"]: i["data"] for i in items}, {(f, n) for f, n, _ in person}
    for shown, rel in order:
        data = new_of.get(rel) or read(checker, rel)
        if not data or not finder.near(data):
            continue
        old = (read(checker, rel) or b"").split(b"\n")
        shift = max(0, data.count(b"\n") + 1 - len(old))  # a new line for "import os"
        for n, row in enumerate(data.split(b"\n"), 1):
            for v in finder.near(row):
                line = n if n <= len(old) and v in old[n - 1] else n - shift
                if v in row and (shown, line) not in told:
                    told.add((shown, line))
                    person.append((shown, line, advice_for(rel)))
    packages = 0
    for shown, rows in places.items():
        if shown in ours:
            person.extend((shown, line, advice_for(ours[shown])) for line, _ in rows)
        else:
            packages += len(rows)
    used = {n for i in items for n in names.value if n not in known or n.encode() in i["data"]}
    return items, {n: names.value[n] for n in names.value if n in used or n in known}, sorted(set(person), key=lambda x: (x[0], x[1] or 0)), packages, envs


def read(checker, rel):
    path = checker.root / rel
    try:
        if path.is_symlink() or path.stat().st_size > min(MAX_FILE, 20_000_000):
            return None
        data = path.read_bytes()
        data.decode("utf-8")
        return data
    except (OSError, UnicodeError):
        return None


def change_document(data, wanted, names, rule_of):
    """In a text for people, the name of the variable takes the place of the value."""
    rows, done = data.decode("utf-8").split("\n"), set()
    for value in sorted((v for v in wanted if judge.random_text(v, 10) or judge.invented(v)), key=len, reverse=True):
        for n, row in enumerate(rows, 1):
            if value in row and (wanted[value] is None or n in wanted[value]):
                rows[n - 1] = row.replace(value, f"<{names.give(value, wish_of(row, row.index(value)), rule_of.get(value, ''))}>")
                done.add(n)
    return "\n".join(rows).encode("utf-8"), done, {}


def fingerprint(items):
    h = hashlib.sha256()
    for i in items:
        h.update(json.dumps([i["name"], hashlib.sha256(i["before"]).hexdigest(), hashlib.sha256(i["data"]).hexdigest()]).encode() + b"\n")
    return h.hexdigest()


# ---- the vault ---------------------------------------------------------------------------
def folder(checker):
    return home() / "vault" / checker.ident("vault", str(checker.root))


def values(place):
    """{name: value} of the vault, or {} if there is none."""
    try:
        data = json.loads((place / "values.json").read_text("utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise Incomplete("The vault cannot be read. If you locked it, start the program with the command that the lock showed.") from None
    if not isinstance(data, dict) or not all(isinstance(v, str) and "\0" not in v and re.fullmatch(r"[A-Za-z_]\w*", k, re.A) and not DANGEROUS.match(k) for k, v in data.items()):
        raise Incomplete("The file in the vault is damaged.")
    return data


def save(place, name, data):
    place.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, new = tempfile.mkstemp(dir=place, prefix=".new-")  # only this user can read it
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data if isinstance(data, str) else json.dumps(data, indent=1))
            f.flush()
            os.fsync(f.fileno())
        os.replace(new, place / name)
    except BaseException:
        os.unlink(new)
        raise


def usable(name):
    return bool(re.fullmatch(r"[A-Za-z_]\w*", name, re.A)) and not DANGEROUS.match(name)


def listed_names(root):
    """The names that the project says it needs. The project is not trusted: a line that is not a usable name is left out."""
    found = bringback.read(root, NAMES_FILE)
    rows = found[0].decode("utf-8", "ignore").split("\n") if found else []
    return list(dict.fromkeys(name for name in (row.strip() for row in rows) if usable(name)))


def write_names(root, names):
    """Add the names to the file of the project. The names that are there already stay. Returns what undo needs, or None."""
    found = bringback.read(root, NAMES_FILE)
    have = listed_names(root)
    new = [n for n in sorted(names) if n not in have]
    if not new:
        return None
    head = found[0] if found else b"# The values that this project needs. Names only: never write a value here.\n# To see what is set on this computer: agent-safe vault PROJECT\n"
    data = head + (b"" if head.endswith(b"\n") else b"\n") + "".join(f"{n}\n" for n in new).encode()
    keep = bringback.apply(root, [dict(name=NAMES_FILE, what="changed" if found else "added", before=found[0] if found else None, data=data)])
    if keep:
        shutil.rmtree(keep)
    return [hashlib.sha256(data).hexdigest(), found[0].decode("utf-8", "surrogateescape") if found else None]


def undo_names(root, written, before):
    """Take back the names that the move added. A file that changed after the move stays."""
    found = bringback.read(root, NAMES_FILE)
    if not found or hashlib.sha256(found[0]).hexdigest() != written:
        return
    if before is None:
        (root / NAMES_FILE).unlink()
        return
    keep = bringback.apply(root, [dict(name=NAMES_FILE, what="changed", before=found[0], data=before.encode("utf-8", "surrogateescape"))])
    if keep:
        shutil.rmtree(keep)


def set_value(checker, name, value):
    """Put one value in the vault, for example on a second computer."""
    place = folder(checker)
    if place.resolve().is_relative_to(checker.root):
        raise Incomplete("The vault must be outside the project.")
    if (place / "locked").exists():
        raise Incomplete("The vault of this project is locked. A person must open it first.")
    if not usable(name):
        raise Incomplete("This name cannot be used. Use letters, numbers and lines, such as DB_PASSWORD. A name such as PATH is not permitted.")
    if not value or "\0" in value:
        raise Incomplete("There is no value. Nothing was saved.")
    save(place, "values.json", {**values(place), name: value})


def person_only():
    if os.environ.get("CLAUDECODE"):
        raise Incomplete("This gives or takes real values, so only a person can start it. This is a terminal of Claude Code. Open your own terminal.")


def apply(checker, items, wanted, envs=None):
    """First the vault, then the project. The old files go into the vault."""
    place = folder(checker)
    if place.resolve().is_relative_to(checker.root):
        raise Incomplete("The vault must be outside the project.")
    if (place / "locked").exists():
        raise Incomplete("The vault of this project is locked. A person must open it first.")
    save(place, "values.json", {**values(place), **wanted})
    for name, lines in (envs or {}).items():
        old = (place / "env" / name).read_text("utf-8") if (place / "env" / name).is_file() else ""
        save(place / "env", name, old + lines)
    keep = bringback.apply(checker.root, items)
    names = write_names(checker.root, wanted)
    old = place / f"before-{secrets.token_hex(4)}"
    shutil.move(str(keep), old)
    save(place, "last.json", dict(folder=old.name, files={i["name"]: hashlib.sha256(i["data"]).hexdigest() for i in items}, names=names))
    return place


def undo(checker):
    """The files of the last move, as they were. A file that changed after it stays. Returns (files that are back, files that stay)."""
    place = folder(checker)
    try:
        last = json.loads((place / "last.json").read_text("utf-8"))
        old, files, names = place / Path(last["folder"]).name, dict(last["files"]), last.get("names")
    except (OSError, ValueError, KeyError, TypeError):
        raise Incomplete("There is no move that can be undone.") from None
    items, stay = [], []
    for name, want in files.items():
        now, before = bringback.read(checker.root, name), bringback.read(old, name)
        if now and before and hashlib.sha256(now[0]).hexdigest() == want:
            items.append(dict(name=name, what="changed", before=now[0], data=before[0]))
        else:
            stay.append(name)
    if items:
        shutil.rmtree(bringback.apply(checker.root, items))
    if names:
        undo_names(checker.root, *names)
    if not stay:
        (place / "last.json").unlink()
    return [i["name"] for i in items], stay


def run(checker, command):
    """Start a program with the values. It replaces this program, so signals and the exit status are the ones of the program."""
    person_only()
    place = folder(checker)
    if (place / "locked").exists():
        raise Incomplete("The vault is locked. Start the program with the command that the lock showed.")
    known = values(place)
    missing = [n for n in listed_names(checker.root) if n not in known and n not in os.environ]
    if missing:
        raise Incomplete(f"There is no value for: {', '.join(missing)}. Set each one: agent-safe vault PROJECT NAME")
    if not known and not (place / "env").is_dir():
        raise Incomplete("The vault has no values for this project. Run agent-safe move-out first.")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_SAFE_")}
    if (place / "env").is_dir():
        known = {**known, FOLDER: str(place / "env")}
    os.chdir(checker.root)
    try:
        os.execvpe(command[0], command, {**env, **known})
    except OSError:
        raise Incomplete("The program could not start. Look at its name.") from None
