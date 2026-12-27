"""The questions that only a person can answer after a clean copy: is this text a name or a secret, and is this file fine?

- A person sees the text itself and the code around it. So the page is closed with a password, and only the computer of the person opens it.
- The page is one file. It loads nothing and sends nothing.
- The state folder has places and IDs only. The text comes from the copy, when a person asks for it.
- The answer changes the copy: a secret is blanked, and a file is taken out. The tool remembers the answers for the next copy.

The lock of the page: PBKDF2-HMAC-SHA-256 makes two keys from the password. HMAC-SHA-256 with a counter makes the stream for the text,
and a second HMAC proves that nobody changed it. Python has no AES in its library, and these parts are in each browser.
"""
import base64
import bisect
import collections
import getpass
import hashlib
import hmac
import json
import re
import secrets
import unicodedata
from html import escape
from pathlib import Path

from . import judge, rules
from .core import Incomplete

TURNS = 600_000  # a guess of the password must be slow
AROUND = 2  # lines before and behind
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"


# ---- the lock ----------------------------------------------------------------------------
def stream(key, size):
    return b"".join(hmac.digest(key, n.to_bytes(8), "sha256") for n in range((size + 31) // 32))[:size]


def lock(text, password):
    """base64 of: salt, proof, locked text."""
    salt, data = secrets.token_bytes(16), text.encode("utf-8")
    keys = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, TURNS, 64)
    out = (int.from_bytes(data) ^ int.from_bytes(stream(keys[:32], len(data)))).to_bytes(len(data))
    return base64.b64encode(salt + hmac.digest(keys[32:], salt + out, "sha256") + out).decode()


SCRIPT = """
const $ = s => document.querySelector(s), raw = Uint8Array.from(atob($('#data').textContent.trim()), c => c.charCodeAt(0));
const say = t => { $('#say').textContent = t };
async function unlock(password) {
  const c = crypto.subtle, salt = raw.slice(0, 16), proof = raw.slice(16, 48), body = raw.slice(48);
  const base = await c.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await c.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: TURNS}, base, 512));
  const mac = (k, use) => c.importKey('raw', k, {name: 'HMAC', hash: 'SHA-256'}, false, use);
  const all = new Uint8Array(16 + body.length); all.set(salt); all.set(body, 16);
  if (!await c.verify('HMAC', await mac(bits.slice(32), ['verify']), proof, all)) return null;
  const key = await mac(bits.slice(0, 32), ['sign']), out = new Uint8Array(body.length);
  for (let at = 0; at < body.length; at += 32 * 512) {
    const jobs = [];
    for (let i = at; i < Math.min(body.length, at + 32 * 512); i += 32) {
      const n = new DataView(new ArrayBuffer(8)); n.setBigUint64(0, BigInt(i / 32)); jobs.push(c.sign('HMAC', key, n.buffer));
    }
    (await Promise.all(jobs)).forEach((b, j) => { const s = new Uint8Array(b), i = at + 32 * j; for (let k = 0; k < 32 && i + k < body.length; k++) out[i + k] = body[i + k] ^ s[k]; });
  }
  return new TextDecoder().decode(out);
}
function count() {
  const cards = [...document.querySelectorAll('.ask')], open = cards.filter(c => !c.dataset.say), bad = cards.filter(c => c.dataset.say === 'bad');
  $('#left').textContent = open.length ? `${cards.length - open.length} of ${cards.length} answered` : 'All answered';
  $('#bar').style.width = `${100 * (cards.length - open.length) / Math.max(1, cards.length)}%`;
  $('#end').hidden = open.length > 0;
  $('#code').textContent = [$('#end').dataset.id, ...(bad.length ? bad.map(c => c.dataset.n) : ['ok'])].join('-');
  return open[0];
}
$('#form').addEventListener('submit', async e => {
  e.preventDefault(); say('Opening ...');
  if (!window.crypto || !crypto.subtle) return say('This browser cannot open the page. Use a current Chrome, Edge or Firefox.');
  const text = await unlock($('#password').value);
  if (text === null) return say('The password is not correct, or somebody changed the page.');
  $('#password').value = ''; $('#closed').remove(); $('#open').innerHTML = text; count();
});
document.addEventListener('click', e => {
  const b = e.target.closest('button[data-say]'); if (!b) return;
  const card = b.closest('.ask'); card.dataset.say = b.dataset.say;
  card.querySelectorAll('button').forEach(x => x.setAttribute('aria-pressed', x === b));
  const next = count(); if (next) next.scrollIntoView({behavior: 'smooth', block: 'center'}); else $('#end').scrollIntoView({behavior: 'smooth', block: 'center'});
});
""".replace("TURNS", str(TURNS))

STYLE = """
.ask{background:var(--card);border:2px solid var(--line);border-radius:12px;padding:1.2rem 1.4rem;margin:1.2rem 0}.ask h3{overflow-wrap:anywhere}
.ask[data-say=fine]{border-color:var(--yes)}.ask[data-say=bad]{border-color:var(--no)}
.ask pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:.7rem .9rem;overflow:auto;font:.86rem/1.6 ui-monospace,monospace;margin:.7rem 0}
.ask mark{background:var(--askbg);color:var(--ask);font-weight:700;padding:.05rem .2rem;border-radius:3px}
button{font:inherit;font-weight:600;padding:.6rem 1.1rem;border-radius:8px;border:2px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer;margin:.2rem .5rem .2rem 0}
button[data-say=fine][aria-pressed=true]{background:var(--yes);border-color:var(--yes);color:var(--card)}button[data-say=bad][aria-pressed=true]{background:var(--no);border-color:var(--no);color:var(--card)}
#top{position:sticky;top:0;background:var(--bg);padding:.7rem 0;z-index:2}#line{height:8px;background:var(--line);border-radius:4px;overflow:hidden}#bar{height:100%;width:0;background:var(--yes);transition:width .3s}
#end{background:var(--yesbg);border-radius:12px;padding:1.3rem 1.5rem;margin:1.5rem 0}#code{font-size:1.5rem;font-weight:700;user-select:all}
input{font:inherit;padding:.6rem .8rem;border:2px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);width:20rem;max-width:100%;margin-right:.5rem}
@media(prefers-reduced-motion:reduce){#bar{transition:none}}
"""


def page(name, inner, password, style):
    script = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script}'; base-uri 'none'; form-action 'none'"><title>Review: {escape(name)}</title><style>{style}{STYLE}</style></head><body><main>
<section id=closed><h1>Review of a clean copy</h1><p>This page shows code of the project, so it is closed. Write the password that you chose in the terminal.</p>
<form id=form><input id=password type=password autocomplete=off autofocus aria-label=Password><button>Open</button></form><p id=say role=status class=soft></p></section>
<div id=open></div><script id=data type=text/plain>{lock(inner, password)}</script></main><script>{SCRIPT}</script></body></html>
"""


# ---- the questions ------------------------------------------------------------------------
HIDDEN = (rules.TURN, rules.ROW, rules.TAGS, rules.MANY)


def signs(text):
    """The places of the letters that nobody can see: [(start, end)]."""
    rest = rules.FLAG.sub(lambda m: "x" * len(m.group()), text)
    out = []
    for a, b in sorted({(m.start(), m.end()) for p in HIDDEN for m in p.finditer(rest)}):
        if out and a < out[-1][1]:
            out[-1] = out[-1][0], max(b, out[-1][1])  # two rules can see the same place
        else:
            out.append((a, b))
    return out


def group(checker, message, data):
    """Files with the same question: the same message, and the same full lines with hidden letters. If letters change the order of the text, or if there is a different message, all bytes count."""
    text = judge.text_of(data) or ""
    if "invisible" in message and not rules.TURN.search(text):
        rows, lines = text.split("\n"), hashlib.sha256()
        starts, at = [], 0
        for row in rows:
            starts.append(at)
            at += len(row) + 1
        numbers = sorted({n for a, b in signs(text) for n in range(bisect.bisect_right(starts, a) - 1, bisect.bisect_right(starts, max(a, b - 1)))})
        if numbers:
            for n in numbers:
                lines.update(rows[n].encode("utf-8", "surrogatepass") + b"\n")
            return checker.ident("review", message, lines.digest())
    return checker.ident("review", message, hashlib.sha256(data).digest())


def show(text):
    """A letter that nobody can see gets a form that a person can see."""
    return "".join(f"⟨{ord(c):04X}⟩" if c != "\t" and (not c.isprintable() or re.match("[\u2800" + rules.INVISIBLE + "]", c)) else c for c in text)


def lines_around(rows, line, start, end, wide=110):
    """[(number, before, marked, behind)]. A long line is cut around the marked part."""
    out = []
    for n in range(max(1, line - AROUND), min(len(rows), line + AROUND) + 1):
        row = rows[n - 1].rstrip("\r")
        if n != line:
            out.append((n, show(row[:wide]) + (" ..." if len(row) > wide else ""), "", ""))
            continue
        left = max(0, start - wide // 2)
        out.append((n, ("... " if left else "") + show(row[left:start]), show(row[start:end])[:300], show(row[end:end + wide // 2]) + (" ..." if len(row) > end + wide // 2 else "")))
    return out


def read(folder, name):
    from . import bringback  # it uses this file too
    try:
        got = bringback.read(folder, name)  # no part of the path can be a link
    except Incomplete:
        return None
    return judge.text_of(got[0]) if got else None


def value_at(checker, folder, ask):
    """The text of a question. Its ID proves that it is the correct one. None if the file changed."""
    rows = (read(folder, ask["file"]) or "").split("\n")
    if ask["line"] and ask["line"] <= len(rows):
        row = rows[ask["line"] - 1]
        for at in range(len(row) - ask["size"] + 1):
            if checker.ident("secret", row[at:at + ask["size"]]) == ask["id"]:
                return row[at:at + ask["size"]], rows, at
    return None


def cards(checker, folder, asks):
    """Each question as a dict: title, why, code (a list of (file, lines)), files, fine, bad."""
    out = []
    for ask in asks:
        if ask["kind"] == "name":
            found = value_at(checker, folder, ask)
            if not found:
                out.append(dict(title="A text that changed after the copy was made", why="Look at the place yourself, or make a new copy.", code=[], files=[f"{ask['file']}:{ask['line']}"], fine="It is only a name", bad="It is a secret"))
                continue
            value, rows, at = found
            code = [(f"{ask['file']}:{ask['line']}", lines_around(rows, ask["line"], at, at + len(value)))]
            place, same = ask.get("declared"), ask.get("declared") == [ask["file"], ask["line"]]
            if place and not same and (more := (read(folder, place[0]) or "").split("\n")) and place[1] <= len(more):
                name = re.search(r"\w{4,}", value)
                begin = max(0, more[place[1] - 1].find(name.group() if name else value))
                code.insert(0, (f"{place[0]}:{place[1]}", lines_around(more, place[1], begin, begin + len(name.group() if name else value))))
            out.append(dict(title=show(value), why="It looks like a random key, but the code uses it as a name. " + ("The first place below is where the code makes this name." if place else "") + " Would the program still work if somebody changed this text everywhere? Then it is only a name.",
                            code=code, files=[], fine="It is only a name", bad="It is a secret: blank it"))
            continue
        text = read(folder, ask["files"][0]) or ""
        places, code = signs(text) if "invisible" in ask["message"] else [], []
        counts = collections.Counter(c for a, b in places for c in text[a:b] if show(c) != c)
        rare = lambda p: (not (rules.TAGS.search(text[p[0]:p[1]]) or rules.TURN.search(text[p[0]:p[1]])), min((counts[c] for c in text[p[0]:p[1]] if c in counts), default=0), p)  # noqa: E731
        many = len(places)
        if not places and (m := rules.ORDERS.search(text)) and "dangerous order" in ask["message"]:
            places, many = [(m.start(), min(m.end(), m.start() + 200))], 1
        for a, b in sorted(sorted(places, key=rare)[:8]):
            line, start = text.count("\n", 0, a) + 1, a - text.rfind("\n", 0, a) - 1
            code.append((f"{ask['files'][0]}:{line}", lines_around(text.split("\n"), line, start, start + b - a)))
        why = ask["message"]
        if not code:
            why += " The tool cannot show one line for this. Look at the file in the copy before you answer."
        if many > len(code):
            why += f" ATTENTION: you see {len(code)} of {many:,} places, the rare ones first. Look at the file too."
        if counts:
            some = sorted(counts.items(), key=lambda x: x[1])
            why += " Here: " + ", ".join(f"{n:,} times ⟨{ord(c):04X}⟩ {unicodedata.name(c, 'a sign without a name').lower()}" for c, n in some[:10]) + (f", and {len(some) - 10} other signs" if len(some) > 10 else "") \
                + ". In a list of special letters, as in an editor, this is normal. In a sentence or an order for an AI tool, it is not."
        out.append(dict(title=show(ask["files"][0].rsplit("/", 1)[-1]), why=why, code=code, files=ask["files"], fine="It is fine", bad="Take it out of the copy"))
    return out


def code_of(checker, asks, folder="", then=0):
    """A short name for this list of questions, so that an old page cannot answer new questions."""
    number, out = int(checker.ident("asks", json.dumps([asks, str(folder), then])), 16), ""
    for _ in range(3):
        number, at = divmod(number, len(LETTERS))
        out += LETTERS[at]
    return out


def body(answer, name, some, libraries, rest):
    """The inner page. Each text of the project goes through escape()."""
    e, out = escape, []
    for n, c in enumerate(some, 1):
        code = "".join(f"<p class=soft><code>{e(show(file))}</code></p><pre>" + "\n".join(f"<span class=soft>{number:>5}</span>  {e(before)}" + (f"<mark>{e(mark)}</mark>{e(behind)}" if mark else "") for number, before, mark, behind in lines) + "</pre>" for file, lines in c["code"])
        files = f"<details{' open' if len(c['files']) <= 12 else ''}><summary>{len(c['files'])} files with the same question. Your answer counts for all of them</summary>" + "<br>".join(f"<code>{e(show(f))}</code>" for f in c["files"]) + "</details>" if len(c["files"]) > 1 else "" if c["code"] else "".join(f"<p><code>{e(show(f))}</code></p>" for f in c["files"])
        out.append(f"<section class=ask data-n={n}><p class=soft>Question {n} of {len(some)}</p><h3><code>{e(c['title'])}</code></h3><p>{e(show(c['why']))}</p>{code}{files}"
                   f"<button data-say=fine aria-pressed=false>{e(c['fine'])}</button><button data-say=bad aria-pressed=false>{e(c['bad'])}</button></section>")
    known = "".join(f"<li><code>{e(show(n))}</code>: {c:,}</li>" for n, c in sorted(libraries.items(), key=lambda x: -x[1]))
    return (f"<h1>Review: {e(name)}</h1><div id=top><p><b id=left></b></p><div id=line><div id=bar></div></div></div>"
            f"<p>{len(some)} questions. The tool cannot answer them alone. Not sure? Choose the second button: the copy is safer, and the project keeps the text.</p>{''.join(out)}"
            f"<section id=end data-id={e(answer)} hidden><h2>Done. Write this in the terminal:</h2><p><code id=code></code></p></section>"
            + (f"<details><summary>{sum(libraries.values()):,} names that you do not need to look at: libraries declare them</summary><p>A name that a public library declares is not a secret of your project.</p><ul>{known}</ul></details>" if libraries else "")
            + f"<details><summary>All lists of the copy: what was blanked, and what was left out</summary>{rest}</details>")


# ---- the answers ----------------------------------------------------------------------------
def parse(text, code, count):
    """The numbers of the bad ones, or None if the answer is not for these questions."""
    parts = text.strip().lower().replace(" ", "-").split("-")
    if parts[:1] != [code] or len(parts) < 2:
        return None
    if parts[1:] == ["ok"]:
        return set()
    if not all(p.isascii() and p.isdigit() and 1 <= int(p) <= count for p in parts[1:]):
        return None
    return {int(p) for p in parts[1:]}


def new_password(ask=getpass.getpass, tell=print):
    """A person chooses it, or gets a good one. It is not saved anywhere."""
    while True:
        first = ask("  A new password for the page, 10 letters or more. Enter: make one for me: ")
        if not first:
            made = "-".join("".join(secrets.choice(LETTERS) for _ in range(4)) for _ in range(4))
            tell(f"\n  Your password, shown one time only:\n\n      {made}\n")
            return made
        if len(first) < 10:
            tell("  This is too short.")
        elif ask("  The same password again: ") != first:
            tell("  The two are not the same.")
        else:
            return first
