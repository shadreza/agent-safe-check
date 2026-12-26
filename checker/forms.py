"""Forms that have a password in a fixed place, or a text that looks like a password in a chat or a mail.

Each form gives (rule, value, line, sure). They came from the misses of the blind exams, but they are general:
no name of a project, a host or a person is here. All patterns have limits, so that a long text is not slow.
"""
import base64
import binascii
import re

from . import judge

ADDRESS = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\"'<>\\]{0,80}:([^\s\"'<>\\/]{4,200})@[\w.\-\[]{1,200}", re.I)  # scheme://user:password@host
TAG = re.compile(r"<(?:\w{1,20}:)?(?:pass(?:word|wd|phrase)?|pwd|secret)\b([^<>]{0,200})>([^<>\s]{4,300})</", re.I)
NAMED = re.compile(r"(?:^|[\"'\s])[A-Z][A-Z0-9_]{1,40}_(?:PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN)[ \t]{1,20}([^\s\"'\\=:]{8,200})", re.M)  # NAME value
CHPASSWD = re.compile(r"[\w.\-]{1,40}:([^\s\"'|:]{6,100})[\"']?[ \t]{0,5}\|[ \t]{0,5}(?:sudo[ \t]{1,5})?chpasswd")
LOGIN = re.compile(r"\b(?:docker|podman|nerdctl|helm[ \t]{1,3}registry|oc|az[ \t]{1,3}acr|cf|argocd|vault)[ \t]{1,3}login\b[^\n|;]{0,200}?[ \t](?:-p[ =]?|--password[ =]{1,2})([^\s\"'$<{]{6,300})")
APP = re.compile(r"[\"']([a-z]{4}(?: [a-z]{4}){3})[\"']")  # an app password of a mail account
APP_NEAR = re.compile(r"smtp|imap|g?mail|password|plainauth", re.I)
PAIR = re.compile(r"[\"'][\w.+\-]{1,64}@[\w.\-]{3,100}[\"'][ \t]{0,5},\s{0,40}[\"']([^\"'\s]{8,100})[\"']")  # "mail", "password"
ODD = re.compile(r"(?<![\w/@#=&?.:%+\-])([A-Za-z0-9][\w!?#+*$%&~^\-]{8,39})(?![\w!?#+*$%&~^\-/@=(:])(?!\.\w)")
SIGN = re.compile(r"[!?#+*$%&~^]")
TRY = re.compile(r"\b(?:try|use|type|enter|nimm|nehmt|tippe|taper|tapez|essaie|essayez|prueba)[ \t]{1,3}[\"'`]?([a-z]{4,14}(?:[-.][a-z]{4,14}){3,5})\b(?![/.\-]\w)")
TRY_NEAR = re.compile(r"\bvpn\b|pass|log ?in|wi-?fi|wlan|account|zugang|konto|compte|locked", re.I)
CHAT = re.compile(r"chat|slack|teams|whatsapp|discord|mail|support|ticket|incident|messages?\b|conversation", re.I)
REFERENCE = re.compile(r"arn:aws|(?:[A-Za-z_]\w*\.)+\w+$|\$|\{\{|<|%\(|[*x.•]+$", re.I)


FIXED = re.compile(  # places where only a password can be
    r"ConvertTo-SecureString[ \t]{1,5}(?:-String[ \t]{1,5})?[\"']([^\"'\n]{4,200})[\"'][^\n]{0,80}-AsPlainText"
    r"|^[ \t]*snmp-server[ \t]{1,5}community[ \t]{1,5}([^\s]{4,100})|^[ \t]*enable[ \t]{1,5}(?:secret|password)[ \t]{1,5}(?:\d[ \t]{1,5})?([^\s]{4,100})"
    r"|^[ \t]*username[ \t]{1,5}\S{1,60}[^\n]{0,40}?[ \t](?:secret|password)[ \t]{1,5}(?:\d[ \t]{1,5})?([^\s]{4,100})"
    r"|(?:^|\s)-?-setcookie[ \t=]{1,5}[\"']?([\w@.\-]{8,200})", re.I | re.M)
HEX = re.compile(r"\b(?:fromhex|unhexlify|decodeString|hex2bin|parseHex\w{0,10})\([ \t]{0,5}[\"']([0-9a-f]{32,400})[\"']", re.I)
CLIENT = re.compile(r"(?:client|connect\w{0,10}|session|login|auth\w{0,10}|api|service)\([ \t]{0,5}[\"'][^\"'\n]{3,200}[\"'],\s{0,40}[\"'][^\"'\n]{1,100}[\"'],\s{0,40}[\"']([^\"'\s]{8,200})[\"']", re.I)  # Client("host", "user", "password")
KEYCALL = re.compile(r"(?:client|api|sdk|auth|key|token|secret|signer|cipher)\w{0,20}\([ \t]{0,5}(?:(?:[\"'`][^\"'`\n]{0,200}[\"'`]|[\w.]{1,80}),\s{0,20})?[\"'`]([A-Za-z0-9_\-+/=]{20,200})[\"'`]"
                     r"|[?&]\w{0,20}(?:key|token|secret)=[\"'`][ \t]{0,3}\+[ \t]{0,3}[\"'`]([A-Za-z0-9_\-+/=]{20,200})[\"'`]", re.I)  # Client("KEY")
FEED = re.compile(r"https?://[^\s\"'<>)]{1,200}?/(?:ical|ics|calendar|feed|hooks?|webhooks?|services|share|join|private)[^\s\"'<>)]{0,120}?/([A-Za-z0-9_\-]{20,120})(?=[/\s\"'<>)?.]|$)", re.I)
ALONE = re.compile(r"^[ \t>*`\-]{0,8}([A-Za-z0-9][\w~.\-]{23,80})`?[ \t]{0,5}$", re.M)
PHRASE = re.compile(r"(?<![\w/#.\-])([a-z]{4,14}(?:-[a-z]{4,14}){3,5})\b(?![/.\-]\w)|\b([a-z]{3,14}(?: [a-z]{3,14}){3,6}) \((?:all )?(?:small|lower)")
PHRASE_NEAR = re.compile(r"\bwords\b|pass ?phrase|\bphrase\b|passwor[dt]|wi-?fi|wlan", re.I)
OPEN = re.compile(r"\b(?:lets? you in with|get in with|works with|opens with|unlock\w{0,3} with)[ \t]{1,3}[\"'`]?([^\s\"'`,;]{8,60})", re.I)


def good(value):
    return not judge.is_placeholder(value) and not REFERENCE.match(value) and value.isascii()


def line_of(text, at):
    return text.count("\n", 0, at)


def odd(value):
    """Big and small letters, two or more digits, and a sign or a word with a number in it: Falcon+Tulip42, summer2024Night!"""
    body = value.rstrip("!?") if len(value) - len(value.rstrip("!?")) == 1 else value  # one sign at the end can be the end of a sentence
    if re.match(r"\d+\+", body):  # 12345+name: the number of a GitHub user
        return False
    digits = sum(c.isdigit() for c in body)
    if digits < 2 or not any(c.isupper() for c in body) or not any(c.islower() for c in body) or not judge.invented(value) or not judge.invented(body):
        return False
    return bool(SIGN.search(body)) or digits >= 4 and bool(re.fullmatch(r"[A-Za-z]{4,}\d{4,6}[A-Za-z]{4,}", body))


def find(text, file):
    """Yields (rule, value, line, sure)."""
    low = text.lower()
    if "://" in text:
        for m in ADDRESS.finditer(text):
            if good(m.group(1)) and not m.group(1).isdigit():
                yield "address", m.group(1), line_of(text, m.start(1)), True
    if "</" in text:
        for m in TAG.finditer(text):
            value = m.group(2)
            if "base64" in m.group(1).lower():
                try:
                    plain = base64.b64decode(value, validate=True).decode()
                except (binascii.Error, ValueError):
                    continue
                if plain.isprintable() and good(plain):
                    yield "encoded", value, line_of(text, m.start(2)), True
            elif good(value) and judge.named_password("password", value):
                yield "field", value, line_of(text, m.start(2)), True
    if "chpasswd" in text:
        for m in CHPASSWD.finditer(text):
            if not judge.is_placeholder(m.group(1)) and "$" not in m.group(1):
                yield "command", m.group(1), line_of(text, m.start(1)), True
    if "login" in low:
        for m in LOGIN.finditer(text):
            if good(m.group(1)):
                yield "command", m.group(1), line_of(text, m.start(1)), True
    has = lambda *words: any(w in low for w in words)  # noqa: E731  (a quick test, before a slow pattern)
    for m in FIXED.finditer(text) if has("securestring", "snmp-server", "setcookie", "enable secret", "enable password", "username ") else ():
        value = next(g for g in m.groups() if g)
        if not judge.is_placeholder(value) and "$" not in value and value.lower() not in ("public", "private"):
            yield "command", value, line_of(text, m.start()), True
    for m in HEX.finditer(text) if has("fromhex", "unhexlify", "decodestring", "hex2bin", "parsehex") else ():
        if judge.random_text(m.group(1).lower()):
            yield "encoded", m.group(1), line_of(text, m.start(1)), False
    for m in CLIENT.finditer(text) if has('("', "('", "(\n", "( ") and has("client", "connect", "session", "login", "auth", "api", "service") else ():
        value = m.group(1)
        if not judge.is_placeholder(value) and value.isascii() and "$" not in value and "/" not in value and sum(c.isdigit() for c in value) >= 3 and re.search(r"[A-Z]", value) and re.search(r"[a-z]", value):
            yield "login-call", value, line_of(text, m.start(1)), True
    for m in KEYCALL.finditer(text) if has("client", "api", "sdk", "auth", "key", "token", "secret", "signer", "cipher") else ():
        value = m.group(1) or m.group(2)
        if judge.random_text(value, 20) and good(value):
            yield "login-call", value, line_of(text, m.start()), False
    if "://" in text:
        for m in FEED.finditer(text):
            if judge.random_text(m.group(1), 20, 4) and not judge.UUID.match(m.group(1)):
                yield "address", m.group(1), line_of(text, m.start(1)), False
    for m in NAMED.finditer(text) if any(w in text for w in ("_PASS", "_PWD", "_SECRET", "_TOKEN")) else ():
        if good(m.group(1)) and (judge.invented(m.group(1)) or judge.random_text(m.group(1))):
            yield "setting", m.group(1), line_of(text, m.start(1)), False
    for m in APP.finditer(text):
        if APP_NEAR.search(text, max(0, m.start() - 200), m.end() + 100):
            yield "login-call", m.group(1), line_of(text, m.start(1)), False
    if "@" in text:
        for m in PAIR.finditer(text):
            if good(m.group(1)) and judge.invented(m.group(1)) and (SIGN.search(m.group(1)) or judge.clear(m.group(1))):
                yield "login-call", m.group(1), line_of(text, m.start(1)), False
    if judge.kind_of(file) == "prose" or CHAT.search(file):
        for m in ODD.finditer(text):
            value = m.group(1).rstrip("*~")  # the marks of Markdown
            if "&#" not in value and odd(value):
                yield "sentence", value, line_of(text, m.start(1)), False
        alone = list(ALONE.finditer(text))
        for m in alone if len(alone) <= 3 else ():  # more than this is a list of IDs. The reader for random texts sees it
            value = m.group(1).rstrip(".")
            if judge.random_text(value, 24, 4) and re.search(r"[A-Z]", value) and re.search(r"[a-z]", value) and good(value) and len(re.findall(r"[a-z][A-Z]|\d[A-Za-z]", value)) >= 5:
                yield "sentence", value, line_of(text, m.start(1)), False
        for m in PHRASE.finditer(text) if has("words", "phrase", "passwor", "wifi", "wi-fi", "wlan") else ():
            if PHRASE_NEAR.search(text, max(0, m.start() - 160), m.end() + 60):
                yield "sentence", m.group(1) or m.group(2), line_of(text, m.start()), False
        for m in OPEN.finditer(text) if has("in with", "works with", "opens with", "unlock") else ():
            value = m.group(1).rstrip(".)")
            if good(value) and judge.invented(value):
                yield "sentence", value, line_of(text, m.start(1)), False
        for m in TRY.finditer(text):
            if TRY_NEAR.search(text, max(0, m.start() - 300), m.end() + 200):
                yield "sentence", m.group(1), line_of(text, m.start(1)), False
