"""The judge: decides from the context if a text is a secret.

Betterleaks knows the shape of a key. It does not understand "the login is admin / Summer2024".
This file does two things:
- read(text, file) finds each place that speaks about a password or key, and examines the text around it.
- check_hit(rule, match, value, file) puts a label aside, such as "Password": "Passwort" in a translation file.

Each result has a level:
- sure:     the context proves a secret
- possible: it looks like a secret. It blocks too, because a person must decide
- weak:     a password that each attacker tries first, such as "postgres". It is a note, not a secret

This file gets secret values. It never prints or saves them.
All patterns have limits, because a project can contain text that makes a pattern slow.
"""
import base64
import binascii
import bisect
import math
import re
import time
from collections import Counter, namedtuple

Verdict = namedtuple("Verdict", "rule value line level")

PROSE = {"md", "markdown", "txt", "rst", "adoc", "org", "eml", "log", "html", "htm", "csv", "tsv", "ipynb", "text", ""}
SETTINGS = {"env", "ini", "conf", "cfg", "cnf", "properties", "yaml", "yml", "toml", "tfvars", "sh", "bash", "zsh", "bat", "cmd", "ps1",
            "dockerfile", "envrc", "local", "production", "staging", "development", "prod", "dev", "old", "bak", "netrc", "npmrc", "log", "service"}
TEST_PATH = re.compile(r"(^|/)(tests?|spec|specs|__tests__|e2e|cypress|playwright|fixtures?|testdata|examples?|docs?|samples?|stories)(/|$)|(^|/)test_|[._-](test|tests|spec|cy|stories)\.\w+$|Tests?\.\w+$|(^|/)README", re.I)

TEST_FOLDER = re.compile(r"(^|/)(tests?|spec|specs|__tests__|e2e|cypress|playwright)/", re.I)
# In these files, "password" is a word for a person. The file type counts too: src/messages/mailer.py is a program.
FETCH_LIST = re.compile(r"(?:^|/)\.git/(?:.*/)?FETCH_HEAD$")  # the list that "git fetch" writes
TRANSLATION = re.compile(r"(^|/)(lang|langs|languages?|locales?|i18n|l10n|translations?)/.*\.(json|ya?ml|php|js|ts|xml|properties|ini|toml|txt)$|(^|/)messages[\w.-]*\.(json|ya?ml|properties|xlf)$"
                         r"|(^|/)(i18n|l10n|locales?|translations?)\.(json|js|ts)$"
                         r"|\.(po|pot|arb|resx|strings|xlf|xliff)$|(^|/)strings\.xml$", re.I)

PASSWORD_WORD = (r"pass[ _-]?words?|passwd|pass[ _-]?codes?|pass[ _-]?phrases?|passwort|kennwort|mot de passe|contrase[nñ]a|senha"
                 r"|パスワード|パスコード|パスフレーズ|暗証番号|合言葉|密码|密碼|비밀번호")
SHORT_WORD = r"(?<![a-z0-9])(?:pass|pwd|pw|creds?|credentials?|log[ -]?in|logs? in|sign[ -]?in|ログイン|認証情報|アカウント|pin)(?![a-z0-9])"
# Words about access. They count only in normal text, and only next to something that looks like a password.
ACCESS_WORD = (r"(?<![a-z])(?:temporary|temp|shared|vpn|psk|wi-?fi|ssid|sftp|ftp|ssh|rdp|vnc|unlock\w*|locked|username|user ?name|user ?id|admin\w*|staging|accounts?|access|enter|door|safe|router"
               r"|basic auth|401|403|log on|get in|sign on|authenticate\w*|protected|phrase)(?![a-z])"
               r"|仮の|共有|事前共有|入って|入れて|入れる|入力|ロック|管理画面|管理者|ユーザ|認証|接続|つな[ぐぎ]|アクセス|検証環境|本番|用户|账号|帐号|登录|계정|로그인")
KEY_WORD = r"(?<![a-z])(?:(?:[a-z]{2,20}[ _-]?)?(?:keys?|tokens?|secrets?|apikey)|bearer|webhook|credentials?|creds?)(?![a-z])|キー|トークン|シークレット|秘密鍵|鍵"
SECRET_NAME = (r"(?:pass(?:word|wd|code|phrase|wort)?|pwd|pw|secret|token|api[_.-]?key|access[_.-]?key|auth[_.-]?key|private[_.-]?key"
               r"|enc(?:ryption)?[_.-]?key|sign(?:ing|ature)?[_.-]?key|master[_.-]?key|license[_.-]?key|shared[_.-]?key|credential|パスワード)s?")
NOT_A_KEY = re.compile(r"site[ _-]?key|client[ _-]?id|publishable|サイトキー|公開|\b(commit|sha-?\d*|checksum\w*|digest|hash(?:ed|es)?|fingerprint|integrity|md5|revision|etag|public[ _-]?(?:key|token|id)s?|publishable|request[ _-]?id|trace(?:[ _-]?id)?|span(?:[ _-]?id)?"
                       r"|uuid|guid|(?:build|image)[ _-]?(?:id|hash|number|digest))\b|コミット|ハッシュ|公開鍵|チェックサム|指紋", re.I)

WEAK = set("""password passw0rd passwd pass secret secrets admin administrator root guest user test testing tester demo default example sample
postgres postgresql mysql mariadb mongo mongodb redis rabbitmq minio minioadmin elastic keycloak oracle sa sqlserver docker vagrant laravel django
changeme changethis change-me change_me changeit replaceme letmein welcome qwerty abc123 foobar foo bar baz hunter2 hello hello123 dummy fake mock
1234 12345 123456 1234567 12345678 123456789 1234567890 111111 000000 password1 password12 password123 password1234 password! password123!
admin123 admin1234 admin123! root123 test123 test1234 test123! user123 secret123 pass123 pass1234 guest123 demo123 demo1234 qwerty123 p@ssw0rd p@ssword p@ssw0rd!
mypassword mysecret mysecretpassword supersecret topsecret verysecret somepassword newpassword oldpassword wrongpassword wrong-password invalid incorrect
notasecret local localhost dev development string null none true false undefined empty required optional hidden redacted removed masked""".split())
# The full value must be a placeholder. A strong password can have "todo" or "..." in it.
PLACEHOLDER = re.compile(
    r"^(?:[\W_]{0,7}|pk_(?:live|test)_\w+|\$\w+|\$\{[^{}]*\}?|\$?\{\{.*|\$\(.*|\$\{\w+:.*|\{[\w.\[\]$ ]*\}|%\w+%|%(?:\(\w+\)|\{\w+\})?[sd]?|<{1,3}[^<>]*>{1,3}|\[[a-z .\-]*\]|#\{.*|@\w+@|:[a-z_]+"
    r"|(?:your|my|the|insert|enter|put|replace|change|add|set|use|example|sample|dummy|fake)(?:[-_ ][a-z]{1,20}){0,6}?[-_ ]?[a-z]{0,10}?(?:key|token|secret|pass|passwd|password|here|value|username|credentials?)(?:[-_ ][a-z]{1,20}){0,6}"
    r"|(?:change|replace)[-_ ]?(?:me|this|it)(?:[-_ ]?(?:please|now|later|in|prod|production))*!?|[a-z_-]+[-_]here|placeholder|todo|tbd|redacted(?:_(?:[REDACT]{13}|[REDACT]{10}(?:_[REDACT]{12})?))?"
    r"|[\w-]{0,14}?[x*.•●…]{3,}|(?:process\.env|os\.environ|getenv|import\.meta|secrets\.|vault:|ssm:|arn:|env\(|var\.|local\.|data\.|module\.|op://)\S*)$", re.I)
HASHES = re.compile(r"^\$(?:2[abxy]?|5|6|1|argon2\w*|scrypt|pbkdf2\w*|apr1|y|P|S)\$|^(?:pbkdf2|bcrypt|argon2|scrypt|sha\d*|md5|crypt)[:$({]|^\{(?:SSHA|SHA|MD5|CRYPT|bcrypt|noop)", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
TECH = re.compile(
    r"^\d+password$|^(?:(?:sha|md|aes|rsa|utf|base|bcrypt|argon|pbkdf|oauth|oidc|http|ipv|tls|ssl|rfc|ed|hs|rs|es|ps|ec|iso|php|python|java|jdk|node|npm|postgres|mysql"
    r"|redis|ubuntu|debian|alpine|windows|win|web|auth|log|smtp|imap|port|step|phase|issue|pr|fix|ver|version|release|sprint|week|day|page|line|user|test|area|host|db|app|api|srv|server|x|v|q|fy|cve|ise|ie|rev"
    r"|curve|secp|p|chacha|poly|blake|crc|int|uint|float|vt|col|row|item|level|tier|zone|az|us|eu|ap|room|floor|gate|dock|bay|unit|no)[-_]?\w{0,4}[-_.]?\d+\w{0,5})$", re.I)
SKIP_TOKEN = re.compile(
    r"^1password$|^hmac[-_]?(?:sha|md)[-_]?\d+$|^v?\d+(?:[.:/-]\d+)+(?:[-.+]?[a-z][\w.]{0,10}|:\w+)?$|^\d+x\d+(?:x\d+)?(?:px|cm|mm)?$|[?&]\w+(?:=|$)|^\d+[a-z%]{0,3}$|^\d{4}-\d\d-\d\dT|^[\w-]+(?:\.[a-z][\w-]*)+$"
    r"|^#\d+$|^[\w.+-]+@[\w-]+\.[\w.-]+$|^@|^--?[a-z]|^&\w+;|\(\)$|^\w+\(|^\d+(?:st|nd|rd|th|px|ms|kb|mb|gb|min|hrs?)$", re.I)
NAME_WITH_NUMBER = re.compile(r"(?:sha|md|aes|base|utf|oauth|crc|bcrypt|argon|pbkdf|http|ipv|rsa|ed|hs|rs|es|uuid|int|uint|float|x)[-_]?(?:1|2|3|4|5|6|7|8|16|32|64|128|224|256|384|512|25519)(?!\d)", re.I)
# Shapes that are never a password: a sortable ID (ULID), a file name, a name that starts with a date or number, a security notice, a version.
NAME_SHAPE = re.compile(r"^Composer(?:Static|Autoloader)Init[0-9a-f]{32}$|Controller@\w+$|^last-\d+-\w+$|^[01][0-9A-HJKMNP-TV-Z]{25}$|\.(?:md|php|py|js|ts|vue|json|ya?ml|sql|rb|go|java|kt|cs|png|jpe?g|svg|gif|pdf|csv|txt|html?|css|sh|xml|zip|gz|log)(?::[\d-]+)?$"
                        r"|^\d{4}[-_]\d\d[-_]\d\d[-_T]|^\d{2,4}(?:-[a-z]{2,}){2,}$|^GHSA-|^v\d+\.\d+|^[a-z][\w./-]*:[\^~]?\d+(?:\.\d+)*$|^[\w.-]*[/.][\w./-]*\?\w+$|/\d{8}-|^[a-z]+\d*\.[A-Z][A-Za-z]+$|(?<![A-Za-z0-9])0x[0-9a-f]+$")
SKIP_CASED = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|^[A-Z]{2,10}-\d+$")  # DB_HOST, JIRA-123
URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,12}://[^\s\"'<>|)\]]+", re.I)
PATHS = re.compile(r"(?<![\w!@#$%])(?:~|\.{1,2})?/?(?:[\w.@-]+/){2,}[\w.@*-]*|(?<!\S)(?:~|\.{0,2})/[\w./-]+")
QUOTED = r"""\\?(["'`])((?:(?!\\?\1)[^\n])*)\\?\1"""


def bits(text):
    """The randomness of a text for each character."""
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0


def text_of(data):
    """The text of a file, also in UTF-16 and in the old Japanese encodings. None if it is not text."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if b"\0" in data:
        data = data.replace(b"\0", b"") if data.count(b"\0") * 3 > len(data) else data
    for name in ("utf-8", "euc_jp", "cp932"):
        try:
            return data.decode(name)
        except UnicodeDecodeError:
            pass
    bad = 0
    for at in range(0, len(data), 65536):  # stop early if it is certain that this is not text. It makes large backups much faster
        bad += max(0, data[at:at + 65536].decode("utf-8", "replace").count("\ufffd") - 2)  # not the 2 cuts at the ends of the part
        if bad * 20 >= len(data):
            return None
    text = data.decode("utf-8", "replace")
    return text if text.count("\ufffd") * 20 < len(text) else None


CONTROL = bytes({*range(9), *range(14, 27), *range(28, 32)})


def looks_like_text(data):
    """Text in an old encoding, such as Russian or Chinese, has strange bytes but almost no control bytes. A picture has many."""
    return len(data) - len(data.translate(None, CONTROL)) <= len(data) // 100


def views(data, must=False):
    """Each way to read the bytes as text. `must` is for a file that is text by its name. Empty: this is not text.
    A password has simple letters, so it is correct in each of these encodings."""
    text = text_of(data)
    simple = data.replace(b"\0", b"")
    out = [text.replace("\0", "")] if text is not None else [simple.decode("latin-1")] if must or looks_like_text(data) else []
    if out and (data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in data):  # a false or missing mark of UTF-16 or UTF-32
        more = simple.decode("utf-8", "replace")
        if more != out[0]:
            out.append(more)
    if out and not data.isascii():  # a strange byte before a token must not take its first letter
        more = simple.decode("utf-8", "replace")
        if "\ufffd" in more and more not in out:
            out.append(more)
    return [t.removeprefix("\ufeff") for t in out]  # the mark that Windows editors write. With it, the first line does not start like a comment


VAULT = re.compile(r"(?:op|vault|bao|doppler|ssm|keychain)://([\w .-]{1,60}(?:/[\w .-]{1,60}){1,6})$")  # the address of a value in a password store


ARN = re.compile(r"arn:aws[a-z-]{0,10}:(?:secretsmanager|ssm|kms|iam):[a-z0-9-]{0,20}:\d{12}:[\w/:.+=@-]{1,200}$")  # the address of a thing in AWS


def is_placeholder(value):
    if ARN.match(value):
        return True
    if (m := VAULT.match(value)) and not any(random_text(part, 14) for part in m.group(1).split("/")):
        return True
    if len(value) > 300:  # no placeholder is so long, and a pattern can be slow with a long text
        return len(set(value)) < 3
    return bool(PLACEHOLDER.search(value) or HASHES.match(value) or is_template(value)) or len(set(value)) < 3


def is_weak(value):
    return value.lower().strip("!") in WEAK or value.lower() in WEAK


# 11-second, 1920-wide, 32-bit, 44-site, 1440-like
MEASURE = re.compile(r"^\d{1,5}-(?:bits?|bytes?|seconds?|minutes?|hours?|days?|weeks?|months?|years?|frames?|pixels?|pages?|sites?|lines?|columns?|rows?|steps?|points?|parts?|items?|words?|chars?|characters?"
                     r"|digits?|letters?|wide|tall|high|long|deep|like|core|thread|way|fold|inch|sided)$", re.I)
CUT = re.compile(r"^%\w{1,60}(?::~-?\d{1,4}(?:,-?\d{1,4})?)?%$")  # %NAME% and %NAME:~0,3%: a part of a variable in a Windows program
COLOR = re.compile(r"^#(?:[0-9a-f]{6}|[0-9a-f]{8})$", re.I)
RELEASE = re.compile(r"^v?\d{1,4}\.\d{1,4}\.\d{1,6}-(?:alpha|beta|rc|dev|pre|next|canary|nightly|test|snapshot|[a-z]{2})[.\d]{0,10}(?:\+[a-z]{1,12}[.\d]{0,10})?$", re.I)  # 1.2.3-rc.1+build.5


def plain_form(token):
    """A measure, a cut text, a color or a version. Only for text around a word: a setting with the name "password" keeps its value."""
    return bool(MEASURE.match(token) or CUT.match(token) or COLOR.match(token) or RELEASE.match(token))


def technical(token):
    """sha256, utf8, v24, php83. A random text such as V8C0r7i8 changes often between letters and digits."""
    return bool(TECH.match(token)) and len(re.findall(r"[A-Za-z](?=\d)|\d(?=[A-Za-z])", token)) < (4 if len(token) >= 8 else 9) \
        and not (len(token) >= 8 and re.search(r"[a-z]", token) and re.search(r"[a-z\d][A-Z]", token))


def invented(token):
    """A password that a person made: words with digits and signs, such as Falcon-Tulip-42."""
    letters, digits = sum(c.isalpha() for c in token), sum(c.isdigit() for c in token)
    signs = sum(c in "!@#$%^&*?+=~" for c in token)
    strong = any(c in "!$%&@" for c in token)
    if re.match(r"[a-z][a-z0-9_-]*@(?:v\d|\d{1,2}(?:\.\d+)*$)", token):  # checkout@v5
        return False
    if not 6 <= len(token) <= 64 or letters < 2 or not token.isascii() or is_placeholder(token) or SKIP_CASED.match(token) or NAME_SHAPE.search(token):
        return False
    if re.fullmatch(r"[0-9a-f]{40,}", token):  # a hash, or the ID of a commit
        return False
    if technical(token) or plain_form(token) or SKIP_TOKEN.match(token) or UUID.match(token) or re.search(r"[(){}\[\]<>;\\]", token):
        return False
    if NAME_WITH_NUMBER.search(token) and not signs:  # wrapperSha256Sum
        rest = NAME_WITH_NUMBER.sub("", token)
        digits = sum(c.isdigit() for c in rest)
    mixed = any(c.isupper() for c in token) and any(c.islower() for c in token)
    return digits >= 2 and letters >= 3 or digits >= 1 and signs >= 1 or digits >= 1 and mixed and len(token) >= 8 or strong and mixed and len(token) >= 8


def named_password(name, value):
    """The name says that it is a password, so the value needs only one digit or sign."""
    if re.search(r"pass|pwd|pw$|secret", name, re.I) and re.fullmatch(r"(?=(?:\D*\d){3})(?=.*[A-Za-z])[A-Za-z0-9]{8,64}", value) and not re.match(r"(?:sha|md|aes|utf|base|rsa|hs|rs|es)\d", value, re.I):
        return True
    return bool(re.search(r"pass|pwd|pw$|secret|token|credential", name, re.I) and re.fullmatch(r"[!-~]{6,100}", value) and re.search(r"[A-Za-z]", value)
                and re.search(r"[0-9!@$%^&*+=]", value) and not is_placeholder(value)
                and not technical(value) and not SKIP_TOKEN.match(value) and not SKIP_CASED.match(value)
                and not re.search(r"[(){}\[\]<>;\\]|^[/.~]|/.*/", value))


def clear(token):
    """An invented password that is not easy to confuse with a normal name: two words and a number, or signs."""
    digits, letters = sum(c.isdigit() for c in token), sum(c.isalpha() for c in token)
    return len(token) >= 8 and letters >= 4 and (digits >= 1 and any(c in "!@$%^&*?+=~#" for c in token)
                                                 or bool(re.fullmatch(r"(?:[A-Za-z]{3,}[-_.]?){1,4}\d{2,6}(?:[-_.]?[A-Za-z]{3,}){0,2}", token)) and digits >= 2
                                                 or bool(re.fullmatch(r"[A-Za-z0-9]{9,}", token)) and random_text(token, 9))


def random_text(token, size=16, least=2):
    """A key that a machine made."""
    if len(token) < size or len(token) > 400 or not re.fullmatch(r"[\w+/=.~:-]+", token, re.A) or is_placeholder(token) or UUID.match(token) or NAME_SHAPE.search(token):
        return False
    pieces = re.split(r"[_-]", token)
    if len(pieces) >= 4 and max(map(len, pieces)) <= 12:
        return False  # a long name in code, such as cipher_TLS_RSA_WITH_AES_128
    if SKIP_CASED.match(token) or re.fullmatch(r"[a-z]+(?:[-_./][a-z0-9]{1,14})+", token) and sum(c.isdigit() for c in token) < 6:
        return False
    digits, letters = sum(c.isdigit() for c in token), sum(c.isalpha() for c in token)
    if re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", token):
        return digits >= 3 and letters >= 1 and len(set(token)) >= 7
    return digits >= least and letters >= 4 and bits(token) >= 3.2 and (digits / len(token) >= 0.08 or bits(token) >= 4.2 or token.isalnum() and bits(token) >= 3.8 and len(re.findall(r"[a-z][A-Z]", token)) >= 4)


def decoded(token):
    """The text inside a base64 or hexadecimal value, or None. b"" is data that is not text."""
    raw = None
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", token):
        raw = bytes.fromhex(token)
    else:
        try:
            raw = base64.b64decode(token.replace("-", "+").replace("_", "/") + "=" * (-len(token) % 4), validate=True)
        except (binascii.Error, ValueError):
            return None
    try:
        text = raw.decode()
        return text if text.isprintable() or text.strip().isprintable() else ""
    except UnicodeDecodeError:
        return ""


def words(line):
    """The parts of a sentence that can be a password. Addresses, paths and mail names go out first."""
    line = re.sub(r"^\s*Merge (?:pull request|branch|remote|tag)\b.*", " ", line)
    line = re.sub(r"\b(?:ssh-\w+|ecdsa-[\w-]+)\s+AAAA\S+", " ", line)
    line = PATHS.sub(" ", URL.sub(" ", line))
    for part in re.split(r"[\s|,、。，「」『』（）()\[\]{}<>\"'`“”‘’;]+|[：→]|(?<=\w)[/](?=\w)|(?<=[A-Za-z])[:=](?=\S)", line):
        part = re.sub(r"^[*_~:=/\\-]+|[*~:=.\\?/]+$", "", part)
        if part.endswith("_"):
            part = part.rstrip("_")
        part = re.sub(r"[^\x00-\x7f]+$|^[^\x00-\x7f]+", "", part)
        if part:
            yield part


def kind_of(file):
    name = file.replace(" (old version)", "").rsplit("/", 1)[-1].lower()
    if file.startswith("("):
        return "prose"
    ext = name.rsplit(".", 1)[-1] if "." in name else name if name in SETTINGS else ""
    if name.startswith((".env", "dockerfile", "containerfile")):
        return "settings"
    return "prose" if ext in PROSE else "settings" if ext in SETTINGS else "code"


COMMENT = re.compile(r"(?:^|\s)(?:#(?=\s|[A-Z_]+=|[^\x00-\x7f])|//|/\*+|\*|--|<!--|;|REM\b)\s?(.*)|(\"\"\"|''')(.*)")


def comment(line):
    m = COMMENT.search(line)
    return (m.group(1) or m.group(3) or "") if m else ""


def level(value, file, sure=False):
    if is_weak(value):
        return "weak"
    if value.isalpha() and value.isascii() and len(value) <= 10 and TEST_FOLDER.search(file):
        return "weak"
    return "sure" if sure else "possible"


# ---- one reader for each "maybe-" rule. Each gives (value, line, sure) ------------------

def visible(text):
    """HTML without its tags. Comments stay."""
    text = re.sub(r"<(style|script)\b.*?</\1>", lambda m: "\n" * m.group().count("\n"), text, flags=re.I | re.S)
    text = re.sub(r"^[^<>]{0,1400}>", " ", text) if len(text) > 600 and "\n" not in text else text  # a part of a long line can start in a tag
    text = re.sub(r"\{%.{0,300}?%\}|&\w{2,8};|&#x?\w{2,6};", " ", text)
    return re.sub(r"<(?!!--)/?[a-zA-Z!][^<>]{0,2000}(?:>|$)", lambda m: " " + "\n" * m.group().count("\n"), text)


CAN_BE_PASSWORD = re.compile(r"[0-9!$%&@][^\s]{5}|[^\s][0-9!$%&@][^\s]{4}|[^\s]{2}[0-9!$%&@][^\s]{3}|[^\s]{3}[0-9!$%&@][^\s]{2}|[^\s]{4}[0-9!$%&@][^\s]|[^\s]{5}[0-9!$%&@]|[`\"「*][^\s]{6}")


def sentence(text, file):
    """A password or key in normal text, a comment or a commit message."""
    if re.search(r"\.(?:html?|md|ipynb|markdown)$", file, re.I):
        text = visible(text)
    lines = text.split("\n")
    kind = kind_of(file)
    for n, line in enumerate(lines):
        if kind != "prose" and len(line) > 1000:
            continue  # code that a program made small
        part = line if kind == "prose" else comment(line)
        before = lines[n - 1] if n and kind == "prose" else comment(lines[n - 1]) if n else ""
        if not part or len(part) > 3000 or not CAN_BE_PASSWORD.search(part):
            continue
        near = re.sub(r"\s+", " ", before[-120:]) if len(before) < 3000 else ""
        # The word can be at the end of the line before.
        about = part + " " + near if n else part
        password = re.search(PASSWORD_WORD + "|" + SHORT_WORD, about, re.I)
        key = re.search(KEY_WORD, about, re.I)
        access = re.search(ACCESS_WORD, about, re.I)
        for m in re.finditer(r"(?:^|[\s「(（:：])([\w.@+-]{2,60}) ?[/／] ?([^\s/「」()（）、。,]{8,64})(?=$|[\s」)）、。,;])", part):
            if invented(m.group(2).rstrip(".")) and " " in m.group():  # user / password
                yield m.group(2), n, False
        if not password and not key and not access:
            continue
        for w in words(part):
            if w.startswith(("!", "^")) and re.search(r"a-z|A-Z|0-9", w):
                continue  # a pattern of permitted characters, such as [!a-z0-9]
            if file.startswith(".git/") and re.fullmatch(r"[0-9a-f]{40}", w):
                continue  # the ID of a commit
            if (password or access and clear(w)) and invented(w) and not (re.fullmatch(r"[0-9a-f]{7,64}", w) and NOT_A_KEY.search(about)):
                yield w, n, False
            elif (key or password) and random_text(w) and not NORMAL_VALUE.search(w) and not NOT_A_KEY.search(about):
                yield w, n, False
        m = re.search(r"(?:" + PASSWORD_WORD + r"|\bpw|\bpwd)\s{0,3}(?:\([^)]{0,30}\)\s{0,3})?(?:is|was|to|are|[:=：]|は|が)\s{0,3}" + r"[`\"「*]{1,3}([^\s`\"」*]{6,64})[`\"」*]", part, re.I)
        if m and re.search(r"[a-z]", m.group(1), re.I) and not is_placeholder(m.group(1)) and not re.search(r"[()<>{}$]|^(?:required|incorrect|invalid|missing|password|hidden)", m.group(1), re.I):
            yield m.group(1), n, False


def table(text, file):
    """A table with a password column, in Markdown, CSV or tabs."""
    if kind_of(file) != "prose":
        return
    rows = text.split("\n")
    head = rows[0]
    sep = "|" if head.count("|") >= 2 else "\t" if "\t" in head else ";" if head.count(";") > head.count(",") else ","
    cells = lambda r: [c.strip().strip("\"'`* ") for c in r.strip().strip("|" if sep == "|" else "\n").split(sep)]  # noqa: E731
    names = cells(head)
    if len(names) < 2 or max(map(len, names)) > 40:
        return
    for at, name in enumerate(names):
        weaker = bool(re.fullmatch(r"zugang\w{0,10}|kennung", name, re.I))  # it can also be the name of a user
        if not weaker and not re.fullmatch(r".{0,20}(?:" + PASSWORD_WORD + "|" + SECRET_NAME + r"|\bkey|キー).{0,12}", name, re.I) or re.search(r"hash|_at\b|expir|policy|reset|length|public", name, re.I):
            continue
        for n, row in enumerate(rows[1:], 1):
            got = cells(row)
            if len(got) != len(names):
                if sep == "|" and "|" not in row:
                    break
                continue
            value = got[at]
            if weaker and not (invented(value) and re.search(r"[a-z]", value) and re.search(r"[A-Z]", value) and sum(c.isdigit() for c in value) >= 3):
                continue
            if re.fullmatch(r"[^\s]{5,200}", value) and value.isascii() and not is_placeholder(value) and (invented(value) or random_text(value) or is_weak(value)):
                yield value, n, not weaker


def login_call(text, file):
    """User and password as neighbours: login("app", "Summer2024")."""
    if re.search(r"\b(?:assert\w*|expect|describe|it|test|route|trans|__|t|i18n)\s*\($", text[:60]):
        return
    strings = [(m.group(2), text[:m.start()].count("\n")) for m in re.finditer(QUOTED, text) if not re.match(r"\s*(?::|=>)", text[m.end():])]
    for value, n in strings[1:]:
        if " " not in value and (invented(value) or random_text(value) or len(value) >= 10 and "." not in value and named_password("password", value)) and not re.search(r"^[/.]|/.*/|^[A-Z]\w+\.", value):
            yield value, n, False


def sql(text, file):
    """INSERT with a password column. A hash is not a password."""
    m = re.match(r"insert\s+into\s+[^\s(]+\s*\(([^)]*)\)\s*values\s*", text, re.I)
    if m:
        names = [c.strip(" `\"[]\n\t").lower() for c in m.group(1).split(",")]
        want = [i for i, c in enumerate(names) if re.search(SECRET_NAME + r"$|_pass$|_key$", c, re.I) and "public" not in c]
        at, depth, column, i = m.end(), 0, 0, m.end()
        while i < len(text):
            c = text[i]
            if c == "'":
                end = i + 1
                while end < len(text) and (text[end] != "'" or text[end + 1:end + 2] == "'"):
                    end += 2 if text[end] == "\\" or text[end] == "'" else 1
                value = text[i + 1:end]
                # crypt('Summer2024', ...) has the password in it. The method in gen_salt('bf') is short.
                if depth >= 1 and column in want and len(value) >= 5 and " " not in value and not is_placeholder(value) and not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", value):
                    yield value, text[:i].count("\n"), True
                i = end
            elif c == "(":
                depth += 1
                column = 0 if depth == 1 else column
            elif c == ")":
                depth -= 1
            elif c == "," and depth == 1:
                column += 1
            i += 1
    for m in re.finditer(r"(?:identified\s+(?:with\s+\S+\s+)?by|(?:encrypted\s+)?password\s*(?:=|\()?)\s*'([^'\n]{4,200})'", text, re.I):
        if not is_placeholder(m.group(1)) and " " not in m.group(1):
            yield m.group(1), text[:m.start(1)].count("\n"), True


def encoded(text, file):
    """A value that the code decodes: atob("...")."""
    for m in re.finditer(r"[\"'`]([A-Za-z0-9+/=_-]{8,2000})[\"'`]|(?:echo|printf)\s+(?:-n\s+)?([A-Za-z0-9+/=]{8,2000})\s*\|", text):
        value = m.group(1) or m.group(2)
        inside = decoded(value)
        if inside is None or is_placeholder(value):
            continue
        named = re.search(SECRET_NAME + r"|key|auth|cred|salt", text[:m.start()], re.I)
        user = re.fullmatch(r"[^\s:{}<>]{1,80}:([^\s]{4,200})", inside)
        if user and not is_weak(user.group(1)) or invented(inside.strip()) or named and inside and " " not in inside.strip() and len(inside) >= 6:
            yield value, text[:m.start()].count("\n"), True
        elif named and inside == "" and 16 <= len(value) <= 200 and "public" not in text.lower():
            yield value, text[:m.start()].count("\n"), False


def pair(text, file):
    """A name and a value in two fields: {"key": "X-Api-Key", "value": "..."}."""
    m = re.search(r"(?:value|val|default|parametervalue|defaultvalue|content|initial)\\?[\"']?\s*[:=]\s*(?:\\?([\"'])(.*?)\\?\1|([^\s\"'<>,}]+))", text[4:], re.I | re.S)
    if m:
        value, at = m.group(2) or m.group(3) or "", 4 + (m.start(2) if m.group(2) else m.start(3))
    else:
        m = re.search(r">\s*([^<>\s]{5,400})\s*</[\w.:-]+>?\s*$", text)
        if not m:
            return
        value, at = m.group(1), m.start(1)
    value = re.sub(r"^(?:Bearer|Basic|Token|ApiKey)\s+", "", value)
    if TRANSLATION.search(file) and not (invented(value) or random_text(value)):
        return
    if " " in value or is_placeholder(value) or not (invented(value) or random_text(value) or is_weak(value) or named_password(text[:at], value)):
        return
    yield value, text[:at].count("\n"), True


ASSIGN = re.compile(SECRET_NAME + r"[\w-]{0,30}\\?[\"']?\]?\s{0,20}(?::\s{0,5}[\w<>\[\]|?.]{1,30}\s{0,5}=|=>|:=|\?\?=|\|\|=|[:=]|,(?=\s{0,5}[\"'])|\s(?=[\"']))\s{0,20}(?:\\?([\"'`])((?:(?!\\?\1)[^\n]){4,300})\\?\1|([^\s\"'`,;&|(){}<>]{5,300}))", re.I)
NAME_IS_NOT_VALUE = re.compile(r"(?:label|text|title|hint|help|message|msg|error|placeholder|field|input|column|table|name|type|policy|rule|regex|pattern|length|min|max|expir\w*|expires|ttl|url|uri|endpoint|path|file|route|class|style|id|count|limit|usage|public|hash|hashed|reset|confirm\w*|visible|show|icon|provider|algorithm|site_?key|client_?id|method|format|version|status|strength|required)s?$", re.I)


def assignment(text, file):
    """NAME = value, with a name that means a secret."""
    kind = kind_of(file)
    for m in ASSIGN.finditer(text):
        name = re.search(r"[\w.-]{0,60}$", text[max(0, m.start() - 60):m.start()]).group() + re.match(r"[\w.-]+", m.group()).group()
        value, bare = m.group(2), m.group(3)
        if re.search(r"arn:aws[a-z-]{0,10}:$", text[max(0, m.start() - 24):m.start()]):
            continue  # arn:aws:secretsmanager:... is an address
        if NAME_IS_NOT_VALUE.search(name) or "public" in name.lower():
            continue
        if len(name) >= 30 and len(re.findall(r"[A-Za-z](?=\d)|\d(?=[A-Za-z])", name)) >= 6 \
                and re.search(r"[A-Za-z]\d|\d[A-Za-z]", re.search(r"[A-Za-z0-9]*$", text[max(0, m.start() - 60):m.start()]).group() + re.match(r"[A-Za-z0-9]*", m.group()).group()):
            continue  # "pw" by chance in a random text is not a name. The reader for random texts sees the value
        value = value if value is not None else bare
        if bare and kind == "code" and not comment(text) or not value.isascii() or " " in value or is_placeholder(value):
            continue
        if bare and re.search(r"[a-z]\.[a-z]|^\w+$", bare, re.I) and not (invented(bare) or random_text(bare)) and not is_weak(bare) and not (kind == "settings" and named_password(name, bare)):
            continue
        if re.search(r"^[/~.]|^https?:|\.(?:js|ts|php|py|vue|html|pem|key|json|ya?ml|txt)$", value):
            continue
        if invented(value) or random_text(value) or is_weak(value) or (not bare or kind == "settings") and named_password(name, value):
            yield value, text[:m.start(2) if bare is None else m.start(3)].count("\n"), not bare or kind == "settings"


def command(text, file):
    """A password as an option of a program: mysql -pSummer2024."""
    found = re.search(r"\b(?:mysql\w*|mariadb\w*|mongo\w*)\b[^\n|;]*?\s-p([^\s\"']{4,100}|[\"'][^\"'\n]{4,100}[\"'])"
                      r"|\s--?(?:password|passwd|pass|storepass|keypass|requirepass|token|secret|api-?key|auth-token|db-?password|ftp-password|http-password)[= ]\s*([^\s\"'\\]{4,300}|[\"'][^\"'\n]{4,300}[\"'])"
                      r"|\bredis-cli\b[^\n|;]*?\s-a\s+([^\s]{4,100})|\b(?:docker|podman|helm\s+registry|oc|az\s+acr)\s+login\b[^\n|;]*?\s-p\s*([^\s]{4,300})"
                      r"|\b(?:lftp|curlftpfs)\b[^\n|;]*?\s-u\s*[^\s,]+,([^\s]{4,100})|\bsmbclient\b[^\n|;]*?-U\s*[\"']?[^\s%]+%([^\s\"']{4,100})"
                      r"|\bpass:([^\s\"']{4,100})|\bhtpasswd\s+-\w*b\w*\s+\S+\s+\S+\s+([^\s]{4,100})|\becho\s+[\"']?\w+:([^\s\"'|]{4,100})[\"']?\s*\|\s*(?:sudo\s+)?chpasswd", text, re.I)
    if not found:  # the lines of an ftp script, or of a .netrc file
        found = re.search(r"^\s*(?:user|machine\s+\S+\s+login)\s+\S+\s+(?:password\s+)?([^\s]{6,100})\s*$", text) if kind_of(file) == "settings" else None
        if not found or not invented(found.group(1)):
            return
    value = next(g for g in found.groups() if g).strip("\"'")
    if not is_placeholder(value) and not value.startswith(("$", "-", "/", "@")) and (invented(value) or random_text(value) or is_weak(value)):
        yield value, text[:found.start()].count("\n"), True


def address(text, file):
    """?token=... or ;Password=... in an address or a connection text."""
    for m in re.finditer(r"([\w.\-]{0,30})=([^&\s\"'<>;`,)\\]{5,400})", text):
        if re.search(SECRET_NAME + r"$|^(?:sig|signature|key|auth|code)$", m.group(1), re.I):
            value = m.group(2)
            if not is_placeholder(value) and (invented(value) or random_text(value) or is_weak(value)):
                yield value, text[:m.start(2)].count("\n"), True


def header(text, file):
    """Authorization: Bearer ... and other headers with a key."""
    m = re.search(r"[:=,>]\s*\\?[\"'\[]*\s*(?:(?:Bearer|Token|ApiKey|Key|Digest|Bot)\s+)?([\w+/=.~:-]{16,400})", text, re.I)
    if m and random_text(m.group(1)):
        yield m.group(1), text[:m.start(1)].count("\n"), True


LOGIN = re.compile(r"""(?:log_?in|sign_?in|auth|connect|cred|account|user|pdo|mysqli|session|client|jdbc|datasource)\w{0,40}["']?\]?\s{0,5}(?:=>|:=|[(=:])[^;{}"'\n]{0,80}["'][^"'\n]{0,120}["']\s{0,40},\s{0,40}(?:["'][^"'\n]{0,120}["']\s{0,40},\s{0,40}){0,4}["'][^"'\n]{6,120}["']"""
                   r"""|=\s{0,3}[(\[]\s{0,3}["'][^"'\n]{1,60}["']\s{0,3},\s{0,3}["'][^"'\n]{6,120}["']\s{0,3}[)\]]""", re.I)
ENCODED = re.compile(r"""(?:atob|b64decode|base64_?decode|decodebase64|frombase64string|decodestring|base64\.\w{0,20}decode\w{0,10}|decoder\(\)\.decode|buffer\.from|fromhex|hex2bin|unhexlify|hexdecode|parsehex\w{0,10}|hex\.decode\w{0,10})\s{0,5}\(\s{0,40}["'`][A-Za-z0-9+/=_\-]{8,2000}["'`]"""
                     r"""|(?:echo|printf)\s{1,3}(?:-n\s{1,3})?["']?[A-Za-z0-9+/=]{8,2000}["']?\s{0,3}\|\s{0,3}(?:base64\s{1,3}-{1,2}d|xxd\s{1,3}-r)""", re.I)
PAIR = re.compile(r"""\bvariable\s{1,3}"[^"\n]{0,60}?(?:pass|pwd|secret|token|key)[^"\n]{0,40}"\s{0,3}\{[^{}]{0,600}?\bdefault\s{0,20}=\s{0,3}"[^"\n]{5,400}"|"""
                  r"""\b(?:key|name|header|field|id|variable|parameterkey|param)\\?["']?\s{0,5}[:=]\s{0,5}\\?["']?[^"'\n,<>:=]{0,80}?(?:pass|pwd|secret|token|key|auth|credential)[^"'\n,<>:=]{0,40}\\?["']?\s{0,5},?\s{0,80}(?:\\?["']?(?:type|enabled|description|secure|sensitive|scope)\\?["']?\s{0,5}[:=][^\n,]{0,80},?\s{0,80}){0,3}\\?["']?(?:value|val|default|parametervalue|defaultvalue|content|initial)\\?["']?\s{0,5}[:=]\s{0,5}\\?(?:"[^"\n]{5,400}"|'[^'\n]{5,400}'|[^\s"'<>]{5,400})"""
                  r"""|<[\w.:-]{1,40}\s[^<>\n]{0,120}?(?:name|key|id)\s?=\s?["'][^"'\n]{0,80}?(?:pass|pwd|secret|token|key|auth)[^"'\n]{0,40}["'][^<>\n]{0,120}>\s{0,40}[^<>\s]{5,400}\s{0,40}</[\w.:-]{1,40}>"""
                  r"""|<key>[^<\n]{0,60}?(?:pass|pwd|secret|token|key|auth)[^<\n]{0,40}</key>\s{0,40}<string>[^<\s]{5,400}</string>"""
                  r"""|<[\w.:-]{0,40}?(?:pass|passwd|password|pwd|secret|token|apikey|api-key)(?:\s[^<>\n]{0,120})?>\s{0,20}[^<>\s]{5,400}\s{0,20}</[\w.:-]{1,40}>""", re.I)
HEADER = re.compile(r"""(?:authorization|x-[\w-]{0,30}?(?:key|token|secret|auth|signature)|\bapi-?key|\bprivate-token|\bjob-token)\\?["']?\s{0,5}[:=,>]\s{0,5}\\?["'\[]{0,3}\s{0,3}(?:(?:Bearer|Token|ApiKey|Key|Digest|Bot)\s{1,3})?[\w+/=.~:-]{16,400}""", re.I)
ADDRESS = re.compile(r"""[?&;](?:amp;)?\s?[\w.\-]{0,30}?(?:pass|passwd|password|pwd|secret|token|key|sig|signature|auth|code)=[^&\s"'<>;`,)\\]{5,400}""", re.I)
SQL = re.compile(r"""insert\s{1,5}into[^;(]{0,120}\([^)]{0,900}(?:pass|pwd|\bpw\b|secret|token|key)[^)]{0,900}\)\s{0,20}values[^;]{0,200000}"""
                 r"""|(?:identified\s{1,3}(?:with\s{1,3}\S{1,40}\s{1,3})?by|(?:user|role|login)\b[^;]{0,200}?password\s{0,3}=?|set\s{1,3}password[^;]{0,80}?|update\b[^;]{0,300}?password\s{0,3}=)\s{0,3}(?:password\s{0,3}\()?\s{0,3}'[^'\n]{4,200}'""", re.I)
COMMAND = re.compile(r"^\s*user\s|\blogin\s|\s-p|--?(?:db-?|ftp-|http-|auth-)?(?:pass|token|secret|api-?key|store|key)|\s-[au]\s?|-U\s?|pass:|htpasswd|chpasswd|requirepass", re.I)
def random_value(text, file):
    """A long random text with no name that explains it."""
    if RANDOM_IS_NORMAL.search(file) or file.startswith((".git/", "(")):
        return
    line, counted = 0, 0
    test, code = TEST_PATH.search(file), kind_of(file) == "code"
    for m in RANDOM.finditer(text):
        value = m.group()
        if len(value) > 200 or not random_text(value, 20, 1):
            continue
        first, last = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
        before = text[max(first, m.start() - 160):m.start()]
        after = text[m.end():min(m.end() + 60, last if last >= 0 else len(text))]
        if not before.strip(" \t\"'+") and not after.strip(" \t\"',+;\\n") and (len(value) >= 60 or BASE64_ROW.search(text[max(0, first - 90):first])):
            continue  # one row of a certificate or a picture
        if code and not re.search(r"[\"'`>][^\"'`\n]*$", before) and not COMMENT.search(before):
            continue  # the name of a constant: a secret in code is in quotes
        if re.search(PUBLIC_NAME + r"[\"']?\s{0,5}(?:=>|[:=])\s{0,5}[\"']?$", before, re.I) and not KNOWN_KEY.match(value):
            continue  # an ID that is made to be public
        resource = re.fullmatch(r"([A-Za-z_]{4,})/\d{1,20}", value)
        if resource and resource.group(1) in before:
            continue  # a resource name, such as 'things' => 'things/2392'
        if NOT_A_KEY.search(before) or NORMAL_BEFORE.search(before[-100:]) or NORMAL_VALUE.search(value):
            continue
        reason = REASON.search(before[-100:]) or file.endswith(".sql") and "'" in before
        named = sum(map(len, re.findall(r"[A-Z]?[a-z]{3,}", value))) * 2 > len(value) and (sum(c.isdigit() for c in value) < 4 or "_" in value or "-" in value)
        if SKIP_CASED.match(value.strip("_-")) or re.match(r"[(/$]|\.\w", after) or named:
            continue  # the name of a function, a part of an address, or a long name in code
        hexadecimal = re.fullmatch(r"[0-9a-f-]+|[0-9A-F-]+", value)
        if not reason and (hexadecimal or test or not random_text(value, 20)) or bits(value) < (3.0 if hexadecimal else 3.4 if reason else 3.7):
            continue
        line += text.count("\n", counted, m.start())
        counted = m.start()
        yield value, line, False


BASE64_ROW = re.compile(r"[A-Za-z0-9+/]{60}\\?n?[\"',+]*\s*\n$")
NORMAL_BEFORE = re.compile(r"sha\d+[-:]$|(?:base64,|data:|AAAA|ssh-\w+ |@|url\()$|https?://[^\s\"'?=]*$|\$(?:2[abxy]?|5|6|1|argon2\w*|apr1)\$[^\s\"']*$|\brev:\s*$|\bref[=:]\s*$", re.I)
NORMAL_VALUE = re.compile(r"^(?:AAAA|MII|sha\d|(?:evt|ch|cus|in|sub|pi|pm|price|prod|req|acct|txn|si|card|src|tok|seti|cs|ii|il|promo|plan|re|dp)_)"
                          r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-|abcdefg|ABCDEFG|01234567|12345678")
# A hexadecimal text can be a hash or the ID of a commit. It needs a reason before it.
REASON = re.compile(PASSWORD_WORD + "|" + KEY_WORD + r"|auth|basic|\bx-[\w-]+|[?&]\w{1,20}=[^&\s]*$|key|token|secret|pass|cipher|crypt|sign|cred|salt|bearer", re.I)
RANDOM = re.compile(r"(?<![\w+/.$-])[A-Za-z0-9][A-Za-z0-9+/_-]{19,}={0,2}(?![\w+/=-])")
RANDOM_IS_NORMAL = re.compile(r"(?:\.lock|\.lock\.hcl|-lock\.\w+|\.sum|\.min\.\w+|\.map|\.svg|\.snap|\.eps|\.pdf|\.css|\.po|\.pbxproj|\.xcworkspacedata|\.storyboard|\.xib|\.crt|\.cer|\.pub|\.pem|\.key|known_hosts|authorized_keys|\.sha\d+|SHASUMS\w*|checksums?\.\w+)$", re.I)


def access_code(text, file):
    """A literal password in code that checks, encrypts or answers a question for a password."""
    rows = set()
    for word in ACCESS_CALLS:
        at = text.find(word)
        while at >= 0:
            first, last = text.rfind("\n", 0, at) + 1, text.find("\n", at)
            last = len(text) if last < 0 else last
            if last - first < LONG:
                rows.add((first, last))
            at = text.find(word, last)
    for first, last in sorted(rows):
        m = ACCESS_CODE.search(text, first, last)
        if not m:
            continue
        line = text.count("\n", 0, first)
        if m.group(3):  # a call that encrypts or signs: the key can be each of its texts
            for q in re.finditer(QUOTED, text[first:last]):
                value = q.group(2)
                if len(value) >= 10 and " " not in value and not CIPHER.match(value) and (random_text(value) or named_password("password", value)):
                    yield value, line, False
            continue
        value = next(g for g in m.groups() if g)
        if m.group(4) or m.group(5):  # a command that gets a password
            if m.group(5) and not is_placeholder(value) or invented(value) or random_text(value) or is_weak(value):
                yield value, line, True
        elif (clear(value) and invented(value) or random_text(value)) and not is_placeholder(value) and not plain_form(value):
            yield value, line, False


CIPHER = re.compile(r"^hmac(?:sha|md)\d|^(?:aes|des|rsa|sha|hs|rs|es|ps|camellia|chacha|hmac|md|blowfish|pbkdf|ecdsa|ed)[-_/\d]", re.I)
ACCESS_CALLS = ("==", "!=", "equals", "ompare", "crypt", "ipher", "mac", "ign", "erify", "KeySpec", "ernet", "jwt", "JWT", "Jwt", "echo ", "printf ", "<<<", "open ")
ACCESS_CODE = re.compile(
    r"""(?:===?|!==?|\bequals(?:IgnoreCase)?\(|\bcompare\w{0,20}\(|\bhash_equals\([^)\n]{0,80}?,)\s{0,3}["'`]([^\s"'`]{8,100})["'`]"""
    r"""|["'`]([^\s"'`]{8,100})["'`]\s{0,3}(?:===?|!==?|\.equals)"""
    r"""|(?:encrypt|decrypt|cipher|hmac|\bsign|verify|secretkeyspec|fernet|jwt)[\w.]{0,30}\([^;\n]{0,200}?["'`]([^\s"'`,]{8,100})["'`]"""
    r"""|(?:echo|printf|<<<)\s{1,3}\\?["']?([^\s"'|]{6,100})\\?["']?\s{0,3}\|\s{0,3}(?:sudo|su|passwd|cryptsetup|gpg|docker|podman|kinit|openssl)\b"""
    r"""|\bopen\s[^\n]{0,60}?-u\s{0,3}[^\s,]{1,60},["']?([^\s"']{6,100})""", re.I)


# The first look: only lines near one of these words are examined. A plain search is much faster than a pattern.
WORDS = ("zugang", "kennung", "pass", "pwd", "kennwort", "contrase", "senha", "cred", "login", "log in", "log-in", "logs in", "log_in", "signin", "sign in", "sign-in", "sign_in",
         "key", "token", "secret", "bearer", "webhook", "auth", "connect", "identified", "atob", "b64", "base64", "fromhex", "hex2bin", "unhexlify",
         "buffer.from", "decode", "mysql", "mariadb", "redis-cli", "lftp", "curlftpfs", "smbclient", "docker", "ftp", "sig=", "code=",
         "パス", "暗証", "合言葉", "ログイン", "認証", "アカウント", "キー", "トークン", "シークレット", "鍵", "密码", "密碼", "비밀번호")
ACCESS_WORDS = ("temp", "shared", "vpn", "psk", "wifi", "wi-fi", "ssh", "rdp", "unlock", "locked", "user", "admin", "staging", "account", "access", " / ",
         "仮の", "共有", "入って", "入れ", "入力", "ロック", "管理", "ユーザ", "接続", "つな", "アクセス", "検証", "本番", "用户", "账号", "登录", "계정", "로그인")  # they count in normal text and comments only
SHORT_WORDS = ("pw", "pin")  # they count only at the start or end of a word
PATTERNS = (("login-call", LOGIN, login_call), ("encoded", ENCODED, encoded), ("field", PAIR, pair), ("header", HEADER, header),
            ("address", ADDRESS, address), ("sql", SQL, sql), ("setting", ASSIGN, None))
LONG = 2000
SQL_LIST = re.compile(r"insert\s+into", re.I)


def marked(text, kind):
    """The places of the key words, in order."""
    low = text.lower()
    if len(low) != len(text):  # rare letters change their length in lower case
        low = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    places = []
    for word in WORDS + SHORT_WORDS:
        at = low.find(word)
        while at >= 0:
            if word in WORDS or not low[at - 1:at].isalpha() or not low[at + len(word):at + len(word) + 1].isalpha():
                places.append(at)
            at = low.find(word, at + len(word))
    for word in ACCESS_WORDS:
        at = low.find(word)
        while at >= 0:
            end = low.find("\n", at)
            end = len(low) if end < 0 else end
            if kind == "prose" or COMMENT.search(low, low.rfind("\n", 0, at) + 1, end):
                places.append(at)
            at = low.find(word, end)
    return sorted(places)


WORD_END = re.compile(r"[\w.-]*$")


def parts(text, lines, places):
    """The parts of the text near a key word: (first line number, text, the marked lines of the text)."""
    at, starts = 0, []
    for line in lines:
        starts.append(at)
        at += len(line) + 1
    rows, windows = [], {}
    for p in places:
        n = bisect.bisect_right(starts, p) - 1
        if len(lines[n]) <= LONG:
            if not rows or rows[-1] != n:
                rows.append(n)
        elif p >= windows.get(n, 0):  # a very long line: only the text near the word
            begin = max(0, p - starts[n] - 400)
            whole = begin - len(WORD_END.search(lines[n][max(0, begin - 100):begin]).group())  # do not cut a name in two: its second half can look like a different name
            yield n, lines[n][whole:begin + 1400], False
            windows[n] = starts[n] + begin + 1000
    start = end = None
    for n in rows:
        first, last = max(0, n - 1), min(len(lines) - 1, n + 2)
        if start is not None and first <= end + 1 and last - start < 60 and sum(map(len, lines[start:end + 1])) < 8000:
            end = last
            continue
        if start is not None:
            yield start, "\n".join(x[:LONG] for x in lines[start:end + 1]), True
        start, end = first, last
    if start is not None:
        yield start, "\n".join(x[:LONG] for x in lines[start:end + 1]), True
    # Tables and SQL lists can be longer than a part.
    done = -1
    for n in rows:
        head = lines[n]
        if n < done or len(head) > 600 or n + 1 >= len(lines) or not SEPARATOR.search(head):
            continue
        if COLUMN.search(head) and SEPARATOR.search(lines[n + 1]):
            done = n + 1
            while done < len(lines) and done - n < 5000 and SEPARATOR.search(lines[done]):
                done += 1
            yield n, "\n".join(lines[n:done]), table


SEPARATOR = re.compile(r"[|,;\t]")
COLUMN = re.compile(r"zugang|kennung|pass|pwd|\bpw\b|secret|token|key|cred|パスワード|キー|密码", re.I)


def news(lines, old):
    """Only the lines of a version that were not in an older version, with their neighbours. The rest is empty, so line numbers stay."""
    new = [n for n, line in enumerate(lines) if line and line not in old]
    old.update(lines)
    keep = set()
    for n in new:
        keep.update(range(max(0, n - 3), min(len(lines), n + 4)))
        if SEPARATOR.search(lines[n][:LONG]):  # a row of a table: its head is necessary too
            top = n - 1
            while top >= 0 and top not in keep and SEPARATOR.search(lines[top][:LONG]):
                keep.add(top)
                top -= 1
    return [line if n in keep else "" for n, line in enumerate(lines)]


class TooSlow(Exception):
    """The text needs too much time."""


def read(text, file, old=None, deadline=None):
    """Each secret that the context shows. `old` has the lines of older versions of this file."""
    out = {}

    def keep(rule, results, first):
        for value, line, sure in results:
            v = Verdict("text-" + rule, value, first + line, level(value, file, sure))
            old = out.get((value, v.line))
            if old is None or (ORDER[v.level], v.rule != "text-random") > (ORDER[old.level], old.rule != "text-random"):
                out[value, v.line] = v

    if text.startswith("#!") and "." not in file.rsplit("/", 1)[-1]:
        file += ".sh"  # a program without a name ending
    if FETCH_LIST.search(file):
        text = re.sub(r"(\tbranch )'[^'\n]*'( of )", r"\1''\2", text)  # a branch name is not a sentence. The address stays
    lines = text.split("\n")
    if old is not None:
        lines = news(lines, old)
        text = "\n".join(lines)
    if SQL_LIST.search(text):
        for m in SQL.finditer(text):
            keep("sql", sql(m.group(), file), text.count("\n", 0, m.start()))
    keep("random", random_value(text, file), 0)
    keep("access-code", access_code(text, file), 0)
    for rule, value, line, sure in forms.find(text, file):
        keep(rule, [(value, line, sure)], 0)
    for first, block, how in parts(text, lines, marked(text, kind_of(file))):
        if deadline and time.monotonic() > deadline:
            raise TooSlow
        if how is table:
            keep("table", table(block, file), first)
            continue
        keep("sentence", sentence(block, file), first)
        for rule, pattern, reader in PATTERNS:
            if reader is None:
                for n, line in enumerate(block.split("\n")):
                    keep(rule, assignment(line, file), first + n)
                continue
            for m in pattern.finditer(block):
                before = block.rfind("\n", 0, m.start()) + 1 if reader is encoded else m.start()
                before = max(before, m.start() - 100)
                keep(rule, reader(block[before:m.end()], file), first + block.count("\n", 0, before))
        for n, line in enumerate(block.split("\n")):
            if len(line) < LONG and COMMAND.search(line):
                keep("command", command(line, file), first + n)
    return list(out.values())


ORDER = {"weak": 0, "possible": 1, "sure": 2}


def is_template(value):
    """The full value is a place for a value: ${NAME}, <name>, <<name>>, {name}, %s or REDACTED, also with the code of a clean copy."""
    return bool(re.fullmatch(r"\$\w+|\$?\{{1,2}[\w.\[\]()'\"$ -]*\}{1,2}|\$\([^()]*\)|<{1,3}[\w .:-]+>{1,3}|%s|%\(\w+\)s|«[^«»]+»|⟦[^⟦⟧]+⟧|REDACTED(?:_(?:[REDACT]{13}|[REDACT]{10}(?:_[REDACT]{12})?))?", value))


MARK = re.compile(r"REDACTED_(?:[REDACT]{13}|[REDACT]{10}(?:_[REDACT]{12})?)")  # what a clean copy has in the place of a value


def human_text(value):
    """A word or a sentence for a person: "Passwort", "Mot de passe". Not random letters, and not words with "-"."""
    return not any(c.isdigit() for c in value) and (" " in value.strip() or value.isalpha() and (len(value) <= 14 or not value.isascii()))


# The text of a form, such as "Please enter password" or "Forgot Password?". Each word must be on this list, so "blue horse password" is not such a text.
FORM_WORD = r"(?:please|enter|type|repeat|re-?enter|re-?type|confirm|verify|forgot|forgotten|reset|change|choose|create|set|show|hide|your|the|a|new|old|current|again|is|required|invalid|wrong|incorrect)"
FORM_TEXT = re.compile(rf"(?:{FORM_WORD}\s+){{1,4}}(?:{PASSWORD_WORD})(?:\s+{FORM_WORD}){{0,3}}\s*[?!:.*]?", re.I)
ESCAPED = re.compile(r"\\u([0-9a-fA-F]{4})")


def form_text(value):
    """A label of a form. Also one in other letters with at most one digit, such as "second password" in Japanese, and also if the code writes it as \\u30d1."""
    plain = ESCAPED.sub(lambda m: chr(int(m.group(1), 16)), value).strip()
    if FORM_TEXT.fullmatch(plain):
        return True
    rest = re.sub(PASSWORD_WORD, "", plain, flags=re.I)
    return rest != plain and len(rest) <= 6 and len(re.findall(r"\d", rest)) <= 1 and not re.search(r"[!-/:-~]", plain)


def label(rule, match, value, file):
    """True if a hit of a normal rule is only a label or a number, not a secret. The report lists the place of each one."""
    if rule in ("basic-auth-header", "basic-auth-weak"):
        try:
            return b":" not in base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
        except (binascii.Error, ValueError):
            return len(value) < 16
    if rule == "generic-api-key":
        return bool(re.match(r"pk_(?:live|test)_", value) or re.search(PUBLIC_NAME + r"[\"']?\s{0,5}(?:=>|[:=])", match, re.I) and not KNOWN_KEY.match(value))
    if rule in ("curl-password", "sshpass-password", "xml-password", "curl-auth-user", "curl-auth-header", "generic-credential-uri"):
        # Here the value can have a user before it: user:password, or scheme://user:password@host
        m = re.search(r"://[^\s/@]*?:([^\s@]+)@", value + " " + match) if "://" in match else re.fullmatch(r"[^\s:]+:(.+)", value) if rule == "curl-auth-user" else None
        return is_template(m.group(1) if m else value)
    if rule not in ("generic-password", "default-password"):
        return False
    if "${" in match and re.match(r"\+?[a-z-]+\}$", value):
        return True  # the end of ${NAME:+text} in a script
    if re.fullmatch(r"[~^]?\d+(?:\.\d+)+", value) or is_placeholder(value):
        return True
    if form_text(value):
        return True
    if not re.search(r"[!-~]", value):
        return True  # a word in a language with other letters
    if TRANSLATION.search(file) and not value.isascii() and not re.search(r"[A-Za-z]", value):
        return True  # such a word with a number, such as "second password" in Japanese
    if human_text(value) and (TRANSLATION.search(file) or re.search(r"[\"'][^\"'\n]*\s[^\"'\n]*[\"']\s*(?::|=>)", match)):
        return True  # a translation, or the name is a sentence: "Confirm password": "..."
    return bool(re.fullmatch(r"[a-z]+(?:[_-][a-z]+)*", value) and re.search(r"_(?:TABLE|FIELD|COLUMN|NAME|DRIVER|TYPE)\b", match))


# Names of values that are made to be public. The value alone gives no access.
PUBLIC_NAME = (r"(?:site[_-]?key|client[_-]?id|publishable[_-]?key|spreadsheet[_-]?id|sheet[_-]?id|project[_-]?id|tenant[_-]?id|app[_-]?id|account[_-]?id|customer[_-]?id"
               r"|channel[_-]?id|measurement[_-]?id|pixel[_-]?id|tracking[_-]?id|container[_-]?id|user[_-]?pool[_-]?id|distribution[_-]?id)")
KNOWN_KEY = re.compile(r"^(?:AKIA|ASIA|AIza|gh[pousr]_|github_pat_|glpat-|sk[-_]|rk_|xox|SG\.|npm_|eyJ|-----BEGIN|whsec_|apify_|pplx-|hf_)")


# Only simple parts can stay: small letters, few words, and almost no digits. A name with more in it can be a second secret.
WORD_PART = r"[a-z]{1,14}(?:[_-][a-z]{1,14}){0,2}"
DATABASE_ADDRESS = re.compile(r"((?:mysql|mariadb|postgres|postgresql|pgsql|redis|rediss|mongodb|amqp|amqps)(?:\+(?:pymysql|mysqldb|mysqlconnector|psycopg|psycopg2|asyncpg|aiomysql|srv))?://)(" + WORD_PART + r")?:([^\s:@/?#]{1,200})@"
                              r"((?:" + WORD_PART + r"\d{0,2}|localhost|host\.docker\.internal|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:/(?:" + WORD_PART + r"|\d{1,2})?)?"
                              r"(?:\?(?:charset=utf8(?:mb4)?|encoding=utf-?8|sslmode=(?:disable|prefer|require|verify-ca|verify-full)|serverVersion=\d{1,2}(?:\.\d{1,2}){0,2}))?)")


def address_parts(value):
    """The address of a database as (start, user, password, rest), or None if a part other than the password can be secret."""
    m = DATABASE_ADDRESS.fullmatch(value)
    if not m or len(m.group(2) or "") + len(m.group(4)) > 80:
        return None
    return m.group(1), m.group(2) or "", m.group(3), m.group(4)


TUNING = re.compile(r"(?:EXPIR\w*|MINUTES?|SECONDS?|HOURS?|DAYS?|TTL|TIMEOUT|LIFETIME|MAX|MIN|LIMIT|COUNT|SIZE|LENGTH|LEN|ROUNDS|RETRIES|RATE|PORT|TOKENS|ENABLED?|DISABLED?|DEBUG|REQUIRED|VERSION)$", re.I)


def is_switch(name, value):
    """TOKEN_EXPIRE_MINUTES=60 and AUTH_ENABLED=true: the name has a word of a secret, but the value is a number or a switch."""
    return bool(re.fullmatch(r"(?i)true|false", value) or TUNING.search(name) and re.fullmatch(r"\d{1,6}", value) and not re.search(r"pass|pin|code|otp", name, re.I))


def check_settings(text):
    """The lines of a settings file (.env) that a person must read. An empty list means: each line is a public or simple value.

    This is a list of what is safe, not of what is dangerous. An unknown line is never safe.
    """
    unknown = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        m = re.match(r"#*\s*(?:export\s+)?([A-Za-z_][\w.:/@-]{0,80}?)\s*=\s*(.*)$", line)
        if not m:
            if line and not (line.startswith("#") and not any(invented(w) or random_text(w, 12) for w in words(line)) and len(line) < 300):
                unknown.append((n, "(a line)"))
            continue
        name, value = m.group(1), re.sub(r"\s+#\s.*$", "", m.group(2)).strip().strip("\"'")
        behind = re.search(r"\s+#\s(.*)$", m.group(2))
        if behind and any(invented(w) or random_text(w, 12) for w in words(behind.group(1))):
            unknown.append((n, name))  # DEBUG=true  # the password
            continue
        default = re.search(r"\$\{\w{1,80}:?[-=?+]([^}]{1,300})", value)
        if default and not re.search(PUBLIC_NAME + "$", name, re.I) and (re.search(SECRET_WORD, name, re.I) or invented(default.group(1)) or random_text(default.group(1), 12)):
            unknown.append((n, name))  # ${NAME:-the password}
            continue
        if not value or PLACEHOLDER.search(value) and re.search(r"\w", value) or re.fullmatch(r"(?i)true|false|null|none|yes|no|on|off|\d{1,5}", value) and not re.search(SECRET_WORD, name, re.I):
            continue
        if is_switch(name, value) and not behind:
            continue
        address = address_parts(value)
        if address and MARK.fullmatch(address[2]):
            continue  # an address in a clean copy
        if KNOWN_KEY.match(value) or len(value) > 300:
            unknown.append((n, name))
        elif re.search(PUBLIC_NAME + "$", name, re.I):
            continue
        elif re.search(SECRET_WORD, name, re.I):
            unknown.append((n, name))
        elif re.fullmatch(r"(?:https?|wss?)://[\w.-]+(?::\d+)?(?:/[\w./{}$-]*)?", value):
            if any(random_text(x, 12) or invented(x) for x in re.split(r"[/.]", value)):
                unknown.append((n, name))
        elif not re.fullmatch(r"[\w .,:/@+\[\]$-]{1,80}", value) or any(invented(w) or random_text(w, 12) or len(w) > 24 for w in re.split(r"[\s,/@:]+", value)):
            unknown.append((n, name))
    return unknown


SECRET_WORD = r"pass|pwd|(?:^|_)pw(?:$|_)|secret|token|key|cred|auth|salt|dsn|private|webhook|signature|cert|senha|contrase|kennwort|mot_?de_?pass|mnemonic|seed_?phrase|wallet|(?:^|_)(?:psk|mdp|clave)(?:$|_)|(?:^|_)pin(?:$|_)|database_url|conn"


def mask(value):
    """A long random key as "as...sf", so that a person can recognize it. All others are hidden: four letters help to guess a password."""
    if len(value) >= 20 and re.fullmatch(r"[\w+/=.-]+", value, re.A) and random_text(value, 20, 1):
        return value[:2] + "..." + value[-2:]
    return "[hidden]"


def name_class(file):
    """All that the readers and the scanner see of a name. Two equal files with the same class have the same result, so one of them is read.
    Each rule that looks at a name must be in here. A test compares this list with the code."""
    from . import rules
    last = file.rsplit("/", 2)[-2:]
    return (*last, *(bool(rule.search(file)) for rule in (TEST_FOLDER, TEST_PATH, TRANSLATION, RANDOM_IS_NORMAL, forms.CHAT, FETCH_LIST)), file.startswith(".git/"), file.startswith("("), rules.must_be_text(file))


def check_hit(rule, match, value, file):
    """The level of a hit of Betterleaks, or None for a label."""
    if label(rule, match, value, file):
        return None
    guess = ("generic-password", "default-password", "xml-password", "generic-credential-uri", "curl-password", "sshpass-password")
    return level(value, file, True) if rule in guess else "sure"


from . import forms  # noqa: E402  (at the end, because forms uses this file)
