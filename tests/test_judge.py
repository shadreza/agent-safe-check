"""Break tests for the reader (checker/judge.py) and for the report. Every value is random and fake, made at run time."""
import json
import os
import secrets
import string
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import advice, core, judge
from tests import test_checker

WORDS = "harbour tulip mango lantern copper walnut orbit saffron pebble meadow falcon ginger velvet anchor maple comet".split()


def human():
    a, b = secrets.SystemRandom().sample(WORDS, 2)
    return f"{a.capitalize()}{b}{secrets.randbelow(90) + 10}!"


def key(n=32):
    while True:
        k = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
        if sum(c.isdigit() for c in k) >= 4:
            return k


# (reader, file, text, maker, line of the value)
SECRETS = [
    ("sentence", "docs/a.md", "# Tablets\nThe password for the front desk is\n{} (do not change it)\n", human, 3),
    ("sentence", "src/a.py", "x = 1\n# log in with deploy and {}\n", human, 2),
    ("sentence", "docs/b.md", "仮のものを設定したので {} で入ってください。\n", human, 1),
    ("sentence", "docs/c.md", "To test by hand use ops-sync / {} on the site.\n", human, 1),
    ("table", "docs/d.md", "| Env | User | Password |\n|---|---|---|\n" + "| old | nobody | - |\n" * 6 + "| test | kasia | {} |\n", human, 9),
    ("login_call", "src/b.py", 'db = connect("db.shop-internal.net", "app", "{}")\n', human, 1),
    ("sql", "db/a.sql", "INSERT INTO staff (email, role, pw) VALUES\n  ('a@b.test', 'admin', crypt('{}', gen_salt('bf')));\n", human, 2),
    ("encoded", "web/a.ts", 'const auth = atob("{}");\n', lambda: __import__("base64").b64encode(f"svc:{human()}".encode()).decode(), 1),
    ("pair", "docs/p.json", '{{"key": "X-Api-Key",\n "value": "{}"}}\n', key, 2),
    ("assignment", "app/build.gradle", 'storePassword "{}"\n', human, 1),
    ("command", "a.sh", "#!/bin/sh\nmysql -u root -p{} shop\n", human, 2),
    ("address", "src/d.js", "load(`/v1?user=1&api_key={}`)\n", key, 1),
    ("header", "a.http", "X-Origin-Token: {}\n", key, 1),
    ("random_value", "src/c.js", 'const conf = ["{}"];\n', key, 1),
    ("access_code", "deploy.sh", "ssh web \"echo '{}' | sudo -S systemctl restart app\"\n", human, 1),
]
FORMS = [  # forms from the misses of the third exam: (file, text, maker)
    ("a.ipynb", '    "engine = create_engine(\\"postgresql://analyst:{}@db1.shop.test/x\\")"\n', lambda: human()[:-1] + "?77"),
    ("Jenkinsfile", "sh 'docker login -u bot -p {} harbor.shop.test'\n", lambda: str(__import__("uuid").uuid4())),
    ("mail.txt", "le portail a changé, il faut maintenant taper {} pour entrer.\n", lambda: "Tulipe+Lanterne" + str(secrets.randbelow(90) + 10)),
    ("ops-chat.json", '{{"text": "vpn is broken"}},\n{{"text": "yes. try {}"}}\n', lambda: "-".join(secrets.SystemRandom().sample([w for w in WORDS if len(w) > 4], 4))),
    ("nginx.conf", "# basic auth stays for now (kpi / {})\n", lambda: "Tulip" + "?" + str(secrets.randbelow(9000) + 1000) + "x"),
    ("main.tf", "echo 'svc-backup:{}' | chpasswd\n", lambda: ".".join(secrets.SystemRandom().sample(WORDS, 4))),
    ("staff.json", '["desk@shop.test", "{}"]\n', lambda: "tulip-mango-" + str(secrets.randbelow(9000) + 1000) + "!"),
    ("mail.go", 'auth := smtp.PlainAuth("", "a@gmail.com", "{}", host)\n', lambda: " ".join("".join(secrets.choice(string.ascii_lowercase) for _ in range(4)) for _ in range(4))),
    ("chat.txt", "[12.03.25] Jana: nimm meinen, jana.b und dann {}\n", lambda: "tulip" + str(secrets.randbelow(9000) + 1000) + "Mango!"),
    ("join.ps1", '$pw = ConvertTo-SecureString "{}" -AsPlainText -Force\n', lambda: "TulipMango-Lantern-" + str(secrets.randbelow(90) + 10)),
    ("switch.cfg", " snmp-server community {} RW\n", lambda: "tulip-mng" + str(secrets.randbelow(90) + 10)),
    ("switch.cfg", "username admin privilege 15 secret 0 {}\n", human),
    ("vm.args", "-setcookie {}\n", lambda: "".join(secrets.choice(string.ascii_uppercase) for _ in range(20))),
    ("links.py", '_SEED = bytes.fromhex("{}")\n', lambda: secrets.token_hex(24)),
    ("sync.py", 'client = SisClient("sis.shop.test", "svc-a", "{}", 30)\n', lambda: "kd" + str(secrets.randbelow(90) + 10) + "xqp7mzt.RWe4T"),
    ("wiki.md", "Add the calendar: https://calendar.shop.test/ical/team/{}/basic.ics\n", lambda: secrets.token_hex(16)),
    ("sso.md", "The portal shows it only one time:\n  {}\n", lambda: key(12) + "~" + key(24)),
    ("room.md", "The network uses the same words as the printers, {}, so that it is easy.\n", lambda: "-".join(secrets.SystemRandom().sample([w for w in WORDS if len(w) > 4], 4))),
    ("notes.md", "The guest network is AULA and it lets you in with {}, for now.\n", lambda: "TulipMango" + str(secrets.randbelow(900) + 100)),
    ("a.ipynb", '"SFTP_PASS {}\\n",\n', lambda: key(14)),
    ("site.xml", '<User>a</User>\n<Pass encoding="base64">{}</Pass>\n', lambda: __import__("base64").b64encode(human().encode()).decode()),
    ("geraete.csv", "ort;raum;kennung\nBonn;1;{}\n", lambda: "tulip" + str(secrets.randbelow(9000) + 1000) + "Mango"),
]
NORMAL = {
    # a branch name in the list that "git fetch" writes
    ".git/FETCH_HEAD": "a5d5a0b6f2d318fb89635445e863a6fe6025c6da\tnot-for-merge\tbranch 'bugfix/user_pass_fix_123' of ssh.bitbucket.org:acme/app\n",
    # a shell pattern that lists permitted characters is not a password
    "src/login.sh": 'case "${login:-}" in *[!A-Za-z0-9@._+-]*) login="" ;; esac\n',
    # a resource name: the name of the setting, a line, and a number
    "src/Api.php": "'geoTargetConstants' => ['geoTargetConstants/2392'],\n",
    "docs/b.md": "Login: 1Password, `op://Team-Ops/viewer/password`.\n",
    "docs/e.md": "A **24-Stunden** format, Treasurer&#8217;s, Windows10Pro, TestRebuild404Handlers, 150163017+Aum-Patel@users.noreply.github.com, iPhone15Pro and TLS1.3+HTTP2.\n",
    "a.kt": 'mac.init(SecretKeySpec(SHARED_KEY.toByteArray(), "HmacSHA256"))\n',
    "ci.yml": 'script: echo "$P" | docker login -u "$U" --password-stdin "$REGISTRY"\n  - docker login -u "$U" -p "$P" "$R"\n  - echo "bot:$PASS" | chpasswd\n',
    "s.cfg": "snmp-server community public RO\nusername admin secret $ADMIN_SECRET\n",
    "p.yml": "ref: arn:aws:secretsmanager:eu-south-2:000000000000:secret:shop/reporting-RntSay\n",
    "f.md": "We use the words red-green-blue as names. See https://github.com/a/b/pull/12/files and the password rules.\nsome-long-file-name-of-a-normal-page\n",
    "g.py": 'c = Client("db.shop.test", "readonly", "utf8mb4")\nd = ApiClient("https://a.test", "v2", "application/json")\n',
    "b.xml": "<password>${db.password}</password><pass>changeme</pass><passwordPolicy>Strong1234</passwordPolicy>\n",
    "c.md": "Connect with `postgresql://user:password@localhost/db` or `mysql://root:${PW}@db/x`. We try red-green-refactor-again for each account.\n",
    "lang/de.json": '{"Password": "Passwort", "Confirm password": "Passwort wiederholen", "Your password": "Ihr Passwort"}\n',
    "docs/a.md": "Set the password in the settings. See JIRA-1234, release v1.24.3, commit 3f786850e387550fdab836ed7e6dc881de23001b and sha256 for the token.\n",
    "src/a.py": 'password = os.environ["DB_PASSWORD"]\ntoken = get_token(user)\nif password == "":\n    raise ValueError("password is required")\n',
    "k8s.yml": "env:\n  - name: DB_PASSWORD\n    valueFrom: {secretKeyRef: {name: db, key: password}}\n",
    ".env.example": "DB_PASSWORD=change-me\nAPI_KEY=your_api_key_here\nTOKEN=${TOKEN}\n",
    "package.json": '{"dependencies": {"passport": "0.7.0", "buffer-crc32": "0.2.3", "jsonwebtoken": "^9.0.2"}}\n',
    "a.sql": "INSERT INTO staff (email, password_hash) VALUES ('a@b.test', '$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234');\n",
}


class Reader(unittest.TestCase):
    def test_each_reader_finds_its_secret(self):
        for reader, file, text, maker, line in SECRETS:
            for _ in range(20):
                value = maker()
                found = [v for v in judge.read(text.format(value), file) if value in v.value or v.value in value]
                self.assertIn(line, [v.line + 1 for v in found], (reader, file))

    def test_forms_of_the_third_exam(self):
        for file, text, maker in FORMS:
            for _ in range(20):
                value = maker()
                found = judge.read(text.format(value), file)
                self.assertTrue(any(value.rstrip("!") in v.value for v in found), (file, text))

    def test_forms_are_not_slow(self):
        from checker import forms
        for part in ("a://b:", "<pass ", "X_PASS ", "a" * 40 + ":", "docker login ", '"a@b.c", "', "try aaaa-", "Aa1+", "\"aaaa ", "@"):
            for end in ("", "\n"):
                start = time.monotonic()
                list(forms.find((part + end) * (300_000 // len(part)), "chat.md"))
                self.assertLess(time.monotonic() - start, 6, part)

    def test_text_or_not_text(self):
        """The fast answer "not text" must be the same as the slow one."""
        def slow(data):
            text = data.decode("utf-8", "replace")
            return text.count("\ufffd") * 20 < len(text)
        word = "a password in a file, ü and 本. ".encode()
        for part in (0, 3, 4, 5, 6, 8, 50, 100):
            data = b"".join(b"\xff\xfe\xfd\xff" if secrets.randbelow(100) < part else word[:4] for _ in range(60_000))
            data = b"x\xff\x80\xa0" + data  # not a different encoding
            try:
                data.decode("cp932")
                continue  # this one is old Japanese text
            except UnicodeDecodeError:
                pass
            self.assertEqual(judge.text_of(data) is not None, slow(data), part)
        tail = secrets.token_bytes(2000) + (word * 9000)
        self.assertIn("a password in", judge.text_of(tail) or "")

    def test_random_key_with_the_end_of_a_number(self):
        """0x1f is a normal number, but a random key can also end with 0x1f."""
        for end in ("0x7", "0xad", "0x87"):
            value = key(32 - len(end)) + end
            for text, file in (("load(`/v1?user=1&api_key={}`)\n", "src/d.js"), ("X-Origin-Token: {}\n", "a.http")):
                self.assertTrue(any(value in v.value for v in judge.read(text.format(value), file)), (file, end))
        self.assertFalse(judge.invented("flag-0x1f") or judge.random_text("device-address-0x1f3a"))

    def test_break_each_reader(self):
        """Remove a reader, and its secret must be missed. This proves that the test above tests it."""
        still = []
        for reader, file, text, maker, _ in SECRETS:
            value = maker()
            nothing = lambda *a: iter(())  # noqa: E731
            patterns = tuple((n, p, nothing if r is getattr(judge, reader) else r) for n, p, r in judge.PATTERNS)
            others = {n: nothing for n in ("sentence", "table", "sql", "assignment", "command", "random_value", "access_code") if n == reader}
            # Random text has a second reader. So take it away for the readers that find keys.
            if (maker is key or reader == "encoded") and reader != "random_value":
                others["random_value"] = nothing
            with mock.patch.multiple(judge, PATTERNS=patterns, **others):
                still += [(reader, v.rule) for v in judge.read(text.format(value), file) if value in v.value]
        self.assertEqual(still, [])

    def test_text_of_a_form_is_a_label_in_each_file(self):
        """The same texts as in a translation file, but in a test or in a page."""
        japanese = "\u7b2c2\u30d1\u30b9\u30ef\u30fc\u30c9"
        escaped = japanese.encode("unicode_escape").decode()
        hit = lambda value: judge.check_hit("generic-password", f"PASSWORD: '{value}',", value, "src/a.py")  # noqa: E731
        for value in ("Forgot Password?", "Please enter password", "Confirm Password", "Enter your new password again", japanese, escaped):
            self.assertIsNone(hit(value), value)
        for value in ("blue horse password", "Password" + key(6), "enter " + key(10), "confirm password " + key(8), japanese + key(6), japanese + "2024",
                      escaped + "2024", escaped + "!x", "\\u0041\\u0062" + key(8)):
            self.assertIsNotNone(hit(value), value)

    def test_normal_text_gives_no_alarm(self):
        for file, text in NORMAL.items():
            found = [v.rule for v in judge.read(text, file) if v.level != "weak"]
            self.assertEqual(found, [], file)

    def test_random_passwords_of_eight_characters(self):
        """Some look like a version or a size, such as V8C0r7i8 or 1X5wY60y."""
        missed = sum(not judge.read(f"db:\n  password: {key(8)}\n", "a.yml") for _ in range(1000))
        self.assertLessEqual(missed, 5)

    def test_old_japanese_encodings(self):
        for code in ("euc_jp", "cp932", "utf-16"):
            value = human()
            text = judge.text_of(f"管理画面のパスワードは {value} です。\n".encode(code))
            self.assertIn(value, [v.value for v in judge.read(text, "memo.txt")], code)

    def test_hostile_text_is_not_slow(self):
        import time
        for part in ("insert into a(password", 'password\\"=\\"', 'login("a", "', "password <a", 'variable "password" {', "key" + " " * 70):
            text = (part * 5000)[:20_000]
            for file in ("a.md", "a.py", "a.yml"):
                start = time.monotonic()
                judge.read(text, file)
                self.assertLess(time.monotonic() - start, 8, (part, file))


def worst(module, name, queue):
    """The longest time of one pattern with texts that are made to be slow."""
    import time
    pattern, slow = getattr(module, name), (0, "")
    for piece in ("a", "A", "1", "-", "_", " ", "ab", "a1", "a-", "my", "my-a", "your", "change", "x", "*", ".", "$", "{", "%", "<", "://a", "a:", "a.", "key", "pass", "=", "'", '"', "\\", "1.",
                  "sha", "A_", "/a", "\u200b", "ignore ", "curl "):
        for size in (28, 150, 1000):
            for start in ("", "my", "password", "https://", "<"):
                for end in ("", "!", "\n", "="):
                    begin = time.perf_counter()
                    pattern.search(start + piece * size + end)
                    slow = max(slow, (time.perf_counter() - begin, start + piece))
    queue.put(slow)


class Patterns(unittest.TestCase):
    def test_no_pattern_explodes(self):
        """A project can have text that makes a bad pattern run for hours. This occurred: 42 seconds became 31 minutes."""
        import multiprocessing
        import re
        from checker import cleancopy, rules
        fork = multiprocessing.get_context("fork")
        names = [(m, n) for m in (judge, rules, cleancopy, advice) for n, v in vars(m).items() if isinstance(v, re.Pattern) and isinstance(v.pattern, str)]
        self.assertGreater(len(names), 40)
        for start in range(0, len(names), 4):
            jobs = []
            for module, name in names[start:start + 4]:
                queue = fork.SimpleQueue()
                job = fork.Process(target=worst, args=(module, name, queue), daemon=True)
                job.start()
                jobs.append((name, job, queue))
            for name, job, queue in jobs:
                job.join(60)
                if job.is_alive():
                    job.kill()
                    self.fail(f"{name} explodes")
                self.assertLess(queue.get()[0], 3, name)


class Report(test_checker.Case):
    def report(self, *extra):
        run = self.tool("report", str(self.repo), *extra)
        return run

    def data(self):
        run = self.report("--json")
        return run.returncode, json.loads(run.stdout)

    def test_yes_no_and_person(self):
        self.assertEqual((0, "yes"), (lambda c, d: (c, d["answer"]))(*self.data()))
        value = human()
        self.values.append(value)
        self.write("notes.md", f"The password for the door is {value}\n")
        self.assertEqual((1, "person"), (lambda c, d: (c, d["answer"]))(*self.data()))
        self.secret("a.py")
        code, data = self.data()
        self.assertEqual((1, "no"), (code, data["answer"]))
        for g in data["groups"]:
            self.assertGreaterEqual(len(g["options"]), 2)
            self.assertEqual([o["best"] for o in g["options"]].count(True), 1)

    def test_incomplete_is_not_known(self):
        self.write("a/b.txt", "x\n")
        (self.repo / "a/b.txt").chmod(0)
        code, data = self.data()
        self.assertEqual((2, "unknown"), (code, data["answer"]))

    def test_too_much_text_is_incomplete(self):
        self.write("a.md", "x\n")
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core, "READ_SECONDS", -1):
            self.assertEqual(core.Checker(self.repo).run("room")["verdict"], "incomplete")

    def test_page_shows_no_value_and_no_script(self):
        value = human()
        self.values.append(value)
        self.write("<script>alert(1)<", f"password: {value}\n")
        self.secret("<img src=x onerror=alert(1)>.env")
        out = Path(self.tmp.name) / "r.html"
        run = self.report("--out", str(out))
        self.assertEqual(run.returncode, 1, run.stderr)
        page = out.read_text()
        for v in self.values:
            self.assertNotIn(v, page)
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertIn("default-src 'none'", page)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_report_stays_outside_the_project(self):
        run = self.report("--out", str(self.repo / "r.html"))
        self.assertEqual(run.returncode, 2)
        self.assertFalse((self.repo / "r.html").exists())

    def test_history_only_and_one_finding_for_one_secret(self):
        value = key(24)
        self.values.append(value)
        self.write("db.py", f'URL = "postgresql://app:{value}@db.shop-internal.net/shop"\n')
        self.commit("add")
        self.write("db.py", "URL = None\n")
        self.commit("remove")
        _, data = self.data()
        self.assertEqual([(g["group"], len(g["findings"])) for g in data["groups"]], [("history", 1)])

    def test_weak_password_is_a_note(self):
        self.write("compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n")
        code, data = self.data()
        self.assertEqual((0, "yes", 1), (code, data["answer"], data["counts"]["notes"]))
        # The same word must not hide a real value next to it.
        value = human()
        self.values.append(value)
        self.write("compose.yml", f"services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n      ADMIN_PASSWORD: {value}\n")
        self.assertEqual(self.data()[1]["answer"], "no")

    # ---- thief run 7 ----
    def answer(self):
        return self.data()[1]["answer"]

    def test_strong_password_with_placeholder_text_blocks(self):  # H1
        r = lambda n: key(n)  # noqa: E731
        for value in ("the-" + "-".join(secrets.token_hex(3) for _ in range(3)), r(14) + "9}", f"Exchange-it-{r(10)}9!", r(8) + "9todo" + r(6), r(8) + "9..." + r(6),
                      r(8) + "3xxxxx" + r(6), "md5_" + r(12), ":" + r(12), "".join(secrets.choice("!@#%^&*+=?") for _ in range(16))):
            self.write("src/config.py", f'password = "{value}"\n')
            self.assertNotEqual(self.answer(), "yes", value[:0] + str(len(value)))

    def test_letters_only_password_blocks_in_documents(self):  # H2
        value = "".join(secrets.choice(string.ascii_lowercase) for _ in range(20))
        self.values.append(value)
        for file in ("README.md", "docs/a.md", "examples/a.py", "tests/a.py"):
            self.write(file, f'password = "{value}"\n')
            self.assertNotEqual(self.answer(), "yes", file)
            (self.repo / file).unlink()

    def test_messages_folder_is_not_a_translation(self):  # H3
        value = "-".join(secrets.SystemRandom().sample(WORDS, 4))
        for file in ("src/messages/mailer.py", "src/language/a.py", "lang/en/a.php"):
            self.write(file, f'DB_PASSWORD = "{value}"\n')
            self.assertNotEqual(self.answer(), "yes", file)
            (self.repo / file).unlink()

    def test_decision_hides_no_other_value(self):  # H4
        dev = "hotel" + key(8)
        self.write("a.py", f'db_password = "{dev}"\n')
        self.write("b.py", f'x_password = "{dev}"\n')
        ids = [f["id"] for g in self.data()[1]["groups"] for f in g["findings"]]
        self.assertEqual(self.tool("decide", str(self.repo), *ids, "--status", "dev-only", "--owner", "Toy", "--reason", "test").returncode, 0)
        self.assertEqual(self.answer(), "yes")
        self.write("c.json", json.dumps({"dev_password": dev, "prod_password": f"{dev}-{key(8)}7"}) + "\n")
        self.assertEqual(self.answer(), "no")

    def test_wrong_id_saves_no_decision(self):
        self.write("a.py", f'db_password = "{human()}"\n')
        fid = self.data()[1]["groups"][0]["findings"][0]["id"]
        self.assertEqual(self.tool("decide", str(self.repo), fid, "0" * 16, "--status", "dev-only", "--owner", "Toy", "--reason", "test").returncode, 2)
        self.assertEqual(self.answer(), "no")

    def test_value_that_was_put_aside_is_hidden_in_names(self):  # H5
        value = " ".join(secrets.SystemRandom().sample(WORDS, 5))
        self.values.append(value)
        self.write("lang/de.json", json.dumps({"Your password": value}) + "\n")
        self.write(f"{value}/.env", f"API_KEY={key()}\n")
        self.data()

    def test_folder_name_cannot_change_the_terminal(self):  # H6
        value = test_checker.token()
        self.values.append(value)
        self.repo.rename(self.repo.with_name(f"\x1b[31m{value}"))
        self.repo = self.repo.with_name(f"\x1b[31m{value}")
        self.env["HOME"] = self.tmp.name
        run = self.report()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("\x1b", run.stdout + run.stderr)
        pages = [p.name for p in Path(self.tmp.name, "agent-safe-reports").iterdir()]
        self.assertEqual(len(pages), 1)
        self.assertRegex(pages[0], r"^[A-Za-z0-9-]+\.html$")
        self.assertNotIn(value, pages[0])

    def test_report_does_not_follow_a_link(self):  # H7
        victim, link = Path(self.tmp.name) / "victim.txt", Path(self.tmp.name) / "r.html"
        victim.write_text("important")
        link.symlink_to(victim)
        self.assertEqual(self.report("--out", str(link)).returncode, 0)
        self.assertEqual(victim.read_text(), "important")
        self.assertFalse(link.is_symlink())

    def test_one_slow_file_is_incomplete(self):  # H8
        self.write("a.js", ("key: " * 300 + "\n") * 40)
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core, "FILE_SECONDS", 0):
            result = core.Checker(self.repo).run("room")
        self.assertEqual(result["verdict"], "incomplete")
        self.assertIn("a.js", result["problems"][0])

    def test_basic_header_with_other_letters(self):  # H10
        import base64
        value = base64.b64encode(f"admin:Str\xe4{key(8)}".encode("latin-1")).decode()
        self.values.append(value)
        self.write("a.lock", f"Authorization: Basic {value}\n")
        self.assertEqual(self.answer(), "no")

    # ---- fewer false findings ----
    PUBLIC = ("# settings of the site\nAPP_NAME=\"My Shop\"\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=\nAPP_URL=https://shop.tanuki-web.jp/api\nPORT=8080\n"
              "AWS_DEFAULT_REGION=ap-northeast-1\nGOOGLE_CLIENT_ID={}-abc.apps.googleusercontent.com\nSPREADSHEET_ID={}\nDB_PASSWORD=${{DB_PASSWORD}}\n")

    def test_settings_file_with_public_values_is_a_note(self):
        text = self.PUBLIC.format(secrets.randbelow(10**12), key(44))
        self.write(".env.dev", text)
        self.commit("settings")
        code, data = self.data()
        self.assertEqual((0, "yes"), (code, data["answer"]), [f["message"] for g in data["groups"] for f in g["findings"]])
        self.assertTrue(data["counts"]["notes"])
        # Each of these lines must block the file.
        for line in ("DB_PASSWORD=sunflower", "DB_PASSWORD=1111", "DB_PASSWORD=!!!!", "SMTP_PW=abcd", f"SOMETHING={key(16)}", "DATABASE_URL=postgres://a:b@c/d", f"HOOK=https://hooks.tanuki-web.jp/{key(20)}",
                     f"CLIENT_ID=ghp_{key(36)}", "MY_SECRET=true-story", "ADMIN_PIN=4821", f"# old: {human()}", f"#API_TOKEN={key(10)}", "FOO=" + human()):
            self.write(".env.dev", text + line + "\n")
            self.assertEqual(self.answer(), "no", line.split("=")[0])

    def test_old_settings_file_with_a_secret_blocks(self):
        text = self.PUBLIC.format(1, key(44))
        self.write(".env.dev", text + "DB_PASSWORD=sunflower\n")
        self.write("same.txt", text + "DB_PASSWORD=sunflower\n")  # the same content with a different name
        self.commit("one")
        self.write(".env.dev", text)
        (self.repo / "same.txt").unlink()
        self.commit("two")
        self.assertEqual(self.answer(), "no")

    def test_names_of_secret_files(self):
        for name in (".env Production", "credential.json", "infra/prod-tfplan", "client_secret_1.json"):
            self.write(name, "x\n")
            self.assertEqual(self.answer(), "no", name)
            (self.repo / name).unlink()

    def test_mask(self):
        long, short = key(32), human()
        self.values += [long, short, long[:4], long[-4:]]
        self.write("a.py", f'api_key = "{long}"\ndb_password = "{short}"\n')
        masks = sorted(f["mask"] for g in self.data()[1]["groups"] for f in g["findings"])
        self.assertEqual(masks, sorted(["[hidden]", f"{long[:2]}...{long[-2:]}"]))
        for value in (human(), key(19), "correct horse battery staple 1234", "-----BEGIN PRIVATE KEY-----\nabc", f"postgres://a:{key(24)}@b/c", "Harbour-Tulip-Mango-Walnut-2019"):
            self.assertEqual(judge.mask(value), "[hidden]")

    def test_many_findings_in_one_folder_are_one_row(self):
        for n in range(6):
            self.values.append(key(32))
            self.write(f"vendor/lib/a{n}.js", f'const x = ["{self.values[-1]}"];\n')
        out = Path(self.tmp.name) / "r.html"
        self.report("--out", str(out))
        page = out.read_text()
        self.assertIn("6 findings of this type", page)
        self.assertEqual([g["group"] for g in self.data()[1]["groups"]], ["vendor"])

    def test_labels_show_their_place(self):
        self.write("lang/de.json", '{"Confirm password": "Passwort wiederholen"}\n')
        data = self.data()[1]
        self.assertEqual((data["answer"], [p["file"] for p in data["labels"]]), ("yes", ["lang/de.json"]))

    def test_each_finding_gets_a_group(self):
        for rule in ("aws-access-token", "github-pat", "generic-password", "private-key", "text-sentence", "text-random", "git-hook", "nested-repository"):
            for file in ("a.py", "docs/a.md", ".github/workflows/a.yml", "web/a.ts", "tests/a.py"):
                kind = "risk" if rule in ("git-hook", "nested-repository") else "secret"
                self.assertIn(advice.group_of(dict(rule=rule, kind=kind, places=[dict(file=file)])), advice.GROUPS)
        self.assertEqual(set(advice.ORDER), set(advice.GROUPS))


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:  # the tests of the toy class run in their own file
    if name not in Report.__dict__:
        setattr(Report, name, None)

if __name__ == "__main__":
    unittest.main()
