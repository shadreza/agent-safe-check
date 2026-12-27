"""Tests for a clean copy that can run: addresses, long marks, and files that a mark breaks. Every value is fake."""
import json
import re
import secrets
import subprocess
import sys
import urllib.parse
from pathlib import Path

from checker import cleancopy, judge
from tests import test_checker, test_fix
from tests.test_checker import SCANNER
from tests.test_judge import human

KEY = b"k" * 32


class Runs(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"

    def form(self, line):
        return cleancopy.settings_form(line.encode() + b"\n", KEY)[0].decode().strip()

    # -- the address of a database --
    def test_address_keeps_its_form(self):
        value = human()
        mark = cleancopy.mark_of(KEY, value)
        quoted = urllib.parse.quote(value, safe="")
        for scheme, rest in (("mysql", "db:3306/shop"), ("postgresql+psycopg2", "127.0.0.1/shop"), ("redis", "cache:6379/0"), ("mysql", "db/shop?charset=utf8mb4&serverVersion=8.0")):
            self.assertEqual(self.form(f"DATABASE_URL={scheme}://shop:{quoted}@{rest}"), f"DATABASE_URL={scheme}://shop:{mark}@{rest}")
        self.assertEqual(self.form(f'REDIS_URL="redis://:{quoted}@cache:6379"'), f"REDIS_URL=redis://:{mark}@cache:6379")
        self.assertEqual(self.form(f"DB_PASSWORD={value}"), f"DB_PASSWORD={mark}")

    def test_address_with_a_second_secret_is_one_mark(self):
        value, other = "Falcon-Tulip-42", secrets.token_hex(12)
        for address in (f"mysql://{other}:{value}@db/shop", f"mysql://shop:{value}@{other}.db/shop", f"mysql://shop:{value}@db/{other}", f"mysql://shop:{value}@db/shop?key={other}",
                        f"mysql://shop:{value}@db/shop?charset={other}", f"https://shop:{value}@host/x", f"mysql://shop:{value}@db/shop#{other}", f"mysql://shop:{value}@{value}/shop",
                        f"mysql://shop:{value}@a@{other}/x", f"mysql://shop:{value}@db/shop {other}", f"mysql://tulip:tulip@db/{other}", "mysql://tulip:tulip@db/shop", f"mysql://a:b:{value}@db/shop"):
            self.assertRegex(self.form(f"DATABASE_URL={address}"), r"^DATABASE_URL=REDACTED_[REDACT_]+$", address)

    def test_copy_with_an_address(self):
        value = "Tk9" + secrets.token_hex(6) + "Vq"
        self.values.append(value)
        self.write(".env", f"DB_HOST=db\nDB_PASSWORD={value}\nDATABASE_URL=mysql://shop:{value}@db:3306/shop\n")
        self.write("docker-compose.yml", f"services:\n  db:\n    image: mariadb:11\n    environment:\n      MARIADB_PASSWORD: {value}\n")
        self.no_git()
        self.copy("--leave-out")
        env = dict(line.split("=", 1) for line in (self.out / ".env").read_text().splitlines())
        address = urllib.parse.urlsplit(env["DATABASE_URL"])
        self.assertEqual((address.username, address.password, address.hostname, address.port, address.path), ("shop", env["DB_PASSWORD"], "db", 3306, "/shop"))
        self.assertIn(f"MARIADB_PASSWORD: {env['DB_PASSWORD']}", (self.out / "docker-compose.yml").read_text())  # so a local database accepts it
        self.assertNotIn(value.encode(), self.content())

    # -- the length of a mark --
    def test_long_value_has_a_long_mark(self):
        for size, wanted in ((31, 19), (32, 32), (64, 32)):
            mark = cleancopy.mark_of(KEY, secrets.token_hex(40)[:size])
            self.assertEqual(len(mark), wanted)
            self.assertTrue(judge.is_placeholder(mark))
            self.assertEqual(judge.MARK.findall(f"a='{mark}'"), [mark])

    def test_scanner_accepts_a_long_mark(self):
        folder = Path(self.tmp.name) / "m"
        folder.mkdir()
        names = ("api_key", "password", "secret_token", "AWS_SECRET_ACCESS_KEY", "client_secret", "salt")
        (folder / "a.py").write_text("".join(f"{n} = '{cleancopy.mark_of(KEY, secrets.token_hex(32))}'\n" for n in names * 5))
        run = subprocess.run([str(SCANNER), "dir", str(folder), "--no-banner", "-l", "error", "-f", "json", "-r", "-"], capture_output=True, text=True, cwd=self.tmp.name)
        self.assertEqual({h["RuleID"] for h in json.loads(run.stdout or "null") or []} - {"generic-password"}, set())  # that rule also finds a short mark
        self.write("m.py", (folder / "a.py").read_text())
        self.assertNotIn("m.py", {p["file"] for f in self.check("room")["findings"] if f["blocks"] for p in f["places"]})

    # -- files that do not work with a mark --
    def test_broken_files_are_named(self):
        mark = cleancopy.mark_of(KEY, "12345678").encode()
        for name, line in (("a.php", b"<?php define('PIN', %s);"), ("a.php", b"<?php $pin = %s;"), ("a.js", b"const o = {pin: %s, a: 1}"), ("a.py", b"PIN = %s\n"), ("a.json", b'{"pin": %s}'), ("a.toml", b"pin = %s\n")):
            self.assertTrue(cleancopy.is_broken(name, line % b"12345678", line % mark), (name, line))
        for name, line in (("a.php", b"<?php define('PIN', '%s');"), ("a.js", b"// pin = %s\n"), ("a.py", b"PIN = '%s'\n# pin = %s\n".replace(b"%s", b"%s", 1).replace(b"# pin = %s", b"# pin")),
                           ("a.json", b'{"pin": "%s"}'), ("a.yml", b"pin: %s\n"), ("a.php", b"<?php $url = 'mysql:password=%s';")):
            self.assertFalse(cleancopy.is_broken(name, line % b"12345678", line % mark), (name, line))
        self.assertFalse(cleancopy.is_broken("a.json", b"{no json", b"{no json " + mark))  # it did not work before

    def test_hostile_file_does_not_stop_the_test_of_a_file(self):
        for name, data in (("a.json", b"[" * 200_000), ("a.py", b"(" * 200_000), ("a.py", b"-" * 200_000 + b"1"), ("a.toml", b"a=" + b"[" * 200_000), ("a.py", b"\0"), ("a.json", b"\xff")):
            self.assertIs(cleancopy.valid(name, data), False, name)
        code = "from checker import cleancopy as c; print(c.valid('a.py', b'x = \"' + bytes([92]) + b'd\"; 1 is 1'))"  # Python has a warning about it
        run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=test_checker.ROOT)
        self.assertEqual((run.stdout, run.stderr), ("True\n", ""))

    def test_copy_says_what_does_not_work(self):
        value = secrets.token_hex(12)
        self.values.append(value)
        self.write("good.json", json.dumps({"password": value}))
        self.write("bad.toml", f'# x\npassword = "{value}"\n')
        self.write("conf.php", "<?php\n$db_password = 9481736250;\n$b = 1;\n")
        for git in (False, True):
            if git:
                self.out = self.out.with_name("copy2")
                self.git("init", "-q")
                self.git("add", "-A")
                self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x")
            else:
                self.no_git()
            run = self.copy("--leave-out")
            guide = (self.out / "AGENT-SAFE.md").read_text()
            self.assertIn("## Run this copy", guide)
            blanked = b"9481736250" not in (self.out / "conf.php").read_bytes()
            self.assertEqual("- `conf.php`" in guide, blanked)
            self.assertEqual("Do not work now" in run.stdout, blanked)
            self.assertNotIn("- `good.json`", guide)
            self.assertTrue(re.search(r"REDACTED_", (self.out / "good.json").read_text()))
