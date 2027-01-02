"""Tests for moving secrets out of a project. Every value is fake. The languages run only if they are on this computer."""
import json
import os
import pty
import secrets
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import core, moveout
from tests import test_checker

V = "Tk9a81f3bd9e07c2Vq"
W = {V: None}


def change(kind, text, name="a.x", wide=(V,)):
    data, done, left = moveout.change_code(kind, name, text.encode(), dict.fromkeys(wide), moveout.Names({}), {}, lambda t: [v for v in wide if v in t])
    return data.decode(), done, left


class Languages(unittest.TestCase):
    def test_php_places(self):
        for text, new in ((f"<?php $db_password = '{V}';", "<?php $db_password = getenv('DB_PASSWORD');"),
                          (f'<?php return ["api_key" => "{V}"];', "<?php return [\"api_key\" => getenv('API_KEY')];"),
                          (f"<?php define('MAIL_TOKEN', '{V}');", "<?php define('MAIL_TOKEN', getenv('MAIL_TOKEN'));"),
                          (f"<?php f($a, '{V}');", "<?php f($a, getenv('APP_SECRET'));"),
                          (f"<?php $h['x'] = 'Bearer {V}';", "<?php $h['x'] = ('Bearer ' . getenv('APP_SECRET'));"),
                          (f"<?php class A {{ function f() {{ $k = new class {{ function g() {{ return '{V}'; }} }}; }} }}", None),
                          (f"<?php $c = Foo::class; if (1) {{ $t = '{V}'; }}", None), (f"<?php $f = function ($a = 1) {{ return '{V}'; }};", None),
                          (f"<?php $f = fn($a) => '{V}';", None), (f"<?php $x = <<<A\n it's\n A;\n$t = '{V}';", None)):
            out, done, left = change("php", text)
            self.assertNotIn(V, out, text)
            self.assertEqual((len(done), left), (1, {}))
            if new:
                self.assertEqual(out, new)

    def test_php_places_that_cannot_call(self):
        for text in (f"class A {{ private $k = '{V}'; }}", f"class A {{ const K = '{V}'; }}", f"const K = '{V}';", f"class A {{ public $a = ['x' => [\n'k' => '{V}']]; }}", f"function f($k = '{V}') {{}}",
                     f"class A {{ function f(array $a = ['{V}']) {{}} }}", f"function f() {{ static $k = '{V}'; }}", f"$f = fn($a = '{V}') => 1;", f"#[Key('{V}')]\nfunction f() {{}}",
                     f"enum E: string {{ case A = '{V}'; }}", f"trait T {{ protected $h = 'Bearer {V}'; }}"):
            out, done, left = change("php", "<?php\n" + text)
            self.assertIn(V, out, text)
            self.assertEqual((done, len(left)), (set(), 1), text)

    def test_php_texts_that_are_no_text(self):
        for text in (f"<b>'{V}'</b>", f"<?php // '{V}'\n", f"<?php /* '{V}' */", f"<?php # '{V}'\n", f"<?php $a = <<<X\n'{V}'\nX;\n", f"<?php $a = \"$b {V}\";", f"<?php ?>'{V}'"):
            self.assertEqual(change("php", text)[0], text)

    def test_node_places(self):
        self.assertEqual(change("js", f"const apiKey = '{V}' // it's\nf(\"{V}\", {{a: '{V}'}})")[0], "const apiKey = process.env.API_KEY // it's\nf(process.env.API_KEY, {a: process.env.API_KEY})")
        self.assertNotIn(V, change("js", f"const r = /['\"]/g; const token = '{V}';")[0])
        for text in (f"x = {{'{V}': 1}}", f"// '{V}'", f"/* '{V}' */"):
            self.assertEqual(change("js", text)[0], text)
        with self.assertRaises(ValueError):
            change("js", f"x = `a ${{b}}`; k = '{V}'")

    def test_browser_code_stays_for_a_person(self):
        for name, text in (("webroot/js/a.js", f"k = '{V}'"), ("src/a.js", f"document.title = 1; k = '{V}'"), ("src/b.js", f"$(function () {{ k = '{V}' }})")):
            out, done, left = change("js", text, name)
            self.assertEqual((out, done), (text, set()))
            self.assertIn("browser", str(left))

    def test_python_places(self):
        out = change("py", f'#!/usr/bin/python3\n"""Doc"""\nfrom __future__ import annotations\nimport re\nkey = "é", "{V}"\nh = "Bearer {V}"\n')[0]
        self.assertIn('annotations\nimport os\nimport re\nkey = "é", os.environ[', out)
        self.assertIn('h = ("Bearer " + os.environ[', out)
        for text in (f'"""{V}"""\nx = 1\n', f'x = f"a{{b}}{V}"\n', f'import path as os\nk = "{V}"\n', f'def f(os):\n    return "{V}"\n', f'match x:\n    case "{V}":\n        pass\n', f'k = "{V}"\nimport os\n', f'k = "Tk9a" \\\n  "{V[4:]}"\n'):
            self.assertEqual(change("py", text)[0], text)

    def test_names(self):
        names = moveout.Names({})
        self.assertEqual([names.give(v, wish, rule) for v, wish, rule in (("a1", "dbPassword", ""), ("a2", "db_password", ""), ("a1", "other_key", ""), ("a3", "x", "slack-bot-token"), ("a4", "LD_PRELOAD_KEY", ""), ("a5", "Tk9a81f3bd9e07c2Vq_key", ""))],
                         ["DB_PASSWORD", "DB_PASSWORD_2", "DB_PASSWORD", "SLACK_BOT_TOKEN", "APP_SECRET", "APP_SECRET_2"])
        for name in ("PATH", "LD_PRELOAD", "NODE_OPTIONS", "PYTHONPATH", "BASH_ENV", "GIT_SSH_COMMAND", "a b"):
            self.assertFalse(names.exact(name, "v"), name)
        self.assertFalse(names.exact("DB_PASSWORD", "different"))


class Move(test_checker.Case):
    def setUp(self):
        super().setUp()
        self.pw, self.key = "Tk9" + secrets.token_hex(6) + "Vq", "xoxb-" + "2" * 11 + "-" + "3" * 12 + "-" + secrets.token_hex(12)
        self.values += [self.pw, self.key]
        self.write("config.php", f"<?php\nreturn ['db_password' => '{self.pw}', 'slack_token' => '{self.key}'];\n")
        self.write("app.py", f'import sys\nslack_token = "{self.key}"\ndb_password = "{self.pw}"\nprint(slack_token == sys.argv[1], db_password == sys.argv[2])\n')
        self.write(".env", f"APP=shop\nDB_PASSWORD={self.pw}\n")
        self.write("notes.json", json.dumps({"slack_token": self.key}))
        self.before = self.all()

    def all(self):
        return {p.relative_to(self.repo).as_posix(): p.read_bytes() for p in self.repo.rglob("*") if p.is_file() and ".git" not in p.parts}

    def tool(self, *a):
        return subprocess.run([str(test_checker.ROOT / "agent-safe"), *a], env=self.env, capture_output=True, text=True)

    def vault(self):
        return next((Path(self.env["AGENT_SAFE_HOME"]) / "vault").iterdir())

    def test_names_file_and_a_second_computer(self):
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        text = (self.repo / "agent-safe.names").read_text()
        self.assertEqual([r for r in text.split("\n") if r and r[0] != "#"], ["DB_PASSWORD", "SLACK_TOKEN"])
        self.assertNotIn(self.pw, text)
        found = {p["file"] for i in self.check("room")["findings"] for p in i["places"]}
        self.assertNotIn("agent-safe.names", found)
        self.env["AGENT_SAFE_HOME"] = str(Path(self.tmp.name) / "second")  # no vault here
        run = self.tool("vault", str(self.repo))
        self.assertEqual((run.returncode, run.stdout.split()), (1, ["MISSING", "DB_PASSWORD", "MISSING", "SLACK_TOKEN"]))
        run = self.tool("run", str(self.repo), "--", "true")
        self.assertEqual(run.returncode, 2)
        self.assertIn("DB_PASSWORD, SLACK_TOKEN", run.stderr)
        self.env.update(DB_PASSWORD="from-the-server", SLACK_TOKEN="from-the-server")  # a server gives the values itself
        self.assertNotIn("no value for", self.tool("run", str(self.repo), "--", "true").stderr)

    def test_a_person_sets_one_value(self):
        main, part = pty.openpty()
        run = subprocess.Popen([str(test_checker.ROOT / "agent-safe"), "vault", str(self.repo), "DB_PASSWORD"], env={**self.env, "TERM": "xterm"},
                               stdin=part, stdout=part, stderr=part, start_new_session=True)
        os.close(part)
        out = b""
        while b"do not see it" not in out:
            out += os.read(main, 4096)
        time.sleep(0.5)  # the terminal does not echo now
        os.write(main, (self.pw + "\n").encode())
        while b"Saved" not in out:
            out += os.read(main, 4096)
        self.assertEqual(run.wait(30), 0)
        os.close(main)
        self.assertNotIn(self.pw.encode(), out)
        self.assertEqual(moveout.values(self.vault() ), {"DB_PASSWORD": self.pw})
        self.assertIn("set      DB_PASSWORD", self.tool("vault", str(self.repo)).stdout)

    def test_only_a_person_and_only_usable_names(self):
        for words, said in ((("run", str(self.repo), "--", "env"), "Claude Code"), (("vault", str(self.repo), "DB_PASSWORD"), "Claude Code")):
            self.env["CLAUDECODE"] = "1"
            run = self.tool(*words)
            self.assertEqual(run.returncode, 2)
            self.assertIn(said, run.stderr)
        del self.env["CLAUDECODE"]
        self.assertIn("terminal", self.tool("vault", str(self.repo), "DB_PASSWORD").stderr)
        self.write("agent-safe.names", "PATH\nLD_PRELOAD\n\x1b]0;x\nOK_NAME\n")
        run = self.tool("vault", str(self.repo))
        self.assertEqual(run.stdout.split(), ["MISSING", "OK_NAME"])

    def test_whole_way(self):
        run = self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual(self.all(), self.before)  # no list was shown
        run = self.tool("move-out", str(self.repo))
        self.assertEqual(self.all(), self.before)
        self.assertIn("notes.json:1", run.stdout)
        self.assertIn("DB_PASSWORD, SLACK_TOKEN", run.stdout)
        run = self.tool("move-out", str(self.repo), "--apply")
        now = self.all()
        for value in (self.pw, self.key):
            self.assertNotIn(value, run.stdout + run.stderr)
            for name in ("config.php", "app.py", ".env"):
                self.assertNotIn(value.encode(), now[name])
        self.assertEqual(now["notes.json"], self.before["notes.json"])
        self.assertEqual([p for p in self.repo.parent.iterdir() if "before" in p.name], [])  # no old file beside the project
        self.assertEqual(self.vault().stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.vault() / "values.json").stat().st_mode & 0o777, 0o600)
        run = self.tool("run", str(self.repo), "--", sys.executable, "app.py", self.key, self.pw)
        self.assertEqual((run.stdout, run.returncode), ("True True\n", 0))
        self.assertEqual(self.tool("run", str(self.repo), "--", sys.executable, "-c", "import sys; sys.exit(7)").returncode, 7)
        self.write("app.py", "changed = 1\n")
        run = self.tool("move-out", str(self.repo), "--undo")
        self.assertEqual({k: v for k, v in self.all().items() if k != "app.py"}, {k: v for k, v in self.before.items() if k != "app.py"})
        self.assertIn("app.py", run.stdout)
        self.assertEqual((self.repo / "app.py").read_text(), "changed = 1\n")

    def test_change_after_the_list_stops_the_move(self):
        self.tool("move-out", str(self.repo))
        self.write("app.py", (self.repo / "app.py").read_text() + "x = 1\n")
        before = self.all()
        self.assertIn("nothing was written", self.tool("move-out", str(self.repo), "--apply").stdout)
        self.assertEqual(self.all(), before)

    def test_second_move_keeps_the_names(self):
        for _ in range(2):
            self.tool("move-out", str(self.repo))
            self.tool("move-out", str(self.repo), "--apply")
            self.write("late.py", f'smtp_password = "{self.pw}"\n')
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual((self.repo / "late.py").read_text(), "import os\nsmtp_password = os.environ['DB_PASSWORD']\n")
        self.assertEqual({*json.loads((self.vault() / "values.json").read_text())}, {"DB_PASSWORD", "SLACK_TOKEN"})

    SETTINGS = """APP_NAME=shop
APP_KEY=base64:{a}=
APP_DEBUG=true
DB_HOST=db
DB_PASSWORD='{b}'
DATABASE_URL=mysql://shop:${{DB_PASSWORD}}@${{DB_HOST}}/shop
MAIL_FROM="Shop <mail@shop.example>"
SLACK_TOKEN={c}  # the bot
TOKEN_EXPIRE_MINUTES=60
EMPTY_KEY=
# OLD_PASSWORD={b}
ESCAPED_SECRET="a\\nb{b}"
"""

    def containers(self):
        """A project that gives its settings files to docker compose, in all forms."""
        self.values = []  # the vault has the values, and docker compose shows them
        text = self.SETTINGS.format(a=secrets.token_hex(21), b=self.pw, c=self.key)
        self.write("repos/api/.env.dev", text)
        self.write("repos/api/.env.test", f"DB_PASSWORD=other{self.pw}\nAPP_ENV=test\n")
        self.write("repos/api/public.env", "APP_ENV=dev\nDB_HOST=db\n")
        self.write("repos/api/docker-compose.yml", """services:
  app:
    image: x
    env_file: .env.dev  # the settings
    environment:
      ROLE: app
  worker:
    image: x
    env_file:
      # first the public ones
      - public.env
      - ./.env.dev
      - .env.test
    command: ["work"]
  test:
    image: x
    env_file:
    - path: .env.test
      required: true
    - path: "public.env"
""")
        self.write("deploy/dev.yaml", "services:\n  one:\n    image: x\n    env_file: ../repos/api/.env.dev\n")

    def config(self, file, *before):
        run = subprocess.run([*before, "docker", "compose", "-f", str(self.repo / file), "config", "--format", "json"], env=self.env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return {n: s.get("environment") for n, s in json.loads(run.stdout)["services"].items()}

    @unittest.skipUnless(shutil.which("docker"), "no docker")
    def test_containers_get_the_same_settings(self):
        self.containers()
        before, files = self.all(), ("repos/api/docker-compose.yml", "deploy/dev.yaml")
        old = [self.config(f) for f in files]
        self.assertEqual(old[0]["app"]["SLACK_TOKEN"], self.key)
        run = self.tool("move-out", str(self.repo))
        self.assertNotIn(".env.dev:", run.stdout)  # no line for a person
        self.assertIn("2 settings files go to docker compose", run.stdout)
        self.assertEqual(self.all(), before)
        self.tool("move-out", str(self.repo), "--apply")
        now = self.all()
        for value in (self.pw, self.key):
            for name in ("repos/api/.env.dev", "repos/api/.env.test"):
                self.assertNotIn(value.encode(), now[name])
        for line in (b"APP_NAME=shop\n", b"DB_HOST=db\n", b"TOKEN_EXPIRE_MINUTES=60\n", b"EMPTY_KEY=\n"):
            self.assertIn(line, now["repos/api/.env.dev"])
        self.assertEqual(now["repos/api/public.env"], before["repos/api/public.env"])
        self.assertIn(b"env_file:\n      - .env.dev\n      - \"${SECRETS_DIR:?", now["repos/api/docker-compose.yml"])
        start = [str(test_checker.ROOT / "agent-safe"), "run", str(self.repo), "--"]
        self.assertEqual([self.config(f, *start) for f in files], old)
        bare = subprocess.run(["docker", "compose", "-f", str(self.repo / files[0]), "config"], env=self.env, capture_output=True, text=True)
        self.assertIn("start it with agent-safe run", bare.stderr)
        for p in (self.vault() / "env").iterdir():
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.vault() / "env").stat().st_mode & 0o777, 0o700)
        self.write("repos/api/.env.dev", (self.repo / "repos/api/.env.dev").read_text() + f"NEW_TOKEN=xoxb-{'4' * 11}-{'5' * 12}-{secrets.token_hex(12)}\n")  # a second move
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual((self.repo / files[0]).read_text().count("SECRETS_DIR"), now["repos/api/docker-compose.yml"].decode().count("SECRETS_DIR"))
        new = self.config(files[0], *start)
        self.assertRegex(new["app"].pop("NEW_TOKEN"), "^xoxb-4")
        new["worker"].pop("NEW_TOKEN")
        self.assertEqual(new, old[0])

    def test_undo_of_containers(self):
        self.containers()
        before = self.all()
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertNotEqual(self.all(), before)
        self.tool("move-out", str(self.repo), "--undo")
        self.assertEqual(self.all(), before)

    def test_env_file_that_is_not_clear(self):
        for form in ("env_file: [.env]", "env_file: .env.${STAGE}", "env_file: *files"):
            self.write("docker-compose.yml", f"services:\n  a:\n    image: x\n    {form}\n")
            run = self.tool("move-out", str(self.repo))
            self.assertIn("in a form that this tool cannot read", run.stdout, form)
            self.tool("move-out", str(self.repo), "--apply")
            self.assertEqual(self.all()[".env"], self.before[".env"])
            self.tool("move-out", str(self.repo), "--undo")

    def test_value_with_more_than_one_line_stays(self):
        self.values = []
        text = f'DB_PASSWORD={self.pw}\nSIGN_KEY="first line\nTOKEN={self.key}\nlast"\n'
        self.write(".env", text)
        self.write("docker-compose.yml", "services:\n  a:\n    image: x\n    env_file: .env\n")
        self.assertIn("more than one line", self.tool("move-out", str(self.repo)).stdout)
        self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual((self.repo / ".env").read_text(), text)

    def test_document_gets_the_name(self):
        self.values = []
        self.write("docs/setup.md", f"Use the token {self.key} here.\nAnd new-password is a normal word.\n")
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual((self.repo / "docs/setup.md").read_text(), "Use the token <SLACK_TOKEN> here.\nAnd new-password is a normal word.\n")

    def test_failed_write_leaves_the_project(self):
        with mock.patch.dict(os.environ, self.env):
            checker = core.Checker(self.repo)
            items, wanted, *_ = moveout.plan(checker, {})
            real, calls = moveout.bringback.write, []

            def write(*a):
                calls.append(a)
                if len(calls) == 2:
                    raise OSError("full")
                return real(*a)
            with mock.patch.object(moveout.bringback, "write", write), self.assertRaises(core.Incomplete):
                moveout.apply(checker, items, wanted)
        self.assertEqual(self.all(), self.before)

    def test_link_and_damaged_vault(self):
        out = Path(self.tmp.name) / "outside.py"
        out.write_text(f'db_password = "{self.pw}"\n')
        (self.repo / "link.py").symlink_to(out)
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertIn(self.pw, out.read_text())
        (self.vault() / "values.json").write_text('{"LD_PRELOAD": "/x.so"}')
        run = self.tool("run", str(self.repo), "--", "true")
        self.assertEqual(run.returncode, 2)
        self.assertIn("damaged", run.stderr)

    @unittest.skipUnless(shutil.which("node"), "no node")
    def test_node_gives_the_same(self):
        text = f"const slackToken = '{self.key}'\nconst r = /['\"]/.test('x')\nmodule.exports = {{ slackToken, h: {{ Authorization: 'Bearer {self.key}' }}, r }}\n"
        self.write("old.txt", text.replace(self.key, "X"))
        self.write("a.js", text)
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertNotIn(self.key, (self.repo / "a.js").read_text())
        run = self.tool("run", str(self.repo), "--", "node", "-e", "const m=require('./a.js'); console.log(m.slackToken===process.argv[1], m.h.Authorization==='Bearer '+process.argv[1])", self.key)
        self.assertEqual(run.stdout, "true true\n")
