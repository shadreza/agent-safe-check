"""Break tests for the holes of attack run 13. Every value is random and fake."""
import base64
import datetime as dt
import gzip
import hashlib
import io
import json
import lzma
import os
import secrets
import shutil
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, flow, inside, live, menu, rules
from tests import test_checker, test_fix
from tests.test_judge import human


def name():
    """Two words and two digits: the shape of a name in code."""
    return human().rstrip("!")


def zipped(file, text):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(file, text)
    return out.getvalue()


class Run13(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"

    def state(self):
        return json.loads(self.tool("state", str(self.repo)).stdout)

    # -- H1, H4, H8: names that stay --
    def test_text_or_comment_is_no_declaration(self):  # H1
        """The password is only in the history, so the last check does not see it."""
        for form in ('go("app::{}")', "x = 1  # rotate: old->{}", "go(1)  # {}(staging)", "// function {}() is old"):
            with self.subTest(form):
                v = name()
                self.write("notes.txt", f"The password for the vpn is {v}\n")
                self.commit("a")
                (self.repo / "notes.txt").unlink()
                self.write("run.js", form.format(v) + "\n")
                self.commit("b")
                self.copy("--leave-out")
                self.assertNotIn(v.encode(), self.content())
                shutil.rmtree(self.out)

    def test_field_in_real_code_is_a_name(self):
        v = "curve25519_tanuki_key"
        for code, declared in ((f"  state->{v} = NULL;", True), (f"  x = Tanuki::{v};", True), (f'  go("old->{v}");', False), (f"  go('a', \"x::{v}\");", False), (f"  // state->{v}", False), (f"  ->{v}", False),
                               ("x" * 400 + f'"a->{v}', False), (f'  go("$" + ${v});', True)):
            self.write("a.c", f"int x;\n{code}\n")
            self.assertEqual(bool(cleancopy.names_some(["a.c"], self.repo, [v])[v][0]), declared, code[-60:])

    def test_name_in_data_is_no_declaration(self):  # H1
        v = name()
        self.write("a.json", f'{{"x": "function {v}"}}\n')
        self.write("notes.txt", f"The password for the vpn is {v}\n")
        self.no_git()
        self.copy("--leave-out")
        self.assertNotIn(v.encode(), self.content())

    def test_each_value_that_stays_is_listed(self):  # H1, H8
        """Also if only the history shows that it can be a password."""
        values = [name() for _ in range(3)]
        for n, v in enumerate(values):
            self.write("notes.txt", f"The password for the vpn is {v}\n")
            self.write(f"src/a{n}.php", f"<?php\n\nclass {v} {{}}\n")
            self.commit(str(n))
        (self.repo / "notes.txt").unlink()
        self.commit("x")
        run = self.copy("--leave-out", code=1)
        stay = [n for n, v in enumerate(values) if v.encode() in self.content()]
        self.assertTrue(stay)
        for n in stay:
            self.assertIn(f"src/a{n}.php:3", run.stdout)
        self.assertIn(f"Not blanked: {len(stay)} texts", run.stdout)

    def test_password_in_many_settings_files_is_not_a_library(self):  # H4
        v = "tanukifalcon" + str(secrets.randbelow(80) + 10)
        for n in range(25):
            self.write(f"conf/s{n}.yml", f"host: db{n}\npassword: {v}\n")
        self.write("run.py", f'go("app::{v}")\n')
        self.write("b.py", f'go("db1", 5432, "{v}")\n')
        self.no_git()
        self.copy("--leave-out")
        self.assertNotIn(v.encode(), self.content())

    def test_value_that_becomes_certain_goes_out(self):
        """A later check says that a name is a certain password."""
        v = name()
        self.write("a.php", f"<?php\n// the vpn password is {v}\nclass {v} {{}}\n")
        self.no_git()
        run = core.Checker.run

        def sure(checker, point, base=None):
            result = run(checker, point, base)
            if checker.root != self.repo.resolve() and point == "join":
                for item in checker.found.values():
                    item["sure"] = True
            return result
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", sure):
            cleancopy.make(self.repo, self.out, leave_out=True)
        self.assertNotIn(v.encode(), self.content())

    # -- H2: public certificates --
    def bundle(self, more="", count=25):
        blocks = [os.urandom(300) for _ in range(count)]
        text = "".join(f"# SHA256 Fingerprint: {hashlib.sha256(b).digest().hex(':')}\nRoot CA {i}\n=====\n-----BEGIN CERTIFICATE-----\n{base64.encodebytes(b).decode()}-----END CERTIFICATE-----\n" for i, b in enumerate(blocks))
        return more + text

    def test_secret_in_a_comment_or_title_of_a_bundle(self):
        self.assertTrue(rules.is_public_key("cacert.pem", self.bundle()))
        self.assertTrue(rules.is_public_key("cacert.pem", self.bundle("##\n## Certificate data from Tanuki, 2024-07-02\n## SHA256: " + secrets.token_hex(32) + "\n\n")))
        key = base64.b64encode(os.urandom(48)).decode()
        rows = "".join(f"# {base64.b64encode(os.urandom(48)).decode()}\n" for _ in range(25))
        fake = secrets.token_hex(32)
        for more in (f"# {key}\n", f"{key}\n=====\n", rows, f"{human()}\n=====\n", f"proxy login admin / {human()}\n=====\n", f"# {fake}\n", f"# SHA256 Fingerprint: {':'.join(fake[i:i + 2] for i in range(0, 64, 2))}\n",
                     f"## SHA256: {fake}\n## SHA256: {secrets.token_hex(32)}\n", f"# https://a.invalid/?k={key}\n"):
            self.assertFalse(rules.is_public_key("cacert.pem", self.bundle(more)), more[:12])
        self.write("lib/cacert.pem", self.bundle(f"# {key}\n"))
        self.commit("x")
        self.assertIn("secret-file", self.rules(self.check("join")))

    # -- H3, H7, H9: archives --
    def test_zip_behind_a_zip(self):  # H3
        value = human()
        one = zipped("notes.txt", f"The password for the server is {value}\n" * 3)
        self.assertFalse(inside.hidden_part(one))
        self.assertFalse(inside.hidden_part(b"#!/bin/sh\n" + one))
        stored = io.BytesIO()
        with zipfile.ZipFile(stored, "w") as z:  # a zip in a zip, without compression, is normal
            z.writestr("in.zip", one)
            z.writestr("b.txt", "x")
        self.assertFalse(inside.hidden_part(stored.getvalue()))
        for data in (one + zipped("a.txt", "x\n"), one + b"PK\5\6" + b"\0" * 18):
            self.assertTrue(inside.hidden_part(data))
            (self.repo / "b.zip").write_bytes(data)
            self.assertIn("archive-not-read", self.rules(self.check("room")))
            with self.assertRaises(inside.Closed):
                list(inside.parts(data))
        self.commit("x")
        (self.repo / "b.zip").unlink()
        self.commit("y")
        self.assertIn("archive-not-read", self.rules(self.check("join")))  # in the history

    def test_other_archives_with_a_known_value(self):  # H7
        value = human()
        self.values.append(value)
        text = f"The password for the server is {value}\n".encode() * 3
        z, gz = zipped("notes.txt", text.decode()), gzip.compress(text)
        member = f"{'data.gz':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(gz):<10}`\n".encode() + gz + b"\n" * (len(gz) % 2)
        files = {"cut.zip": z[:-30], "tail.zip": z + b"\0" * 70000, "old.lzma": lzma.compress(text, format=lzma.FORMAT_ALONE), "app.deb": b"!<arch>\n" + member, "setup.run": b"#!/bin/sh\nexit\n" + gz, "raw.zlib": zlib.compress(text)}
        for n, data in files.items():
            (self.repo / n).write_bytes(data)
        (self.repo / "good.bin").write_bytes(b"\x78\x9c" + os.urandom(500))  # only its start looks like zlib
        self.write("conf.py", f'password = "{value}"\n')
        self.no_git()
        run = self.copy("--leave-out")
        for n in files:
            self.assertFalse((self.out / n).exists(), n)
            self.assertIn(f"    {n}\n", run.stdout)
        self.assertTrue((self.out / "good.bin").exists())

    def test_large_part_is_closed(self):  # H9
        with mock.patch.object(inside, "PART", 1000):
            self.assertEqual(len(list(inside.parts(gzip.compress(b"a" * 1000)))), 1)
            for data in (gzip.compress(b"a" * 1001), zipped("a.txt", "a" * 1001), zlib.compress(b"a" * 1001)):
                with self.assertRaises(inside.Closed):
                    list(inside.parts(data))

    def test_search_for_a_declaration_ends(self):  # H9
        v = name()
        self.write("a.js", f"{v} x=1;" * 200_000)
        begin = time.monotonic()
        self.assertEqual(cleancopy.names_some(["a.js"], self.repo, [v]), {v: [None, 1]})
        self.assertLess(time.monotonic() - begin, 5)

    # -- H5, H6, H10, H11: the memory of a project --
    def test_change_in_the_git_folder_counts(self):  # H5
        page = Path(self.tmp.name) / "r.html"

        def hook():
            p = self.repo / ".git/hooks/pre-commit"
            p.parent.mkdir(exist_ok=True)
            p.write_text("#!/bin/sh\n")

        def lost():
            self.write("k.py", "x = 2\n")
            self.commit("bad")
            self.git("reset", "-q", "--hard", "HEAD~1")

        def packages():
            self.write("node_modules/x.js", "1\n")
        for change in (hook, lost, lambda: (self.repo / ".git/note.txt").write_text("x\n"), packages):
            self.tool("report", str(self.repo), "--out", str(page))
            self.git("status")  # Git can write its index again. This is no change
            self.assertFalse(self.state()["check"]["changed"])
            change()
            self.assertTrue(self.state()["check"]["changed"])

    def test_end_of_a_decision_counts(self):  # H6
        self.secret("a.py")
        self.commit("x")
        ids = [f["id"] for f in self.check("join")["findings"] if f["blocks"]]
        self.assertEqual(self.tool("decide", str(self.repo), *ids, "--status", "revoked", "--owner", "T", "--reason", "x", "--days", "1").returncode, 0)

        day = dt.date.today().toordinal() + 5

        class Later(dt.date):
            @classmethod
            def today(cls):
                return cls.fromordinal(day)
        with mock.patch.dict(os.environ, self.env):
            now = flow.mark(core.Checker(self.repo))
            self.assertEqual(now, flow.mark(core.Checker(self.repo)))
            with mock.patch.object(core.dt, "date", Later):
                self.assertNotEqual(now, flow.mark(core.Checker(self.repo)))

    def test_copy_of_an_old_commit_is_not_up_to_date(self):  # H11
        self.write("a.py", "x = 1\n")
        self.commit("a")
        self.copy("--ref", "HEAD~1")
        self.assertTrue(self.state()["copy"]["changed"])

    def test_password_in_url_form_in_a_path_is_not_saved(self):  # H11
        value = "Tanuki@" + secrets.token_hex(5) + "!"
        with mock.patch.dict(os.environ, self.env):
            c = core.Checker(self.repo)
            c.values.add(value)
            for text in (value, urllib.parse.quote(value)):
                self.assertIsNone(flow.safe_path(c, Path("/x") / text))
            self.assertEqual(flow.safe_path(c, Path("/x/a%20b")), "/x/a%20b")

    def test_forms_in_utf16(self):  # H11
        value = human()
        self.values.append(value)
        self.write("conf.py", f'password = "{value}"\n')
        for n, form in enumerate((value.encode().hex(), base64.b64encode(value.encode()).decode())):
            (self.repo / f"a{n}.ps1").write_bytes(f'go("{form}")\n'.encode("utf-16"))
        self.no_git()
        self.copy("--leave-out")
        for n, form in enumerate((value.encode().hex(), base64.b64encode(value.encode()).decode())):
            self.assertNotIn(form, (self.out / f"a{n}.ps1").read_text("utf-16"))

    def test_name_of_the_user_is_not_from_a_variable(self):  # H11
        with mock.patch.dict(os.environ, {"LOGNAME": "x;touch y", "USER": "x;touch y", "SSH_CONNECTION": "1.2.3.4 1 5.6.7.8 22"}):
            self.assertNotIn(";", flow.tunnel(1))

    # -- folders that the agent does not need --
    def test_leave_out_a_folder(self):
        """A value that is only found in this folder must still go out of the other files."""
        value = self.secret("app/tmp/old.py")
        self.write("app/tmp/deep/x.txt", "x\n")
        self.write("app/tmpfile.txt", "x\n")
        self.write("run.py", f"go('db1', 5432, '{value}')\n")
        for git in (True, False):
            with self.subTest(git):
                self.commit("x") if git else self.no_git()
                run = self.copy("--without", "app/tmp/")
                self.assertFalse((self.out / "app/tmp").exists())
                self.assertTrue((self.out / "app/tmpfile.txt").exists())
                self.assertNotIn(value.encode(), self.content())
                self.assertIn("Left out: 2 files, because you chose it\n    app/tmp\n", run.stdout)
                shutil.rmtree(self.out)

    def test_wrong_folder_stops_the_copy(self):
        """A wrong name must not look like a folder that is out."""
        self.write("app/a.txt", "x\n")
        self.commit("x")
        for name in ("app/tpm", "../x", "/etc", "", "."):
            self.copy(f"--without={name}", code=2)
            self.assertFalse(self.out.exists())

    def test_menu_asks_for_folders(self):
        self.write("app/tmp/a.txt", "x\n")
        self.write("app/src/b.txt", "x\n")
        self.write("app/src/Cache/b.php", "x\n")  # code
        self.write("vendor/x/tmp/b.php", "x\n")
        self.write("lib/x/tests/tmp/b.txt", "x\n")  # a part of the tests of a library
        self.assertEqual(self.state()["leftovers"], [["app/tmp", 1]])
        base = dict(copy=None, path=str(self.repo), leftovers=[["app/tmp", 1], ["old/tmp", 5]])
        (self.repo / "a").mkdir()
        both, screen, shown = ["--without=app/tmp", "--without=old/tmp"], live.Screen(open(os.devnull, "w"), color=False), []

        def ask(info, *keys):
            keys = list(keys)

            def choose(_, choices, *more, **words):
                shown.append(choices)
                self.assertEqual(len([c for c in choices if c.get("why")]), 1)
                return keys.pop(0)
            with mock.patch.object(menu, "choose", choose), mock.patch("builtins.print"):
                out = menu.ask_without(screen, info)
            self.assertEqual(keys, [])
            return out
        self.assertEqual(ask(base, "out"), both)
        self.assertEqual(ask(base, "all"), [])
        self.assertIsNone(ask(base, None))
        self.assertEqual(ask({**base, "leftovers": []}), [])  # no question if there is nothing to ask
        self.assertEqual(ask(base, "some", "go"), both)
        self.assertEqual(ask(base, "some", "=app/tmp", "go"), ["--without=old/tmp"])
        self.assertEqual(ask(base, "some", "=app/tmp", "=app/tmp", "go"), both)
        self.assertIsNone(ask(base, "some", "=app/tmp", None))
        self.assertEqual(ask({**base, "copy": {"without": ["a", "gone"]}}, "out"), ["--without=a", *both])  # "gone" is not there now
        self.assertTrue(any("[ ] app/tmp" in c["name"] for choices in shown for c in choices))
        screen.out.close()

    def test_times_have_no_names(self):
        value = self.secret("very-special.py")
        self.commit("x")
        self.assertIn("no check", self.tool("times", str(self.repo)).stdout)
        self.tool("report", str(self.repo), "--out", str(Path(self.tmp.name) / "r.html"))
        self.copy("--leave-out")
        said = self.tool("times", str(self.repo)).stdout
        for text in ("Last check, version 0.", "Last clean copy, version 0.", "Search the copy", "The files now"):
            self.assertIn(text, said)
        for text in (value, "very-special", "repo", self.tmp.name):
            self.assertNotIn(text, said)
