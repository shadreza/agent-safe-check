"""Break tests for names in code that look like a secret, for the quick search, and for the lists of a clean copy. Every value is fake."""
import io
import os
import secrets
import shutil
import time
import zipfile
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, flow, guide, menu, report, rules
from tests import test_checker, test_fix
from tests.test_judge import human

NAME = "GoogleCloudTanukiV1beta1DocumentPageToken"


from tests.test_checker import plain_marks  # noqa: E402


class Names(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"

    def php(self):
        self.write(f"src/{NAME}.php", f"<?php\nclass {NAME} extends Model\n{{\n}}\n")
        self.write("src/Page.php", f"<?php\nclass Page\n{{\n  /**\n   * @param {NAME} the next page token\n   */\n  public function next({NAME} $x) {{}}\n}}\n")

    def test_name_of_a_class_stays(self):
        self.php()
        value = human()
        self.values.append(value)
        self.write("src/conf.php", f"<?php\n$db_password = '{value}';\n")
        self.write("src/run.php", f"<?php\nconnect('db', 1, '{value}');\n")
        self.no_git()
        run = self.copy("--leave-out", code=1)
        self.assertEqual((self.out / "src/Page.php").read_bytes(), (self.repo / "src/Page.php").read_bytes())
        self.assertTrue((self.out / f"src/{NAME}.php").is_file())
        self.assertIn("Not blanked: 1 texts", run.stdout)
        self.assertIn("src/Page.php:5", run.stdout)
        self.assertIn("NOT YET", run.stdout)
        self.assertNotIn(value.encode(), self.content())

    def test_same_with_git(self):
        """The place is in a file with this name. A person must be able to find it, so the name is not hidden."""
        self.php()
        self.write(f"src/{NAME}.php", f"<?php\n// the next page token is {NAME}\nclass {NAME} {{}}\n")
        self.commit("x")
        run = self.copy("--leave-out", code=1)
        self.assertIn(f"src/{NAME}.php:2", run.stdout)
        self.assertNotIn("[hidden]", run.stdout)
        self.assertEqual((self.out / "src/Page.php").read_bytes(), (self.repo / "src/Page.php").read_bytes())

    def test_text_that_the_code_does_not_declare_is_blanked(self):
        """A document can say "class NAME" too. Only a program counts."""
        self.write("a.js", f"// the next page token is {NAME}\n")
        self.write("b.md", f"class {NAME}\n")
        self.write("c.php", f"<?php\ngo('{NAME}');\n")
        self.no_git()
        self.copy("--leave-out")
        self.assertNotIn(NAME.encode(), self.content())

    def test_certain_secret_is_blanked_also_if_it_is_a_name(self):
        value = "Tanuki" + str(secrets.randbelow(9000) + 1000)
        self.write("a.php", f"<?php\n$db_password = '{value}';\nclass {value} {{}}\n")
        self.write("b.php", f"<?php\ngo('{value}');\n")
        self.no_git()
        self.copy("--leave-out")
        self.assertNotIn(value.encode(), self.content())

    def test_shape_of_a_name(self):
        for good in (NAME, "Rfc4122FieldsInterface", "$adminService-", "Salsa20::createPoly1305Key", "libssh2", "ChaCha20", "libssh2_scp_recv.3"):
            self.assertTrue(cleancopy.name_in(good), good)
        for bad in ("Falcon-Tulip-42", "Summer2024!", "P@ssw0rdTanuki", "ghp_" + "Tanuki" * 6, "aB3xK9mQ2wZ7", "wt1U5MACWJFTXGenFoZoiLwQGrLgdbHA", "2024", "a/b", "", "Tanuki123456789"):
            self.assertFalse(cleancopy.name_in(bad), bad)

    def test_name_of_a_library_is_blanked_only_where_it_is_a_password(self):
        """password = "libtanuki2" must not remove the library. The name of its folder is in each place, so the place must be the real one."""
        for n in range(25):
            self.write(f"libtanuki2-1.0/src/f{n}.c", f"int f{n}(void) {{ return libtanuki2_init({n}) + libtanuki2(); }}\n")
        self.write("libtanuki2-1.0/tests/auth.c", 'static const char *PASSWORD = "libtanuki2";\nint x;\n')
        self.no_git()
        self.copy("--leave-out", code=1)  # it is listed
        self.assertEqual(plain_marks((self.out / "libtanuki2-1.0/tests/auth.c").read_text()), 'static const char *PASSWORD = "REDACTED";\nint x;\n')
        self.assertIn("libtanuki2()", (self.out / "libtanuki2-1.0/src/f3.c").read_text())
        shutil.rmtree(self.out)
        for n in range(3, 25):  # in a few files only, it is not the name of a library
            (self.repo / f"libtanuki2-1.0/src/f{n}.c").unlink()
        self.copy("--leave-out")
        self.assertNotIn(b'"libtanuki2"', self.content())
        self.assertNotIn(b"libtanuki2()", self.content())

    # -- the list of public authorities --
    def bundle(self, more="", count=25):
        body = "\n".join(secrets.token_hex(32) for _ in range(6))
        return "##\n## Bundle of CA certificates\n##\n\n" + "".join(f"Tanuki Root CA {n}\n================\n-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n\n" for n in range(count)) + more

    def test_public_bundle_stays(self):
        self.write("lib/cacert.pem", self.bundle())
        self.commit("x")
        self.assertNotIn("secret-file", self.rules(self.check("join")))
        self.copy("--leave-out")
        self.assertTrue((self.out / "lib/cacert.pem").is_file())

    def test_bundle_with_more_is_a_secret_file(self):
        private = "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----\n"
        for text in (self.bundle(private), self.bundle(human() + "\n"), self.bundle("password: " + human() + "\n"), self.bundle(count=3)):
            self.assertFalse(rules.is_public_key("a/cacert.pem", text))
        self.write("a.pem", self.bundle(private))
        self.commit("x")
        self.write("a.pem", self.bundle())
        self.commit("y")
        self.assertIn("secret-file-in-history", self.rules(self.check("join")))  # one old version was not public

    # -- the search --
    def test_text_at_the_cut_of_two_pieces(self):
        words = [secrets.token_hex(n) for n in range(4, 60)] * 1 + ["AIzaSy" + secrets.token_hex(12) for _ in range(300)]
        with mock.patch.object(cleancopy.Finder, "PIECE", 256):
            finder = cleancopy.Finder(words)
            step = max(256, 4 * finder.longest)
            for _ in range(300):
                w = secrets.choice(words)
                at = step * (1 + secrets.randbelow(3)) - secrets.randbelow(len(w) + 2)
                self.assertEqual(finder.near("x" * at + w + "y" * secrets.randbelow(900)), {w})

    def test_many_keys_with_one_start_and_a_large_file(self):
        words = {f"sk-proj-{secrets.token_hex(20)}" for _ in range(3000)}
        line = "INSERT INTO pages VALUES (1,'sk-proj-','{}','a normal text for a page');\n"
        self.write("dump.sql", "".join(line.format(secrets.token_hex(30)) for _ in range(40_000)) + next(iter(words)) + "\n")
        begin = time.monotonic()
        self.assertEqual(cleancopy.left_some(["dump.sql"], self.repo, words), (["dump.sql"], []))
        self.assertLess(time.monotonic() - begin, 20)  # the old way needed minutes

    def test_next_last_check_reads_what_changed(self):
        """The first last check reads each file of the commit. The next one reads only other bytes, and all files together are read."""
        for n in range(6):
            self.write(f"m/f{n}.py", f"x = {n}\n")
        value = human()
        self.values.append(value)
        self.write("m/f0.py", f'password = "{value}"\n')
        self.no_git()
        seen, real, run = [], core.Checker.read, core.Checker.run

        def read(checker, name, data, extra=None, group=None, count=True, also=()):
            if group:
                seen.extend((n, value.encode() in data) for n in (name, *(a for a, _ in also)))
            return real(checker, name, data, extra, group, count, also)

        def blind(checker, point, base=None):  # as if only the last check sees the value
            result = run(checker, point, base)
            if point == "room":
                checker.value_of.clear()
                checker.flagged.clear()
            return result
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "read", read), mock.patch.object(core.Checker, "run", blind):
            cleancopy.make(self.repo, self.out, leave_out=True)
        self.assertNotIn(value.encode(), self.content())
        self.assertEqual([seen.count((f"m/f{n}.py", False)) for n in range(6)], [1] * 6)
        self.assertEqual(seen.count(("m/f0.py", True)), 1)

    def slow_finds(self, count, extra=()):
        """A copy where each last check finds only one more value. Returns the result, the values, and the names that each last check could read."""
        found = [human() for _ in range(count)]
        self.values += found
        for n, value in enumerate(found):
            self.write(f"m/s{n}.py", f'password = "{value}"\n')
        for name, text in extra:
            self.write(name, text)
        for n in range(4):
            self.write(f"m/f{n}.py", f"x = {n}\n")
        self.no_git()
        run, seen = core.Checker.run, []

        def blind(checker, point, base=None):
            result = run(checker, point, base)
            keep = 0 if point == "room" else 1
            if point == "join":
                seen.append(None if checker.only is None else {*checker.only})
            for fid in [f for f, v in checker.value_of.items() if v in found][keep:]:
                del checker.value_of[fid]
            if point == "room":
                checker.flagged.clear()
            return result
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", blind):
            return cleancopy.make(self.repo, self.out, leave_out=True), found, seen

    def test_last_check_repeats_on_changed_files_only(self):
        """Many finds, one after the other, need one check of the full copy. After it, only files with other bytes are read."""
        r, found, seen = self.slow_finds(4)
        self.assertEqual((seen[0], seen.count(None)), (None, 1))
        self.assertGreater(len(seen), 4)
        for only in seen[1:]:
            self.assertFalse({f"m/f{n}.py" for n in range(4)} & only)
        self.assertEqual([row[0] for row in r["rounds"]], [int(s is None) for s in seen])
        self.assertEqual(r["rounds"][-1][2:], [0, 0, 0, 0])
        for value in found:
            self.assertNotIn(value.encode(), self.content())

    def test_one_commit_with_all_files_after_repeats(self):
        """The commits with a part of the files are gone, and no value is in the Git store."""
        r, found, _ = self.slow_finds(3)
        run = lambda *a: cleancopy.git(self.out, *a).decode()  # noqa: E731
        self.assertEqual(run("rev-list", "--all", "--count").strip(), "1")
        self.assertEqual(run("status", "--porcelain", "--ignored"), "")
        self.assertEqual({*run("ls-files").split()}, {*(f"m/f{n}.py" for n in range(4)), *(f"m/s{n}.py" for n in range(3)), "README.md", r["guide"]})
        blobs = cleancopy.git(self.out, "cat-file", "--batch-all-objects", "--batch")
        for value in found:
            self.assertNotIn(value.encode(), blobs)

    def test_late_value_in_a_form_that_cannot_be_blanked(self):
        """A value that only a last check finds is also searched in the files that did not change."""
        value = human()
        part = value[:4] + "<b></b>" + value[4:]
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", f"<w>{part}</w>")
        with mock.patch(__name__ + ".human", lambda: value):
            (self.repo / "m").mkdir(exist_ok=True)
            (self.repo / "m/a.docx").write_bytes(data.getvalue())
            r, _, _ = self.slow_finds(1)
        self.assertFalse((self.out / "m/a.docx").exists())
        self.assertIn("m/a.docx", r["dirty"])

    def test_strange_names_in_a_repeat(self):
        """Git must read each name as it is, not as a pattern or an option."""
        value = human()
        self.values.append(value)
        names = ["m/:(top)x.py", "-A.py", "m/[a]*.py", "m/new\nline.py", "m/!b.py"]
        r, _, seen = self.slow_finds(2, [(n, f'password = "{value}"\n') for n in names])
        self.assertGreater(len(seen), 2)
        self.assertEqual({*cleancopy.git(self.out, "ls-files", "-z").decode().split("\0")} & {*names}, {*names})
        self.assertNotIn(value.encode(), self.content())

    def test_times_show_each_last_check(self):
        with mock.patch.dict(os.environ, self.env):
            checker = core.Checker(self.repo)
            flow.remember(checker, copy=dict(version="1.0", seconds=5, steps=[], rounds=[[1, 9, 2, 1, 3, 0], [0, 3, 0, 0, 0, 0], ["<b>", 1, 1, 1, 1, 1], 7]))
            text = "\n".join(flow.show_times(checker))
        self.assertIn("last check 1, full copy: 9 files, 2 findings, 1 new values, 3 files repaired, 0 files left out", text)
        self.assertIn("last check 2, changed files only: 3 files", text)
        self.assertNotIn("<b>", text)

    # -- what a person sees --
    def test_page_of_a_copy(self):
        r = dict(folder="/x/<b>", left_out=["<script>.pem"], dirty=[], history=[], closed=[], closed_stay=False, large=["big.sql"], not_copied=[], nested=["one"],
                 blanked={"src/a.php": 3, "app/vendor/x/b.php": 1500}, names=[("src/c.php", 7)], risks=[("d.js", "The file has <i>")])
        page = report.copy_page(r, "<u>shop")
        for tag in ("<script", "<b>\n", "<i>", "<u>"):
            self.assertNotIn(tag, page)
        for text in ("src/c.php:7", "1,500", "Blanked in packages (1)", "Blanked in the files of the project (1)", "big.sql"):
            self.assertIn(text, page)
        self.assertEqual(report.blanked_parts(r["blanked"]), ([("src/a.php", 3)], [("app/vendor/x/b.php", 1500)]))

    def test_program_gets_all_lines(self):
        for n in range(9):
            self.secret(f"d{n}.py")
        self.no_git()
        run = self.copy("--leave-out")
        self.assertEqual([n for n in range(9) if f"    d{n}.py (1)" in run.stdout], list(range(9)))

    def test_menu_names_a_nested_history(self):
        check = dict(time=time.time(), answer="unknown", sure=1, possible=0, problems=1, groups=[], changed=False, page="x", seconds=1)
        base = dict(name="x", path="/x", git=False, leftover=False, copy=None)
        said = lambda **k: " ".join(t for t, _ in guide.advise({**base, "check": {**check, **k}})["lines"])  # noqa: E731
        self.assertIn("only because this folder has no Git history", said())
        self.assertNotIn("only because", said(nested=2))
        self.assertIn("2 folders in this project have an own Git history", said(nested=2))
