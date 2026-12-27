"""Break tests for the page with the Fix button, the copy of a project without Git, and the full lists of the report."""
import base64
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, fixpage, flow, guide, inside, integrity, live, menu, readers, report
from tests import test_checker
from tests.test_checker import ROOT
from tests.test_judge import human, key


from tests.test_checker import plain_marks  # noqa: E402


class Fix(test_checker.Case):
    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"
        self.page = Path(self.tmp.name) / "r.html"

    def no_git(self):
        shutil.rmtree(self.repo / ".git")

    def copy(self, *extra, code=0):
        run = self.tool("clean-copy", str(self.repo), "--out", str(self.out), *extra)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)
        return run

    def content(self, folder=None):
        folder = folder or self.out
        return b"".join(p.read_bytes() + str(p.relative_to(folder)).encode() for p in sorted(folder.rglob("*")) if p.is_file())

    # -- the full lists --
    def test_report_shows_each_place(self):
        value = test_checker.token()
        self.values.append(value)
        for n in range(60):
            self.write(f"d{n}/a{n}.py", f"token = '{value}'\n")
        self.tool("report", str(self.repo), "--out", str(self.page))
        page = self.page.read_text()
        for n in range(60):
            self.assertIn(f"d{n}/a{n}.py:1<", page)
        self.assertIn("60 places", page)
        self.assertNotRegex(page, r"more places|more rows|and more")
        self.assertIn("<div class=places tabindex=0>", page)

    def test_report_shows_each_row(self):
        for n in range(30):
            self.secret(f"d{n}/a{n}.py")
        self.tool("report", str(self.repo), "--out", str(self.page))
        page = self.page.read_text()
        for n in range(30):
            self.assertIn(f"d{n}/a{n}.py:1<", page)

    # -- a project without Git --
    def test_copy_of_a_project_without_git(self):
        value, short = self.secret("app/a.py"), human()
        self.values.append(short)
        self.write("b.md", f"The password for the door is {short}\n")
        self.write(".env", f"API_KEY={value}\n")
        self.write("run.sh", "echo hello\n")
        (self.repo / "run.sh").chmod(0o755)
        self.write("node_modules/x/a.js", f"token = '{value}'\n")
        (self.repo / "link").symlink_to("/etc/passwd")
        self.no_git()
        before = self.content(self.repo)
        run = self.copy()
        self.assertIn("node_modules", run.stdout)
        self.assertEqual(plain_marks((self.out / "app/a.py").read_text()), "token = 'REDACTED'\n")
        self.assertTrue(os.access(self.out / "run.sh", os.X_OK))
        self.assertRegex((self.out / ".env").read_text(), r"^API_KEY=REDACTED_\w{10,23}\n$")
        for name in ("node_modules", "link"):
            self.assertFalse(os.path.lexists(self.out / name), name)
        for v in self.values:
            self.assertNotIn(v.encode(), self.content())
        self.assertEqual(before, self.content(self.repo))
        self.assertFalse((self.repo / ".git").exists())
        self.assertEqual(self.tool("check", str(self.out), "--at", "join").returncode, 0)

    def test_nested_history_stays_out(self):
        """An old secret in a repository inside a folder without Git must not come with the copy."""
        old = self.secret("sub/a.py")
        for name, extra in (("sub", []), ("store.git", ["--bare"])):
            env = {**self.env, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
            call = lambda *a, cwd: subprocess.run(["git", *a], cwd=cwd, env=env, check=True, capture_output=True)  # noqa: E731
            if extra:
                call("clone", "-q", "--bare", "sub", name, cwd=self.repo)
            else:
                call("init", "-q", cwd=self.repo / name)
                call("add", "-A", cwd=self.repo / name)
                call("commit", "-q", "-m", "x", cwd=self.repo / name)
        self.write("sub/a.py", "x = 1\n")
        self.no_git()
        self.copy()
        self.assertTrue((self.out / "sub/a.py").exists())
        self.assertFalse((self.out / "sub/.git").exists() or (self.out / "store.git").exists())
        self.assertNotIn(old.encode(), self.content())

    def test_folder_that_cannot_be_read_stops_the_copy(self):
        self.write("closed/a.txt", "x\n")
        self.no_git()
        (self.repo / "closed").chmod(0)
        self.addCleanup((self.repo / "closed").chmod, 0o700)
        self.copy(code=2)
        self.assertFalse(self.out.exists())

    def test_damaged_git_folder_is_not_a_project_without_git(self):
        (self.repo / ".git/HEAD").unlink()
        self.copy(code=2)
        self.assertFalse(self.out.exists())

    # -- leave out what cannot be cleaned --
    def test_leave_out(self):
        value, packed = test_checker.token(), test_checker.token()
        self.values += [value, packed]
        self.write(f"dump-{value}/a.txt", "x\n")
        import gzip
        (self.repo / "old.txt.gz").write_bytes(gzip.compress(f"token = '{packed}'\n".encode()))
        self.write("a.py", f"token = '{value}'\n")
        self.commit("x")
        self.copy(code=2)
        self.assertFalse(self.out.exists())
        run = self.copy("--leave-out")
        self.assertIn("Left out: 2 files that cannot be cleaned", run.stdout)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [".git", "AGENT-SAFE.md", "README.md", "a.py"])  # also no empty folder with the secret name
        self.assertEqual(plain_marks((self.out / "a.py").read_text()), "token = 'REDACTED'\n")

    def test_leave_out_does_not_accept_a_secret(self):
        """If the tool can neither blank nor remove a secret, there is no copy."""
        self.secret("a.py")
        self.commit("x")
        with mock.patch.dict(os.environ, self.env), mock.patch.object(cleancopy, "blank", lambda *a: {}), mock.patch.object(cleancopy, "remove", lambda *a: None):
            with self.assertRaises(core.Incomplete):
                cleancopy.make(self.repo, self.out, leave_out=True)
        self.assertFalse(self.out.exists())

    def test_finder_misses_nothing(self):
        for _ in range(300):
            words = {secrets.token_hex(4)[:secrets.randbelow(4) + 5] for _ in range(150)}
            data = secrets.token_hex(200) + "".join(secrets.SystemRandom().sample(sorted(words), 9))
            data = secrets.choice(("", "é", "日本", "x")) + data  # a word can start at each place
            for few in (150, 0):  # the quick way, and the direct way for a few words
                words = set(sorted(words)[:few or 1])
                self.assertLessEqual({w for w in words if w in data}, cleancopy.Finder(words).near(data))
                raw = {w.encode() for w in words}
                self.assertLessEqual({w for w in raw if w in data.encode()}, cleancopy.Finder(raw).near(data.encode()))
        with self.assertRaises(ValueError):
            cleancopy.Finder(["abc"])

    # -- the page with the button --
    def serve(self, browser=False):
        self.tool("report", str(self.repo), "--out", str(self.page))
        run = subprocess.Popen([str(ROOT / "agent-safe"), "fix", str(self.repo), "--page", str(self.page), *([] if browser else ["--no-browser"])], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def end():
            if run.poll() is None:
                run.terminate()
            run.wait(70)
            run.stdout.close()
        self.addCleanup(end)
        self.said = ""
        while "Ctrl-C stops" not in self.said:
            line = run.stdout.readline()
            self.assertTrue(line, self.said)
            self.said += line
        self.host, self.once = re.search(r"http://(127\.0\.0\.1:\d+)(/open/\S+)", self.said).groups()
        return run

    def ask(self, method, path, cookie=None, **head):
        web = http.client.HTTPConnection(self.host, timeout=20)
        head = {"Host": self.host, **({"Cookie": cookie} if cookie else {}), **{k: v for k, v in head.items() if v}}
        web.putrequest(method, path, skip_host=True)
        for name, value in head.items():
            web.putheader(name, value)
        web.endheaders()
        answer = web.getresponse()
        text = answer.read().decode()
        web.close()
        for v in self.values:
            self.assertNotIn(v, text)
        return answer, text

    def enter(self):
        """Use the address of the terminal. Returns the cookie of the page. self.base is the path of the page."""
        answer, text = self.ask("GET", self.once)
        self.assertEqual(answer.status, 200, text)
        first, self.again = [c.split(";")[0] for c in answer.msg.get_all("Set-Cookie")]
        self.base = re.search(r"url=(/[\w-]+/)'", text).group(1)
        self.assertIn(f"Path={self.base}", answer.msg.get_all("Set-Cookie")[0])  # so that no other port gets it (H6 of run 12)
        return first

    def wait(self, cookie):
        for _ in range(240):
            text = self.ask("GET", self.base, cookie)[1]
            if "in work" not in text:
                return text
            self.assertIn("http-equiv=refresh", text)
            time.sleep(0.5)
        self.fail("the copy did not end")

    def test_button_makes_a_copy(self):
        self.secret("a.py")
        self.commit("x")
        self.repo.with_name("repo-clean").mkdir()  # an older copy is not touched
        run = self.serve()
        cookie = self.enter()
        first, text = self.ask("GET", self.base, cookie)
        self.assertIn("<button>Fix: make a clean copy</button>", text)
        self.assertIn("The project did not change after it", text)
        self.assertNotIn("<script", text)
        self.assertIn("default-src 'none'", first.getheader("Content-Security-Policy"))
        self.assertEqual(self.ask("POST", self.base + "fix", cookie, Origin=f"http://{self.host}")[0].status, 303)
        text = self.wait(cookie)
        self.assertIn("The clean copy is ready", text)
        self.assertIn("Issues and resolutions", text)
        self.assertEqual(plain_marks((self.repo.with_name("repo-clean-2") / "a.py").read_text()), "token = 'REDACTED'\n")
        self.assertEqual(list(self.repo.with_name("repo-clean").iterdir()), [])
        run.send_signal(signal.SIGINT)
        self.assertEqual(run.wait(30), 0)

    def test_strangers_cannot_use_the_page(self):
        self.secret("a.py")
        self.commit("x")
        run = self.serve()
        own = f"http://{self.host}"
        self.assertEqual(self.ask("GET", "/")[0].status, 403)
        self.assertEqual(self.ask("GET", "/open/" + "a" * 43)[0].status, 403)
        self.assertEqual(self.ask("GET", self.once, Host="evil.example")[0].status, 403)  # a false name for this computer
        cookie = self.enter()
        fix, name = self.base + "fix", cookie.partition("=")[0]
        for bad in (dict(), dict(cookie=f"{name}=x", Origin=own), dict(cookie=cookie), dict(cookie=cookie, Origin="http://evil.example"), dict(cookie=cookie, Origin="null"),
                    dict(cookie=cookie, Origin=own, Host="evil.example"), dict(Origin=own), dict(cookie=self.again, Origin=own)):
            self.assertEqual(self.ask("POST", fix, **bad)[0].status, 403, bad)
        self.assertEqual(self.ask("GET", self.base + "etc/passwd", cookie)[0].status, 404)
        self.assertEqual(self.ask("GET", self.once, self.again)[0].status, 200)  # the same browser can come back
        self.assertEqual(self.ask("GET", self.base, cookie)[0].status, 200)
        # A second program with the address: the page closes for both, and the terminal says it (H7 of run 12).
        self.assertEqual(self.ask("GET", self.once)[0].status, 403)
        self.assertEqual(self.ask("GET", self.base, cookie)[0].status, 403)
        self.assertEqual(self.ask("POST", fix, cookie, Origin=own)[0].status, 403)
        self.assertFalse(self.repo.with_name("repo-clean").exists() or list(self.repo.parent.glob(".agent-safe-copy-*")))
        with socket.create_connection(self.host.split(":")) as s:  # HTTP/0.9: no Python error in the terminal (H13)
            s.sendall(b"GET /\r\n\r\n")
            s.recv(100)
        run.terminate()
        said = run.stdout.read()
        self.assertIn("two different programs", said)
        self.assertNotIn("Traceback", said)

    def test_closed_page_leaves_no_part_of_a_copy(self):
        self.secret("a.py")
        self.commit("x")
        for sign in (signal.SIGTERM, signal.SIGKILL):
            run = self.serve()
            cookie = self.enter()
            self.ask("POST", self.base + "fix", cookie, Origin=f"http://{self.host}")
            for _ in range(600):
                if list(self.repo.parent.glob(".agent-safe-copy-*")):
                    break
                time.sleep(0.02)
            else:
                self.fail("the copy did not start")
            if sign == signal.SIGTERM:
                run.terminate()
                self.assertEqual(run.wait(70), 0)
                self.assertEqual(list(self.repo.parent.glob(".agent-safe-copy-*")), [])
            else:  # nothing can clean up after a kill, so the page must say it (H11 of run 12)
                child = int(subprocess.run(["pgrep", "-P", str(run.pid)], capture_output=True, text=True).stdout.split()[0])
                os.kill(child, sign)
                self.assertIn("was killed", self.wait(cookie))
            self.assertFalse(self.repo.with_name("repo-clean").exists())

    # -- holes of attack run 12 --
    def test_value_that_only_the_last_check_finds(self):  # H1
        """The second reader finds a value later. It must go out of all files, or there is no copy."""
        value = human()
        self.values.append(value)
        self.write("a.js", f"// password={value}\n")
        self.write("run.py", f'go("db1", 5432, "{value}")\n')
        self.no_git()
        run = core.Checker.run

        def blind(checker, point, base=None):  # as if the first check does not see the value
            result = run(checker, point, base)
            if point == "room":
                checker.value_of.clear()
            return result
        for leave_out in (True, False):
            with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", blind):
                cleancopy.make(self.repo, self.out, leave_out=leave_out)
            self.assertNotIn(value.encode(), self.content())
            shutil.rmtree(self.out)

    def test_mark_at_the_start_of_a_file(self):  # H2
        for name, text in (("a.js", "// password={}\n"), ("a.py", "# password = {}\n"), ("a.cs", "// password: {}\n")):
            value = human()
            self.values.append(value)
            (self.repo / name).write_bytes(b"\xef\xbb\xbf" + text.format(value).encode())
            self.assertEqual(self.check("room")["verdict"], "blocked", name)
            (self.repo / name).unlink()

    def test_old_history_in_other_forms_stays_out(self):  # H3
        value = self.secret("a.py")
        self.commit("x")
        self.write("a.py", "x = 1\n")
        self.commit("y")
        self.git("pack-refs", "--all")
        top = Path(self.tmp.name)
        git = self.repo / ".git"

        def copy(kind, change, code=0):
            d, o = top / kind, top / ("o" + kind)
            d.mkdir()
            (d / "x.py").write_text("x = 1\n")
            change(d)
            run = self.tool("clean-copy", str(d), "--out", str(o))
            self.assertEqual(run.returncode, code, (kind, run.stdout + run.stderr))
            left = [p for p in (o.rglob("*") if o.exists() else []) if p.is_file() and ".git" not in p.relative_to(o).parts and p.name != "AGENT-SAFE.md"]
            self.assertFalse([p for p in left if p.name != "x.py" and (cleancopy.inside.is_store(p.relative_to(o).as_posix(), p.read_bytes()))], kind)
            return run.stdout, left
        copy("bare", lambda d: shutil.copytree(git, d, dirs_exist_ok=True), 2)

        def store(d, gone=None):
            shutil.copytree(git, d / "backup")
            if gone:
                shutil.rmtree(d / "backup" / gone) if (d / "backup" / gone).is_dir() else (d / "backup" / gone).unlink()
        self.assertIn("old history", copy("nohead", lambda d: store(d, "HEAD"))[0])
        copy("norefs", lambda d: store(d, "refs"))

        def link(d):
            store(d, "HEAD")
            (d / "backup/HEAD").symlink_to("refs/heads/main")
        copy("link", link)
        self.assertEqual([p.name for p in copy("bundle", lambda d: self.git("bundle", "create", str(d / "all.txt"), "--all"))[1]], ["x.py"])
        for name in (".hg/store/data/a.py.i", ".svn/pristine/aa/x.svn-base"):
            def other(d, name=name):
                (d / name).parent.mkdir(parents=True)
                (d / name).write_bytes(os.urandom(60) + zlib.compress(value.encode() * 5))
            self.assertEqual([p.name for p in copy(name[1:4], other)[1]], ["x.py"])

    def archive(self, kind, text):
        import bz2, gzip, io, lzma, tarfile  # noqa: E401
        out, data = io.BytesIO(), text.encode()
        if kind in ("docx", "zip in zip"):
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("word/document.xml", "<w:t>" + text[:-4] + "</w:t><w:t>" + text[-4:] + "</w:t>")
            if kind == "docx":
                return out.getvalue()
            more = io.BytesIO()
            with zipfile.ZipFile(more, "w") as z:
                z.writestr("a.docx", out.getvalue())
            return more.getvalue()
        if kind == "tar.gz":
            with tarfile.open(fileobj=out, mode="w:gz") as t:
                info = tarfile.TarInfo("a.txt")
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            return out.getvalue()
        return {"gz": gzip, "bz2": bz2, "xz": lzma}[kind].compress(data)

    def test_known_value_in_an_archive(self):  # H4, H9
        value = human()
        self.values.append(value)
        self.write("conf.py", f'password = "{value}"\n')
        self.no_git()
        kinds = ("docx", "zip in zip", "tar.gz", "gz", "bz2", "xz")
        for n, kind in enumerate(kinds):
            (self.repo / f"b{n}.dat").write_bytes(self.archive(kind, f"The password for the server is {value}"))
        (self.repo / "good.docx").write_bytes(self.archive("docx", "A normal letter"))
        (self.repo / "closed.7z").write_bytes(b"7z\xbc\xaf\x27\x1c" + os.urandom(50))
        self.copy(code=2)
        run = self.copy("--leave-out")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [".git", "AGENT-SAFE.md", "README.md", "conf.py", "good.docx"])
        for name in ("closed.7z", *(f"b{n}.dat" for n in range(len(kinds)))):
            self.assertIn(name, run.stdout)

    def test_archive_with_a_known_key_shape(self):  # H9: Betterleaks names the place b.zip!conf.py
        value = test_checker.token()
        self.values.append(value)
        with zipfile.ZipFile(self.repo / "b.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("conf.py", f"token = '{value}'\n")
        (self.repo / os.fsdecode(b"odd\xff.gz")).write_bytes(self.archive("gz", f"token = '{value}'\n"))
        self.commit("x")
        self.copy(code=2)
        run = self.copy("--leave-out")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [".git", "AGENT-SAFE.md", "README.md"])
        self.assertIn("b.zip", run.stdout)

    # -- the quick way must find the same --
    def test_file_with_other_bytes_is_read_again(self):
        """The check of the project reads the files on the disk. The copy has the commit. A secret that is only in the commit must go out."""
        value = self.secret("a.py")
        self.write("b.py", f"connect('{value}')\n")
        self.commit("x")
        self.write("a.py", "x = 1\n")
        self.write("b.py", "x = 1\n")
        run = core.Checker.run

        def blind(checker, point, base=None):  # as if the first check does not read the history
            if checker.root == self.repo.resolve():
                return dict(run(checker, "room"), verdict="blocked")
            return run(checker, point, base)
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", blind):
            cleancopy.make(self.repo, self.out)
        self.assertEqual(plain_marks((self.out / "a.py").read_text()), "token = 'REDACTED'\n")
        self.assertNotIn(value.encode(), self.content())

    def test_each_file_is_read_by_the_last_check(self):
        """A file that did not change is read one time before. The last check reads all files again, in the commit."""
        names = [f"m/f{n}.py" for n in range(8)]
        for n in names:
            self.write(n, f"x = '{n}'\n")
        value = human()
        self.values.append(value)
        self.write("m/f0.py", f'password = "{value}"\n')
        self.no_git()
        seen, real = [], core.Checker.read

        def read(checker, name, data, extra=None, group=None, count=True, also=()):
            seen.append((name, bool(group)))
            return real(checker, name, data, extra, group, count, also)
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "read", read):
            cleancopy.make(self.repo, self.out)
        self.assertEqual({n: (seen.count((n, False)), seen.count((n, True))) for n in names}, {n: (2 if n == "m/f0.py" else 1, 1) for n in names})

    def test_known_file_counts_only_with_the_same_bytes_and_name(self):
        self.secret("a.py")
        with mock.patch.dict(os.environ, self.env):
            first = core.Checker(self.repo)
            first.run("room")
            self.assertIn("a.py", first.flagged)  # so a clean copy never takes it as good
            for known, blocks in ((first.checked, False), ({"b.py": first.checked["a.py"]}, True), ({"a.py": b"x"}, True)):
                second = core.Checker(self.repo)
                second.known_good = known
                self.assertEqual(any(f["blocks"] for f in second.run("room")["findings"]), blocks)

    def test_many_readers_blank_the_same(self):
        values = [human() for _ in range(30)]
        for n in range(60):
            self.write(f"d{n % 7}/f{n}.txt", f"a {values[n % 30]} b {values[(n * 7) % 30]}\n")
        self.write(f"name-{values[3]}.txt", "x\n")
        other = Path(self.tmp.name) / "other"
        shutil.copytree(self.repo, other)
        work = live.Work()
        work.readers = readers.start()
        self.addCleanup(work.close)
        self.assertIsNotNone(work.readers)
        checker = mock.Mock(value_of={}, found={}, key=b"k" * 32)
        self.assertEqual(cleancopy.left(self.repo, set(values)), cleancopy.left(other, set(values), work))
        one, many = cleancopy.blank(self.repo, checker, set(values)), cleancopy.blank(other, checker, set(values), work=work)
        self.assertEqual((len(one), one), (60, many))
        self.assertEqual(self.content(self.repo), self.content(other))
        self.assertEqual(cleancopy.left(other, set(values), work), ([f"name-{values[3]}.txt"], []))

    def test_reader_that_dies_during_the_search_stops_the_copy(self):
        self.secret("a.py")
        self.commit("x")
        work = live.Work()
        work.readers = readers.start()
        self.addCleanup(work.close)

        def die(*_, **more):
            for pool in work.readers.pools:
                for process in list(pool._processes.values()):
                    process.kill()
            raise RuntimeError
        with mock.patch.dict(os.environ, self.env), mock.patch.object(work.readers, "spread", die):
            self.assertRaises(RuntimeError, cleancopy.make, self.repo, self.out, work=work)
        self.assertFalse(self.out.exists() or list(self.repo.parent.glob(".agent-safe-copy-*")))

    def test_git_does_not_clean_up_during_the_last_check(self):
        """With more than 6,700 files, Git starts a clean-up after the commit, and the last check then stopped."""
        folder = Path(self.tmp.name) / "many"
        folder.mkdir()
        cleancopy.repository(folder)
        for n in range(7200):
            (folder / f"{n}.txt").write_text(f"{n}\n")
        cleancopy.git(folder, "add", "-A")
        trace = Path(self.tmp.name) / "trace"
        real = subprocess.run

        def run(words, env=None, **more):
            return real(words, env={**env, "GIT_TRACE": str(trace)}, **more)
        with mock.patch.object(cleancopy.subprocess, "run", run):
            cleancopy.git(folder, "commit", "-q", "-m", "x")
        self.assertNotRegex(trace.read_text(), r"run_command:.*(?:gc|maintenance)")

    def test_file_of_git_that_disappears_does_not_stop_the_check(self):
        self.write(".git/gone.txt", "x\n")
        real = core.Checker.tree

        def tree(checker):
            texts = list(checker.git_texts())
            (self.repo / ".git/gone.txt").unlink()
            checker.git_texts = lambda: texts
            return real(checker)
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "tree", tree):
            result = core.Checker(self.repo).run("room")
        self.assertEqual((result["verdict"], result["problems"]), ("clean", []))
        self.assertIn("1 file(s) that another program deleted", " ".join(result["not_read"]))

    def test_place_in_an_archive_is_a_file(self):  # H9
        for name in ("b.zip", "a!b.zip", "c.py"):
            self.write(name, "x\n")
        checker = mock.Mock(hide=lambda text: text)
        for place, name in (("b.zip!conf.py", "b.zip"), ("a!b.zip!x!y.py", "a!b.zip"), ("c.py (old version)", "c.py"), ("b.zip!in.zip!z (old version)", "b.zip")):
            self.assertEqual(cleancopy.real_names(self.repo, checker, [place]), {place: [name]})
        self.assertEqual(cleancopy.real_names(self.repo, checker, ["(commit message)"]), {"(commit message)": []})

    def test_archive_that_grows_too_much(self):
        import gzip
        with mock.patch.object(inside, "MOST", 1000):
            self.assertRaises(inside.Closed, list, inside.parts(gzip.compress(bytes(5000))))
        deep = b"x"
        for _ in range(inside.DEPTH + 3):
            deep = gzip.compress(deep)
        self.assertRaises(inside.Closed, list, inside.parts(deep))
        self.assertEqual(list(inside.parts(b"normal text PK\3\4 and more")), [])

    def test_folder_that_becomes_a_link(self):  # H8
        (Path(self.tmp.name) / "private").mkdir()
        (Path(self.tmp.name) / "private/n.txt").write_text("private\n")
        self.write("d/n.txt", "normal\n")
        self.assertEqual(cleancopy.read_inside(self.repo, "d/n.txt")[0], b"normal\n")
        shutil.rmtree(self.repo / "d")
        (self.repo / "d").symlink_to(Path(self.tmp.name) / "private")
        self.assertRaises(core.Incomplete, cleancopy.read_inside, self.repo, "d/n.txt")

    def test_browser_is_not_a_program_of_the_project(self):  # H5
        self.write("tools/open", '#!/bin/sh\ntouch "$MARK"\n')
        (self.repo / "tools/open").chmod(0o755)
        mark, home = Path(self.tmp.name) / "RAN", Path(self.tmp.name) / "user"
        self.write("../bin/xdg-open", f'#!/bin/sh\ncp "${{1#file://}}" "{self.tmp.name}/DOOR"\nstat -c %a "${{1#file://}}" >> "{self.tmp.name}/DOOR"\n')
        (Path(self.tmp.name) / "bin/xdg-open").chmod(0o755)
        self.tool("report", str(self.repo), "--out", str(self.page))
        env = {**self.env, "HOME": str(home), "BROWSER": f"{self.repo}/tools/open %s", "MARK": str(mark), "WAYLAND_DISPLAY": "x", "DISPLAY": ":99"}
        env = {k: v for k, v in env.items() if not k.startswith("SSH_")}
        code = ("import sys; sys.path.insert(0, sys.argv[1])\nfrom unittest import mock\nfrom checker import core, fixpage, integrity\n"
                "integrity.safe_path = lambda *_: sys.argv[4]\nfixpage.webbrowser._tryorder = None\nfixpage.main(core.Checker(sys.argv[2]), sys.argv[3])")
        home.mkdir()
        run = subprocess.Popen([sys.executable, "-B", "-c", code, str(ROOT), str(self.repo), str(self.page), f"{self.tmp.name}/bin:/usr/bin:/bin"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(run.stdout.close)
        said = run.stdout.readline()
        door = Path(self.tmp.name) / "DOOR"
        for _ in range(100):
            if door.exists() and door.read_text().endswith("600\n"):
                break
            time.sleep(0.1)
        run.terminate()
        run.wait(30)
        self.assertFalse(mark.exists())
        self.assertIn(re.search(r"http://\S+", said).group(), door.read_text())  # the browser got a file, and only this user can read it
        self.assertEqual(list((home / "agent-safe-reports").iterdir()), [])

    def test_name_of_the_folder_is_hidden(self):  # H10
        value = test_checker.token()
        self.values.append(value)
        self.repo = self.repo.rename(self.repo.with_name(f"app-{value}"))
        self.serve()
        cookie = self.enter()
        self.assertIn("[hidden]", self.ask("GET", self.base, cookie)[1])  # ask() looks for the value

    def test_forms_of_a_value_in_a_name(self):  # H13
        value = human().replace("!", "@")
        forms = [value, value.replace("@", "%40"), base64.b64encode(value.encode()).decode().rstrip("="), value.encode().hex()]
        self.values += forms
        self.write("conf.py", f'password = "{value}"\n')
        for f in forms:
            self.write(f"dump-{f}.txt", "1\n")
        self.no_git()
        self.copy("--leave-out")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [".git", "AGENT-SAFE.md", "README.md", "conf.py"])

    def test_large_file_is_fast(self):  # H12
        text = secrets.token_hex(5_000_000)
        start = time.monotonic()
        self.assertEqual(cleancopy.Finder([secrets.token_hex(10), text[-20:]]).near(text), {text[-20:]})
        self.assertLess(time.monotonic() - start, 1.5)

    # -- come back later, and from a different computer --
    def state(self):
        return json.loads(self.tool("state", str(self.repo)).stdout)

    def test_tool_remembers_the_last_check(self):
        self.secret("a.py")
        self.commit("x")
        self.assertEqual((self.state()["check"], self.state()["copy"]), (None, None))
        self.tool("report", str(self.repo), "--out", str(self.page))
        now = self.state()["check"]
        self.assertEqual((now["answer"], now["changed"], now["page"]), ("no", False, str(self.page)))
        self.assertEqual(guide.advise(self.state())["first"], "copy")  # the next step is the copy, not a new check
        self.git("status")
        self.assertFalse(self.state()["check"]["changed"])

    def changed_by(self, *changes):
        for n, change in enumerate(changes):
            self.tool("report", str(self.repo), "--out", str(self.page))
            self.assertFalse(self.state()["check"]["changed"], n)
            change()
            self.assertTrue(self.state()["check"]["changed"], n)
            self.assertEqual(guide.advise(self.state())["first"], "report" if self.state()["check"]["answer"] == "yes" else "copy", n)  # a copy reads all files again

    def test_changed_files_need_a_new_check(self):
        self.changed_by(lambda: self.write("new.txt", "x\n"), lambda: (self.repo / "new.txt").unlink(), lambda: self.write("README.md", "yot\n"))

    def test_changed_history_needs_a_new_check(self):
        self.write("a.txt", "x\n")
        self.changed_by(lambda: self.commit("z"), lambda: self.git("branch", "other"))

    def test_decision_needs_a_new_check(self):
        self.secret("a.py")
        self.commit("x")
        fid = next(i["id"] for i in self.check("join")["findings"])
        self.changed_by(lambda: self.tool("decide", str(self.repo), fid, "--status", "revoked", "--owner", "Toy", "--reason", "x"))

    def test_tool_remembers_the_copy(self):
        self.secret("a.py")
        self.commit("x")
        self.tool("report", str(self.repo), "--out", str(self.page))
        self.copy()
        info = self.state()
        self.assertEqual((info["copy"]["folder"], info["copy"]["changed"]), (str(self.out), False))
        self.assertEqual(guide.advise(info)["first"], "agent")
        self.write("b.txt", "x\n")
        self.assertTrue(self.state()["copy"]["changed"])
        shutil.rmtree(self.out)
        self.page.unlink()
        self.assertEqual((self.state()["copy"], self.state()["check"]["page"]), (None, None))
        for text in ("{", "[]", '{"check": 3}'):  # a damaged memory is no memory
            next(Path(self.env["AGENT_SAFE_HOME"]).glob("projects/*/last.json")).write_text(text)
            self.assertIsNone(self.state()["check"])

    def test_change_during_the_check_counts(self):
        self.secret("a.py")
        run = core.Checker.run

        def slow(checker, point, base=None):
            result = run(checker, point, base)
            self.write("late.txt", "x\n")
            return result
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", slow), mock.patch.object(sys, "argv", ["agent-safe", "report", str(self.repo), "--plain", "--out", str(self.page)]), \
                mock.patch.object(integrity, "lock_network", lambda: False), mock.patch("sys.stdout"):
            old = [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]
            from checker import __main__ as program
            program.main()
            for s, f in zip((signal.SIGINT, signal.SIGTERM, signal.SIGHUP), old):
                signal.signal(s, f)
        self.assertTrue(self.state()["check"]["changed"])

    def test_damaged_git_is_still_a_report(self):
        (self.repo / ".git/HEAD").unlink()
        self.assertEqual(self.tool("report", str(self.repo), "--out", str(self.page)).returncode, 2)
        self.assertIn("NOT KNOWN", self.page.read_text())
        self.assertTrue(self.state_or_none() is None or self.state()["check"]["changed"])

    def state_or_none(self):
        run = self.tool("state", str(self.repo))
        return json.loads(run.stdout) if run.returncode == 0 else None

    def test_path_with_a_secret_is_not_saved(self):
        value = test_checker.token()
        self.values.append(value)
        self.repo = self.repo.rename(self.repo.with_name(f"app-{value}"))
        self.tool("report", str(self.repo), "--out", str(self.page))  # tool() looks for the value in our folder
        self.assertEqual(self.state()["check"]["answer"], "yes")

    def test_from_a_different_computer(self):
        self.secret("a.py")
        self.commit("x")
        self.env["SSH_CONNECTION"] = "192.0.2.7 50000 192.0.2.9 2222"
        run = self.serve(browser=True)
        port = self.host.split(":")[1]
        self.assertIn(f"-L {port}:127.0.0.1:{port} -p 2222 ", self.said)
        self.assertIn("@192.0.2.9", self.said)
        self.assertGreaterEqual(int(port), 1024)
        cookie = self.enter()
        self.assertIn("Fix: make a clean copy", self.ask("GET", self.base, cookie)[1])
        with self.assertRaises(OSError):  # the page is never open to the network
            others = [i for i in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split() if "." in i] or ["192.0.2.1"]
            socket.create_connection((others[0], int(port)), 2)
        run.terminate()

    def test_tunnel_does_not_trust_the_variable(self):
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "a b $(touch${IFS}x) 22"}):
            self.assertIn("THIS-COMPUTER", flow.tunnel(1))
            self.assertNotIn("$", flow.tunnel(1))

    def test_first_step(self):
        """The best next step in each state."""
        check = dict(time=time.time(), answer="no", sure=1, possible=0, problems=0, groups=[], changed=False, page="x", seconds=1)
        copy = dict(time=time.time(), folder="/x", changed=False, risks=0)
        base = dict(name="x", path="/x", git=True, leftover=False, check=None, copy=None)
        first = lambda **k: guide.advise({**base, **k})["first"]  # noqa: E731
        self.assertEqual(first(), "report")
        self.assertEqual(first(check=check), "copy")
        self.assertEqual(first(check={**check, "changed": True}), "copy")  # the copy reads all files again
        self.assertEqual(first(check={**check, "changed": True, "answer": "yes"}), "report")
        self.assertEqual(first(check={**check, "answer": "yes"}), "agent")
        self.assertEqual(first(check={**check, "answer": "unknown", "problems": 1}), "fix")
        self.assertEqual(first(check={**check, "answer": "unknown", "problems": 1}, git=False), "copy")  # only the history is missing
        self.assertEqual(first(check=check, copy=copy), "agent")

    def test_name_cannot_make_a_false_mark(self):
        self.write("<section class=fixnow>.env", f"API_KEY={key()}\n")
        self.tool("report", str(self.repo), "--out", str(self.page))
        text = self.page.read_text()
        self.assertEqual(text.count(report.FIX_START), 1)
        self.assertIn("PART", fixpage.with_part(text, "PART"))
        old = "<h1>AI safety report: x</h1><h2>Issues</h2>"  # a report of version 0.10.0
        self.assertEqual(fixpage.with_part(old, "PART"), "<h1>AI safety report: x</h1>PART<h2>Issues</h2>")

    def test_other_file_is_not_a_report(self):
        self.write("x.html", "<h1>Hello</h1>")
        self.assertEqual(self.tool("fix", str(self.repo), "--page", str(self.repo / "x.html"), "--no-browser").returncode, 2)


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:  # the tests of the toy class run in their own file
    if name not in Fix.__dict__:
        setattr(Fix, name, None)

if __name__ == "__main__":
    unittest.main()
