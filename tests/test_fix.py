"""Break tests for the page with the Fix button, the copy of a project without Git, and the full lists of the report."""
import http.client
import os
import re
import secrets
import shutil
import signal
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, fixpage, report
from tests import test_checker
from tests.test_checker import ROOT
from tests.test_judge import human, key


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
        return b"".join(p.read_bytes() + str(p.relative_to(folder)).encode() for p in folder.rglob("*") if p.is_file())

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
        self.assertEqual((self.out / "app/a.py").read_text(), "token = 'REDACTED'\n")
        self.assertTrue(os.access(self.out / "run.sh", os.X_OK))
        for name in (".env", "node_modules", "link"):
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
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [".git", "README.md", "a.py"])  # also no empty folder with the secret name
        self.assertEqual((self.out / "a.py").read_text(), "token = 'REDACTED'\n")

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
            words = {secrets.token_hex(4)[:secrets.randbelow(4) + 5] for _ in range(40)}
            data = secrets.token_hex(200) + "".join(secrets.SystemRandom().sample(sorted(words), 9))
            with mock.patch.object(cleancopy.Finder, "PART", 7 + secrets.randbelow(30)):  # a word on the border of two parts
                self.assertLessEqual({w for w in words if w in data}, cleancopy.Finder(words).near(data))
                raw = {w.encode() for w in words}
                self.assertLessEqual({w for w in raw if w in data.encode()}, cleancopy.Finder(raw).near(data.encode()))
        with self.assertRaises(ValueError):
            cleancopy.Finder(["abcd"])

    # -- the page with the button --
    def serve(self):
        self.tool("report", str(self.repo), "--out", str(self.page))
        run = subprocess.Popen([str(ROOT / "agent-safe"), "fix", str(self.repo), "--page", str(self.page), "--no-browser"], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def end():
            if run.poll() is None:
                run.terminate()
            run.wait(70)
            run.stdout.close()
        self.addCleanup(end)
        self.host, self.once = re.search(r"http://(127\.0\.0\.1:\d+)(/open/\S+)", run.stdout.readline()).groups()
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

    def test_button_makes_a_copy(self):
        self.secret("a.py")
        self.commit("x")
        self.repo.with_name("repo-clean").mkdir()  # an older copy is not touched
        run = self.serve()
        cookie = self.ask("GET", self.once)[0].getheader("Set-Cookie").split(";")[0]
        first, text = self.ask("GET", "/", cookie)
        self.assertIn("<button>Fix: make a clean copy</button>", text)
        self.assertNotIn("<script", text)
        self.assertIn("default-src 'none'", first.getheader("Content-Security-Policy"))
        self.assertEqual(self.ask("POST", "/fix", cookie, Origin=f"http://{self.host}")[0].status, 303)
        for _ in range(240):
            text = self.ask("GET", "/", cookie)[1]
            if "in work" not in text:
                break
            self.assertIn("http-equiv=refresh", text)
            time.sleep(0.5)
        self.assertIn("The clean copy is ready", text)
        self.assertIn("Issues and resolutions", text)
        self.assertEqual((self.repo.with_name("repo-clean-2") / "a.py").read_text(), "token = 'REDACTED'\n")
        self.assertEqual(list(self.repo.with_name("repo-clean").iterdir()), [])
        run.send_signal(signal.SIGINT)
        self.assertEqual(run.wait(30), 0)

    def test_strangers_cannot_use_the_page(self):
        self.secret("a.py")
        self.commit("x")
        self.serve()
        own = f"http://{self.host}"
        self.assertEqual(self.ask("GET", "/")[0].status, 403)
        self.assertEqual(self.ask("GET", "/open/" + "a" * 43)[0].status, 403)
        self.assertEqual(self.ask("GET", self.once, Host="evil.example")[0].status, 403)  # a false name for this computer
        cookie = self.ask("GET", self.once)[0].getheader("Set-Cookie").split(";")[0]
        self.assertEqual(self.ask("GET", self.once)[0].status, 403)  # one time only
        name = cookie.partition("=")[0]
        for bad in (dict(), dict(cookie=f"{name}=x", Origin=own), dict(cookie=cookie), dict(cookie=cookie, Origin="http://evil.example"), dict(cookie=cookie, Origin="null"),
                    dict(cookie=cookie, Origin=own, Host="evil.example"), dict(Origin=own)):
            self.assertEqual(self.ask("POST", "/fix", **bad)[0].status, 403, bad)
        self.assertEqual(self.ask("GET", "/etc/passwd", cookie)[0].status, 404)
        time.sleep(0.5)
        self.assertFalse(self.repo.with_name("repo-clean").exists() or list(self.repo.parent.glob(".agent-safe-copy-*")))

    def test_closed_page_leaves_no_part_of_a_copy(self):
        self.secret("a.py")
        self.commit("x")
        run = self.serve()
        cookie = self.ask("GET", self.once)[0].getheader("Set-Cookie").split(";")[0]
        self.ask("POST", "/fix", cookie, Origin=f"http://{self.host}")
        for _ in range(300):
            if list(self.repo.parent.glob(".agent-safe-copy-*")):
                break
            time.sleep(0.05)
        else:
            self.fail("the copy did not start")
        run.terminate()
        self.assertEqual(run.wait(70), 0)
        self.assertEqual(list(self.repo.parent.glob(".agent-safe-copy-*")), [])
        self.assertFalse(self.repo.with_name("repo-clean").exists())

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
