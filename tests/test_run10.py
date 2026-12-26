"""Break tests for the holes of thief run 10."""
import json
import os
import pty
import shutil
import signal
import subprocess
import termios
import time
import unittest
from pathlib import Path

from checker import judge, rules
from tests import test_checker
from tests.test_checker import ROOT
from tests.test_judge import human, key


class Run10(test_checker.Case):
    def blocked_by(self, at="join"):
        return self.rules(self.check(at))

    def test_tag_of_a_file_a_folder_and_a_tag(self):  # H1
        def blob(text):
            return subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.repo, env=self.env, input=text, capture_output=True, text=True).stdout.strip()

        def clean():
            for name in self.git("tag").stdout.split():
                self.git("tag", "-d", name)
        self.assertEqual(self.check("join")["verdict"], "clean")
        text = f"The password for the front desk is {human()}\n"
        self.git("tag", "light", blob(text))
        self.assertIn("text-sentence", self.blocked_by())
        clean()
        self.git("tag", "-a", "-m", "x", "full", blob(text))
        self.assertIn("text-sentence", self.blocked_by())
        clean()
        tree = subprocess.run(["git", "mktree"], cwd=self.repo, env=self.env, input=f"100644 blob {blob('x')}\tserver.key\n", capture_output=True, text=True).stdout.strip()
        self.git("tag", "folder", tree)
        self.assertIn("secret-file", self.blocked_by())
        clean()
        self.git("tag", "-a", "-m", text, "inner")
        self.git("tag", "-a", "-m", "x", "outer", "inner")
        self.git("tag", "-d", "inner")
        self.assertIn("text-sentence", self.blocked_by())

    def test_old_encodings_are_read(self):  # H2
        words = {"cp1251": "Это обычный текст для людей. " * 5, "gbk": "这是一个普通的文本文件。" * 8, "big5": "這是一個普通的文字檔案。" * 8, "cp1252": "Où êtes-vous né à été là. " * 6,
                 "utf-16-le": "日本語の普通の文章です。" * 9, "utf-32": "plain text. " * 5}
        for code, text in words.items():
            data = f"{text}\nThe password for the front desk is {human()}\n{text}\n".encode(code)
            for name in ("notes.txt", "README"):
                (self.repo / name).write_bytes(data)
                self.assertIn("text-sentence", self.blocked_by("room"), (code, name))
                (self.repo / name).unlink()
        (self.repo / "notes.txt").write_bytes(b"\xff\xfe" + f"The password for the front desk is {human()}\n".encode())
        self.assertIn("text-sentence", self.blocked_by("room"))
        self.commit("a")
        (self.repo / "notes.txt").unlink()
        self.commit("b")
        self.assertIn("text-sentence", self.blocked_by())

    def test_password_is_not_in_the_long_list(self):  # H3
        secret = key(24)
        self.values.append(secret)
        for line in ('// The password for the production database is {}\n', 'connect("db.shop.net", "admin", "{}")\n', 'if (input === "{}") {{ open(); }}\n'):
            self.write("data.js", "".join(f'"{key(40)}",\n' for _ in range(70)) + line.format(secret))
            result = self.check("room")
            lists = [f for f in result["findings"] if f["rule"] == "random-list"]
            other = [f for f in result["findings"] if f["rule"] != "random-list" and f["blocks"] and any(p.get("line") == 71 for p in f["places"])]
            self.assertEqual((len(lists), len(other)), (1, 1), line)
            self.tool("decide", str(self.repo), lists[0]["id"], "--status", "false-positive", "--owner", "A", "--reason", "x")
            self.assertEqual(self.check("room")["verdict"], "blocked")
        self.commit("a")
        out = Path(self.tmp.name) / "copy"
        self.tool("clean-copy", str(self.repo), "--out", str(out))
        self.assertTrue(out.exists())
        self.assertNotIn(secret, (out / "data.js").read_text())

    def test_git_of_the_project_does_not_run(self):  # H4
        mark = Path(self.tmp.name) / "RAN"
        self.write("sub/a.txt", "x\n")
        folder = self.repo / "venv/bin"
        folder.mkdir(parents=True)
        (folder / "git").write_text(f"#!/bin/sh\ntouch '{mark}'\nexit 0\n")
        (folder / "git").chmod(0o755)
        self.commit("a")
        self.env["PATH"] = f"{folder}:{self.env['PATH']}"
        for command in (["report", str(self.repo), "--out", self.tmp.name + "/r.html"], ["clean-copy", str(self.repo)], ["check", str(self.repo / "sub"), "--at", "room"], ["doctor"]):
            self.tool(*command)
            self.assertFalse(mark.exists(), command)

    def test_more_invisible_text(self):  # H5
        pairs = ("\u206a\u206b", "\u3164\u115f", "\u200e\u200f", "\u180b\u180c", "\u00ad\u034f", "\U0001d173\U0001d174", "\u2800\u3164")
        for a, b in pairs:
            hidden = "".join(a if n % 3 else b for n in range(24))
            self.assertIn("hidden-text", [r for r, _, _ in rules.content_findings("a.py", f"x = 1 {hidden}\n")], ascii(a + b))
        row = "".join(chr(0xE0100 + n % 16) for n in range(40)).encode()
        for name in ("README", "page.mdx", "CONTRIBUTING", "page.astro", "mail.j2", "odd"):
            (self.repo / name).parent.mkdir(exist_ok=True)
            for bad in (b"\x85", b"\xff\xa0\x81" * 40):
                (self.repo / name).write_bytes(b"Hello. This is a normal text for people.\n" * 9 + bad + b"\n" + row + b"\n")
                self.assertIn("hidden-text", self.blocked_by("room"), (name, len(bad)))
            (self.repo / name).unlink()
        normal = "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀ \U0001f468\u200d\U0001f469\u200d\U0001f467 می\u200cخواهم \u200eabc\u200f ❤️ 한국어"  # braille art, a family, Persian
        self.assertEqual([r for r, _, _ in rules.content_findings("a.md", normal)], [])

    def test_copied_secret_file_in_the_history(self):  # H6
        text = "\n".join(f"line {n} of a normal file" for n in range(60)) + "\n"
        self.write("a.txt", text)
        self.commit("a")
        self.write("server.key", text)
        self.write("a.txt", text + "more\n")
        self.commit("b")
        (self.repo / "server.key").unlink()
        self.commit("c")
        self.git("config", "diff.renames", "copies")
        self.assertIn("secret-file-in-history", self.blocked_by())

    def test_other_places_of_git(self):  # H8
        git = self.repo / ".git"
        for name in ("lfs/objects/ab/cd/file", "worktrees/w/note", "objects/note.txt", "objects/ab/note", "odd/index", "objects/pack/note.txt"):
            (git / name).parent.mkdir(parents=True, exist_ok=True)
            (git / name).write_text(f"token = '{test_checker.token()}'\n")
            self.assertIn("github-pat", self.blocked_by("room"), name)
            (git / name).unlink()
        shutil.rmtree(git / "worktrees")
        self.assertEqual(self.check("join")["verdict"], "clean")

    def test_merge_conflict(self):  # H8
        self.write("a.txt", "one\n")
        self.commit("a")
        self.git("checkout", "-q", "-b", "side")
        self.write("a.txt", f"The password for the desk is {human()}\n")
        self.git("add", "-A")
        oid = self.git("ls-files", "-s", "a.txt").stdout.split()[1]
        self.git("checkout", "-q", "-f", "main")
        self.git("rm", "-q", "--cached", "a.txt")
        subprocess.run(["git", "update-index", "--index-info"], cwd=self.repo, env=self.env, input=f"100644 {oid} 2\ta.txt\n100644 {oid} 3\ta.txt\n", text=True, check=True)
        for at in ("join", "commit"):
            self.assertIn("text-sentence", self.blocked_by(at), at)

    def test_all_text_of_a_commit(self):  # H9
        head = self.git("rev-parse", "HEAD").stdout.strip()
        tree = self.git("rev-parse", "HEAD^{tree}").stdout.strip()
        for where in ("author", "header", "zero", "signature"):
            value = test_checker.token()
            self.values.append(value)
            name = value if where == "author" else "Toy"
            extra = f"note {value}\n" if where == "header" else f"gpgsig -----BEGIN PGP SIGNATURE-----\n token={value} \n -----END PGP SIGNATURE-----\n" if where == "signature" else ""
            tail = f"text\0{value}\n" if where == "zero" else "text\n"
            raw = f"tree {tree}\nparent {head}\nauthor {name} <a@b.invalid> 1700000000 +0000\ncommitter Toy <a@b.invalid> 1700000000 +0000\n{extra}\n{tail}"
            oid = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--literally", "--stdin"], cwd=self.repo, env=self.env, input=raw, capture_output=True, text=True).stdout.strip()
            self.git("update-ref", "refs/heads/odd", oid)
            result = self.check("join")
            self.assertTrue([f for f in result["findings"] if f["blocks"] and f["kind"] == "secret"], where)
            self.assertNotIn("incomplete", result["verdict"])
        self.git("update-ref", "-d", "refs/heads/odd")
        (self.repo / ".git/logs").exists()

    def test_menu_gives_the_terminal_back(self):  # H10
        for number in (signal.SIGTERM, signal.SIGHUP):
            main, part = pty.openpty()
            before = termios.tcgetattr(part)
            run = subprocess.Popen([str(ROOT / "agent-safe")], env={**self.env, "TERM": "xterm"}, stdin=part, stdout=part, stderr=part, start_new_session=True)
            out, end = b"", time.monotonic() + 30
            while b"q to stop" not in out and time.monotonic() < end:
                out += os.read(main, 65536)
            time.sleep(0.3)
            run.send_signal(number)
            self.assertEqual(run.wait(20), 2)
            self.assertEqual(termios.tcgetattr(part)[3], before[3])
            os.set_blocking(main, False)
            try:
                out += os.read(main, 65536)
            except BlockingIOError:
                pass
            self.assertGreater(out.rfind(b"\x1b[?25h"), out.rfind(b"\x1b[?25l"))
            os.close(main)
            os.close(part)

    def test_signature_is_no_secret(self):
        from checker.core import Checker
        text = "tree " + "a" * 40 + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n " + "\n ".join(key(64) for _ in range(9)) + "\n =abcd\n -----END PGP SIGNATURE-----\n\nhello\n"
        self.assertEqual(judge.read(Checker.words_of(text.encode()), "(text)"), [])
        self.assertIn("hello", json.dumps(Checker.words_of(text.encode())))


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:
    if name not in Run10.__dict__:
        setattr(Run10, name, None)

if __name__ == "__main__":
    unittest.main()
