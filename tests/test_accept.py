"""Tests for the screen where a person decides about findings. They use a false terminal and toy projects only."""
import fcntl
import json
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time
from pathlib import Path

from tests import test_checker

ROOT = test_checker.ROOT
TYPED = ("Your name", "Why is this")


class Accept(test_checker.Case):
    def setUp(self):
        super().setUp()
        self.env = {k: v for k, v in self.env.items() if k != "CLAUDECODE"}

    def person(self, steps, **more):
        """Steps are (text to wait for, keys). Returns the exit status and the text of the screen."""
        main, part = pty.openpty()
        fcntl.ioctl(part, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 110, 0, 0))
        run = subprocess.Popen([str(ROOT / "agent-safe"), "decide", str(self.repo)], env={**self.env, "TERM": "xterm", "NO_COLOR": "1", **more},
                               stdin=part, stdout=part, stderr=part, start_new_session=True)
        os.close(part)
        out, seen, steps, end = b"", 0, list(steps), time.monotonic() + 90
        try:
            while time.monotonic() < end:
                if select.select([main], [], [], 0.2)[0]:
                    try:
                        data = os.read(main, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    out += data
                # A menu throws away each key that came before it was drawn. So wait for its last line too.
                if steps and re.search(re.escape(steps[0][0].encode()) + (b"" if steps[0][0] in TYPED else b".*then Enter"), out[seen:], re.S):
                    seen = len(out)
                    os.write(main, steps.pop(0)[1].encode())
            else:
                run.kill()
        finally:
            os.close(main)
        text = out.decode("utf-8", "replace")
        code = run.wait(30)
        self.assertEqual(steps, [], text[-3000:])
        for value in self.values:
            self.assertNotIn(value, text)
        return code, text

    def saved(self):
        files = list(Path(self.env["AGENT_SAFE_HOME"]).rglob("decisions.json"))
        return json.loads(files[0].read_text()) if files else {}

    def test_accept_one_finding(self):
        self.secret("a.py")
        self.commit("toy")
        self.assertEqual(self.check("join")["verdict"], "blocked")
        code, text = self.person([("FINDING 1 OF 1", "2\r"), ("Your name", "Toy\r"), ("Why is this", "a toy value\r"), ("Do not save", "2\r")])
        self.assertEqual(code, 0, text[-2000:])
        self.assertIn("a.py:1", text)
        self.assertIn("token = '[hidden]'", text)
        (decision,) = self.saved().values()
        self.assertEqual((decision["status"], decision["owner"], decision["reason"]), ("false-positive", "Toy", "a toy value"))
        self.assertEqual(self.check("join")["verdict"], "clean")
        self.secret("a.py")  # a new value needs a new decision
        self.assertEqual(self.check("room")["verdict"], "blocked")

    def test_enter_only_accepts_nothing(self):
        self.secret("a.py")
        code, _ = self.person([("FINDING 1 OF 1", "\r")])
        self.assertEqual((code, self.saved()), (1, {}))

    def test_stop_no_reason_and_no_last_yes_save_nothing(self):
        self.secret("a.py")
        for steps in ([("FINDING 1 OF 1", "q")],
                      [("FINDING 1 OF 1", "2\r"), ("Your name", "\r"), ("Why is this", "  \r")],
                      [("FINDING 1 OF 1", "2\r"), ("Your name", "\r"), ("Why is this", "x\r"), ("Do not save", "\r")]):
            code, _ = self.person(steps)
            self.assertEqual((code, self.saved()), (1, {}))

    def test_same_answer_for_one_file_only(self):
        for name in ("a.py", "b.py"):
            a, b = test_checker.token(), test_checker.token()
            self.values += [a, b]
            self.write(name, f"token = '{a}'\nother = '{b}'\n")
        code, _ = self.person([("FINDING 1 OF 4", "2\r"), ("1 MORE OF THE SAME TYPE", "2\r"), ("FINDING 3 OF 4", "\r"), ("FINDING 4 OF 4", "\r"),
                               ("Your name", "\r"), ("Why is this", "x\r"), ("Do not save", "2\r")])
        self.assertEqual((code, len(self.saved())), (1, 2))
        left = {p["file"] for i in self.check("room")["findings"] if i["blocks"] for p in i["places"]}
        self.assertEqual(len(left), 1)

    def test_line_of_the_project_cannot_change_the_screen(self):
        self.secret("a.py", "x = '\x1b]0;evil\x07\u202e'; token = '{}'\n")
        _, text = self.person([("FINDING 1 OF 2", "q")])
        self.assertIn("[hidden]", text)
        for sign in ("\x1b]0;", "\x07", "\u202e"):
            self.assertNotIn(sign, text)

    def test_menu_offers_it_only_if_something_is_open(self):
        from checker import guide
        from tests.test_guide import states
        for info in states():
            names = [i["do"] for i in guide.advise(info)["items"]]
            check = info["check"] or {}
            if "decide" in names:
                self.assertTrue(check.get("sure") or check.get("possible"))

    def test_only_a_person(self):
        self.secret("a.py")
        run = self.tool("decide", str(self.repo))
        self.assertEqual(run.returncode, 2)
        self.assertIn("needs a terminal", run.stderr)
        code, text = self.person([], CLAUDECODE="1")
        self.assertEqual(code, 2)
        self.assertIn("terminal of Claude Code", text)
        self.assertEqual(self.saved(), {})

    def test_an_id_still_needs_all_words(self):
        for words in (["0" * 16], ["0" * 16, "--status", "revoked"], ["--reason", "x"]):
            self.assertEqual(self.tool("decide", str(self.repo), *words).returncode, 2)
