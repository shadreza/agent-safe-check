"""Tests of the live view and of the protection of the tool itself."""
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, integrity, live
from tests import test_checker
from tests.test_checker import ROOT, SCANNER, tool_copy


class Protect(test_checker.Case):
    def use(self, text):
        """A tool that accepts a scanner with this program text."""
        scanner = Path(self.tmp.name) / "scanner.sh"
        scanner.write_text(text)
        scanner.chmod(0o755)
        self.env["AGENT_SAFE_SCANNER"] = str(scanner)
        return scanner

    def go(self, tool, *a):
        return subprocess.run([str(tool), *a], env=self.env, capture_output=True, text=True, cwd="/")

    def test_changed_scanner_is_not_used(self):
        mark = Path(self.tmp.name) / "RAN"
        scanner = self.use(f"#!/bin/sh\ntouch '{mark}'\necho '[]'\n")
        result = self.check("room")
        self.assertEqual(result["verdict"], "incomplete")
        self.assertIn("SHA-256", result["problems"][0])
        self.assertFalse(mark.exists())
        run = self.go(tool_copy(Path(self.tmp.name) / "tool", scanner), "check", str(self.repo), "--at", "room")
        self.assertEqual(run.returncode, 0, run.stdout)  # the control: with its hash, this scanner runs and says "clean"
        self.assertTrue(mark.exists())

    @unittest.skipUnless(sys.platform == "linux", "only Linux can close the network for one program")
    def test_scanner_has_no_network(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            mark = Path(self.tmp.name) / "ANSWER"
            code = f"import socket\ntry:\n    socket.create_connection(('127.0.0.1', {server.getsockname()[1]}), 3); r = 'open'\nexcept OSError:\n    r = 'closed'\nopen('{mark}', 'w').write(r)"
            scanner = self.use(f'#!/bin/sh\n{sys.executable} -c "{code}"\necho "[]"\n')
            tool = tool_copy(Path(self.tmp.name) / "tool", scanner)
            if subprocess.run([sys.executable, "-B", "-c", "from checker import integrity as i; raise SystemExit(not i.lock_network())"], cwd=ROOT).returncode:
                self.skipTest("this system does not permit it. The tool then says so")
            self.go(tool, "check", str(self.repo), "--at", "room")
            self.assertEqual(mark.read_text(), "closed")
            main = tool.parent / "checker/__main__.py"  # without the guard
            main.write_text(main.read_text().replace("integrity.lock_network()", "False"))
            self.go(tool, "check", str(self.repo), "--at", "room")
            self.assertEqual(mark.read_text(), "open")

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "only for a normal Linux user")
    def test_lock_gives_no_extra_rights(self):
        """The closed space gives a program rights over closed files. The tool must give them back."""
        closed = Path(self.tmp.name) / "closed"
        closed.write_text("x")
        closed.chmod(0)
        code = f"""import sys; sys.path.insert(0, {str(ROOT)!r})
from checker import integrity
{{}}
if not integrity.lock_network(): print("no lock"); raise SystemExit
try: open({str(closed)!r}); print("opened")
except PermissionError: print("closed")"""
        run = lambda more: subprocess.run([sys.executable, "-B", "-c", code.format(more)], capture_output=True, text=True).stdout.strip()  # noqa: E731
        if run("") == "no lock":
            self.skipTest("this system does not permit the lock")
        self.assertEqual(run(""), "closed")
        without = "import ctypes; integrity.no_extra_rights = lambda: True; integrity.ctypes = type('C', (), dict(CDLL=lambda n: type('L', (), dict(capset=lambda *a: 0, prctl=lambda *a: 0))(), c_uint32=ctypes.c_uint32))"
        self.assertEqual(run(without), "opened")  # without the guard

    def test_code_of_the_user_is_not_loaded(self):
        """A bad package of the user, a PYTHON variable, and changed bytecode must not run in the tool."""
        mark = Path(self.tmp.name) / "RAN"
        evil = f"open({str(mark)!r}, 'w').write('x')\n"
        home = Path(self.tmp.name) / "user"
        site = home / f".local/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
        site.mkdir(parents=True)
        (site / "evil.pth").write_text("import evil\n")
        (site / "evil.py").write_text(evil)
        more = Path(self.tmp.name) / "more"
        more.mkdir()
        for name in ("json", "argparse", "hashlib"):
            (more / f"{name}.py").write_text(evil)
        self.env.update(HOME=str(home), PYTHONPATH=str(more), AGENT_SAFE_SCANNER=str(SCANNER))
        subprocess.run([sys.executable, "-c", "pass"], env=self.env)
        self.assertTrue(mark.exists())  # the control: a normal Python runs it
        mark.unlink()
        self.assertEqual(self.go(ROOT / "agent-safe", "check", str(self.repo), "--at", "room").returncode, 0)
        self.assertFalse(mark.exists())

    def test_changed_bytecode_is_not_loaded(self):
        tool = tool_copy(Path(self.tmp.name) / "tool", SCANNER)
        source, mark = tool.parent / "checker/rules.py", Path(self.tmp.name) / "RAN"
        text, info = source.read_text(), source.stat()
        source.write_text(f"open({str(mark)!r}, 'w').write('x')\n" + text)
        os.truncate(source, info.st_size) if source.stat().st_size < info.st_size else None
        os.utime(source, ns=(info.st_mtime_ns, info.st_mtime_ns))
        import importlib.util
        import py_compile
        cached = importlib.util.cache_from_source(str(source))
        py_compile.compile(str(source), cached, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        source.write_text(text)
        env = {k: v for k, v in self.env.items() if not k.startswith("PYTHON")}
        subprocess.run([sys.executable, "-c", "import checker.rules"], cwd=tool.parent, env=env)
        self.assertTrue(mark.exists())  # the control: a normal Python runs the saved bytecode
        mark.unlink()
        self.assertEqual(self.go(tool, "check", str(self.repo), "--at", "room").returncode, 0)
        self.assertFalse(mark.exists())

    def test_list_of_files_is_correct(self):
        """If this fails, you changed the tool. Read your change, then run tools/checksums.sh"""
        self.assertEqual(integrity.changed_files(), [])
        self.assertEqual(integrity.LIST.read_text(), integrity.make_list())

    def test_report_and_doctor_name_a_changed_file(self):
        tool = tool_copy(Path(self.tmp.name) / "tool", SCANNER)
        out = Path(self.tmp.name) / "r.html"
        self.go(tool, "report", str(self.repo), "--out", str(out))
        self.assertIn("same as in its list", out.read_text())
        with open(tool.parent / "checker/rules.py", "a") as f:
            f.write("# one more line\n")
        (tool.parent / "checker/new.py").write_text("")
        self.go(tool, "report", str(self.repo), "--out", str(out))
        for name in ("checker/rules.py", "checker/new.py"):
            self.assertIn(name, out.read_text())
        run = self.go(tool, "doctor")
        self.assertEqual(run.returncode, 2)
        self.assertIn("checker/rules.py", run.stdout)

    def test_each_system_has_a_hash(self):
        found = [integrity.pinned(s) for s in ("Linux-x86_64", "Linux-aarch64", "Linux-arm64", "Darwin-arm64", "Darwin-x86_64")]
        self.assertTrue(all(re.fullmatch("[0-9a-f]{64}", h or "") for h in found))
        self.assertIsNone(integrity.pinned("Plan9-mips"))

    # -- the live view --
    def terminal(self, *a, tool=None, stop_when=None, columns=100):
        """Run the tool in a false terminal. Returns the exit status and all that it wrote."""
        main, part = pty.openpty()
        fcntl.ioctl(part, termios.TIOCSWINSZ, struct.pack("HHHH", 40, columns, 0, 0))
        run = subprocess.Popen([str(tool or ROOT / "agent-safe"), *a], env={**self.env, "TERM": "xterm-256color"}, stdin=subprocess.DEVNULL, stdout=part, stderr=part, start_new_session=True)
        os.close(part)
        out = b""
        while True:
            try:
                data = os.read(main, 65536)
            except OSError:
                break
            if not data:
                break
            out += data
            if stop_when and stop_when in out:
                os.killpg(run.pid, signal.SIGINT)
                stop_when = None
        os.close(main)
        return run.wait(60), out.decode("utf-8", "replace")

    def test_live_view_shows_the_work_and_no_name(self):
        """A name of a file can have a secret, so the live view shows no name at all."""
        value = self.secret("a.py")
        self.write(f"docs/{value}.txt", "x\n")
        self.write("very-special-name.txt", "x\n")
        self.commit("the special message")
        code, out = self.terminal("report", str(self.repo), "--out", str(Path(self.tmp.name) / "r.html"))
        self.assertEqual(code, 1)
        for text in (value, "very-special-name", "special message", "docs/"):
            self.assertNotIn(text, out)
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out)
        for title in ("The files now", "Git history: key shapes", "Git history: context", "The judge", "Can an AI agent use this project?", "NO", "Reads only"):
            self.assertIn(title, text)
        self.assertLess(text.index("Can an AI agent use this project?\n") if "project?\n" in text else 0, text.index("Do this first"))
        self.assertIn("Cancel the key at the provider now.", text)
        self.assertRegex(text, r"Git history: key shapes\s+2 commits")
        self.assertIn("\x1b[?25h", out)

    def test_each_total_is_correct(self):
        """At the end, the count is equal to the total that the screen showed before. So a percentage is never false."""
        self.write("b.txt", "one\n")
        (self.repo / "link").symlink_to("b.txt")
        self.commit("b")
        self.write("b.txt", "two\n")
        self.write("c.txt", "three\n")
        self.git("add", "-A")
        with mock.patch.dict(os.environ, self.env):
            core.Checker(self.repo).snapshot()
            for at, base in (("join", None), ("night", None), ("room", None), ("commit", None), ("agent", None), ("pr", "HEAD~1")):
                work = live.Work()
                core.Checker(self.repo, work=work).run(at, base)
                with_total = [s for s in work.done if s["total"] is not None]
                self.assertTrue(with_total)
                self.assertEqual([s["key"] for s in work.done], work.plan)  # "Step 5 of 8" is true
                for s in with_total:
                    self.assertEqual((s["count"], s["bytes"] if s["weight"] else None), (s["total"], s["weight"] or None), (at, s["key"]))

    def test_no_live_view_for_programs(self):
        run = self.tool("report", str(self.repo), "--json")
        self.assertEqual(run.stderr, "")
        data = json.loads(run.stdout)
        self.assertEqual([w["step"] for w in data["work"]][0], "The files now")
        self.assertTrue(all(w["complete"] for w in data["work"]))
        self.assertNotIn("\x1b", self.terminal("report", str(self.repo), "--plain", "--out", str(Path(self.tmp.name) / "r.html"))[1])

    def test_no_color(self):
        self.env["NO_COLOR"] = "1"
        out = self.terminal("report", str(self.repo), "--out", str(Path(self.tmp.name) / "r.html"))[1]
        self.assertNotRegex(out, r"\x1b\[[0-9;]*m")

    def test_clean_copy_shows_its_parts(self):
        value = self.secret("a.py")
        self.commit("a")
        code, out = self.terminal("clean-copy", str(self.repo), "--out", str(Path(self.tmp.name) / "copy"))
        self.assertEqual(code, 0, out)
        self.assertNotIn(value, out)
        for title in ("1. Check the project", "2. Write the copy", "3. Blank the secrets", "4. Check the finished copy", "WORKING", "FINISHED"):
            self.assertIn(title, out)

    def test_slow_parts_of_a_copy_have_a_name(self):
        """Each slow part between two steps says what it does, and the counts of a copy are equal to their totals."""
        self.secret("a.py")
        self.write("b.py", "x = 1\n")
        self.commit("x")
        work, seen = live.Work(), {}

        def watch(owner, name):
            real = getattr(owner, name)

            def call(*a, **k):
                seen.setdefault(name, work.now or work.idle)
                return real(*a, **k)
            return mock.patch.object(owner, name, call)
        with mock.patch.dict(os.environ, self.env), watch(cleancopy, "open_values"), watch(cleancopy, "program_names"), watch(cleancopy, "repository"), watch(os, "rename"):
            cleancopy.make(self.repo, Path(self.tmp.name) / "copy", work=work)
        self.assertEqual(len(seen), 4)
        for name, text in seen.items():
            self.assertNotIn(text, (live.READY, "Start"), name)
        for s in work.done:
            if s["key"].startswith("copy-"):
                self.assertEqual(s["count"], s["total"] or 0, s["key"])

    # -- the terminal app --
    def app(self, *keys, columns=100, words=()):
        """Give keys to the app, each one when it waits for them. Returns the exit status and the text."""
        main, part = pty.openpty()
        fcntl.ioctl(part, termios.TIOCSWINSZ, struct.pack("HHHH", 40, columns, 0, 0))
        self.env["HOME"] = self.tmp.name  # the report goes here
        run = subprocess.Popen([str(ROOT / "agent-safe"), *words], env={**self.env, "TERM": "xterm-256color"}, stdin=part, stdout=part, stderr=part, start_new_session=True, cwd=self.tmp.name)
        os.close(part)
        out, seen, keys, end = b"", 0, list(keys), time.monotonic() + 60
        while time.monotonic() < end:
            if select.select([main], [], [], 0.2)[0]:
                try:
                    data = os.read(main, 65536)
                except OSError:
                    break
                if not data:
                    break
                out += data
            if keys and keys[0][0].encode() in out[seen:]:
                seen = len(out)
                os.write(main, keys.pop(0)[1])
        os.close(main)
        if run.poll() is None:
            time.sleep(0.5)
            run.kill()
        self.assertEqual(keys, [], out[-1500:])
        return run.wait(), out.decode("utf-8", "replace")

    def test_app_checks_a_project(self):
        value = self.secret("a.py")
        code, out = self.app(("q to stop", b"1"), ("Choose a project folder", b"\r"), ("Path:", b"no-such-folder\r"), ("Try again", b"'" + str(self.repo).encode() + b"'\r"),
                             ("q to go back", b"\r"), ("FINISHED", b""), ("q to go back", b"q"), ("q to stop", b"q"))
        self.assertEqual(code, 0)
        self.assertNotIn(value, out)
        self.assertIn("STOP", out)
        self.assertIn("1 certain", out)
        self.assertLess(out.index("No check yet"), out.index("Make a clean copy"))
        self.assertIn("DO THIS NOW", out)
        self.assertNotIn("None", out)  # a line without a color
        self.assertEqual(len(list(Path(self.tmp.name, "agent-safe-reports").glob("*.html"))), 1)

    def test_app_does_not_run_a_path(self):
        """A path is never a command, and its strange characters do not reach the terminal."""
        mark = Path(self.tmp.name) / "RAN"
        for n, name in enumerate((f"$(touch {mark.name})", f"a; touch {mark.name}", "--help", "x\u202ey"), 1):
            Path(self.tmp.name, name).mkdir()
            code, out = self.app(("q to stop", b"%d" % n), ("A different folder" if n > 1 else "Choose a project folder", b"\r"), ("Path:", name.encode() + b"\r"), ("q to go back", b"\r"), ("FINISHED", b""), ("q to go back", b"q"), ("q to stop", b"q"))
            self.assertEqual(code, 0)
            self.assertFalse(mark.exists(), name)
            self.assertIn("Can an AI agent use this project?", out)
            self.assertNotIn("usage:", out)

    def test_way_with_the_enter_key(self):
        """A person who only presses Enter gets from nothing to a copy that is ready for the agent."""
        value = self.secret("a.py")
        self.write("tmp/x.txt", "x\n")
        self.write(".gitignore", "tmp/\n")  # the menu proposes it, but it is not in Git
        self.commit("x")
        code, out = self.app(("q to go back", b"\r"), ("FINISHED", b""), ("q to go back", b"\r"), ("q: do not start the copy", b"\r"), ("FINISHED", b""), ("q to go back", b"\r"), ("go back to the project", b"\r"), ("q to go back", b"q"),
                             words=("open", str(self.repo)))
        self.assertEqual(code, 0)
        self.assertNotIn(value, out)
        copy = self.repo.with_name(self.repo.name + "-clean")
        self.assertTrue((copy / "AGENT-SAFE.md").is_file())
        self.assertFalse((copy / "tmp").exists())
        self.assertIn("- `tmp`", (copy / "AGENT-SAFE.md").read_text())
        self.assertTrue((self.repo / "tmp/x.txt").is_file())
        self.assertIn("Your project keeps them", out)
        self.assertIn(f"cd {copy}", out)
        self.assertIn("Read AGENT-SAFE.md first", out)

    def test_way_back_with_the_enter_key(self):
        value = self.secret("a.py")
        self.write("b.py", "x = 1\n")
        self.commit("x")
        self.env["HOME"] = self.tmp.name
        self.tool("report", str(self.repo), "--out", str(Path(self.tmp.name) / "page.html"))
        copy = self.repo.with_name(self.repo.name + "-clean")
        self.tool("clean-copy", str(self.repo), "--leave-out")
        (copy / "b.py").write_text("x = 2\n")
        os.utime(copy / "b.py", (time.time() + 3,) * 2)
        time.sleep(3)
        code, out = self.app(("q to go back", b"\r"), ("q: later", b"\r"), ("q: later", b"\r"), ("q to go back", b"\r"), ("q: later", b"\r"), ("q to go back", b"\r"), ("q: go back", b"2\r"), ("q to go back", b"q"), words=("open", str(self.repo)))
        self.assertEqual(code, 0)
        self.assertNotIn(value, out)
        self.assertEqual((self.repo / "b.py").read_text(), "x = 2\n")
        self.assertIn("os.environ[", (self.repo / "a.py").read_text())
        self.assertIn("the old answer does not count now", " ".join(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|│", "", out).split()))

    def test_app_arrow_keys_and_small_terminal(self):
        code, out = self.app(("q to stop", b"\x1b[B\x1b[B\r"), ("Enter: go back", b"\r"), ("q to stop", b"\x1b"), columns=60)
        self.assertEqual(code, 0)
        self.assertIn("WHAT IT CANNOT DO", out)

    def test_app_needs_a_terminal(self):
        run = self.tool()
        self.assertEqual(run.returncode, 2)
        self.assertIn("which command do I need?", run.stdout)

    def test_stop_by_a_person(self):
        """Ctrl-C: no answer, the cursor comes back, and no part of the work stays."""
        tool = tool_copy(Path(self.tmp.name) / "tool", self.use(f"#!/bin/sh\nsleep 20\nexec {SCANNER} \"$@\"\n"))
        self.env["XDG_RUNTIME_DIR"] = self.env["TMPDIR"] = str(Path(self.tmp.name) / "memory")
        Path(self.env["TMPDIR"]).mkdir()
        out = Path(self.tmp.name) / "r.html"
        start = time.monotonic()
        code, text = self.terminal("report", str(self.repo), "--out", str(out), tool=tool, stop_when=b"known key shapes in")
        self.assertLess(time.monotonic() - start, 15)
        self.assertEqual(code, 2, text)
        self.assertIn("There is no answer", text)
        self.assertNotIn("Can an AI agent use this project? NO", text)
        self.assertEqual(text.rfind("\x1b[?25h") > text.rfind("\x1b[?25l"), True)
        self.assertFalse(out.exists())
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_step_that_stopped_is_not_complete(self):
        self.env["AGENT_SAFE_SCANNER"] = "/no/scanner"
        work = self.check("room")["work"]
        self.assertFalse(work[0]["complete"])


class View(unittest.TestCase):
    def screen(self, columns="80"):
        class Out:
            encoding = "utf-8"

            def __init__(self):
                self.text = ""

            def write(self, text):
                self.text += text

            def flush(self):
                pass
        os.environ["COLUMNS"] = columns
        self.addCleanup(os.environ.pop, "COLUMNS", None)
        return live.Screen(Out(), color=False)

    def test_percentage_is_a_real_count(self):
        s = self.screen()
        s.step("files", 4, "files", 1000)
        s.tick(1, 250)
        self.assertIn(" 25%", "\n".join(s.region()))
        self.assertIn("1 of 4 files", "\n".join(s.region()))
        s.note("The scanner works")
        self.assertNotIn("%", "\n".join(s.region()))  # no count, no percentage
        s.step("history-shapes", unit="commits")
        self.assertNotIn("%", "\n".join(s.region()))

    def test_screen_is_never_empty(self):
        """Between two steps the program still works. An empty screen looks like a program that stopped."""
        s = self.screen("100")
        text = lambda: "\n".join(s.region())  # noqa: E731
        self.assertIn("WORKING", text())
        s.step("judge", unit="findings")
        self.assertIn("The judge", text())
        s.end()
        self.assertIn(live.READY, text())
        s.doing("Write the lists")
        self.assertIn("Write the lists", text())
        self.assertIn("total time", text())
        s.idle_start -= 125
        self.assertIn("2:05", text())

    def test_panel_is_a_frame(self):
        """All lines have the same width, in small and large terminals, and the panel is lower than the terminal."""
        for columns in ("40", "80", "200"):
            for nice in (True, False):
                s = self.screen(columns)
                s.nice, s.part, s.speeds = nice, 3, [1, 5, 900, 20]
                s.step("copy-search", 136_253, "files")
                s.speeds = [1, 5, 900, 20]
                s.tick(70_000)
                s.moved -= 99
                for lines in (s.region()[1:], s.panel([[("x" * 300, "1")], []], "t" * 300, "b" * 300)):
                    self.assertEqual(len(set(map(len, lines))), 1, lines)
                    self.assertLess(len(lines), 21)
                    self.assertTrue(nice or "".join(lines).isascii())

    def test_whole_work(self):
        """The progress of all parts comes from the last run. It never goes back, and never says 100% before the end."""
        s = self.screen("100")
        s.past, s.part = [100, 10, 50, 40], 1
        now = time.monotonic()
        s.part_start = {1: now - 50}
        self.assertAlmostEqual(s.overall(s.tasks())[0], 0.25, 1)
        self.assertAlmostEqual(s.overall(s.tasks())[1], 150, -1)
        s.part_start = {1: now - 5000}  # it needs much longer than the last time
        self.assertLess(s.overall(s.tasks())[0], 0.5)
        high = s.highest
        s.part_start = {1: now - 1}
        self.assertEqual(s.overall(s.tasks())[0], high)
        s.part, s.part_start = 4, {1: now - 99, 2: now - 9, 3: now - 5, 4: now - 9999}
        self.assertLess(s.overall(s.tasks())[0], 1)
        text = "\n".join(s.region())
        self.assertIn("the last time needed 3:20", text)
        s.past = []  # the first run: no time is known, so the screen gives none
        self.assertNotIn("left ", "\n".join(s.region()).replace("left here", ""))
        s.ended = time.monotonic()
        self.assertEqual({t[1] for t in s.tasks()}, {"done"})

    def test_plan_of_a_check(self):
        s = self.screen("100")
        s.plan, s.after = ["files", "names", "judge"], "read the answer"
        s.step("files", 4, "files")
        s.end()
        s.step("names", 10, "names")
        s.tick(5)
        text = "\n".join(s.region())
        self.assertRegex(text, r"✓ 1  The files now")
        self.assertRegex(text, r"[●○] 2  Names and Git settings")
        self.assertRegex(text, r"○ 3  The judge")
        self.assertIn("5 of 10 names", text)
        self.assertIn("next  read the answer", text)

    def test_panel_is_lower_than_the_terminal(self):
        for high in (10, 14, 24, 60):
            for plan in (list(live.STEPS)[:8], []):
                with mock.patch.dict(os.environ, {"LINES": str(high)}):
                    s = self.screen("80")
                    s.plan, s.part, s.after = plan, 0 if plan else 3, "x"
                    s.step(plan[4] if plan else "copy-search", 10, "files")
                    s.tick(3)
                    s.speeds, s.moved = [1, 2, 3], s.moved - 99
                    self.assertLess(len(s.region()), max(high, 13), (high, plan))

    def test_graph_shows_real_speed(self):
        s = self.screen("100")
        s.step("files", 100, "files")
        for n in (10, 0, 40):
            s.tick(n)
            s.measured -= 1
            s.measure()
        self.assertEqual([round(x / 10) for x in s.speeds], [1, 0, 4])
        self.assertEqual(s.graph(10), "▂▁█")
        s.step("names", 5, "names")
        self.assertEqual(s.speeds, [])

    def test_quiet_step_says_how_long(self):
        s = self.screen("120")
        s.step("copy-search", 10, "files")
        self.assertNotIn("The last count was", "\n".join(s.region()))
        s.moved -= 90
        self.assertIn("The last count was 1:30 ago", "\n".join(s.region()))
        s.tick()
        self.assertNotIn("The last count was", "\n".join(s.region()))

    def test_way_of_a_copy(self):
        s = self.screen("100")
        s.stage("3. Round 1: check 5 files")
        self.assertIn("✓ 1  Check the project", "\n".join(s.region()))
        self.assertRegex("\n".join(s.region()), r"[●○] 3  Blank the secrets(?s:.*)○ 4  Check the finished copy")
        s.stage("Other")
        self.assertNotIn("Check the finished copy", "\n".join(s.region()))

    def test_lines_fit_in_the_terminal(self):
        for columns in ("40", "80", "200"):
            s = self.screen(columns)
            s.part = 2
            s.doing("Collect the values that must go out, and look for them in the names of all files")
            for line in s.region():
                self.assertLess(len(line), int(columns), line)
            for key in live.STEPS:
                s.step(key, 10**9, "old versions", 10**12)
                s.tick(10**8, 10**11)
                s.now["start"] -= 4000
                s.moved -= 4000
                for line in s.region():
                    self.assertLess(len(line), int(columns), (key, line))

    def test_pictures_fit(self):
        for columns in ("36", "50", "80", "120"):
            for kind in ("yes", "person", "no", "unknown"):
                for nice in (True, False):
                    s = self.screen(columns)
                    s.nice = nice
                    s.title("0.0.0")
                    s.answer(kind, "TITLE", ["a line " * 30], out=s.out)
                    for line in s.out.text.replace("\x1b[K", "").split("\n"):
                        self.assertLessEqual(len(line), int(columns), line)
                    if not nice:
                        self.assertTrue(s.out.text.isascii())

    def test_empty_step_is_no_error(self):
        s = self.screen()
        s.step("staged", 0, "files")
        s.region()
        s.close()


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:  # the tests of the toy class run in their own file
    if name not in Protect.__dict__:
        setattr(Protect, name, None)

if __name__ == "__main__":
    unittest.main()
