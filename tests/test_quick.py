"""Tests for the quick ways: they must give the same result as the slow way. And the holes of attack run 16."""
import ast
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, flow, guide, judge, moveout
from tests import test_checker, test_fix
from tests.test_checker import ROOT
from tests.test_judge import human, key


class Same(unittest.TestCase):
    def test_class_has_each_rule_about_a_name(self):
        """If somebody adds a rule that looks at the name of a file, name_class() must know it, or equal files get a wrong result."""
        known = {"TEST_FOLDER", "TEST_PATH", "TRANSLATION", "RANDOM_IS_NORMAL", "CHAT", "FETCH_LIST"}
        used, plain = set(), set()
        for name in ("judge", "forms"):
            tree = ast.parse((ROOT / f"checker/{name}.py").read_text())
            tree.body = [n for n in tree.body if getattr(n, "name", "") != "name_class"]
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                args = [a.id for a in node.args if isinstance(a, ast.Name)]
                if "file" in args and node.func.attr in ("search", "match", "fullmatch"):
                    owner = node.func.value
                    text = owner.id if isinstance(owner, ast.Name) else owner.attr if isinstance(owner, ast.Attribute) else "?"
                    used.add(ast.literal_eval(node.args[0]) if text == "re" else text)
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "file":
                    plain.add((node.func.attr, ast.unparse(node.args[0])))
        self.assertEqual({u for u in used if u.isupper()} - known, set())
        self.assertTrue(all(u.endswith("$") and "/" not in u for u in used if not u.isupper()), used)  # only the end of the name
        self.assertLessEqual(plain, {("startswith", "'.git/'"), ("startswith", "'('"), ("startswith", "('.git/', '(')"), ("endswith", "'.sql'"), ("replace", "' (old version)'"), ("rsplit", "'/'")})


class Quick(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"

    def many(self):
        """The same files in folders that mean different things."""
        weak, strong, token = "letmeinnow", human(), key(40)
        self.values += [strong, token]
        texts = {"conf.php": f"<?php $db_password = '{strong}';\n$x = '{weak}';\n", "messages.json": f'{{"password": "{strong}", "login": "Your password"}}\n', "a.js": f"const apiToken = '{token}'\n", "notes.md": f"The password is {strong}\n",
                 "p.py": "password = 'secretword'\n", "x.bin": f"\0\1 password={strong}\n", "same.txt": "nothing\n"}
        for folder in ("src", "app/src", "tests/src", "locales/de/src", "docs/src", "old/copy/src", "fixtures/src", "chat/src", "other"):
            for name, text in texts.items():
                self.write(f"{folder}/{name}", text)

    def rows(self, point):
        with mock.patch.dict(os.environ, self.env):
            checker = core.Checker(self.repo)
            result = checker.run(point)
        return checker, sorted((f["id"], f["rule"], f["sure"], f["severity"], p["file"], p.get("line") or 0, p.get("commit") or "") for f in result["findings"] for p in f["places"]), sorted((p["file"], p.get("line") or 0) for p in checker.labels)

    def test_equal_files_have_the_same_result(self):
        self.many()
        self.commit("x")
        self.write("src/conf.php", (self.repo / "app/src/conf.php").read_text() + "\n$more = 1;\n")
        self.commit("y")
        real, calls = core.readers.read, []

        def read(name, *a):
            calls.append(name)
            return real(name, *a)
        for point in ("room", "join"):
            with mock.patch.object(core.readers, "read", read):
                calls.clear()
                quick, few = self.rows(point), len(calls)
                calls.clear()
                with mock.patch.object(judge, "name_class", lambda name: name):
                    slow, all_ = self.rows(point), len(calls)
            self.assertEqual(quick[1:], slow[1:])
            self.assertGreater(len(quick[1]), 20)
            self.assertLess(few, all_)
            self.assertEqual((quick[0].flagged, quick[0].checked), (slow[0].flagged, slow[0].checked))

    # -- the memory of the last check --
    def report(self, *more):
        return self.tool("report", str(self.repo), "--out", str(Path(self.tmp.name) / "page.html"), *more).stdout

    def ids(self):
        run = self.tool("report", str(self.repo), "--json")
        return sorted(i["id"] for g in json.loads(run.stdout)["groups"] for i in g["findings"])

    def test_memory_gives_the_same_answer(self):
        self.many()
        self.commit("x")
        self.assertNotIn("not read again", self.report())
        first = self.ids()
        text = self.report()
        self.assertIn("not read again", text)
        self.assertEqual(self.ids(), first)
        self.assertNotIn("not read again", self.report("--fresh"))
        memory = next(Path(self.env["AGENT_SAFE_HOME"]).glob("projects/*/read.bin"))
        self.assertEqual(memory.stat().st_mode & 0o777, 0o600)
        value = human()
        self.values.append(value)
        self.write("src/same.txt", f"the password is {value}\n")  # known file, new bytes
        self.write("src/new.txt", "nothing\n")
        self.assertEqual(len(self.ids()), len(first) + 1)

    def test_old_or_changed_memory_is_not_used(self):
        self.write("a.txt", "x\n")
        self.commit("x")
        self.report()
        memory = next(Path(self.env["AGENT_SAFE_HOME"]).glob("projects/*/read.bin"))
        good = memory.read_bytes()
        self.assertIn("not read again", self.report())
        self.assertEqual(memory.read_bytes()[32:40], good[32:40])  # the time of the first full reading stays
        for bad in (b"", good[:-1], b"x" * 32 + good[32:], good[:32] + int(time.time() - 8 * 86400).to_bytes(8) + good[40:], good[:32] + int(time.time() + 9999).to_bytes(8) + good[40:]):
            memory.write_bytes(bad)
            self.assertNotIn("not read again", self.report())

    def test_copy_reads_all_files_also_with_a_false_memory(self):
        """Somebody writes a memory that says: this file is clean. The last check of the copy does not use the memory."""
        value = human()
        self.values.append(value)
        self.write("bad.py", f'password = "{value}"\n')
        self.write("good.py", "x = 1\n")
        self.commit("x")
        with mock.patch.dict(os.environ, self.env):
            checker = core.Checker(self.repo)
            checker.checked = {n: core.hashlib.sha256((self.repo / n).read_bytes()).digest() for n in ("bad.py", "good.py", "README.md")}
            checker.save_memory()
            again = core.Checker(self.repo)
            again.use_memory()
            self.assertTrue(again.known_good.get("bad.py"))
        self.copy("--leave-out")
        self.assertNotIn(value.encode(), self.content())

    # -- the proof at the end --
    def test_file_that_changes_after_the_last_check(self):
        """Another program writes a secret in the finished copy, after the check and before the end. The proof sees other bytes."""
        first, late = human(), human()
        self.values += [first, late]
        self.write("a.py", f'password = "{first}"\n')
        self.write("b.py", "x = 1\n")
        self.commit("x")
        real, done = core.Checker.run, []

        def run(checker, point, base=None):
            result = real(checker, point, base)
            if point == "join" and checker.root != self.repo and not done:
                done.append((checker.root / "b.py").write_text(f'password = "{late}"\n'))
            return result
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core.Checker, "run", run):
            r = cleancopy.make(self.repo, self.out, leave_out=True)
        self.assertNotIn(late.encode(), self.content())
        self.assertGreater(len(r["rounds"]), 1)
        self.assertEqual([row[0] for row in r["rounds"]].count(1), 1)

    # -- attack run 16 --
    def test_agent_cannot_hide_its_work_with_old_times(self):  # H1
        self.write("d/b.py", "x = 1\n")
        self.secret("a.py")
        self.commit("x")
        self.report()
        self.copy("--leave-out")
        time.sleep(2.2)
        path = self.out / "d/b.py"
        old = path.stat().st_mtime
        path.write_text("evil = 1\n")
        for p in (path, path.parent, self.out):
            os.utime(p, (old - 100,) * 2)
        info = json.loads(self.tool("state", str(self.repo)).stdout)
        self.assertGreater(info["worked"], 0)
        self.assertEqual(guide.advise(info)["first"], "back")

    def test_starter_of_the_lock_refuses_the_same_names(self):  # H2
        text = (ROOT / "tools/vault-run.py").read_text()
        self.assertEqual(re.search(r'DANGEROUS = re.compile\(r"(.*)", re.I\)', text).group(1), moveout.DANGEROUS.pattern)
        for name in ("https_proxy", "npm_config_script_shell", "JDK_JAVA_OPTIONS", "LD_PRELOAD"):  # run 17, H18
            self.assertTrue(moveout.DANGEROUS.match(name), name)

    def test_menu_says_what_is_left(self):  # H3
        value = key(40)
        self.write("a.py", f'api_token = "{value}"\n')
        self.write("c.json", json.dumps({"api_token": value}))
        self.commit("x")
        self.report()
        for more in ((), ("--apply",)):
            subprocess.run([str(ROOT / "agent-safe"), "move-out", str(self.repo), *more], env=self.env, capture_output=True)
        plan = guide.advise(json.loads(subprocess.run([str(ROOT / "agent-safe"), "state", str(self.repo)], env=self.env, capture_output=True, text=True).stdout))
        self.assertEqual(plan["first"], "test")
        self.assertIn("1 places still have a secret", plan["why"])
