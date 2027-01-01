"""Tests for the lessons from decisions: they count forms only, and they never change an answer. Toy projects only."""
import json
import unittest
from pathlib import Path

from checker import learn
from tests import test_checker


class Lessons(test_checker.Case):
    def home(self):
        return Path(self.env["AGENT_SAFE_HOME"])

    def lessons(self, *extra):
        return json.loads(self.tool("lessons", *extra, "--json").stdout)

    def verdict(self, ids, status):
        r = self.tool("decide", str(self.repo), *ids, "--status", status, "--owner", "Toy", "--reason", "a toy")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_decision_becomes_a_lesson_without_names(self):
        self.secret("tests/client_acme_login.py")
        self.secret("src/client_acme.acmeformat")
        found = self.check("room")["findings"]
        self.verdict([i["id"] for i in found], "dev-only")
        text = (self.home() / learn.FILE).read_text()
        for word in ("acme", "client", "login", str(self.repo), *(i["id"] for i in found)):
            self.assertNotIn(word, text)
        rows = self.lessons()["rules"]
        self.assertEqual(sum(r["false_alarms"] for r in rows), 2)
        self.assertEqual({(r["ending"], r["place"]) for r in rows}, {("py", "test"), ("other", "code")})
        self.assertIn("false alarm", self.tool("lessons").stdout)

    def test_lessons_never_unblock(self):
        """The same form was a false alarm a thousand times. A new finding of that form still blocks."""
        self.secret("tests/a.py")
        form = learn.form(next(i for i in self.check("room")["findings"] if i["blocks"]))
        (self.home() / learn.FILE).write_text(json.dumps({form: {"false-positive": 1000}}))
        result = self.check("room")
        self.assertEqual((result["verdict"], result["findings"][0]["status"]), ("blocked", "open"))
        self.assertEqual(list(self.lessons(str(self.repo))["hints"].values()), [{"false-positive": 1000}])

    def test_same_decision_counts_once_and_a_change_moves_it(self):
        self.secret("a.py")
        ids = [self.check("room")["findings"][0]["id"]]
        for _ in range(3):
            self.verdict(ids, "false-positive")
        self.assertEqual(self.lessons()["rules"][0]["false_alarms"], 1)
        self.verdict(ids, "revoked")
        row = self.lessons()["rules"][0]
        self.assertEqual((row["false_alarms"], row["real"]), (0, 1))

    def test_damaged_lessons_do_not_stop_a_check_or_a_decision(self):
        self.secret("a.py")
        ids = [self.check("room")["findings"][0]["id"]]
        for bad in ("{", "[]", '{"a|b|c|d": 3}', "null"):
            (self.home() / learn.FILE).write_text(bad)
            self.assertEqual(self.lessons()["rules"], [], bad)
        self.verdict(ids, "revoked")
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_a_rule_to_look_at(self):
        self.home().mkdir(parents=True, exist_ok=True)
        (self.home() / learn.FILE).write_text(json.dumps({
            "x|py|test|certain": {"dev-only": 9}, "y|py|code|certain": {"false-positive": 9, "revoked": 1}, "z|py|docs|possible": {"false-positive": 1}}))
        self.assertEqual({r["rule"]: r["look"] for r in self.lessons()["rules"]}, {"x": True, "y": False, "z": False})
        self.assertIn("does not change its rules by itself", self.tool("lessons").stdout)


if __name__ == "__main__":
    unittest.main()
