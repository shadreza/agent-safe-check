"""Tests for the false findings of the first real project, and for the dangerous form of each of them."""
import os
from unittest import mock

from checker import core, judge, rules
from tests import test_checker
from tests.test_judge import human, key


class Run12(test_checker.Case):
    def large(self):
        with mock.patch.dict(os.environ, self.env), mock.patch.object(core, "MAX_FILE", 150):
            r = core.Checker(self.repo).run("room")
        return r, [f for f in r["findings"] if f["rule"] == "large-file-not-read" and f["places"][0]["file"].startswith(("backups/", "other/"))]

    def test_large_files_of_one_folder_are_one_finding(self):
        for n in range(3):
            self.write(f"backups/day{n}/a", "x\n" * 100)
        self.write("other/a", "x\n" * 100)
        self.assertEqual(len(self.large()[1]), 4)  # three in a folder stay three
        self.write("backups/day3/a", "x\n" * 100)
        r, found = self.large()
        self.assertEqual(sorted(len(f["places"]) for f in found), [1, 4])
        self.assertTrue(all(f["blocks"] and f["sure"] for f in found))
        self.assertNotEqual(r["verdict"], "clean")
        one = {f["id"] for f in found if len(f["places"]) == 4}
        self.write("backups/day4/a", "x\n" * 100)  # a new file needs a new decision
        self.assertTrue(one.isdisjoint(f["id"] for f in self.large()[1]))

    def test_measures_are_not_passwords(self):
        for text in ("The finish pass takes 11-second", "a second pass, 1920-wide", "one pass of the 720-frame film", "the pass prefers 32-bit"):
            self.assertEqual(judge.read(text + " here.\n", "a.md"), [], text)
        value = human()
        self.assertTrue(judge.read(f"The finish pass is {value} here.\n", "a.md"))
        self.assertTrue(judge.read("password=11-second\n", "app.properties"))  # a setting keeps its value

    def test_plain_forms_in_a_comparison(self):
        for value in ("%processor_arch:~0,3%", "%some_value:~-64%", "1.2.3-rc.1+build.5"):
            self.assertEqual(judge.read(f'if "{value}"=="x" goto next\nif (v === "{value}") {{\n', "a.js"), [], value)
        self.assertTrue(judge.read(f'if (v === "{human()}") {{\n', "a.js"))

    def test_file_name_after_a_folder(self):
        self.assertEqual(judge.read("// To add a key see docs/I18N.md.\n", "a.tsx"), [])
        self.assertTrue(judge.read(f"The login is admin / {human()} for now\n", "a.md"))

    def test_direction_signs_of_arabic(self):
        hidden = lambda t: [r for r, _, _ in rules.content_findings("a.rs", t) if r == "hidden-text"]  # noqa: E731
        line = 'say("\u0633\u0644\u0627\u0645 \u200f. \u200f")\n'
        self.assertEqual(hidden(line * 8), [])
        self.assertTrue(hidden(line * 60))  # too many
        self.assertTrue(hidden(line + "a\u200fb " * 12))  # between Latin letters
        self.assertTrue(hidden('say(" \u200f. \u200f")\n' * 8))  # no Arabic letter in the line
        self.assertTrue(hidden(line + "\u202e"))
        self.assertTrue(hidden(line + "\u200f" * 5))

    def test_long_line_is_not_cut_in_a_name(self):
        """A cut in a random text hid its first half. Then the "Pw" in it looked like the name of a setting."""
        name, value = "T7oy9vK2HU5CfX3lFW8hvU4eqe" + "pkdTIQtyhLguRqHnPwrpIhhusDFa", key(60)
        for back in range(380, 460, 3):  # the cut is 400 letters before the word "secret"
            text = "x" * 2100 + f' ["{name}","{value}"],' + " " * (back - 60) + "secret" + " " * 50
            self.assertEqual([v.rule for v in judge.read(text, "fonts.json") if v.rule == "text-setting"], [], back)
        text = "x" * 2100 + f' "customerPassword":"{human()}",' + " " * 380 + "secret"
        self.assertTrue(judge.read(text, "fonts.json"))
