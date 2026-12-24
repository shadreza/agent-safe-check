"""The documents must be true: each link has a target, and each command exists."""
import re
import subprocess
import unittest

from tests.test_checker import ROOT

PAGES = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md")]


def anchors(text):
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in re.findall(r"^#+ (.+)$", text, re.M)}


class Docs(unittest.TestCase):
    def test_links_have_a_target(self):
        for page in PAGES:
            for link in re.findall(r"\]\((?!https?:)([^)]+)\)", page.read_text()):
                name, _, part = link.partition("#")
                target = page.parent / name if name else page
                self.assertTrue(target.exists(), (page.name, link))
                if part:
                    self.assertIn(part, anchors(target.read_text()), (page.name, link))

    def test_commands_exist(self):
        seen = {c for page in PAGES for c in re.findall(r"^agent-safe ([a-z-]+)|`agent-safe ([a-z-]+)", page.read_text(), re.M) for c in c if c and not c.startswith("-")}
        self.assertGreater(len(seen), 5)
        for command in seen:
            run = subprocess.run([str(ROOT / "agent-safe"), command, "--help"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, command)

    def test_files_in_the_design_page_exist(self):
        for name in re.findall(r"`((?:checker|ci|tools|tests)/[\w./-]*)`", (ROOT / "docs/HOW-IT-WORKS.md").read_text()):
            self.assertTrue((ROOT / name).exists(), name)


if __name__ == "__main__":
    unittest.main()
