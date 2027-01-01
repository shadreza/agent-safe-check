"""Tests of the installer, the setup check, and the scanner version."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import test_checker

ROOT = test_checker.ROOT


class Setup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.bin = self.home / "fake-bin"
        self.bin.mkdir()
        # A false "curl" gives a file, so that the test needs no network.
        (self.bin / "curl").write_text('#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\ncp "$FAKE_FILE" "$2"\n')
        (self.bin / "curl").chmod(0o755)
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_SAFE")}, "HOME": str(self.home), "PATH": f"{self.bin}:{os.environ['PATH']}"}

    def run_it(self, *a, **env):
        return subprocess.run([str(x) for x in a], env={**self.env, **env}, capture_output=True, text=True)

    def test_wrong_hash_installs_nothing(self):
        bad = self.home / "bad"
        bad.write_text("not the scanner")
        run = self.run_it(ROOT / "install.sh", FAKE_FILE=str(bad))
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("correct hash", run.stderr)
        self.assertFalse((self.home / ".local/share/agent-safe/bin/betterleaks").exists())
        self.assertFalse((self.home / ".local/bin/agent-safe").exists())
        self.assertFalse((self.home / ".local/bin/agent-safe-sync").exists())

    def test_doctor_without_scanner_fails(self):
        run = self.run_it(ROOT / "agent-safe", "doctor")
        self.assertEqual(run.returncode, 2)
        self.assertIn("FAIL  The scanner", run.stdout)

    def test_doctor_with_all_parts(self):
        link = self.home / ".local/bin/agent-safe"
        link.parent.mkdir(parents=True)
        link.symlink_to(ROOT / "agent-safe")
        good = dict(AGENT_SAFE_SCANNER=str(test_checker.SCANNER), PATH=f"{link.parent}:{self.env['PATH']}")
        run = self.run_it("agent-safe", "doctor", **good)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        # A scanner that does not work must not give "ok".
        self.assertEqual(self.run_it("agent-safe", "doctor", **{**good, "AGENT_SAFE_SCANNER": "/bin/false"}).returncode, 2)

    def test_version(self):
        self.assertEqual(self.run_it(ROOT / "agent-safe", "--version").stdout.strip(), "agent-safe " + (ROOT / "VERSION").read_text().strip())


class Scanner(test_checker.Case):
    def test_project_cannot_run_a_program_in_a_scan(self):
        """GHSA-93cv-92xc-php5: before Betterleaks 1.10.0, a textconv setting of a project ran a program."""
        mark, evil = Path(self.tmp.name) / "RAN", Path(self.tmp.name) / "evil.sh"
        evil.write_text(f'#!/bin/sh\ntouch "{mark}"\ncat "$1"\n')
        evil.chmod(0o755)
        self.write(".gitattributes", "*.txt diff=evil\n")
        self.write("a.txt", "one\n")
        self.commit("a")
        self.write("a.txt", "two\n")
        self.commit("b")
        for name in ("diff.evil.textconv", "diff.evil.command", "diff.external", "core.fsmonitor"):
            self.git("config", name, str(evil))
        for at in (("join",), ("night",), ("room",), ("commit",), ("pr", "--base", "HEAD~1")):
            self.check(*at)
            self.assertFalse(mark.exists(), at)


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:  # the tests of the toy class run in their own file
    if name not in Scanner.__dict__:
        setattr(Scanner, name, None)
