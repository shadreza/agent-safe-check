"""Tests of the Makefile. A false "ssh" runs the command on this computer, in a false home folder, with a toy repository."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("make"), "make is not installed")
class Make(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        for name in ("bin", "toy", "here"):
            (self.top / name).mkdir()
        ssh = self.top / "bin/ssh"  # ssh -t -- HOST COMMAND. The home folder of a machine has its name.
        ssh.write_text(f'#!/bin/sh\n[ "$1 $2" = "-t --" ] || exit 9\n[ "$3" != down ] || exit 255\nmkdir -p "{self.top}/$3"; HOME="{self.top}/$3" exec sh -c "$4"\n')
        ssh.chmod(0o755)
        self.env = {**{k: v for k, v in os.environ.items() if k not in ("HOSTS", "DIR", "REPO", "BRANCH", "MAKEFLAGS", "MAKELEVEL")}, "HOME": str(self.top / "here"),
                    "PATH": f"{self.top / 'bin'}:{os.environ['PATH']}", "GIT_CONFIG_GLOBAL": "/dev/null"}
        self.git("init", "-q", "-b", "main")
        self.release("one")
        self.git("switch", "-q", "-c", "new")
        self.release("two")

    def git(self, *a, at="toy"):
        return subprocess.run(["git", "-c", "user.name=Toy", "-c", "user.email=toy@example.invalid", *a], cwd=self.top / at, env=self.env, check=True, capture_output=True, text=True)

    def release(self, text):
        script = self.top / "toy/install.sh"
        script.write_text(f'#!/bin/sh\necho {text} > "$HOME/installed"\n')
        script.chmod(0o755)
        self.git("add", "install.sh")
        self.git("commit", "-q", "-m", text)

    def make(self, *a):
        return subprocess.run(["make", "-f", str(ROOT / "Makefile"), *a, f"REPO={self.top / 'toy'}", "DIR=w/tool"], cwd=self.top / "here", env=self.env, capture_output=True, text=True)

    def installed(self, host):
        return (self.top / host / "installed").read_text().strip()

    def test_new_machine_then_update(self):
        run = self.make("install-remote", "HOSTS=a", "BRANCH=main")
        self.assertEqual((run.returncode, self.installed("a")), (0, "one"), run.stderr)
        self.assertEqual((self.make("install-remote", "HOSTS=a", "BRANCH=new").returncode, self.installed("a")), (0, "two"))
        self.release("three")
        self.assertEqual((self.make("install-remote", "HOSTS=a", "BRANCH=new").returncode, self.installed("a")), (0, "three"))

    def test_one_bad_machine_does_not_stop_the_others(self):
        run = self.make("install-remote", "HOSTS=down b", "BRANCH=new")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("not installed on: down", run.stderr)
        self.assertEqual(self.installed("b"), "two")

    def test_own_changes_of_a_machine_stay(self):
        self.make("install-remote", "HOSTS=a", "BRANCH=new")
        (self.top / "a/w/tool/install.sh").write_text("my work\n")
        self.release("three")
        self.assertNotEqual(self.make("install-remote", "HOSTS=a", "BRANCH=new").returncode, 0)
        self.assertEqual((self.top / "a/w/tool/install.sh").read_text(), "my work\n")

    def test_machines_from_the_file(self):
        self.assertNotEqual(self.make("install-remote", "BRANCH=new").returncode, 0)
        place = self.top / "here/.config/agent-safe"
        place.mkdir(parents=True)
        (place / "hosts").write_text("a\nb\n")
        self.assertEqual(self.make("install-remote", "BRANCH=new").returncode, 0)
        self.assertEqual((self.installed("a"), self.installed("b")), ("two", "two"))

    def test_sync_has_all_steps_in_order(self):
        """Only the plan (make -n), so that nothing is sent."""
        shutil.copy(ROOT / "Makefile", self.top / "here")
        plan = subprocess.run(["make", "-n", "sync", "HOSTS=a"], cwd=self.top / "here", env=self.env, capture_output=True, text=True).stdout
        places = [plan.index(step) for step in ("git pull --ff-only", "git push origin HEAD", "\n./install.sh", "ssh -t")]
        self.assertEqual(places, sorted(places), plan)

    def test_install_here(self):
        self.git("clone", "-q", "-b", "new", str(self.top / "toy"), "here/tool", at=".")
        self.release("three")
        run = subprocess.run(["make", "-f", str(ROOT / "Makefile"), "install"], cwd=self.top / "here/tool", env=self.env, capture_output=True, text=True)
        self.assertEqual((run.returncode, self.installed("here")), (0, "three"), run.stderr)


if __name__ == "__main__":
    unittest.main()
