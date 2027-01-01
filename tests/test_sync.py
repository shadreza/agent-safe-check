"""Tests of agent-safe-sync. A false "ssh" runs the command on this computer, in a false home folder, with a toy repository."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Sync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        for name in ("bin", "toy", "here"):
            (self.top / name).mkdir()
        ssh = self.top / "bin/ssh"  # ssh -t -- HOST COMMAND. The home folder of a machine has its name.
        ssh.write_text(f'#!/bin/sh\n[ "$1 $2" = "-t --" ] || exit 9\n[ "$3" != down ] || exit 255\nmkdir -p "{self.top}/$3"; HOME="{self.top}/$3" exec sh -c "$4"\n')
        ssh.chmod(0o755)
        self.env = {**{k: v for k, v in os.environ.items() if k not in ("HOSTS", "DIR", "REPO", "BRANCH")}, "HOME": str(self.top / "here"),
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

    def sync(self, *a, at=ROOT, **more):
        env = {**self.env, "REPO": str(self.top / "toy"), "DIR": "w/tool", **more}
        return subprocess.run([str(at / "agent-safe-sync"), *a], cwd=self.top / "here", env=env, capture_output=True, text=True)

    def installed(self, host):
        return (self.top / host / "installed").read_text().strip()

    def copy_of_the_tool(self):
        """A clone of the toy repository with the command in it, and a link to it as on the PATH."""
        shutil.copy(ROOT / "agent-safe-sync", self.top / "toy")
        self.git("add", "agent-safe-sync")
        self.git("commit", "-q", "-m", "command")
        self.git("clone", "-q", "-b", "new", str(self.top / "toy"), "here/tool", at=".")
        self.git("init", "-q", "--bare", "server.git", at=".")
        self.git("remote", "set-url", "--push", "origin", str(self.top / "server.git"), at="here/tool")
        (self.top / "bin/agent-safe-sync").symlink_to(self.top / "here/tool/agent-safe-sync")
        return self.top / "bin"

    def test_new_machine_then_update(self):
        run = self.sync("remote", HOSTS="a", BRANCH="main")
        self.assertEqual((run.returncode, self.installed("a")), (0, "one"), run.stderr)
        self.assertEqual((self.sync("remote", HOSTS="a", BRANCH="new").returncode, self.installed("a")), (0, "two"))
        self.release("three")
        self.assertEqual((self.sync("remote", HOSTS="a", BRANCH="new").returncode, self.installed("a")), (0, "three"))

    def test_one_bad_machine_does_not_stop_the_others(self):
        run = self.sync("remote", HOSTS="down b", BRANCH="new")
        self.assertEqual(run.returncode, 1)
        self.assertIn("not installed on: down", run.stderr)
        self.assertEqual(self.installed("b"), "two")

    def test_own_changes_of_a_machine_stay(self):
        self.sync("remote", HOSTS="a", BRANCH="new")
        (self.top / "a/w/tool/install.sh").write_text("my work\n")
        self.release("three")
        self.assertNotEqual(self.sync("remote", HOSTS="a", BRANCH="new").returncode, 0)
        self.assertEqual((self.top / "a/w/tool/install.sh").read_text(), "my work\n")

    def test_machines_from_the_file(self):
        self.assertEqual(self.sync("remote", BRANCH="new").returncode, 2)
        place = self.top / "here/.config/agent-safe"
        place.mkdir(parents=True)
        (place / "hosts").write_text("a\nb\n")
        self.assertEqual(self.sync("remote", BRANCH="new").returncode, 0)
        self.assertEqual((self.installed("a"), self.installed("b")), ("two", "two"))

    def test_all_steps_from_a_different_folder_through_the_link(self):
        link = self.copy_of_the_tool()
        run = self.sync(at=link, HOSTS="a")
        self.assertEqual((run.returncode, self.installed("here"), self.installed("a")), (0, "two", "two"), run.stderr)
        self.assertTrue(self.git("rev-parse", "--verify", "new", at="server.git").stdout)

    def test_no_machine_gets_a_version_that_the_server_does_not_have(self):
        link = self.copy_of_the_tool()
        shutil.rmtree(self.top / "server.git")
        self.assertNotEqual(self.sync(at=link, HOSTS="a").returncode, 0)
        self.assertFalse((self.top / "here/installed").exists() or (self.top / "a/installed").exists())

    def test_help_and_unknown_word(self):
        self.assertIn("agent-safe-sync remote", self.sync("help").stdout)
        self.assertEqual(self.sync("everything").returncode, 2)


if __name__ == "__main__":
    unittest.main()
