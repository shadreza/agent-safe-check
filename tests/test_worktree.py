"""Linked worktrees: one of this repository is a part of the project. All others still stop the answer."""
import os
import shutil
import subprocess
import unittest

from tests.test_checker import Case

NAME = ".claude/worktrees/w"


class Worktree(Case):
    def setUp(self):
        super().setUp()
        self.write(".gitignore", ".claude/worktrees/\n")
        self.commit("ignore")
        self.git("worktree", "add", "-q", NAME)
        self.tree = self.repo / NAME
        self.store = self.repo / ".git/worktrees/w"

    def blocked(self, at="room"):
        self.assertIn("nested-repository", self.rules(self.check(at)))

    def other(self):
        """A different repository, beside the project."""
        folder = self.repo.parent / "other"
        self.git("init", "-q", str(folder))
        self.git("-C", str(folder), "-c", "user.name=Toy", "-c", "user.email=toy@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
        return folder

    # -- accepted --
    def test_own_worktree(self):
        for at in ("join", "room", "night"):
            self.assertEqual(self.check(at)["verdict"], "clean", at)

    def test_relative_link_and_a_worktree_in_a_worktree(self):
        (self.tree / ".git").write_text("gitdir: ../../../.git/worktrees/w\n")
        (self.store / "gitdir").write_text("../../../.claude/worktrees/w/.git\n")
        self.git("-C", str(self.tree), "worktree", "add", "-q", "inner")
        self.assertEqual(self.check("join")["verdict"], "clean")

    def test_files_are_still_read(self):
        self.secret(f"{NAME}/a.py")
        self.assertIn("github-pat", self.rules(self.check("room")))

    # -- a different repository --
    def test_worktree_of_a_different_repository(self):
        self.git("-C", str(self.other()), "worktree", "add", "-q", str(self.repo / "sub"))
        self.blocked()

    def test_git_file_points_to_a_different_repository(self):
        other = self.other()
        self.git("-C", str(other), "worktree", "add", "-q", str(self.repo.parent / "w"))
        for target in (other / ".git", other / ".git/worktrees/w", self.repo / ".git", self.store / "logs", self.store.parent, self.store.parent / "none"):
            (self.tree / ".git").write_text(f"gitdir: {target}\n")
            self.blocked()

    def test_store_belongs_to_a_different_repository(self):
        other = self.other()
        for text in (f"{other}/.git\n", "../../../other/.git\n", ".\n", "", "../..\nx\n"):
            (self.store / "commondir").write_text(text)
            self.blocked()
        (self.store / "commondir").unlink()
        self.blocked()

    def test_correct_store_in_a_wrong_place(self):
        """Git accepts it, but "git worktree list" and "git log --all" do not know it."""
        for place, common in ((self.repo / ".git/w", ".."), (self.repo.parent / "w", self.repo / ".git")):
            shutil.copytree(self.store, place)
            (place / "commondir").write_text(f"{common}\n")
            (self.tree / ".git").write_text(f"gitdir: {place}\n")
            self.assertEqual(self.git("-C", str(self.tree), "status", "--short").stdout, "")
            self.blocked()

    def test_store_is_a_link(self):
        other = self.other()
        self.git("-C", str(other), "worktree", "add", "-q", str(self.repo.parent / "w"))
        shutil.rmtree(self.store)
        self.store.symlink_to(other / ".git/worktrees/w")
        self.blocked()

    def test_small_files_are_links(self):
        for path in (self.tree / ".git", self.store / "commondir", self.store / "gitdir"):
            real = self.repo.parent / "real"
            shutil.move(path, real)
            path.symlink_to(real)
            self.blocked()
            path.unlink()
            shutil.move(real, path)
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_second_folder_with_the_same_store(self):
        self.write("copy/.git", (self.tree / ".git").read_text())
        self.blocked()

    def test_pipe_does_not_stop_the_check(self):
        (self.tree / ".git").unlink()
        os.mkfifo(self.tree / ".git")
        self.blocked()

    def test_strange_git_file(self):
        good = (self.tree / ".git").read_text()
        for text in ("", "x", good + "gitdir: /x\n", "\n" + good, good.strip() + "\0/x\n", "gitdir: " + "a/" * 9000):
            (self.tree / ".git").write_text(text)
            self.blocked()

    def test_repository_or_bare_store_in_the_worktree(self):
        self.git("init", "-q", str(self.tree / "sub"))  # a normal repository gets its own check
        self.assertEqual(self.check("room")["verdict"], "clean")
        shutil.rmtree(self.tree / "sub")
        self.git("init", "-q", "--bare", str(self.tree / "bare"))
        self.blocked()
        shutil.rmtree(self.tree / "bare")
        for name in ("objects", "refs"):
            (self.tree / name).mkdir()
        (self.tree / "HEAD").write_text("ref: refs/heads/main\n")
        self.blocked()

    def test_project_git_folder_is_not_real(self):
        """Then "this repository" is a different one."""
        other = self.other()
        (self.repo / ".git/commondir").write_text(f"{other}/.git\n")
        self.blocked()

    # -- things of a worktree that the main folder does not show --
    def test_staged_secret(self):
        value = self.secret(f"{NAME}/a.py")
        self.git("-C", str(self.tree), "add", "a.py")
        (self.tree / "a.py").unlink()
        found = self.check("join")
        self.assertIn("github-pat", self.rules(found))
        self.assertIn(f"{NAME}/a.py", {p["file"] for i in found["findings"] for p in i["places"]})
        self.assertIn(value, self.git("-C", str(self.tree), "show", ":a.py").stdout)

    def test_secret_in_a_merge_conflict(self):
        """Git keeps the versions of a conflict in the index only."""
        self.secret("x")
        self.write("y", "normal\n")
        bad, good = (self.git("hash-object", "-w", n).stdout.strip() for n in ("x", "y"))
        for n in ("x", "y"):
            (self.repo / n).unlink()
        rows = f"100644 {good} 2\ta.py\n100644 {bad} 3\ta.py\n"
        subprocess.run(["git", "update-index", "--index-info"], cwd=self.tree, env=self.env, input=rows, text=True, check=True)
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_tracked_file_in_a_dependency_folder(self):
        self.secret(f"{NAME}/node_modules/a.js")
        self.git("-C", str(self.tree), "add", "-f", "node_modules/a.js")
        self.assertIn("github-pat", self.rules(self.check("room")))

    def hidden_commit(self):
        self.git("-C", str(self.tree), "switch", "-q", "--detach")
        self.secret(f"{NAME}/a.py")
        self.git("-C", str(self.tree), "add", "a.py")
        self.git("-C", str(self.tree), "commit", "-q", "-m", "x")

    def test_commit_of_the_head(self):
        self.hidden_commit()
        (self.tree / "a.py").unlink()
        shutil.rmtree(self.store / "logs")
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_commit_of_a_private_ref(self):
        for ref in ("refs/worktree/x", "refs/bisect/bad"):
            self.hidden_commit()
            self.git("-C", str(self.tree), "update-ref", ref, "HEAD")
            self.git("-C", str(self.tree), "reset", "-q", "--hard", "main")
            shutil.rmtree(self.store / "logs")
            self.assertIn("github-pat", self.rules(self.check("join")), ref)
            self.git("-C", str(self.tree), "update-ref", "-d", ref)

    def test_private_ref_to_a_file(self):
        self.secret("a.py")
        oid = self.git("hash-object", "-w", "a.py").stdout.strip()
        (self.repo / "a.py").unlink()
        self.git("-C", str(self.tree), "update-ref", "refs/worktree/x", oid)
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_settings_of_the_worktree(self):
        """Also if the switch extensions.worktreeConfig is off: an agent can turn it on."""
        (self.store / "config.worktree").write_text("[core]\nfsmonitor = /x\n")
        found = self.check("room")
        self.assertIn("git-config-runs-code", self.rules(found))
        self.assertIn(".git/worktrees/w/config.worktree", {p["file"] for i in found["findings"] for p in i["places"]})
        (self.store / "config.worktree").write_text("[core]\nbare = false\n")
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_agent_changes_settings_or_hooks_of_the_worktree(self):
        self.git("worktree", "add", "-q", "wt")  # not in .claude: each file there is watched
        self.git("config", "core.hooksPath", "tools/h")
        self.write("wt/tools/h/pre-commit", "a\n")
        self.tool("snapshot", str(self.repo))
        self.assertNotIn("run-later-file-changed", self.rules(self.check("agent")))
        self.write("wt/tools/h/pre-commit", "b\n")
        self.assertIn("run-later-file-changed", self.rules(self.check("agent")))
        self.tool("snapshot", str(self.repo))
        (self.repo / ".git/worktrees/wt" / "config.worktree").write_text("[core]\nbare = false\n")
        self.assertIn("run-later-file-changed", self.rules(self.check("agent")))


if __name__ == "__main__":
    unittest.main()
