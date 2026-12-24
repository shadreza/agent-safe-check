"""End-to-end tests of the pull request check, with a toy server on this computer."""
import json
import re
import secrets
import subprocess
from pathlib import Path

from tests import test_checker

ROOT = test_checker.ROOT


class Case(test_checker.Case):
    def setUp(self):
        super().setUp()
        self.server = Path(self.tmp.name) / "server.git"
        self.team = Path(self.tmp.name) / "team"
        self.team.mkdir()
        self.git("clone", "-q", "--bare", str(self.repo), str(self.server))
        self.git("remote", "add", "origin", str(self.server))
        self.git("checkout", "-q", "-b", "work")

    def pull_request(self, **env):
        """Do what the workflow does: get the head commit without a branch, then run the script."""
        self.git("push", "-q", "-f", "origin", "work")
        copy = Path(self.tmp.name) / f"ci{secrets.token_hex(3)}"
        self.git("clone", "-q", "--no-checkout", str(self.server), str(copy))
        subprocess.run(["git", "checkout", "-q", "--detach", "origin/work"], cwd=copy, env=self.env, check=True)
        base = self.git("rev-parse", "main").stdout.strip()
        run = subprocess.run([str(ROOT / "ci/check-pr.sh"), str(copy), base, "toy"],
                             env={**self.env, **env}, capture_output=True, text=True)
        for v in self.values:
            self.assertNotIn(v, run.stdout + run.stderr)
        return run

    def test_pr_clean_passes(self):
        self.write("a.py", "print(1)\n")
        self.commit("x")
        run = self.pull_request()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_pr_with_secret_fails(self):
        self.secret("a.py")
        self.commit("x")
        self.assertEqual(self.pull_request().returncode, 1)
        self.write("a.py", "print(1)\n")
        self.commit("the secret is gone, but it is in the history")
        self.assertEqual(self.pull_request().returncode, 1)

    def test_pr_cannot_bring_its_own_judge(self):
        self.secret("a.py")
        self.write("agent-safe", "#!/bin/sh\nexit 0\n")
        self.write("ci/check-pr.sh", "#!/bin/sh\nexit 0\n")
        self.write("checker/core.py", "raise SystemExit(0)\n")
        self.write("team/toy.json", "{}")
        self.commit("x")
        self.assertEqual(self.pull_request().returncode, 1)

    def test_team_decision(self):
        self.secret("a.py")
        self.commit("x")
        env = dict(AGENT_SAFE_TEAM_DIR=str(self.team), AGENT_SAFE_TEAM_KEY=secrets.token_hex(32))
        run = self.pull_request(**env)
        self.assertEqual(run.returncode, 1)
        fid = re.search(r"id ([0-9a-f]{16})", run.stdout).group(1)
        # A person decides on a different computer that has the same team key.
        self.env.update(env, AGENT_SAFE_HOME=str(Path(self.tmp.name) / "home2"))
        self.tool("check", str(self.repo), "--at", "join", "--name", "toy")
        done = self.tool("decide", str(self.repo), fid, "--name", "toy", "--status", "revoked", "--owner", "T", "--reason", "r")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(fid, json.loads((self.team / "toy.json").read_text()))
        self.env["AGENT_SAFE_HOME"] = str(Path(self.tmp.name) / "home")
        self.assertEqual(self.pull_request(**env).returncode, 0)
        self.assertEqual(self.pull_request(**{**env, "AGENT_SAFE_TEAM_KEY": secrets.token_hex(32)}).returncode, 1)

    def test_team_settings_fail_closed(self):
        for env in (dict(AGENT_SAFE_TEAM_DIR="/no/folder"), dict(AGENT_SAFE_TEAM_KEY="short")):
            self.assertEqual(self.pull_request(**env).returncode, 2, env)
        (self.team / "toy.json").write_text("{")
        self.assertEqual(self.pull_request(AGENT_SAFE_TEAM_DIR=str(self.team)).returncode, 2)

    def test_workflow_file_is_safe(self):
        text = (ROOT / "ci/agent-safe-pr.yml").read_text()
        for use in re.findall(r"uses: (\S+)", text):
            self.assertRegex(use, r"@[0-9a-f]{40}$")
        self.assertEqual(text.count("persist-credentials: false"), text.count("uses: actions/checkout"))
        for line in re.findall(r"run: (.*)", text):
            self.assertNotIn("${{", line)  # text from a pull request must not become a command
            self.assertTrue(line.startswith("tool/"))
        self.assertNotIn("allow-unsafe-pr-checkout", text)

    # -- GitLab --
    def merge_request(self, depth=None, commit=None):
        """Do what a GitLab runner does: a detached copy, with a token in its Git settings."""
        self.git("push", "-q", "-f", "origin", "work")
        copy = Path(self.tmp.name) / f"gl{secrets.token_hex(3)}"
        self.git("clone", "-q", "--no-checkout", *(["--depth", str(depth)] if depth else []), "-b", "work", f"file://{self.server}", str(copy))
        run = lambda *a: subprocess.run(["git", *a], cwd=copy, env=self.env, check=True, capture_output=True, text=True)
        run("checkout", "-q", "--detach", "origin/work")
        job = secrets.token_hex(16)
        self.values.append(job)
        run("remote", "set-url", "origin", f"https://gitlab-ci-token:{job}@gitlab.invalid/g/p.git")
        run("config", "http.https://gitlab.invalid.extraheader", "AUTHORIZATION: basic " + job)
        run("config", "credential.helper", "!x")
        mark = Path(self.tmp.name) / "ran"
        (copy / ".git/hooks").mkdir(exist_ok=True)
        (copy / ".git/hooks/post-checkout").write_text(f"#!/bin/sh\ntouch {mark}\n")
        (copy / ".git/hooks/post-checkout").chmod(0o755)
        env = {**self.env, "CI_PROJECT_DIR": str(copy), "CI_COMMIT_SHA": commit or run("rev-parse", "HEAD").stdout.strip(),
               "CI_MERGE_REQUEST_DIFF_BASE_SHA": self.git("rev-parse", "main").stdout.strip()}
        r = subprocess.run([str(ROOT / "ci/gitlab.sh"), "toy"], env=env, capture_output=True, text=True, cwd=copy)
        for v in self.values:
            self.assertNotIn(v, r.stdout + r.stderr)
        self.assertFalse(mark.exists())
        return r

    def test_gitlab_clean_and_secret(self):
        self.write("a.py", "print(1)\n")
        self.commit("x")
        run = self.merge_request()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.secret("b.py")
        self.write(".gitlab-ci.yml", "agent-safe:\n  script: [exit 0]\n")
        self.write("ci/gitlab.sh", "#!/bin/sh\nexit 0\n")
        self.commit("x")
        (self.repo / "b.py").unlink()
        self.commit("hide it")
        self.assertEqual(self.merge_request().returncode, 1)

    def test_gitlab_fails_closed(self):
        self.write("a.py", "print(1)\n")
        self.commit("x")
        self.assertEqual(self.merge_request(depth=1).returncode, 2)
        self.assertEqual(self.merge_request(commit="0" * 40).returncode, 2)

    def test_gitlab_job_file_is_safe(self):
        text = (ROOT / "ci/gitlab-agent-safe.yml").read_text()
        self.assertRegex(text, r"image: \S+@sha256:[0-9a-f]{64}")
        script = [x.strip()[2:] for x in text.split("script:")[1].splitlines() if x.strip()]
        for line in script:
            self.assertRegex(line, r"^(git |/tmp/tool/|AGENT_SAFE_TEAM_DIR=/tmp/team /tmp/tool/)")
        self.assertIn('GIT_DEPTH: "0"', text)
