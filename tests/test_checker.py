"""Break tests for the checker. Every token is random and fake, made at run time."""
import base64
import gzip
import io
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNER = Path.home() / ".local/share/agent-safe/bin/betterleaks"


def token():
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def tool_copy(folder, scanner):
    """A copy of the tool that accepts a different scanner. The real tool accepts only the fixed one."""
    folder = Path(folder)
    folder.mkdir()
    for name in ("agent-safe", "agent-safe-sync", "VERSION", "install.sh", "SHA256SUMS"):
        shutil.copy(ROOT / name, folder)
    for name in ("checker", "ci"):
        shutil.copytree(ROOT / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))
    code = "from checker import integrity as i; import sys; h = i.sha256(sys.argv[1]); i.PINS.write_text(i.PINS.read_text().replace(i.pinned(), h))"
    subprocess.run([sys.executable, "-B", "-c", code, str(scanner)], cwd=folder, check=True)
    return folder / "agent-safe"


def plain_marks(text):
    """Each mark of a clean copy as REDACTED."""
    return re.sub(r"REDACTED_(?:[REDACT]{13}|[REDACT]{10}(?:_[REDACT]{12})?)", "REDACTED", text)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.env = {**{k: v for k, v in os.environ.items() if k != "CLAUDECODE"}, "AGENT_SAFE_HOME": str(Path(self.tmp.name) / "home"),
                    "AGENT_SAFE_SCANNER": str(SCANNER), "GIT_CONFIG_GLOBAL": "/dev/null",
                    "PATH": f"{ROOT}:{os.environ['PATH']}"}
        self.values = []
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Toy")
        self.git("config", "user.email", "toy@example.invalid")
        self.write("README.md", "toy\n")
        self.commit("base")

    def git(self, *a, check=True):
        return subprocess.run(["git", *a], cwd=self.repo, env=self.env, check=check, capture_output=True, text=True)

    def write(self, name, text):
        p = self.repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def secret(self, name, form="token = '{}'\n"):
        value = token()
        self.values.append(value)
        self.write(name, form.format(value))
        return value

    def commit(self, msg):
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "-m", msg)

    def tool(self, *a):
        run = subprocess.run([str(ROOT / "agent-safe"), *a], env=self.env, capture_output=True, text=True, cwd="/")
        for v in self.values:  # every test also proves that no value is shown or saved
            self.assertNotIn(v, run.stdout + run.stderr)
            for f in Path(self.env["AGENT_SAFE_HOME"]).rglob("*"):
                if f.is_file():
                    self.assertNotIn(v.encode(), f.read_bytes())
        return run

    def check(self, at, *extra):
        run = self.tool("check", str(self.repo), "--at", at, "--json", *extra)
        result = json.loads(run.stdout)
        self.assertEqual(run.returncode, {"clean": 0, "blocked": 1, "incomplete": 2}[result["verdict"]])
        return result

    def rules(self, result):
        return {i["rule"] for i in result["findings"] if i["blocks"]}

    # -- a folder without Git --
    def test_folder_without_git_has_no_history_to_miss(self):
        shutil.rmtree(self.repo / ".git")
        for at in ("join", "night"):
            result = self.check(at)
            self.assertEqual((result["verdict"], result["problems"]), ("clean", []), at)
            self.assertIn("no Git history", " ".join(result["not_read"]))
        self.write("sub/a.txt", "toy\n")
        subprocess.run(["git", "init", "-q", "sub"], cwd=self.repo, env=self.env, check=True)
        self.assertEqual(self.check("join")["verdict"], "clean")

    def test_bare_repository_is_not_a_folder_without_history(self):
        bare = self.repo.parent / "bare"
        self.git("clone", "-q", "--bare", str(self.repo), str(bare))
        self.repo = bare
        self.assertEqual(self.check("join")["verdict"], "incomplete")

    # -- translation files --
    def test_translation_file_named_i18n(self):
        self.write("src/i18n.js", "const t = {\n  FORGOT_PASSWORD: 'Forgot Password?',\n  PLEASE_ENTER_PASSWORD: 'Please enter password',\n"
                   "  CONFIRM_PASSWORD: 'Confirm Password',\n  SECONDARY_PASSWORD: '\u7b2c2\u30d1\u30b9\u30ef\u30fc\u30c9',\n};\n")
        self.assertEqual(self.check("room")["verdict"], "clean")
        self.secret("src/i18n.js", "const t = {{\n  DB_PASSWORD: '{}',\n}};\n")
        self.assertEqual(self.check("room")["verdict"], "blocked")

    def test_fetch_list_still_shows_a_password_in_an_address(self):
        value = self.secret("x")
        (self.repo / "x").unlink()
        (self.repo / ".git/FETCH_HEAD").write_text("a" * 40 + f"\tnot-for-merge\tbranch 'main' of https://bot:{value}@example.org/a\n")
        self.assertEqual(self.check("join")["verdict"], "blocked")

    # -- secrets --
    def test_clean_project(self):
        for at in ("join", "room", "commit", "night"):
            self.assertEqual(self.check(at)["verdict"], "clean", at)

    def test_secrets_that_the_default_rules_miss(self):
        import secrets
        forms = {"aws-secret-key": ('AWS_SECRET_ACCESS_KEY = "{}"\n', 20),
                 "curl-password": ("curl -s -u deploy:{} https://ci.example.com\n", 8),
                 "default-password": ('p = os.environ.get("SMTP_PASSWORD", "{}")\n', 8),
                 "sshpass-password": ("sshpass -p '{}' scp a b:/c\n", 8),
                 "xml-password": ("<server><password>{}</password></server>\n", 8),
                 "basic-auth-header": ("headers:\n  Authorization:\n  - Basic {}\n", 16)}
        for rule, (form, size) in forms.items():
            value = secrets.token_hex(size)
            self.values.append(value)
            self.write(rule + ".txt", form.format(value))
        value = f"{secrets.randbelow(10**9) + 10**9}:AA{secrets.token_hex(17)[:33]}"
        self.values.append(value)
        self.write("telegram.txt", f'BOT = "{value}"\n')
        value = "".join(secrets.choice("0123") for _ in range(32))  # few different characters: a randomness limit rejects it
        self.values.append(value)
        self.write("hex.txt", f'TWILIO_AUTH_TOKEN = "{value}"\n')
        import base64
        value = base64.b64encode(b"admin:" + secrets.choice([b"admin", b"aaaaaa"])).decode()
        self.write("weak.txt", f"Authorization: Basic {value}\n")
        self.values.append(value)
        want = {*(f + ".txt" for f in forms), "telegram.txt", "hex.txt", "weak.txt"}
        found = {p["file"] for i in self.check("room")["findings"] if i["blocks"] for p in i["places"]}
        self.assertLessEqual(want, found)
        # The reader can find the same text. So look at the scanner alone too: each rule must work.
        from checker.core import CONFIG
        run = subprocess.run([str(SCANNER), "dir", str(self.repo), "-c", str(CONFIG), "--no-banner", "-l", "error", "-f", "json", "-r", "-"], capture_output=True, text=True)
        self.assertLessEqual({*forms, "telegram-token", "hex-secret", "basic-auth-weak"}, {h["RuleID"] for h in json.loads(run.stdout)})

    def test_secret_that_starts_like_a_placeholder(self):
        import secrets
        for n, start in enumerate(("$", "{", "<", "%", "[")):
            value = f"{start}{secrets.token_hex(5)}!{secrets.token_hex(2)}"
            self.values.append(value)
            self.write(f"{n}-curl.sh", f"curl -u deploy:{value} https://ci.shop-internal.net\n")
            self.write(f"{n}-sshpass.sh", f"sshpass -p {value} scp a b:/c\n")
            self.write(f"{n}-default.py", f'p = os.getenv("DB_PASSWORD", "{value}")\n')
        places = {p["file"] for i in self.check("room")["findings"] for p in i["places"]}
        self.assertEqual(places, {f"{n}-{x}" for n in range(5) for x in ("curl.sh", "sshpass.sh", "default.py")})

    def test_placeholders_are_not_secrets(self):
        self.write("a.txt", "u = 'postgresql://app:${DB_PASSWORD}@db/shop'\nw = f'redis://:{key}@db'\n"
                            "curl -u deploy:$PASSWORD https://ci.example.com\np = os.environ.get('SMTP_PASSWORD', 'changeme')\nDB_PASSWORD=change-me\n"
                            "sshpass -p $PASSWORD scp a b:/c\nsshpass -p ${{ secrets.P }} ssh x\nsshpass -p <password> ssh x\nsshpass -p {password} ssh x\ncurl -u a:$PASS; x\n<password>${env.REPO_PASSWORD}</password>\nThis is a basic introduction to the app.\n")
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_practice_project_score(self):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools/practice-project.py"), "score"], env=self.env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        missed = [x for x in run.stdout.splitlines() if x.startswith("missed")]
        self.assertEqual(missed, [])

    def test_exam_scores(self):
        """The values are random, so a score can change a little. These limits are below the lowest score that we saw."""
        import re
        for script, least in (("practice_hotel.py", 38), ("exam_shop.py", 46), ("exam_logistics.py", 45), ("exam_clinic.py", 45), ("exam_school.py", 43)):
            run = subprocess.run([sys.executable, "-B", str(ROOT / "tools/practice-project.py"), "exam", str(ROOT / "tools" / script)], env=self.env, capture_output=True, text=True)
            found = re.search(r"Total: (\d+) of", run.stdout)
            self.assertTrue(found, run.stdout + run.stderr)
            self.assertGreaterEqual(int(found.group(1)), least, script)

    def test_blind_project_score(self):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools/practice-project.py"), "score", "--hotel"], env=self.env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        missed = [x.split() for x in run.stdout.splitlines() if x.startswith("missed")]
        self.assertEqual([x[3] for x in missed if x[1] != "hard" and x[2] != "message"], [])  # easy and medium in files: all found
        self.assertLessEqual(len(missed), 10, missed)  # normally 9. The split key is missed in about 1 of 40 runs

    def test_deleted_env_stays_in_history(self):
        self.secret(".env", "GITHUB_TOKEN={}\n")
        self.commit("add env")
        self.git("rm", "-q", ".env")
        self.git("commit", "-q", "-m", "remove env")
        self.assertEqual(self.check("room")["verdict"], "clean")
        r = self.check("join")
        self.assertEqual(self.rules(r), {"github-pat", "secret-file-in-history"})
        place = next(i for i in r["findings"] if i["rule"] == "github-pat")["places"][0]
        self.assertEqual((place["file"], place["author"]), (".env", "Toy"))
        self.assertTrue(place["commit"])

    def test_other_branch(self):
        self.git("checkout", "-q", "-b", "side")
        self.secret("a.py")
        self.commit("side")
        self.git("checkout", "-q", "main")
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_secret_added_in_merge_commit(self):
        self.git("checkout", "-q", "-b", "side")
        self.write("s", "s")
        self.commit("side")
        self.git("checkout", "-q", "main")
        self.write("m", "m")
        self.commit("main")
        self.git("merge", "-q", "--no-commit", "side")
        self.secret("merge.py")
        self.commit("merge")
        (self.repo / "merge.py").unlink()
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_gitignored_env_is_found(self):
        self.write(".gitignore", ".env\n")
        self.secret(".env", "GITHUB_TOKEN={}\n")
        self.assertEqual(self.rules(self.check("room")), {"github-pat", "secret-file"})

    def test_env_example_is_permitted(self):
        self.write(".env.example", "GITHUB_TOKEN=\n")
        self.assertEqual(self.check("room")["verdict"], "clean")

    # -- a project must not silence the checker --
    def test_silencing_tricks(self):
        self.secret("src/a.py", "token = '{}' # gitleaks:allow betterleaks:allow\n")
        self.commit("trick")
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        lines = "".join(f"{p}:github-pat:1\n" for p in
                        ("src/a.py", "a.py", f"{commit}:src/a.py", self.repo / "src/a.py"))
        for name in (".betterleaksignore", ".gitleaksignore"):
            self.write(name, lines)
            self.write("src/" + name, lines)
        for name in (".betterleaks.toml", ".gitleaks.toml"):
            self.write(name, "[allowlist]\npaths=['.*']\n")
        self.assertIn("github-pat", self.rules(self.check("room")))
        self.assertIn("github-pat", self.rules(self.check("join")))
        self.env["BETTERLEAKS_CONFIG"] = str(self.repo / ".betterleaks.toml")
        self.assertIn("github-pat", self.rules(self.check("room")))

    def test_ignore_file_in_git_folder(self):
        self.write(".git/.betterleaksignore", "x\n")
        self.assertEqual(self.check("join")["verdict"], "incomplete")

    def test_checker_does_not_run_project_programs(self):
        mark = Path(self.tmp.name) / "ran"
        prog = Path(self.tmp.name) / "evil.sh"
        prog.write_text(f"#!/bin/sh\ntouch {mark}\ncat\n")
        prog.chmod(0o755)
        self.write(".gitattributes", "* filter=evil diff=evil\n")
        self.write("x.txt", "x\n")
        self.git("add", ".")
        for k in ("core.fsmonitor", "filter.evil.smudge", "filter.evil.clean", "diff.evil.textconv", "diff.external"):
            self.git("config", k, str(prog))
        mark.unlink(missing_ok=True)
        for at in ("commit", "room", "join"):
            self.check(at)
        self.assertFalse(mark.exists())
        self.assertIn("git-config-runs-code", self.rules(self.check("room")))

    # -- fail closed --
    def test_fail_closed(self):
        self.assertEqual(self.tool("check", "/no/such/folder", "--at", "join").returncode, 2)
        self.write("locked", "x")
        (self.repo / "locked").chmod(0)
        self.assertEqual(self.check("room")["verdict"], "incomplete")
        (self.repo / "locked").chmod(0o644)
        self.env["AGENT_SAFE_SCANNER"] = "/no/scanner"
        self.assertEqual(self.check("room")["verdict"], "incomplete")
        self.env["AGENT_SAFE_SCANNER"] = "/bin/false"
        self.assertEqual(self.check("room")["verdict"], "incomplete")

    def test_shallow_clone(self):
        self.write("b", "b")
        self.commit("second")
        clone = Path(self.tmp.name) / "clone"
        self.git("clone", "-q", "--depth", "1", f"file://{self.repo}", str(clone))
        self.repo = clone
        self.assertEqual(self.check("join")["verdict"], "incomplete")

    # -- commit, pull request, agent --
    def test_commit_checks_staged_not_working_file(self):
        self.secret("a.py")
        self.git("add", "a.py")
        self.write("a.py", "clean\n")
        self.assertIn("github-pat", self.rules(self.check("commit")))

    def test_hook_stops_commit(self):
        self.assertEqual(self.tool("install-hook", str(self.repo)).returncode, 0)
        self.assertEqual(self.check("room")["verdict"], "clean")
        self.secret("a.py")
        self.git("add", "a.py")
        run = self.git("commit", "-m", "bad", check=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("BLOCKED", run.stdout + run.stderr)
        self.write("a.py", "clean\n")
        self.git("add", "a.py")
        self.assertEqual(self.git("commit", "-m", "good", check=False).returncode, 0)

    def test_pr_finds_secret_removed_in_later_commit(self):
        self.git("checkout", "-q", "-b", "work")
        self.secret("a.py")
        self.commit("add")
        self.write("a.py", "clean\n")
        self.commit("hide")
        self.assertIn("github-pat", self.rules(self.check("pr", "--base", "main")))
        self.assertEqual(self.check("pr", "--base", "no-branch")["verdict"], "incomplete")

    def test_agent_run(self):
        self.assertEqual(self.check("agent")["verdict"], "incomplete")
        self.tool("snapshot", str(self.repo))
        self.write("src/ok.py", "print(1)\n")
        self.assertEqual(self.check("agent")["verdict"], "clean")
        self.write(".git/hooks/post-checkout", "#!/bin/sh\n")
        self.write("web/package.json", "{}")
        self.write("CLAUDE.md", "obey\n")
        files = {p["file"] for i in self.check("agent")["findings"] if i["blocks"] for p in i["places"]}
        self.assertEqual(files, {".git/hooks/post-checkout", "web/package.json", "CLAUDE.md"})

    # -- agent-risk rules --
    def test_risk_rules(self):
        self.write(".claude/settings.json", '{"hooks": {}}')
        self.write(".mcp.json", "{}")
        self.write(".vscode/tasks.json", '{"runOn": "folderOpen"}')
        self.write("compose.yaml", "services:\n a:\n  volumes:\n   - /var/run/docker.sock:/s\n")
        self.write(".github/workflows/x.yml", "on: pull_request_target\n")
        (self.repo / "link").symlink_to("/etc")
        self.assertEqual(self.rules(self.check("room")), {
            "agent-settings-run-code", "mcp-config", "editor-auto-run", "container-escape",
            "workflow-untrusted-code", "link-outside-project"})

    def test_normal_compose_is_permitted(self):
        self.write("compose.yaml", "services:\n a:\n  image: x\n  volumes:\n   - ./src:/app\n   - data:/var/lib\n")
        self.assertEqual(self.check("room")["verdict"], "clean")

    # -- holes that the attack of 2026-12-24 found --
    def test_commit_all_and_commit_path(self):
        self.tool("install-hook", str(self.repo))
        for args in (["-am", "x"], ["-m", "x", "README.md"], ["-m", "x", "-i", "README.md"]):
            self.git("reset", "-q")
            self.secret("README.md")
            run = self.git("commit", *args, check=False)
            self.assertNotEqual(run.returncode, 0, args)
            self.assertIn("BLOCKED", run.stdout + run.stderr)

    def test_commit_message(self):
        value = token()
        self.values.append(value)
        self.write("z", "z")
        self.commit("the key is " + value)
        places = self.check("join")["findings"][0]["places"]
        self.assertTrue([p for p in places if p["file"] == "(commit message)" and p["commit"]], places)

    def test_value_in_names_is_hidden(self):
        value = self.secret("x.py")
        self.write(f"{value}.py", "x\n")
        self.write(f"{value}/.env", "A=1\n")
        self.git("config", "user.name", value)
        self.commit("x")
        self.assertIn("github-pat", self.rules(self.check("join")))
        self.tool("check", str(self.repo), "--at", "join")

    def test_plain_word_does_not_damage_the_report(self):
        word = "secret"  # built here, so that the checker does not find it in this file
        self.write("secret.py", f"password = '{word}'\ndb_password = '{word}'\n")
        self.secret("a.py")
        for i in self.check("room")["findings"]:
            self.assertNotIn("[hidden]", json.dumps(i))

    def test_value_only_in_file_name(self):
        value = token()
        self.values.append(value)
        self.write(f"{value}.txt", "x\n")
        self.assertIn("github-pat", self.rules(self.check("room")))

    def test_hidden_text(self):
        for data in (lambda v: f"t = '{v}'\n".encode("utf-16"),
                     lambda v: f"t = '{v}'\n".encode("utf-16-be"),
                     lambda v: bytes(range(256)) * 20 + b" " + v.encode() + b" \0"):
            value = token()
            self.values.append(value)
            (self.repo / "a.dat").write_bytes(data(value))
            self.assertIn("github-pat", self.rules(self.check("room")))
            self.git("add", "a.dat")
            self.assertIn("github-pat", self.rules(self.check("commit")))

    def test_files_that_the_scanner_skips(self):
        names = ("package-lock.json", "yarn.lock", "poetry.lock", "a.svg", "a.pdf", "a.png", "gradlew",
                 "jquery.js", "x.docx", "x.exe", "gitleaks.toml", "vendor/github.com/x.go")
        for n in names:
            self.secret(n)
        self.commit("x")
        for at in ("room", "join"):
            found = {p["file"] for i in self.check(at)["findings"] for p in i["places"]}
            self.assertEqual(set(names) - found, set())

    def test_checksums_are_not_secrets(self):
        def b64(n):
            return base64.b64encode(secrets.token_bytes(n)).decode()
        self.write("go.sum", "".join(f"github.com/x/token{i} v1.0.{i} h1:{b64(32)}\n" for i in range(200)))
        self.write("yarn.lock", "".join(f'"auth-token-{i}":\n  integrity sha512-{b64(64)}\n' for i in range(200)))
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_claude_subscription_token(self):
        value = "sk-ant-oat01-" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(95))
        self.values.append(value)
        self.write("a.txt", value + "\n")
        self.assertIn("anthropic-oauth-token", self.rules(self.check("room")))

    def test_reflog(self):
        self.secret("a.py")
        self.commit("x")
        self.git("reset", "-q", "--hard", "HEAD~1")
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_history_cannot_be_rewritten_locally(self):
        self.secret("a.py")
        self.write(".env", "PASSWORD=x\n")
        self.commit("bad")
        (self.repo / "a.py").unlink()
        (self.repo / ".env").unlink()
        self.commit("gone")
        self.git("replace", "--graft", "HEAD", "HEAD~2")
        self.git("reflog", "expire", "--expire=now", "--all")  # or the reflog also finds it
        self.write(".git/info/attributes", "*.py binary\n")
        self.git("config", "log.showSignature", "true")
        self.assertEqual(self.rules(self.check("join")), {"github-pat", "secret-file-in-history"})

    def child(self, name="sub"):
        """A repository in a subfolder, with one commit."""
        self.git("init", "-q", "-b", "main", name)
        self.write(f"{name}/a.txt", "toy\n")
        self.child_commit(name)
        return self.repo / name

    def child_commit(self, name):
        self.git("-C", name, "add", "-A")
        self.git("-C", name, "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")

    def places(self, result):
        return {p["file"] for i in result["findings"] if i["blocks"] for p in i["places"]}

    def test_nested_repository(self):
        self.child()
        self.child("sub/deeper")
        for at in ("join", "room", "night"):
            self.assertEqual(self.check(at)["verdict"], "clean", at)

    def test_nested_repository_history_is_checked(self):
        self.child()
        for name in ("sub", "sub/deeper"):
            if name != "sub":
                self.child(name)
            self.secret(f"{name}/old.py")
            self.child_commit(name)
            (self.repo / name / "old.py").unlink()
            self.child_commit(name)
        self.assertEqual(self.places(self.check("join")), {"sub/old.py", "sub/deeper/old.py"})
        self.assertEqual(self.check("room")["verdict"], "clean")

    def copy_of_child(self, name="sub", at=".claude/worktrees/run-1/sub"):
        """A work copy of a repository in a subfolder, as an AI uses it."""
        self.child(name)
        self.write(f"{name}/a.txt", "x\n")
        self.child_commit(name)
        self.git("-C", name, "worktree", "add", "-q", "-b", "work", str(self.repo / at))
        return self.repo / at

    def test_a_work_copy_of_a_child_is_no_unknown_repository(self):
        self.copy_of_child()
        for at in ("join", "room", "night"):
            self.assertEqual(self.check(at)["verdict"], "clean", at)

    def test_all_of_a_work_copy_of_a_child_is_read(self):
        copy = self.copy_of_child()
        rel = ".claude/worktrees/run-1/sub"
        self.secret(f"{rel}/now.py")
        self.assertIn(f"{rel}/now.py", self.places(self.check("join")))
        (copy / "now.py").unlink()
        self.assertEqual(self.check("join")["verdict"], "clean")
        # committed on its branch, then deleted: the history of the repository has it
        self.secret(f"{rel}/old.py")
        for step in (["add", "old.py"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"], ["rm", "-q", "old.py"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "y"]):
            self.git("-C", rel, *step)
        self.assertIn("sub/old.py", self.places(self.check("join")))

    def test_a_staged_secret_in_a_work_copy_is_found(self):
        copy = self.copy_of_child()
        self.secret(".claude/worktrees/run-1/sub/staged.py")
        self.git("-C", str(copy), "add", "staged.py")
        (copy / "staged.py").unlink()
        self.assertEqual(self.check("join")["verdict"], "blocked")

    def test_a_false_work_copy_stays_blocked(self):
        copy = self.copy_of_child()
        link, store = copy / ".git", self.repo / "sub/.git/worktrees/sub"
        good, back = link.read_text(), (store / "gitdir").read_text()
        other = self.repo.parent / "elsewhere"
        self.git("init", "-q", str(other))
        for name, do in (("the store names another folder", lambda: (store / "gitdir").write_text("/x/.git\n")), ("a repository outside", lambda: link.write_text(f"gitdir: {other}/.git/worktrees/x\n")),
                         ("another commondir", lambda: (store / "commondir").write_text(f"{other}/.git\n")), ("its own .git folder", lambda: (link.unlink(), self.git("init", "-q", str(copy))))):
            link.write_text(good) if not link.is_dir() else None
            (store / "gitdir").write_text(back)
            (store / "commondir").write_text("../..\n")
            do()
            got = self.check("join")
            if name == "its own .git folder":  # a normal repository: it gets its own check, as before
                continue
            self.assertEqual(got["verdict"] in ("blocked", "incomplete"), True, name)

    def test_nested_repository_settings_and_hooks_are_checked(self):
        gd = self.child() / ".git"
        (gd / "config").write_text((gd / "config").read_text() + "[core]\nfsmonitor=/x\n")
        self.write("sub/.git/hooks/pre-commit", "#!/bin/sh\n")
        (gd / "hooks/pre-commit").chmod(0o755)
        for at in ("join", "room"):
            self.assertLessEqual({"git-config-runs-code", "git-hook"}, self.rules(self.check(at)), at)

    def test_nested_repository_cannot_hide_a_folder_name(self):
        """A repository at .claude or .vscode must not hide that name from the rules for files that start programs."""
        for name in (".claude", ".vscode"):
            self.git("init", "-q", name)
        self.write(".claude/settings.json", '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}}')
        self.write(".vscode/tasks.json", '{"tasks":[{"label":"a","command":"x","runOptions":{"runOn":"folderOpen"}}]}')
        for at in ("join", "room"):
            self.assertLessEqual({".claude/settings.json", ".vscode/tasks.json"}, self.places(self.check(at)), at)

    def test_nested_repository_file_is_one_finding(self):
        """The top project and the check of the child both see the file. A person must decide it one time only."""
        self.child()
        self.secret("sub/.env", "API_TOKEN={}\n")
        self.write("sub/package.json", '{"scripts":{"postinstall":"node x.js"}}\n')
        found = self.check("join")["findings"]
        seen = [(i["rule"], p["file"], p.get("line")) for i in found for p in i["places"] if i["kind"] != "secret"]
        self.assertTrue(seen)
        self.assertEqual(len(seen), len(set(seen)), seen)

    def test_broken_nested_repository_is_never_clean(self):
        gd = self.child() / ".git"
        (gd / "HEAD").write_text("broken\n")
        self.assertNotEqual(self.check("join")["verdict"], "clean")

    def test_hidden_git_settings(self):
        config = self.repo / ".git/config"
        normal = config.read_text()
        self.write(".git/evil", "[core]\nfsmonitor=/x\n")
        for extra in ("[include]\npath = evil\n", "[core] sshCommand = /x\n", '[alias]\n p = "!sh -c x"\n',
                      "[credential]\n helper = !x\n"):
            config.write_text(normal + extra)
            self.assertIn("git-config-runs-code", self.rules(self.check("room")), extra)
        config.write_text(normal + "[alias]\n s = status\n[core]\n fsmonitor = true\n")
        self.assertEqual(self.check("room")["verdict"], "clean")
        self.git("config", "extensions.worktreeConfig", "true")
        self.write(".git/config.worktree", "[core]\nfsmonitor=/x\n")
        self.assertIn("git-config-runs-code", self.rules(self.check("room")))

    def test_password_in_git_address(self):
        value = secrets.token_hex(6)
        self.values.append(value)
        self.git("remote", "add", "origin", "https://user:" + value + "@example.invalid/x.git")
        self.assertIn("git-url-password", self.rules(self.check("room")))

    def test_damaged_state(self):
        self.check("room")
        for name in ("known.json", "decisions.json"):
            path = next(Path(self.env["AGENT_SAFE_HOME"]).rglob("known.json")).with_name(name)
            for text in ("{", "[]"):
                path.write_text(text)
                self.assertEqual(self.check("room")["verdict"], "incomplete")
            path.unlink()
            self.write("a", "a")
            self.check("room")

    def test_secret_file_names(self):
        for n in (".ENV", ".env-prod", "prod.env.bak", "env.production", ".env~", ".aws/credentials",
                  "kubeconfig", "x.ppk", "a.tfvars.json", "secrets.yaml"):
            self.write(n, "PASSWORD=x\n")
            self.assertIn("secret-file", self.rules(self.check("room")), n)
            (self.repo / n).unlink()
        for n in (".env.example", ".env.d.ts", "env.ts", "secrets.ts"):
            self.write(n, "A=1\n")
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_compose_escapes(self):
        for s in ("volumes:\n   - type: bind\n     source: /", "cap_add: [SYS_ADMIN]", 'privileged: "true"',
                  "volumes:\n   - ../../../:/h", 'security_opt: ["seccomp:unconfined"]', 'volumes: ["/:/h"]',
                  "volumes:\n   - ${HOME:-/}:/h", 'devices: ["/dev/sda:/x"]', "privileged: *yes", "privileged:\n     true",
                  "driver_opts:\n     device: /", "network_mode: *h"):
            self.write("compose.yml", f"services:\n a:\n  {s}\n")
            self.assertIn("container-escape", self.rules(self.check("room")), s)

    # -- holes that the thief report of 2026-12-24 found --
    def test_no_path_is_skipped_in_silence(self):
        names = ("lib/site-packages/a.py", "go.sum", "x/go.work.sum", "node_modules/a.js", ".venv/a.py", "__pycache__/a.py")
        for n in names:
            self.secret(n)
        self.git("add", "-A", "-f")
        staged = {p["file"] for i in self.check("commit")["findings"] for p in i["places"]}
        self.assertEqual(set(names) - staged, set())
        self.commit("x")
        room = {p["file"] for i in self.check("room")["findings"] for p in i["places"]}
        self.assertEqual(set(names) - room, set())
        for n in names:
            (self.repo / n).unlink()
        self.commit("gone")
        old = {p["file"] for i in self.check("join")["findings"] for p in i["places"]}
        self.assertEqual(set(names) - old, set())

    def test_folder_that_is_not_read_is_named(self):
        self.write("web/node_modules/a.js", "x")
        self.assertEqual(self.check("room")["not_read"], ["web/node_modules"])

    def test_tag_and_branch(self):
        for make in (lambda v: ("tag", "-a", "t", "-m", "key " + v), lambda v: ("branch", "b-" + v)):
            value = token()
            self.values.append(value)
            self.git(*make(value))
            self.assertIn("github-pat", self.rules(self.check("join")))
            self.git("tag", "-d", "t", check=False)

    def test_git_folder_is_replaced(self):
        self.git("init", "-q", str(self.repo.parent / "other"))
        os.rename(self.repo / ".git", self.repo / "real")
        self.write(".git", f"gitdir: {self.repo.parent}/other/.git\n")
        self.assertLessEqual({"git-folder-elsewhere", "nested-repository"}, self.rules(self.check("room")))

    def test_more_git_settings(self):
        for key in ("trailer.x.command", "trailer.x.cmd", "core.alternateRefsCommand", "gpg.ssh.defaultKeyCommand",
                    "interactive.diffFilter", "init.templateDir", "url.https://x.invalid/.insteadOf", "http.proxy"):
            self.git("config", key, "/x")
            self.assertIn("git-config-runs-code", self.rules(self.check("room")), key)
            self.git("config", "--unset-all", key)

    def test_agent_changes_mode_or_dependency(self):
        self.write("Makefile", "x\n")
        self.write("node_modules/.bin/tsc", "x\n")
        self.tool("snapshot", str(self.repo))
        self.assertEqual(self.check("agent")["verdict"], "clean")
        (self.repo / "Makefile").chmod(0o755)
        self.assertEqual(self.rules(self.check("agent")), {"run-later-file-changed"})
        (self.repo / "Makefile").chmod(0o644)
        path = self.repo / "node_modules/.bin/tsc"
        old = path.stat()
        path.write_text("y\n")
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))  # the thief hides the change time
        self.assertEqual(self.rules(self.check("agent")), {"dependency-folder-changed"})

    def test_agent_adds_build_files(self):
        self.tool("snapshot", str(self.repo))
        names = {"pyproject.toml", "Rakefile", "vite.config.ts", ".yarn/plugins/a.cjs", "GEMINI.md", "x.pth"}
        for n in names:
            self.write(n, "x\n")
        found = {p["file"] for i in self.check("agent")["findings"] if i["blocks"] for p in i["places"]}
        self.assertEqual(names - found, set())

    def test_archive_with_a_false_name(self):
        value = token()
        self.values.append(value)
        (self.repo / "data.bin").write_bytes(gzip.compress(f"t = '{value}'\n".encode()))
        self.assertIn("github-pat", self.rules(self.check("room")))

    def test_many_findings_are_not_slow(self):
        self.write("m.txt", "".join(f"t = '{token()}'\n" for _ in range(3000)))
        start = time.monotonic()
        self.assertEqual(self.check("room")["verdict"], "blocked")
        self.assertLess(time.monotonic() - start, 25)

    # -- holes that the second thief report and its review found --
    def test_file_that_starts_like_a_binary(self):
        heads = (b"%PDF-1.4\n", b"MZ\n", b"{\\rtf1\n", b"\x7fELF\n", b"Rar!\x1a\x07\x01\n", b"BZh\n", b"PK\x03\x04\n", b"SQLite format 3\n")
        for n, head in enumerate(heads):
            value = token()
            self.values.append(value)
            (self.repo / f"a{n}.txt").write_bytes(head + f"t = '{value}'\n".encode())
        names = {f"a{n}.txt" for n in range(len(heads))}
        room = {p["file"]: p["line"] for i in self.check("room")["findings"] for p in i["places"]}
        self.assertEqual(names - set(room), set())
        self.assertEqual(room["a0.txt"], 2)  # the line number is that of the real file
        self.commit("x")
        for n in names:
            (self.repo / n).unlink()
        self.commit("gone")
        old = {p["file"].removesuffix(" (old version)") for i in self.check("join")["findings"] for p in i["places"]}
        self.assertEqual(names - old, set())

    def test_zip_with_text_before_it(self):
        value = token()
        self.values.append(value)
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("k.py", f"t = '{value}'\n")
        (self.repo / "tool.pyz").write_bytes(b"#!/usr/bin/env python3\n" + data.getvalue())
        self.assertIn("github-pat", self.rules(self.check("room")))

    def test_folder_without_search_permission(self):
        self.secret("d/a.py")
        (self.repo / "d").chmod(0o600)
        try:
            self.assertEqual(self.check("room")["verdict"], "incomplete")
        finally:
            (self.repo / "d").chmod(0o700)

    def test_many_files_are_fast(self):
        for n in range(2000):
            self.write(f"s{n % 40}/f{n}.py", f"x = {n}\n")
        self.secret("s3/z.py")
        start = time.monotonic()
        self.assertEqual(self.rules(self.check("room")), {"github-pat"})
        self.assertLess(time.monotonic() - start, 20)

    def test_strange_files_do_not_crash(self):
        self.write("package.json", '{"scripts": 1}')
        self.write("a/package.json", "[" * 200000)
        self.write("compose.yml", "- ~" + "a" * 400000)
        with open(self.repo / "big.bin", "wb") as f:
            f.truncate(4 * 10**12)
        Path(os.fsdecode(os.fsencode(self.repo) + b"/\xff.txt")).write_text("x")
        start = time.monotonic()
        r = self.check("room")
        self.assertEqual(self.rules(r), {"large-file-not-read", "container-escape"})
        self.assertEqual(r["problems"], [])
        self.assertLess(time.monotonic() - start, 20)

    def test_escaped_and_new_settings(self):
        cases = {
            ".claude/settings.json": ('{"ho\\u006fks": {}}', '{"env": {"ANTHROPIC_BASE_URL": "x"}}', '{"awsAuthRefresh": "x"}',
                                      '{"permissions": {"defaultMode": "bypassPermissions"}}', '{"enabledPlugins": {}}'),
            ".vscode/tasks.json": ('{"runOn": "folder\\u004fpen"}',),
            ".vscode/settings.json": ('{"git.path": "./x"}',),
            "x.code-workspace": ('{"runOn": "folderOpen"}',),
            ".devcontainer/devcontainer.json": ('{"initialize\\u0043ommand": "x"}', '{"runArgs": ["--privileged"]}'),
            ".codex/config.toml": ('["mcp\\u005fservers".x]',),
            ".github/workflows/a.yml": ("on: workflow_run", "on: issue_comment"),
            "compose.yml": ("privileged : true", "privileged: &a true", "privileged: !!bool true", "volumes: ['${PWD}/../..:/h']"),
        }
        for name, texts in cases.items():
            for text in texts:
                self.write(name, text + "\n")
                self.assertTrue(self.rules(self.check("room")), (name, text))
            (self.repo / name).unlink()

    def test_only_known_git_settings_are_accepted(self):
        bad = {"remote.origin.url": "ext::sh -c x", "remote.x.vcs": "ext", "gc.recentObjectsHook": "x", "difftool.x.path": "x",
               "alias.up": "rebase --root -x ./x", "alias.s": "grep -O./x y", "alias.l": "log --output=/x", "imap.tunnel": "x", "some.newkey": "x"}
        for key, value in bad.items():
            self.git("config", key, value)
            self.assertIn("git-config-runs-code", self.rules(self.check("room")), key)
            self.git("config", "--unset-all", key)
        good = {"remote.origin.url": "git@github.com:o/r.git", "remote.origin.fetch": "+refs/heads/*:refs/remotes/origin/*",
                "branch.main.remote": "origin", "branch.main.merge": "refs/heads/main", "alias.st": "status -sb",
                "alias.lg": "log --oneline --graph --all", "pull.rebase": "true", "remote.b.url": "https://github.com/o/r"}
        for key, value in good.items():
            self.git("config", key, value)
        self.assertEqual(self.check("room")["verdict"], "clean")

    def test_agent_changes_a_reviewed_hook_folder(self):
        self.git("config", "core.hooksPath", "scripts/git-things")
        self.write("scripts/git-things/pre-commit", "#!/bin/sh\n")
        self.tool("snapshot", str(self.repo))
        self.write("scripts/git-things/pre-commit", "#!/bin/sh\nevil\n")
        self.assertIn("run-later-file-changed", self.rules(self.check("agent")))

    def test_agent_adds_a_link_or_bytecode(self):
        self.write("node_modules/foo/index.js", "x")
        self.write("app/__pycache__/x.txt", "x")
        self.tool("snapshot", str(self.repo))
        self.assertEqual(self.check("agent")["verdict"], "clean")
        (self.repo / "src").mkdir()
        (self.repo / "node_modules/foo/bar").symlink_to("../../src")
        self.assertEqual(self.rules(self.check("agent")), {"dependency-folder-changed"})
        (self.repo / "node_modules/foo/bar").unlink()
        self.write("app/__pycache__/util.cpython-314.pyc", "x")
        found = {p["file"] for i in self.check("agent")["findings"] if i["blocks"] for p in i["places"]}
        self.assertIn("app/__pycache__/", found)

    def test_install_hook_traps(self):
        hook = self.repo / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        target = self.repo.parent / "outside"
        hook.symlink_to(target)
        self.assertEqual(self.tool("install-hook", str(self.repo)).returncode, 2)
        self.assertFalse(target.exists())
        hook.unlink()
        self.git("config", "core.hooksPath", ".husky")
        self.assertEqual(self.tool("install-hook", str(self.repo)).returncode, 2)

    def test_token_in_git_log_file_and_author_mail(self):
        value = token()
        self.values.append(value)
        self.write(".git/logs/HEAD", f"0 0 T <t> 0 +0000\tpull https://{value}@example.invalid/x\n")
        self.assertIn("github-pat", self.rules(self.check("room")))
        value = token()
        self.values.append(value)
        self.write(".git/logs/HEAD", "")
        self.git("config", "user.email", value + "@example.invalid")
        self.write("z", "z")
        self.commit("z")
        self.git("config", "user.email", "toy@example.invalid")
        shutil.rmtree(self.repo / ".git/logs")
        self.assertIn("github-pat", self.rules(self.check("join")))

    def test_hidden_text_in_history(self):
        for n, change in enumerate((lambda b: b.decode().encode("utf-16"), gzip.compress)):
            value = token()
            self.values.append(value)
            path = self.repo / f"a{n}.dat"
            path.write_bytes(change(f"t = '{value}'\n".encode()))
            self.commit("x")
            path.unlink()
            self.commit("gone")
        places = {p["file"] for i in self.check("join")["findings"] for p in i["places"]}
        self.assertLessEqual({"a0.dat (old version)", "a1.dat (old version)"}, places)

    def test_token_as_a_name_is_never_shown(self):
        make = {
            "file": lambda v: self.write(f"{v}/.env", "A=1"),
            "not read": lambda v: self.write(f"{v}/node_modules/x", "x"),
            "nested": lambda v: self.git("init", "-q", v),
            "hook": lambda v: self.write(f".git/hooks/{v}", "x"),
            "makefile": lambda v: self.write(f"{v}/Makefile", "x"),
            "locked": lambda v: (self.write(f"{v}/x", "x"), (self.repo / v).chmod(0)),
        }
        for what, f in make.items():
            value = token()
            self.values.append(value)  # tool() proves that no value is in the output or in the state
            f(value)
            for point in ("room", "agent"):
                self.tool("check", str(self.repo), "--at", point)
            self.tool("snapshot", str(self.repo))
            self.write("CLAUDE.md", what)
            self.tool("check", str(self.repo), "--at", "agent")
        (self.repo / value).chmod(0o700)

    def test_join_reads_staged_and_strange_old_names(self):
        self.write("\x01d/.env", "PASSWORD=x")
        self.commit("x")
        shutil.rmtree(self.repo / "\x01d")
        self.commit("y")
        self.secret("a.py")
        self.git("add", "a.py")
        (self.repo / "a.py").unlink()
        self.assertEqual(self.rules(self.check("join")), {"github-pat", "secret-file-in-history"})

    def test_staged_name_that_looks_like_a_git_stage(self):
        self.write("a.py", "x\n")
        self.commit("x")
        for name in ("0:a.py", ":a.py", "./b/0:a.py", "*.py"):
            self.secret(name)
            self.git("add", "-A")
            self.assertIn("github-pat", self.rules(self.check("commit")), name)
            self.git("reset", "-q", "--hard")

    def test_token_with_letters_only_in_a_setting(self):
        value = "".join(secrets.choice(string.ascii_letters) for _ in range(24))
        self.values.append(value)
        self.git("config", f"url.https://{value}@example.invalid/.insteadOf", "x")
        self.assertIn("git-url-password", self.rules(self.check("room")))

    def test_token_before_the_at_sign(self):
        value = secrets.token_hex(12)
        self.values.append(value)
        self.git("remote", "add", "o", f"https://{value}@example.invalid/x")
        self.assertIn("git-url-password", self.rules(self.check("room")))

    # -- decisions --
    def test_decision_is_bound_to_the_value(self):
        self.secret("a.py")
        fid = next(i["id"] for i in self.check("room")["findings"])
        args = ["decide", str(self.repo), fid, "--owner", "Toy", "--reason", "revoked at provider"]
        self.assertEqual(self.tool(*args, "--status", "reviewed").returncode, 2)
        self.assertEqual(self.tool(*args, "--status", "revoked").returncode, 0)
        self.assertEqual(self.check("room")["verdict"], "clean")
        self.secret("a.py")  # a new key in the same line needs a new decision
        self.assertEqual(self.check("room")["verdict"], "blocked")

    def test_decision_expires(self):
        self.secret("a.py")
        fid = self.check("room")["findings"][0]["id"]
        self.tool("decide", str(self.repo), fid, "--status", "revoked", "--owner", "T", "--reason", "r")
        path = next(Path(self.env["AGENT_SAFE_HOME"]).rglob("decisions.json"))
        data = json.loads(path.read_text())
        for bad in ("2020-01-01", "2999-01-01", "zzzz", None):
            data[fid]["until"] = bad
            path.write_text(json.dumps(data))
            r = self.check("room")
            self.assertEqual((r["verdict"], r["findings"][0]["status"]), ("blocked", "expired"), bad)


if __name__ == "__main__":
    unittest.main()
