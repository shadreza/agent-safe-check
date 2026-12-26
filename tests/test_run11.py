"""Break tests for the holes of thief run 11."""
import secrets
import shutil
import subprocess
import unittest
import uuid

from checker import judge, rules
from checker.core import Checker
from tests import test_checker
from tests.test_judge import human, key


class Run11(test_checker.Case):
    def test_setting_with_an_id_in_its_name(self):  # H1
        for name in (f"tenants.{uuid.uuid4()}.secret", "K8S_EU1_S3_B2B_OAUTH2_V2_MAIL_PWD"):
            self.assertTrue([v for v in judge.read(f"{name}={human()}\n", "app.properties") if v.level != "weak"], name)

    def odd_commit(self, text, header=""):
        tree, head = (self.git("rev-parse", x).stdout.strip() for x in ("HEAD^{tree}", "HEAD"))
        who = "Toy <a@b.invalid> 1700000000 +0000"
        raw = f"tree {tree}\nparent {head}\nauthor {who}\ncommitter {who}\n{header}\n".encode() + text
        return subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--literally", "--stdin"], cwd=self.repo, env=self.env, input=raw, capture_output=True).stdout.decode().strip()

    def test_nothing_goes_out_of_a_commit(self):  # H2
        value, token, long = human(), test_checker.token(), secrets.token_hex(32)
        self.values += [value, token]
        words = Checker.words_of
        for text in (f"x\n\n-----BEGIN PGP SIGNATURE-----\nThe password is {value} for the desk\n-----END PGP SIGNATURE-----\n".encode(), f"tree 0\n\nhello\ntree {long}\n".encode()):
            self.assertIn(value if b"PGP" in text else long, words(text))
        self.git("update-ref", "refs/heads/odd", self.odd_commit(b"use \x96" + token.encode() + b" here\n"))
        self.assertIn("github-pat", self.rules(self.check("join")))
        # The control: a real signature gives no finding.
        rows = "\n ".join(key(64) for _ in range(8))
        self.git("update-ref", "refs/heads/odd", self.odd_commit(b"text\n", f"gpgsig -----BEGIN PGP SIGNATURE-----\n \n {rows}\n {key(20)}==\n =aB3d\n -----END PGP SIGNATURE-----\n"))
        shutil.rmtree(self.repo / ".git/logs")  # it names the commit above
        self.assertEqual([(f["rule"], f["places"]) for f in self.check("join")["findings"] if f["blocks"]], [])

    def test_short_groups_of_invisible_letters(self):  # H3
        hide = lambda marks, many: "".join(c + marks for c in "a normal sentence for people"[:many])  # noqa: E731
        for name, text in (("CLAUDE.md", hide("\U000e0101", 20)), ("CLAUDE.md", "a\ufff9b"), ("README.md", hide("\u200b\u200c", 20)), ("README.md", hide("\ufffa", 20))):
            self.assertIn("hidden-text", [r for r, _, _ in rules.content_findings(name, text)], (name, ascii(text[:4])))
        normal = "می\u200cخواهم " * 50 + "❤️\u200d🔥 ok ⚠️ x " * 30 + "1️⃣ " * 20 + "soft\u00adhyphen " * 30
        self.assertEqual([r for r, _, _ in rules.content_findings("README.md", normal)], [])

    def test_equal_files_with_different_rules(self):  # H4
        data = secrets.token_bytes(5000) + b'\npassword = "tulipmango"\n' + secrets.token_bytes(5000)
        for name in ("e2e/db/a.bin", "src/db/a.bin"):
            (self.repo / name).parent.mkdir(parents=True)
            (self.repo / name).write_bytes(data)
        (self.repo / "e2e/db/a.bin").rename(self.repo / "keep")
        alone = self.check("room")["verdict"]
        (self.repo / "keep").rename(self.repo / "e2e/db/a.bin")
        self.assertEqual(self.check("room")["verdict"], alone)

    def test_more_places_of_git(self):  # H5
        git, name = self.repo / ".git", secrets.token_hex(20)
        (git / "objects/info/commit-graphs").mkdir(parents=True, exist_ok=True)
        (git / "objects/pack").mkdir(exist_ok=True)
        for path in (f"objects/pack/pack-{name}.keep", f"objects/pack/pack-{name}.promisor", f"objects/info/commit-graphs/graph-{name}.graph", "refs/heads/main.lock"):
            (git / path).write_text(f"token = '{test_checker.token()}'\n")
            self.assertIn("github-pat", self.rules(self.check("room")), path)
            (git / path).unlink()
        (git / "notes").symlink_to("/etc/hostname")
        self.assertIn("link-outside-project", self.rules(self.check("room")))

    def test_key_with_a_reason_is_not_in_the_build_list(self):  # H6
        self.write(".gitignore", "dist/\nout/\n")
        same = [key(40) for _ in range(6)]
        for folder in ("dist", "out"):
            self.write(f"{folder}/a.json", "".join(f'"{v}",\n' for v in same))
        for line in ('const c = new Client("{}");\n', 'createClient(url, "{}")\n', 'u = "https://a.test/?key=" + "{}"\n', 'createClient("https://a.test", "{}")\n'):
            value = key(40)
            self.values.append(value)
            self.write("dist/app.js", line.format(value))
            found = [f for f in self.check("room")["findings"] if f["blocks"]]
            self.assertEqual(sorted(f["rule"] == "random-list" for f in found), [False, True], line)
            files = {p["file"] for f in found if f["rule"] == "random-list" for p in f["places"]}
            self.assertEqual(files, {"dist/a.json", "out/a.json"})

    def test_names_that_become_equal(self):  # H7
        data = secrets.token_bytes(5000) + f"\nkey = {test_checker.token()}\n".encode()
        for first in ("a\x01", "a\x02"):
            for day in ("1", "2"):
                path = self.repo / first / day / "x/photo"
                path.parent.mkdir(parents=True)
                path.write_bytes(data + first.encode())
        places = [p["file"] for f in self.check("room")["findings"] if f["blocks"] for p in f["places"]]
        self.assertEqual(sorted(set(places)), ["a?/1/x/photo", "a?/2/x/photo"])


for name in [n for n in dir(test_checker.Case) if n.startswith("test_")]:
    if name not in Run11.__dict__:
        setattr(Run11, name, None)

if __name__ == "__main__":
    unittest.main()
