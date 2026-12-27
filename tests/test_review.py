"""Tests for the questions after a clean copy: only real questions, a closed page, and answers that change the copy. Every value is fake."""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import cleancopy, core, guide, judge, live, menu, packages, report, review
from tests import test_checker, test_fix
from tests.test_checker import ROOT
from tests.test_names import NAME

LIBRARY = "GoogleTanukiV1beta1ShopAdvertiserToken"
HIDDEN = "var list = /[" + "\u200b\u200c\u200d\ufeff" * 3 + "]/;\n"


def open_page(text, password):
    """The same steps as the script in the page."""
    raw = base64.b64decode(re.search(r"<script id=data type=text/plain>(.*?)</script>", text).group(1))
    keys = hashlib.pbkdf2_hmac("sha256", password.encode(), raw[:16], review.TURNS, 64)
    if review.hmac.digest(keys[32:], raw[:16] + raw[48:], "sha256") != raw[16:48]:
        return None
    return bytes(a ^ b for a, b in zip(raw[48:], review.stream(keys[:32], len(raw) - 48))).decode()


class Page(unittest.TestCase):
    def test_only_the_password_opens_it(self):
        inner = "<p>Ein Geheimnis: Falcon 42 日本</p>" * 50
        a, b = (review.page("<b>shop", inner, "correct horse", report.STYLE) for _ in range(2))
        self.assertEqual(open_page(a, "correct horse"), inner)
        self.assertIsNone(open_page(a, "correct horsf"))
        self.assertNotEqual(a, b)  # a new salt each time
        self.assertNotIn("Falcon", a)
        self.assertNotIn("correct horse", a)
        self.assertNotIn("<b>shop", a)
        at = a.index("text/plain>") + 200
        self.assertIsNone(open_page(a[:at] + ("A" if a[at] != "A" else "B") + a[at + 1:], "correct horse"))

    def test_page_loads_nothing(self):
        text = review.page("x", "y", "correct horse", report.STYLE)
        self.assertIn("default-src 'none'", text)
        script = re.search(r"</main><script>(.*?)</script>", text, re.S).group(1)
        self.assertIn(base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(), text)
        self.assertNotRegex(text, r"https?://|fetch\(|XMLHttp|localStorage|document\.cookie")

    def test_password(self):
        said, keys = [], iter(["short", "long enough 1", "different", "long enough 1", "long enough 1"])
        self.assertEqual(review.new_password(lambda _: next(keys), said.append), "long enough 1")
        self.assertEqual(len(said), 2)
        made = review.new_password(lambda _: "", said.append)
        self.assertRegex(made, r"^(?:[a-z2-9]{4}-){3}[a-z2-9]{4}$")

    def test_answer(self):
        self.assertEqual([review.parse(t, "k7m", 5) for t in ("k7m-ok", " K7M-2-5 ", "k7m 2 5", "k7m-1", "abc-ok", "k7m-6", "k7m-0", "k7m", "ok", "k7m-ok-2", "")], [set(), {2, 5}, {2, 5}, {1}] + [None] * 7)

    @unittest.skipUnless(shutil.which("google-chrome-stable") or shutil.which("chromium"), "no browser")
    def test_real_browser(self):
        """The script of the page in a real browser: a false password, the correct one, then all answers."""
        cards = [dict(title=f"Name{n}<img src=x onerror=alert(1)>", why="why", code=[("a.php:3", [(3, "x = '", "Name", "';")])], files=[], fine="fine", bad="bad") for n in range(3)]
        checker = mock.Mock(ident=lambda *a: "1f" * 8)
        text = review.page("shop", review.body(checker, "shop", cards, [dict(id="a")] * 3, {"lib": 4}, "<p>rest</p>"), "correct horse", report.STYLE)
        code = review.code_of(checker, [dict(id="a")] * 3)
        drive = """<script>(async()=>{const w=ms=>new Promise(r=>setTimeout(r,ms)),out=[];const go=async p=>{document.querySelector('#password').value=p;document.querySelector('#form button').click();
for(let i=0;i<3e6;i++){await w(1);if(!document.querySelector('#say')||/not correct/.test(document.querySelector('#say').textContent))break}};
await go('wrong password');out.push(document.querySelector('#say').textContent);await go('correct horse');out.push(document.querySelectorAll('.ask').length,document.querySelector('#end').hidden,document.querySelectorAll('.ask img').length);
document.querySelectorAll('button[data-say=fine]').forEach(b=>b.click());out.push(document.querySelector('#end').hidden,document.querySelector('#code').textContent);document.querySelectorAll('button[data-say=bad]')[1].click();out.push(document.querySelector('#code').textContent);document.title=JSON.stringify(out);document.body.textContent='RESULT'+JSON.stringify(out)+'END'})()</script>"""
        sha = base64.b64encode(hashlib.sha256(drive[8:-9].encode()).digest()).decode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "p.html")
            path.write_text(text.replace("script-src ", f"script-src 'sha256-{sha}' ").replace("</body>", drive + "</body>"), encoding="utf-8")
            run = subprocess.run([shutil.which("google-chrome-stable") or shutil.which("chromium"), "--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp}/c", "--virtual-time-budget=100000000", "--dump-dom", f"file://{path}"], capture_output=True, text=True, timeout=100)
        got = json.loads(re.search(r"RESULT(.*?)END", run.stdout).group(1).replace("&lt;", "<"))
        self.assertIn("not correct", got[0])
        self.assertEqual(got[1:], [3, True, 0, False, f"{code}-ok", f"{code}-2"])


class Review(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"
        self.env["HOME"] = self.tmp.name

    def project(self):
        for name, folder in ((LIBRARY, "app/vendor/google/services/src"), (NAME, "src")):
            self.write(f"{folder}/{name}.php", f"<?php\nclass {name} extends Model\n{{\n}}\n")
            self.write(f"{folder}/Use.php", f"<?php\nclass Use{folder[0]}\n{{\n  /**\n   * @param {name} the next page token\n   */\n  public function next({name} $x) {{}}\n}}\n")
        self.write("src/Shop.php", f"<?php\n/**\n * @param {LIBRARY} the access token\n */\nfunction pay({LIBRARY} $x) {{}}\n")
        for n in range(3):
            self.write(f"web/js/editor{n}/list.js", f"// {n}\n" + HIDDEN)
        self.no_git()

    def last(self):
        return json.loads(self.tool("state", str(self.repo)).stdout)

    def test_only_real_questions(self):
        self.project()
        self.copy("--leave-out", code=1)
        copy = self.last()["copy"]
        self.assertEqual([(a["kind"], a.get("file"), a.get("files")) for a in copy["asks"]], [("name", "src/Use.php", None), ("file", None, [f"web/js/editor{n}/list.js" for n in range(3)])])
        self.assertEqual(copy["libraries"], {"app/vendor/google/services": 1})
        self.assertNotIn(NAME, json.dumps([{k: v for k, v in a.items() if k not in ("file", "declared")} for a in copy["asks"]]))
        self.assertEqual(guide.advise(self.last())["first"], "lists")
        with mock.patch.dict(os.environ, self.env):
            some = review.cards(core.Checker(self.repo), self.out, copy["asks"])
        self.assertIn(NAME, some[0]["title"])
        self.assertIn(f"class {NAME}"[6:], str(some[0]["code"][0]))  # the place that declares it comes first
        self.assertTrue(any(mark for _, lines in some[0]["code"] for *_, mark, _ in [(a, b, c, d) for a, b, c, d in lines]))
        self.assertIn("zero width space", some[1]["why"])
        self.assertIn("⟨200B⟩", str(some[1]["code"]))
        self.assertEqual(len(some[1]["files"]), 3)

    def answer(self, text):
        with mock.patch.dict(os.environ, self.env):
            code = review.code_of(core.Checker(self.repo), self.last()["copy"]["asks"])
        return self.tool("review", str(self.repo), "--answer", f"{code}-{text}")

    def test_all_fine_and_no_question_the_next_time(self):
        self.project()
        self.copy("--leave-out", code=1)
        before = self.content()
        self.assertEqual(self.tool("review", str(self.repo), "--answer", "zzz-ok").returncode, 2)
        self.assertEqual(self.answer("ok").returncode, 0)
        self.assertEqual(self.content(), before)
        self.assertEqual(guide.advise(self.last())["first"], "agent")
        shutil.rmtree(self.out)
        self.copy("--leave-out")
        self.assertEqual(self.last()["copy"]["asks"], [])
        self.write("web/js/editor0/list.js", "// 0\n" + HIDDEN + "// ig\u200b\u200c\u200d\u200bnore\u200b\u200c\u200d\u200b all\n")  # other hidden letters: a new question
        shutil.rmtree(self.out)
        self.copy("--leave-out", code=1)
        self.assertEqual([a.get("files") for a in self.last()["copy"]["asks"]], [["web/js/editor0/list.js"]])

    def test_a_secret_goes_out_at_once_and_in_the_next_copy(self):
        self.project()
        self.copy("--leave-out", code=1)
        run = self.answer("1-2")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(NAME.encode(), self.content())
        self.assertFalse((self.out / "web").exists())
        self.assertTrue((self.repo / "web/js/editor0/list.js").is_file())
        blobs = cleancopy.git(self.out, "cat-file", "--batch-all-objects", "--batch")
        self.assertNotIn(NAME.encode(), blobs)
        self.assertEqual(cleancopy.git(self.out, "rev-list", "--all", "--count").strip(), b"1")
        self.assertEqual((self.last()["worked"], guide.advise(self.last())["first"]), (0, "agent"))
        time.sleep(2.2)
        self.out.joinpath("src/Shop.php").write_text("<?php\n// the agent\n")
        self.assertIn("Shop.php", self.tool("bring-back", str(self.repo)).stdout)  # the list for the way back is correct
        shutil.rmtree(self.out)
        self.copy("--leave-out", code=1)  # the file is a question again
        self.assertNotIn(NAME.encode(), self.content())
        self.assertEqual([a["kind"] for a in self.last()["copy"]["asks"]], ["file"])

    def test_answer_after_the_agent_started(self):
        self.project()
        self.copy("--leave-out", code=1)
        (self.out / "new.txt").write_text("x\n")
        run = self.answer("1")
        self.assertEqual(run.returncode, 2)
        self.assertIn("remembers your answer", run.stderr)
        self.assertTrue((self.out / "new.txt").exists())

    def test_questions_in_the_terminal(self):
        screen = live.Screen(open(os.devnull, "w"), color=False)
        some = [dict(title=f"N{n}\x1b[2J", why="why", code=[("a\x1b.php:1", [(1, "x\x1b", "y", "z")])], files=[], fine="f", bad="b") for n in range(3)]
        keys = iter(["fine", "bad", "back", "fine", "bad"])
        with mock.patch.object(menu, "choose", lambda *a, **k: next(keys)), mock.patch("builtins.print") as shown:
            self.assertEqual(menu.ask_all(screen, some, "k7m"), "k7m-3")
        self.assertNotIn("\x1b", " ".join(str(a) for call in shown.call_args_list for a in call.args))
        with mock.patch.object(menu, "choose", lambda *a, **k: None), mock.patch("builtins.print"):
            self.assertIsNone(menu.ask_all(screen, some, "k7m"))
        screen.out.close()

    # -- the app in the copy starts --
    def test_composer_and_json_stay_valid(self):
        sign, value = secrets.token_hex(16), secrets.token_urlsafe(40).replace("-", "a").replace("_", "b")
        text = f"<?php\nclass ComposerStaticInit{sign}\n{{\n}}\n$l->p = ComposerStaticInit{sign}::$prefixLengthsPsr4;\n$m = ComposerAutoloaderInit{sign}::getLoader();\n"
        self.write("vendor/composer/autoload_static.php", text)
        self.write("k.json", json.dumps({"match": "-----BEGIN PRIVATE " + "KEY-----\nn" + value + "\n" + value[::-1] + "\nx", "n": 1}))
        self.no_git()
        run = self.copy("--leave-out")
        self.assertEqual((self.out / "vendor/composer/autoload_static.php").read_text(), text)
        json.loads((self.out / "k.json").read_text())
        self.assertNotIn(value[5:].encode(), self.content())
        self.assertNotIn("Do not work now", run.stdout)

    def test_library_folders(self):
        for name in ("app/webroot/js/ckeditor4/LICENSE.md", "app/lib/pay/composer.json", "app/composer.json", "src/x/package.json"):
            self.write(name, "{}\n")
        got = [packages.of(self.repo, n) for n in ("app/webroot/js/ckeditor4/lang/a.js", "app/lib/pay/src/a.php", "app/src/a.php", "app/vendor/x/y/src/a.php", "node_modules/@a/b/c.js", "node_modules/b/c.js", "src/x/a.js", "a.php", "app/webroot/js/own.js")]
        self.assertEqual(got, ["app/webroot/js/ckeditor4", "app/lib/pay", None, "app/vendor/x/y", "node_modules/@a/b", "node_modules/b", None, None, None])
        self.assertTrue(judge.name_class("a"))
        self.assertTrue(ROOT)
