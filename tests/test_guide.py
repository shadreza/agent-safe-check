"""Tests for the next step: one clear voice, and no circle. They walk through all states without a terminal."""
import itertools
import json
import os
import time
import unittest
from pathlib import Path
from unittest import mock

from checker import flow, guide, live, menu
from tests import test_checker, test_fix

T = 1_000_000.0


def states():
    """Each state that a project can have."""
    for answer, changed, sure, git, problems in itertools.product((None, "yes", "no", "person", "unknown"), (False, True), (0, 3), (False, True), (0, 1, 2)):
        if answer == "yes" and sure or answer == "unknown" and not problems or answer != "unknown" and problems or answer is None and (changed or sure):
            continue
        check = answer and dict(time=T, answer=answer, sure=sure, possible=1, problems=problems, groups=[("Cloud keys", 3)], changed=changed, page="/x", seconds=60)
        for kind, old, risks, looked, worked, moved, tested, brought, leftover in itertools.product((False, True), (False, True), (0, 2), (False, True), (0, 5), (0, T - 5, T + 20), (False, True), (0, T + 9), (False, True)):
            if not kind and (old or risks or looked or worked or brought) or tested and not moved:
                continue
            copy = dict(time=T + 1, folder="/x-clean", changed=old, risks=risks, back=True, seconds=99) if kind else None
            yield dict(name="x", path="/x", git=git, leftover=leftover, leftovers=[], check=check, copy=copy, looked=looked, worked=worked, moved=moved, tested=tested, brought=brought)


def after(info, step, now):
    """The state after a person did this step, as the real commands leave it."""
    new = json.loads(json.dumps(info))
    check, copy = new["check"], new["copy"]
    if step == "leftover":
        new["leftover"] = False
    elif step == "report":
        old = check or {}
        new["check"] = dict(time=now, answer="no" if old.get("sure") and not new["moved"] else "yes", sure=old.get("sure", 0) if not new["moved"] else 0, possible=0, problems=0, groups=[], changed=False, page="/x", seconds=60)
    elif step == "fix":  # a person repairs the part that did not run, so the project changes
        check["changed"] = True
    elif step == "copy":
        new.update(copy=dict(time=now, folder="/x-clean", changed=False, risks=2, back=True, seconds=99), looked=False, worked=0)
    elif step == "lists":
        new["looked"] = True
    elif step == "agent":
        if copy and not copy["changed"]:
            new["worked"] = 4
        else:
            return None  # the agent works in the project: the end of the way
    elif step == "done":
        return None
    elif step == "back":
        new.update(worked=0, brought=now)
        copy["changed"] = True
        if check:
            check["changed"] = True
    elif step == "move":
        new.update(moved=now, tested=False)
        check["changed"] = True
        if copy:
            copy["changed"] = True
    elif step == "test":
        new["tested"] = True
    return new


class Way(unittest.TestCase):
    def test_one_best_step_in_each_state(self):
        count = 0
        for info in states():
            count += 1
            plan = guide.advise(info)
            first, *rest = plan["items"]
            self.assertEqual(first["do"], plan["first"])
            self.assertFalse(first["blocked"])
            self.assertTrue(first["why"] and first["what"] and first["then"] and first["changes"])
            self.assertFalse(any(i["why"] for i in rest))  # only one voice
            self.assertEqual(len({i["do"] for i in plan["items"]}), len(plan["items"]))
            self.assertLessEqual(len(plan["items"]), 9)  # each one has a number key
            self.assertIn(plan["stage"], range(len(plan["track"])))
        self.assertGreater(count, 1000)

    def test_no_circle(self):
        """Who always takes the best step gets to the end, and never sees one state two times."""
        known = {}  # state: how many steps to the end. Many states have the same way

        def name(info):
            """The state without its times, but with their order, because the order decides."""
            check, copy = info["check"] or {}, info["copy"] or {}
            return (check.get("answer"), check.get("changed"), bool(check.get("sure")), check.get("problems"), info["git"], bool(copy), copy.get("changed"), bool(copy.get("risks")), info["looked"], bool(info["worked"]), info["leftover"],
                    bool(info["moved"]), info["tested"], bool(info["brought"]), copy.get("time", 0) > max(info["brought"], info["moved"]), info["moved"] > check.get("time", 0), info["brought"] >= copy.get("time", 0))
        for info in states():
            now, way = T + 100, []
            while info is not None and name(info) not in known:
                self.assertNotIn(name(info), [n for n, _ in way], [s for _, s in way])
                step = guide.advise(info)["first"]
                way.append((name(info), step))
                now += 100
                info = after(info, step, now)
            if info is None:
                self.assertIn(way[-1][1], ("agent", "done"))
            left = known[name(info)] if info is not None else 0
            for n, (state, _) in enumerate(reversed(way), 1):
                known[state] = left + n
        self.assertLessEqual(max(known.values()), 13)

    def test_way_of_a_new_project(self):
        info, way, now = dict(name="x", path="/x", git=True, leftover=False, leftovers=[], check=None, copy=None, looked=False, worked=0, moved=0, tested=False, brought=0), [], T
        found = dict(time=T, answer="no", sure=3, possible=0, problems=0, groups=[], changed=False, page="/x", seconds=60)
        while info is not None:
            step = guide.advise(info)["first"]
            way.append(step)
            now += 100
            info = {**info, "check": found} if step == "report" and not info["check"] else after(info, step, now)
        self.assertEqual(way, ["report", "copy", "lists", "agent", "back", "move", "test", "report", "agent"])

    def test_work_of_the_agent_comes_first(self):
        for info in states():
            if info["worked"] and not info["leftover"]:
                self.assertEqual(guide.advise(info)["first"], "back")

    def test_picture_and_box_fit(self):
        for columns, nice in itertools.product((40, 60, 80, 200), (True, False)):
            screen = live.Screen(open(os.devnull, "w"), color=False)
            screen.nice = nice
            with mock.patch.dict(os.environ, {"COLUMNS": str(columns), "LINES": "40"}):
                for names in (guide.TODAY, guide.ALWAYS):
                    for stage in range(4):
                        for frame in (0, 5, 500):
                            rows = menu.road(screen, names, stage, frame, screen.width())
                            self.assertEqual(len(rows), 4)
                            self.assertLess(max(map(len, rows)), columns + 1)
                            self.assertTrue(nice or "".join(rows).isascii())
                for info in itertools.islice(states(), 0, None, 97):
                    for n, i in enumerate(guide.advise(info)["items"]):
                        self.assertLess(max(map(len, menu.detail(screen, i, n == 0))), columns + 1)
            screen.out.close()


class Memory(test_checker.Case):
    no_git, copy, content = test_fix.Fix.no_git, test_fix.Fix.copy, test_fix.Fix.content

    def setUp(self):
        super().setUp()
        self.out = Path(self.tmp.name) / "copy"

    def state(self):
        return json.loads(self.tool("state", str(self.repo)).stdout)

    def test_real_way(self):
        """The same way as above, with the real commands."""
        self.secret("a.py")
        self.write("b.py", "x = 1\n")
        self.commit("x")
        first = lambda: guide.advise(self.state())["first"]  # noqa: E731
        self.assertEqual(first(), "report")
        self.tool("report", str(self.repo), "--out", str(Path(self.tmp.name) / "page.html"))
        self.assertEqual(first(), "copy")
        self.copy("--leave-out")
        self.assertEqual(first(), "agent")
        path = self.out / "b.py"
        path.write_text("x = 2\n")
        os.utime(path, (time.time() + 5,) * 2)
        self.assertEqual((first(), self.state()["worked"]), ("back", 1))
        self.tool("bring-back", str(self.repo))
        self.assertEqual(first(), "back")
        self.assertEqual(self.tool("bring-back", str(self.repo), "--apply").returncode, 0)
        os.utime(path, (time.time() - 1,) * 2)
        self.assertEqual(first(), "move")
        self.values = []  # from here, the vault has the value, and only the vault
        self.tool("move-out", str(self.repo))
        self.tool("move-out", str(self.repo), "--apply")
        self.assertEqual(first(), "test")
        self.tool("note", str(self.repo), "tested")
        self.assertEqual(first(), "report")
        self.tool("move-out", str(self.repo), "--undo")
        self.assertEqual(self.state()["moved"], 0)

    def test_work_that_is_nothing_does_not_ask_again(self):
        """A program made a file in the copy that bring-back does not take. The best step must not stay the same for ever."""
        self.secret("a.py")
        self.commit("x")
        self.tool("report", str(self.repo), "--out", str(Path(self.tmp.name) / "page.html"))
        self.copy("--leave-out")
        path = self.out / "README.md"
        os.utime(path, (time.time() + 2,) * 2)
        self.assertEqual(guide.advise(self.state())["first"], "back")
        time.sleep(2)
        self.assertIn("changed nothing", self.tool("bring-back", str(self.repo)).stdout)
        self.assertNotEqual(guide.advise(self.state())["first"], "back")

    def test_folder_of_the_person(self):
        many = Path(self.tmp.name) / "many"
        (many / "one").mkdir(parents=True)
        for folder, there in ((self.repo, True), (many, False), (Path("/"), False), (Path.home(), False), (test_checker.ROOT / "docs", False)):
            with mock.patch.object(Path, "cwd", lambda f=folder: f):
                self.assertEqual(menu.here(), str(Path(folder).resolve()) if there else None, folder)

    def test_command_with_a_strange_path_is_quoted(self):
        screen = live.Screen(open(os.devnull, "w"), color=False)
        with mock.patch("builtins.print") as shown:
            menu.show_agent(screen, dict(path="/x", copy=dict(folder="/a b/$(touch x)", changed=False)))
        text = " ".join(str(a) for call in shown.call_args_list for a in call.args)
        self.assertIn("cd '/a b/$(touch x)'", text)
        screen.out.close()

    def test_hostile_folder_name_does_not_reach_the_terminal(self):
        bad = "/x/\x1b[2Jevil\u202e"
        screen = live.Screen(open(os.devnull, "w"), color=False)
        with mock.patch("builtins.print") as shown, mock.patch.object(menu, "choose", lambda *a, **k: None), mock.patch.object(flow, "recent", lambda: [(1, bad, "no")]), mock.patch.object(menu, "here", lambda: bad):
            menu.show_agent(screen, dict(path=bad, copy=None))
            menu.test(screen, bad)
            some = "".join(menu.block(screen, menu.first_menu(), 0))
        text = some + " ".join(str(a) for call in shown.call_args_list for a in call.args)
        self.assertIn("evil", text)
        self.assertNotIn("\x1b[2J", text)
        self.assertNotIn("\u202e", text)
        screen.out.close()
