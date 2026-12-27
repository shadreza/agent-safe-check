"""Show the work while it runs. Two rules:

- Each number is a real count. If a part gives no count, the screen says so, and shows no percentage.
- No name of a file, a branch or a person, because a name can contain a secret. Only counts and our own words.
- The live lines are always there while the program works, also between two steps. An empty screen looks like a program that stopped.
"""
import os
import shutil
import sys
import textwrap
import threading
import time

from . import art

STEPS = {  # key: (title, what it does)
    "files": ("The files now", "Read each file, also the text files of Git: context, dangerous files, known key shapes"),
    "names": ("Names and Git settings", "Look for secrets in file names, and for settings that start a program"),
    "staged": ("Staged files", "Read what is ready for the next commit"),
    "history-shapes": ("Git history: key shapes", "Betterleaks reads each commit"),
    "history-context": ("Git history: context", "Read each old version of each file"),
    "messages": ("Commit messages, branches, tags", "Read the text that people wrote in Git"),
    "history-files": ("Old secret files", "Look for .env and key files that were deleted later"),
    "changes": ("Changes of the agent", "Compare with the snapshot"),
    "judge": ("The judge", "Remove double findings, use the decisions of people, hide each value"),
    "copy-files": ("Write the copy", "Copy the files of one commit, without secret files"),
    "copy-search": ("Search the copy", "Look for each found value in each file, name and archive"),
    "bring-look": ("Look at the work of the agent", "Compare each file of the copy with its first version"),
    "copy-blank": ("Blank the secrets", "Put a mark in the place of each found value"),
}


STAGE = "STAGE "
PARTS = ("Check the project", "Write the copy", "Blank the secrets", "Check the finished copy")  # of a clean copy. The text of each stage starts with its number
PART_SHARES = (30, 3, 27, 40)  # how much of the time each part needs, if we do not know the last run
SHARES = {"files": 60, "names": 6, "history-context": 25, "history-shapes": 8, "judge": 1}
READY = "Get the next step ready"
QUIET = 15  # seconds without a new count. Then the screen says how long, because a person must know if the work stopped


class Work:
    """Records the work. It shows nothing."""

    def __init__(self):
        self.done = []
        self.now = None
        self.checker = None
        self.readers = None  # several readers at the same time, or None
        self.plan = []  # the keys of all steps of this check, in order
        self.lock = threading.RLock()
        self.idle, self.idle_start = "Start", time.monotonic()  # what the program does between two steps
        self.moved = time.monotonic()  # the time of the last count
        self.speeds, self.counted = [], 0

    def doing(self, text):
        """Say what happens outside the steps. Our own words only."""
        with self.lock:
            self.end()
            self.idle, self.idle_start = text, time.monotonic()

    def expect(self, count):
        """More things for this step: now there is a real total."""
        if self.now:
            self.now["total"] = (self.now["total"] or 0) + count

    def step(self, key, total=None, unit="", weight=None):
        """Start a step. `total` is the real number of things, or None. `weight` is the number of bytes, for the bar."""
        with self.lock:
            if self.now and self.now["key"] == key and not self.now["count"]:
                start, missed = self.now["start"], self.now["missed"]  # the same step, now with its real numbers
            else:
                self.end()
                start, missed = time.monotonic(), len(self.checker.problems) if self.checker else 0
            self.speeds, self.counted = [], 0
            self.now = dict(missed=missed, key=key, total=total, unit=unit, weight=weight, count=0, bytes=0, note="", start=start)
            self.moved = time.monotonic()

    def tick(self, count=1, size=0):
        self.moved = time.monotonic()
        if self.now:
            self.now["count"] += count
            self.now["bytes"] += size

    def note(self, text=""):
        if self.now:
            self.now["note"] = text

    def end(self, ok=True):
        with self.lock:
            now, self.now = self.now, None
            if now:
                if self.checker and len(self.checker.problems) > now["missed"]:
                    ok = False  # a part of this step could not be read
                now.update(seconds=time.monotonic() - now["start"], ok=ok)
                self.idle, self.idle_start = READY, time.monotonic()
                self.done.append(now)
                self.finished(now)

    def finished(self, step):
        pass

    def open(self, *_, **__):
        pass

    def stage(self, text):
        pass

    def finish(self):
        pass

    def close(self):
        self.stop_readers()

    def stop_readers(self):
        many, self.readers = self.readers, None
        if many:
            many.close()

    def summary(self):
        return [dict(step=STEPS[s["key"]][0], what=STEPS[s["key"]][1], count=s["count"], unit=s["unit"], seconds=round(s["seconds"], 1), complete=s["ok"], ran=True) for s in self.done] \
            + [dict(step=STEPS[k][0], what=STEPS[k][1], count=0, unit="", seconds=0.0, complete=False, ran=False) for k in self.plan if k not in {s["key"] for s in self.done}]


class Stages(Work):
    """Prints the name of each stage, for the page with the button. The names are our own words."""

    def stage(self, text):
        print(f"{STAGE}{text}", flush=True)


def number(n):
    return f"{n:,}"


def size(n):
    return f"{n / 1e9:.1f} GB" if n >= 1e9 else f"{n / 1e6:.0f} MB" if n >= 1e7 else f"{n / 1e6:.1f} MB" if n >= 1e5 else f"{n / 1e3:.0f} kB" if n >= 1e3 else f"{n} bytes"


def clock(seconds):
    s = int(seconds)
    if seconds < 10:
        return f"{seconds:.1f} s"
    return f"{s // 3600}:{s // 60 % 60:02}:{s % 60:02}" if s >= 3600 else f"{s // 60}:{s % 60:02}"


class Screen(Work):
    """A live view for a person, on the error output. The result stays on the normal output."""

    def __init__(self, out=None, color=None):
        super().__init__()
        self.out = out or sys.stderr
        self.color = "NO_COLOR" not in os.environ if color is None else color
        try:
            "█━✓⠹╭".encode(self.out.encoding or "ascii")
            self.nice = True
        except (UnicodeError, LookupError):
            self.nice = False
        self.begin = time.monotonic()
        self.part = 0  # of a clean copy: 1 to 4
        self.name = "agent-safe"  # the title of the panel
        self.after = ""  # what comes after this work
        self.past = []  # the seconds of the last run: four numbers for a copy, or {step: seconds}
        self.part_start, self.ended, self.highest, self.kept = {}, None, 0, []
        self.speeds, self.counted, self.measured = [], 0, time.monotonic()  # real counts for the graph
        self.height = 0  # lines of the part that moves
        self.frame = 0
        self.stop = threading.Event()
        self.thread = None

    # ---- drawing ------------------------------------------------------------------
    def paint(self, text, code):
        return f"\x1b[{code}m{text}\x1b[0m" if self.color and text and code else text

    def blend(self, text, first=(64, 224, 208), last=(150, 110, 255), whole=None):
        """Color a text from left to right."""
        if not self.color:
            return text
        n = max(1, (whole or len(text)) - 1)
        out = []
        for i, c in enumerate(text):
            r, g, b = (round(a + (z - a) * min(1, i / n)) for a, z in zip(first, last))
            out.append(f"\x1b[38;2;{r};{g};{b}m{c}")
        return "".join(out) + "\x1b[0m"

    @staticmethod
    def shade(at, wide, light=0, first=(64, 224, 208), last=(150, 110, 255)):
        """The color of one place of a bar. `light` makes it brighter."""
        mix = [a + (z - a) * min(1, at / max(1, wide - 1)) for a, z in zip(first, last)]
        return [round(x + (255 - x) * light) for x in mix]

    def width(self):
        return max(30, min(shutil.get_terminal_size((80, 24)).columns - 1, 96))

    def fit(self, parts):
        """Join (text, color) parts, and cut them at the width of the terminal."""
        left, out = self.width(), []
        for text, code in parts:
            text = text[:left]
            left -= len(text)
            out.append(self.paint(text, code) if code else text)
        return "".join(out)

    def bar(self, part, wide):
        full, rest = ("█", "░") if self.nice else ("#", "-")
        if part is not None and self.nice:  # a light moves over the ready part, and the end grows in small steps
            eighths = int(max(0, min(1, part)) * wide * 8)
            n, more = divmod(eighths, 8)
            text = full * n + (" ▏▎▍▌▋▊▉"[more] if more and n < wide else "")
            at = self.frame * 2 % (wide + 40)
            if self.color and n:
                body = "".join(f"\x1b[38;2;{r};{g};{b}m{c}" for i, c in enumerate(text) for r, g, b in [self.shade(i, wide, 0.45 if abs(i - at) < 3 else 0)]) + "\x1b[0m"
            else:
                body = text
            return body + self.paint(rest * (wide - len(text)), "2")
        if part is None:  # no count: a light that moves, not a percentage
            at = self.frame % (2 * wide - 2) if wide > 1 else 0
            at = min(at, 2 * wide - 2 - at)
            return "".join(self.blend(full) if abs(i - at) < 3 else self.paint(rest, "2") for i in range(wide))
        n = int(max(0, min(1, part)) * wide)
        return self.blend(full * n, whole=wide) + self.paint(rest * (wide - n), "2")

    def found(self):
        items = list(self.checker.found.values()) if self.checker else []
        sure = sum(1 for i in items if i["severity"] == "block" and i["sure"])
        maybe = sum(1 for i in items if i["severity"] == "block" and not i["sure"])
        return sure, maybe

    def row(self, parts, wide):
        """(text, color) parts in exactly this width. The color can also be a function that paints the text."""
        left, out = wide, []
        for text, code in parts:
            text = text[:left]
            left -= len(text)
            out.append(code(text) if callable(code) and text else self.paint(text, code) if code else text)
        return "".join(out) + " " * left

    def panel(self, rows, title="", badge="", color="36"):
        """A frame with rows of (text, color) parts. The badge is at the right side of the top line."""
        wide = self.width() - 4
        tl, tr, bl, br, h, v = "╭╮╰╯─│" if self.nice else "++++-|"
        title, badge = f" {title} "[:wide - 2] if title else "", f" {badge} " if badge else ""
        badge = badge if len(title) + len(badge) < wide - 3 else ""
        top = self.paint(" " + tl + h, color) + self.paint(title, "1;" + color) + self.paint(h * (wide - 1 - len(title) - len(badge) - (1 if badge else 0)), color) + self.paint(badge, "1;" + color) + self.paint((h if badge else "") + h + tr, color)
        edge = self.paint(v, color)
        return [top, *(f" {edge} {self.row(parts, wide - 1)} {edge}" for parts in rows), self.paint(" " + bl + h * (wide + 1) + br, color)]

    def graph(self, wide):
        """The real speed of the last seconds: one sign for each second, the newest at the right."""
        signs = "▁▂▃▄▅▆▇█" if self.nice else "_.-=+*#@"
        some = self.speeds[-wide:]
        top = max(some, default=0)
        return "".join(signs[min(7, int(n / top * 7.99))] if top else signs[0] for n in some)

    def measure(self):
        """One time in a second: how many things are done since the last time?"""
        now = time.monotonic()
        if now - self.measured < 1:
            return
        count = self.now["count"] if self.now else 0
        self.speeds = [*self.speeds[-59:], max(0, count - self.counted) / (now - self.measured)]
        self.counted, self.measured = count, now

    # ---- the plan of the whole work ---------------------------------------------------
    def tasks(self):
        """[(name, state, seconds, expected seconds or None)]. The state is "done", "now" or "later"."""
        now = time.monotonic()
        if self.part:
            out = []
            for n, name in enumerate(PARTS, 1):
                state = "done" if n < self.part or self.ended else "now" if n == self.part else "later"
                begin, end = self.part_start.get(n), self.part_start.get(n + 1, self.ended)
                spent = (end or now) - begin if begin else 0
                out.append((name, state, spent, self.past[n - 1] if len(self.past) == len(PARTS) else None))
            return out
        if len(self.plan) < 3:
            return []
        done = {s["key"]: s["seconds"] for s in self.done}
        past = self.past if isinstance(self.past, dict) else {}
        here = self.now["key"] if self.now else None
        return [(STEPS[k][0], "now" if k == here else "done" if k in done else "later", now - self.now["start"] if k == here else done.get(k, 0), past.get(k)) for k in self.plan]

    def overall(self, tasks):
        """(part from 0 to 1, seconds left or None). It comes from the times of the last run, so the screen says "about"."""
        known = all(t[3] is not None for t in tasks)
        usual = PART_SHARES if self.part else [SHARES.get(k, 3) for k in self.plan]
        weights = [max(0.1, t[3]) if known else w for t, w in zip(tasks, usual)]
        ready = 0
        for (_, state, spent, _), w in zip(tasks, weights):
            if state == "done":
                ready += w
            elif state == "now":
                step = self.step_part()
                ready += w * (min(0.95, spent / w) if known else 0.9 * step if step is not None else 0.3)
        self.highest = max(self.highest, min(0.99, ready / sum(weights)))  # it never goes back
        return self.highest, (1 - self.highest) * sum(weights) if known else None

    def step_part(self):
        now = self.now
        if not now or now["note"]:
            return None
        part = now["bytes"] / now["weight"] if now["weight"] else now["count"] / now["total"] if now["total"] else None
        return None if part is None else min(1, part)

    def detail(self, wide):
        """What the program does at this moment."""
        now = self.now
        light = lambda part: (" " * wide, lambda _: self.bar(part, wide))  # noqa: E731
        if not now:
            return [[(self.idle, "1")], [light(None), (f"  {clock(time.monotonic() - self.idle_start)}", "2")]]
        part, spent = self.step_part(), time.monotonic() - now["start"]
        title, what = STEPS[now["key"]]
        planned = not self.part and len(self.plan) > 2  # the plan has the title
        rows = ([] if planned else [[(title, "1")]]) + ([] if self.part else [[(what, "2")]])
        rows.append([light(part), (f" {int(part * 100):3}%", "1") if part is not None else ("  no count here", "2"), (f"  {clock(spent)}", "2")])
        if part is not None:
            left = f"   about {clock(spent / part - spent)} left here" if spent > 5 and 0.03 < part < 1 else ""
            count = f"{number(now['count'])} of {number(now['total'])} {now['unit']}" if now["total"] is not None else ""
            rows.append([(count, None), (left, "33")])
            if len(self.speeds) > 2 and any(self.speeds):
                rows.append([("speed ", "2"), (self.graph(max(8, wide - 6)), self.blend), (f"  {number(round(sum(self.speeds[-5:]) / len(self.speeds[-5:])))} in a second", "2")])
        elif now["note"]:
            rows.append([(now["note"], "2")])
        still = time.monotonic() - self.moved
        if still > QUIET:
            rows.append([(f"The last count was {clock(still)} ago. A large file needs time. The tool still works", "33")])
        return rows

    def region(self):
        """The lines that move: the whole work, the plan, and this moment."""
        sign = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if self.nice else "|/-\\"
        badge = sign[self.frame % len(sign)] + " WORKING"
        inner = self.width() - 5
        wide = max(8, min(56, inner - 26))
        yes, here, later = "✓●○" if self.nice else "x*o"
        tasks, room = self.tasks(), max(9, shutil.get_terminal_size((80, 24)).lines - 5)  # if the panel is higher than the terminal, it cannot be drawn again in its place
        spent = clock(time.monotonic() - self.begin)
        rows, detail = [], self.detail(max(8, wide - 4) if tasks else wide)
        if tasks:
            part, left = self.overall(tasks)
            rows += [[("", None)], [(" " * wide, lambda _: self.bar(part, wide)), (f"  about {int(part * 100)}%", "1")],
                     [(f"{spent} until now", None), (f"   about {clock(left)} left" if left is not None else "", "33"), (f"   the last time needed {clock(sum(t[3] for t in tasks))}" if left is not None else "", "2")], [("", None)]]
            at = next((i for i, t in enumerate(tasks) if t[1] == "now"), sum(t[1] == "done" for t in tasks))
            fixed = len(rows) + len(detail) + 5
            shown = [i for i in range(len(tasks)) if len(tasks) + fixed <= room or at - 1 <= i <= at + 1]  # a small terminal: only the tasks near this one
            if room < len(shown) + fixed:
                rows = [r for r in rows if r != [("", None)]]
                shown = [i for i in shown if i == at]
            for i in shown:
                name, state, seconds, expected = tasks[i]
                mark, code = {"done": (yes, "32"), "now": (here if self.frame % 10 < 6 else later, "1;36"), "later": (later, "2")}[state]
                time_ = clock(seconds) if state != "later" else f"about {clock(expected)}" if expected is not None else ""
                rows.append([(f"{mark} ", code), (f"{i + 1}  {name:<34}"[:max(12, inner - 16)], "1" if state == "now" else None if state == "done" else "2"), (time_, "2")])
                if i == at and state != "done":
                    rows += [[("     ", None), *r] for r in detail]
            if at >= len(tasks):
                rows += detail
        else:
            rows += [[("", None)], *detail, [(f"total time {spent}", "2")]]
        sure, maybe = self.found()
        dot = "● " if self.nice else "* "
        if sure or maybe or tasks:
            rows += [[("", None)]] if len(rows) + 5 < room else []
            rows.append([(dot, "1;31" if sure else "2"), (f"{number(sure)} certain", "1;31" if sure else "2"), ("   ", None), (dot, "33" if maybe else "2"), (f"{number(maybe)} possible", "33" if maybe else "2")])
        if self.after and len(rows) + 4 < room:
            rows.append([("next  ", "36"), (self.after, "2")])
        if self.checker and self.checker.problems:
            n = len(self.checker.problems)
            rows.append([(f"NOT CHECKED: {number(n)} {'part' if n == 1 else 'parts'}. The answer will be NOT KNOWN, until you repair this", "1;35")])
        return ["", *self.panel(rows, self.name, badge)]

    def erase(self):
        if self.height:
            self.out.write(f"\x1b[{self.height}F\x1b[J")
            self.height = 0

    def draw(self):
        with self.lock:
            self.measure()
            lines = self.region()
            text = (f"\x1b[{self.height}F" if self.height else "") + "".join(f"{line}\x1b[K\n" for line in lines) + "\x1b[J"
            self.height = len(lines)
            self.out.write(text)
            self.out.flush()

    def loop(self):
        while not self.stop.wait(0.1):
            self.frame += 1
            try:
                self.draw()
            except (OSError, ValueError):
                return  # the terminal is closed. The check continues

    def line(self, text=""):
        """A line that stays."""
        with self.lock:
            self.erase()
            self.out.write(text + "\n")
            self.out.flush()

    def title(self, version, move=False):
        """The logo. With `move`, a light goes over it one time, in less than a second."""
        rows = art.logo(self.width() + 1, self.nice)
        wide = max(map(len, rows))
        self.line()
        if move and self.color:
            self.out.write("\x1b[?25l")
            for at in range(0, wide + 12, 4):
                if at:
                    self.out.write(f"\x1b[{len(rows)}F")
                for row in rows:
                    row = row.ljust(wide)
                    beam = row[max(0, at - 6):at]
                    self.out.write(" " + self.blend(row[:max(0, at - 6)], whole=wide) + self.paint(beam, "1;97") + self.paint(row[at:], "2;90") + "\x1b[K\n")
                self.out.flush()
                time.sleep(0.02)
            self.out.write(f"\x1b[{len(rows)}F\x1b[?25h")
        for row in rows:
            self.out.write(" " + self.blend(row, whole=wide) + "\x1b[K\n")
        self.line(self.paint(f" {version}  The guard at the door. Can an AI agent use this project?"[:self.width()], "2"))
        self.line()

    # ---- life ---------------------------------------------------------------------
    def open(self, version="", facts=(), logo=True):
        """`facts` has (ok, name, text). ok is True, False, or None for a warning."""
        if logo:
            self.title(version)
        for ok, name, text in facts:
            mark, code = {True: ("✓" if self.nice else "ok", "32"), False: ("✗" if self.nice else "NO", "1;31"), None: ("!", "33")}[ok]
            self.line(self.fit([(f"  {mark} ", code), (f"{name:<14}", "1"), (text, None if ok else code)]))
        if facts and logo:
            self.line()
        self.out.write("\x1b[?25l")  # hide the cursor
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def stage(self, text):
        self.end()
        self.plan, self.speeds = [], []
        self.part = int(text[0]) if text[:1].isdigit() else 0
        if self.part:
            self.part_start.setdefault(self.part, time.monotonic())
        else:
            self.line()
            self.line(self.fit([("  " + text, "1;36")]))

    def finished(self, step):
        title = STEPS[step["key"]][0]
        mark, code = ("✓" if self.nice else "ok", "32") if step["ok"] else ("✗ NOT COMPLETE" if self.nice else "NOT COMPLETE", "1;31")
        unit = step["unit"][:-1] if step["count"] == 1 and step["unit"].endswith("s") else step["unit"]
        count = f"{number(step['count'])} {unit}" if unit else ""
        if step["bytes"]:
            count += f", {size(step['bytes'])}"
        if self.part and step["ok"]:
            return  # the plan shows the parts of a copy
        self.keep(self.fit([(f"  {mark} ", code), (f"{title:<34}", None), (f"{count:<32}", "2"), (clock(step["seconds"]), "2")]))

    def keep(self, text):
        """A finished step. The panel has the plan, so the lines come together at the end, and the screen stays quiet."""
        self.kept.append(text)
        if len(self.plan) < 3 and not self.part:
            self.show_kept()

    def show_kept(self):
        for text in self.kept:
            self.line(text)
        self.kept = []

    def close(self):
        self.stop_readers()
        self.show_kept()
        with self.lock:
            if self.now:
                self.end(ok=False)
        self.stop.set()
        if self.thread:
            self.thread.join(2)
        with self.lock:
            try:
                self.erase()
                self.out.write("\x1b[?25h")
                self.out.flush()
            except (OSError, ValueError):
                pass

    def finish(self):
        """The last line of the work, so that a person sees that it ended."""
        with self.lock:
            self.end()
            self.ended = time.monotonic()
        self.line()
        for n, (name, _, seconds, _) in enumerate(self.tasks() if self.part else [], 1):
            self.kept.append(self.fit([(f"  {'✓' if self.nice else 'ok'} ", "32"), (f"{n}. {name:<34}", None), (clock(seconds), "2")]))
        self.show_kept()
        self.line(self.fit([(f"  {'✓' if self.nice else 'ok'} FINISHED", "1;32"), (f"  total time {clock(time.monotonic() - self.begin)}", "2")]))
        self.line()

    def advice(self, groups, out=None):
        """The first actions, below the answer. The report has all repairs."""
        out = out or sys.stdout
        if not groups:
            return
        out.write("\n  " + self.paint("Do this first", "1") + "\n")
        for n, (title, count, first) in enumerate(first_steps(groups), 1):
            out.write("  " + self.paint(f"{n}", "1;36") + "  " + f"{title} ({number(count)})"[:self.width() - 6] + "\n")
            for line in textwrap.wrap(first, self.width() - 7):
                out.write("     " + self.paint(line, "2") + "\n")
        if len(groups) > 3:
            out.write(self.paint(f"     and {len(groups) - 3} more groups"[:self.width()], "2") + "\n")

    def answer(self, kind, title, lines, out=None):
        """The large answer at the end."""
        out = out or sys.stdout
        color = {"yes": "1;32", "person": "1;33", "no": "1;31", "unknown": "1;35"}.get(kind, "1")
        wide = self.width() - 2
        tl, tr, bl, br, h, v = "╭╮╰╯─│" if self.nice else "++++-|"
        picture = (art.GATES if self.nice else art.PLAIN_GATES).get(kind, [])
        if max(map(len, picture), default=0) > wide - 6:
            picture = []  # the terminal is too small
        rows = [*((row, color) for row in picture), ("", None), ("Can an AI agent use this project?", None), (title, color), ("", None), *((line, None) for line in lines)]
        out.write("\n " + self.paint(tl + h * (wide - 2) + tr, color) + "\n")
        for text, code in rows:
            text = text[:wide - 6]
            out.write(" " + self.paint(v, color) + "  " + self.paint(text, code) + " " * (wide - 4 - len(text)) + self.paint(v, color) + "\n" if code else
                      " " + self.paint(v, color) + "  " + text + " " * (wide - 4 - len(text)) + self.paint(v, color) + "\n")
        out.write(" " + self.paint(bl + h * (wide - 2) + br, color) + "\n")


def first_steps(groups, most=3):
    """What to do first: the groups with certain issues, in the order of the report."""
    order = sorted(groups, key=lambda g: not any(f["sure"] for f in g["findings"]))
    return [(g["title"], len(g["findings"]), g["first"]) for g in order[:most]]


def is_terminal(stream):
    return bool(getattr(stream, "isatty", lambda: False)()) and os.environ.get("TERM", "dumb") != "dumb"
