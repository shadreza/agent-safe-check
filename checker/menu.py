"""The terminal app: a menu for a person, and a screen with the next step for each project. It starts the normal commands and does nothing itself.

- It starts only our own program, with a list of words and without a shell. So a path cannot become a command.
- It never asks for a password or a key of the project. For the review page, a person chooses a new password.
- It cannot close a finding itself. It starts "agent-safe decide", where a person gives an answer, a name and a reason.
"""
import os
import select
import shlex
import shutil
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

from . import doctor, flow, guide, integrity, live
from .core import Incomplete, clean

WORDS, COLORS = guide.WORDS, guide.COLORS
ABOUT = """
  WHAT IT DOES
    Reads each file, and the full Git history, of the folder that you give.
    Looks for passwords, keys, files that start programs, and hidden orders to AI tools.
    Writes a page in ~/agent-safe-reports. The page has places, but no secret value.

  WHAT IT DOES NOT DO
    It does not change your project, and it starts no program of it.
    It does not test a key, because a test sends the key out.
    It has no part that sends data. On Linux, the system also closes the network.

  WHAT IT CANNOT DO
    It does not find each secret. In our last blind test, it found 40 of 50.
    It cannot cancel a key. Only you can do this, at the provider.
    It cannot protect you from a bad program that already runs as your user.

  Do not believe this text only. Read SECURITY.md: it shows how to examine the tool without our code.
"""


def key(stream):
    """Wait for one key. Returns "up", "down", "enter", "stop" or the letter."""
    data = os.read(stream, 1)
    if data == b"\x1b":
        while select.select([stream], [], [], 0.05)[0] and len(data) < 8:
            data += os.read(stream, 1)
            if data[-1:].isalpha() and data[-1:] != b"O":
                break
        return {b"\x1b[A": "up", b"\x1bOA": "up", b"\x1b[B": "down", b"\x1bOB": "down", b"\x1b": "stop"}.get(data, "")
    return {b"\r": "enter", b"\n": "enter", b"k": "up", b"j": "down", b"q": "stop", b"\x04": "stop", b"": "stop"}.get(data) or data.decode("ascii", "replace")


def road(screen, names, stage, frame, wide):
    """The way as a small picture: a station for each step, and a cart that rolls to the step of now. It uses text only."""
    size = min(20, (wide - 2) // len(names))
    nice, lines = screen.nice, [[], [], [], []]
    top, side, foot = ("╭───╮", "│", "┷") if nice else ("+---+", "|", "+")
    lamp = ("◐◓◑◒"[frame // 3 % 4]) if nice else "*o"[frame // 4 % 2]
    middle = [size * n + (size - 5) // 2 + 2 for n in range(len(names))]
    goal, begin = middle[stage], middle[stage - 1] if stage else 0
    cart = min(goal, begin + frame * max(1, (goal - begin) // 12)) if screen.color else goal
    for n, name in enumerate(names):
        done, now = n < stage, n == stage
        color = "32" if done else "1;36" if now else "2"
        left = (size - 5) // 2
        sign = ("✓" if nice else "x") if done else lamp if now else ("·" if nice else ".")
        lines[0].append((f"{'':{left}}{top}{'':{size - 5 - left}}", color))
        lines[1].append((f"{'':{left}}{side} {sign} {side}{'':{size - 5 - left}}", color))
        lines[3].append((f"{name[:size - 1]:^{(size - 5) // 2 * 2 + 5}}".ljust(size), color))
    whole = size * len(names)
    track = [("━" if nice else "=") if i <= cart else ("╌" if nice else "-") for i in range(whole)]
    for n in middle:
        track[n] = foot
    body = "▟█▙" if nice else "[#]"
    at = max(0, min(whole - 4, cart - 1))
    light = ("▸" if nice else ">") if cart < goal or frame // 4 % 2 else " "
    lines[2] = [("".join(track[:at]), "32"), (body, "1;33"), (light, "33"), ("".join(track[at + 4:]), "2")]
    return ["  " + screen.row(parts, whole) for parts in lines]


BADGE = "1;30;42"


def detail(screen, choice, now, full=True):
    """What happens after Enter? A person must know it before they press the key."""
    color = "33" if choice.get("blocked") or choice.get("skip") else "32" if now else "36"
    title = "YOU SHOULD NOT DO THIS NOW" if choice.get("blocked") else "NOT NEEDED NOW" if choice.get("skip") else "DO THIS NOW" if now else "YOU CAN ALSO DO THIS" if now is not None else "WHAT ENTER DOES"
    rows, wide = [], screen.width() - 5
    parts = [("Wait: " + choice["blocked"], "33")] if choice.get("blocked") else [("Why: " + choice["why"], None)] if choice.get("why") else [(choice["skip"], "33")] if choice.get("skip") else []
    parts += [("Enter: " + choice["what"], "1" if now else None)] if choice.get("what") else []
    if full:
        parts += [(label + choice[k], "2") for label, k in (("", "changes"), ("Time: ", "time"), ("Then: ", "then")) if choice.get(k)]
    for text, code in parts:
        rows += [[(part, code)] for part in textwrap.wrap(clean(text), wide)]
    return screen.panel(rows, title, "", color)


def block(screen, choices, at, frame=0, last="", way=None):
    """The lines of one menu: the picture, the list, and the box that says what Enter does. A small terminal gets less."""
    size = shutil.get_terminal_size((80, 24))
    wide = max(len(c["name"]) for c in choices) + 2
    listed = []
    for i, c in enumerate(choices):
        on, now = i == at, i == 0 and c.get("why")
        tag = [(" DO THIS NOW ", BADGE if screen.color else None)] if now else [("not now", "33")] if c.get("blocked") else [("not needed now", "2")] if c.get("skip") else [(c.get("short") or c.get("time") or "", None if on else "2")]
        listed.append(screen.fit([(("  ❯ " if screen.nice else "  > ") if on else "    ", "1;36"), (f"{i + 1}  {c['name']:<{wide}}", "1;36" if on else "2" if c.get("blocked") or c.get("skip") else None), *tag]))
    end = ["", screen.fit([(f"  Arrow keys or a number, then Enter. {last}", "2")])]
    picture = [*road(screen, *way, frame, screen.width()), ""] if way else []
    for some, full in ((picture, True), ([], True), ([], False), ([], None)):
        boxes = [detail(screen, c, (i == 0 and bool(c.get("why"))) if any(o.get("why") for o in choices) else None, full) if full is not None and (c.get("what") or c.get("why")) else [] for i, c in enumerate(choices)]
        high = max(map(len, boxes))
        out = [*some, *listed, *([""] if high else []), *boxes[at], *[""] * (high - len(boxes[at])), *end]
        if len(out) < size.lines:
            break
    return out


def choose(screen, choices, last="q to stop", way=None, start=0):
    """Select a line with the arrow keys or a number. Returns the name of the action, or None.
    The first line is the best one. Below the list, a box says what Enter does. `way`: (names, stage) for the moving picture."""
    import termios
    import tty
    stream, at, frame, tall = sys.stdin.fileno(), start, 0, 0
    old = termios.tcgetattr(stream)
    moves = bool(way) and screen.color and not os.environ.get("AGENT_SAFE_STILL")

    def draw():
        nonlocal tall
        rows = block(screen, choices, at, frame, last, way)
        screen.out.write((f"\x1b[{tall}F\x1b[J" if tall and tall != len(rows) else f"\x1b[{tall}F" if tall else "") + "".join(r + "\x1b[K\n" for r in rows))
        screen.out.flush()
        tall = len(rows)
    try:
        tty.setcbreak(stream)
        screen.out.write("\x1b[?25l")
        draw()
        while True:
            if moves and not select.select([stream], [], [], 0.12)[0]:
                frame += 1
                draw()
                continue
            k = key(stream)
            if k == "stop":
                return None
            if k == "enter":
                if not choices[at].get("blocked"):
                    return choices[at]["do"]
            elif k in ("up", "down"):
                at = (at + (1 if k == "down" else -1)) % len(choices)
            elif k.isdigit() and 1 <= int(k) <= len(choices):
                at = int(k) - 1
            draw()
    finally:
        termios.tcsetattr(stream, termios.TCSADRAIN, old)
        screen.out.write("\x1b[?25h")
        screen.out.flush()


def quote(path):
    """A path for a command that a person copies. A strange sign in it must not reach the terminal."""
    return shlex.quote(clean(str(path)))


def option(do, name, what="", why="", short="", **more):
    return dict(do=do, name=name, what=what, why=why, short=short, **more)


def complete(text, state):
    """The Tab key: names of folders. A name with a strange character is not shown."""
    try:
        folder, _, part = os.path.expanduser(text).rpartition("/")
        base = (folder or "/") if "/" in os.path.expanduser(text) else "."
        names = sorted(e.name for e in os.scandir(base) if e.is_dir() and e.name.startswith(part) and e.name.isprintable() and (part or e.name[0] != "."))
        lead = text[:len(text) - len(part)]
        return (lead + names[state] + "/") if state < len(names) else None
    except OSError:
        return None


def ask_folder(screen):
    """Returns a full path, or None."""
    try:
        import readline
        readline.set_completer(complete)
        readline.set_completer_delims("")
        readline.parse_and_bind("bind ^I rl_complete" if "libedit" in (readline.__doc__ or "") else "tab: complete")
        readline.set_auto_history(False)
    except ImportError:
        pass  # without the Tab key
    print("\n  Which folder? Write the path. The Tab key completes it. Empty: go back")
    while True:
        text = input("  Path: ").strip()
        if len(text) > 1 and text[0] == text[-1] and text[0] in "'\"":
            text = text[1:-1]  # a path that was dropped into the terminal
        if not text:
            return None
        try:
            path = Path(text).expanduser().resolve()
            good = path.is_dir()
        except (OSError, ValueError, RuntimeError):
            good = False
        if good and path != Path(path.anchor):
            return str(path)
        print(screen.paint("  This is not a folder that I can check. Try again.", "33"))


def start(words):
    """Start our own program, and wait. Ctrl-C stops the check, not the menu."""
    old = signal.signal(signal.SIGINT, lambda *_: None)
    child = subprocess.Popen([str(flow.PROGRAM), *words])
    try:
        return child.wait()
    finally:
        signal.signal(signal.SIGINT, old)
        if child.poll() is None:  # the menu must stop, so the check must stop too
            child.terminate()
            child.wait(30)


def wait(screen, text, work):
    """Do the work, and show a sign that moves. Without it, a large project looks like a program that stopped."""
    screen.begin = time.monotonic()
    screen.stop.clear()
    screen.doing(text)
    screen.open(logo=False)
    try:
        return work()
    finally:
        screen.close()


KINDS = {"tmp": "temporary files. The program makes them again", "temp": "temporary files. The program makes them again", ".cache": "saved results. The program makes them again", "graphify-out": "the output of a tool. The tool can make it again"}


def ask_without(screen, info):
    """Which folders does the agent not need? Returns the words for the command, or None to go back. The project itself keeps all folders."""
    last = [n for n in (info["copy"] or {}).get("without") or [] if os.path.lexists(os.path.join(info.get("path", ""), n))]
    count = dict(info.get("leftovers") or [])
    names = [*last, *(n for n in count if n not in last)]
    if not names:
        return []
    out, at = set(names), 0
    files = lambda some: f"{sum(count.get(n, 0) for n in some):,} files" if any(n in count for n in some) else "chosen the last time"  # noqa: E731
    print(screen.paint("  One question before the copy starts:", "1") + " these folders look like leftovers.\n  Your project keeps them. Only the copy for the agent can be without them.\n")
    for n in names:
        print(screen.fit([("    " + clean(n), "36"), (f"  {count[n]:,} files, " if n in count else "  as the last time, ", "2"), (KINDS.get(n.rsplit("/", 1)[-1], "you chose it"), "2")]))
    print()
    choice = choose(screen, [option("out", "Leave them out of the copy", "Starts the copy without these folders. Nothing is deleted in your project.", why="The agent does not need them. The copy is smaller, quicker and safer.", short=files(names)),
                             option("some", "Choose one by one", "Shows the list. You mark what stays out.", short="if the agent needs one of them"),
                             option("all", "Copy all of them too", "Starts the copy with all folders. Found secrets in them are blanked too.", short="slower, and other scanners can stop at them")], "q: do not start the copy", (guide.TODAY, 1))
    if choice is None:
        return None
    while choice == "some":
        rows = [option("go", "Start the copy", f"Leaves out {len(out)} of {len(names)} folders. Your project keeps all of them.", why="Your choice is ready." if at else "All folders are marked. Go down to change one.", short=f"{len(out)} stay out")]
        rows += [option("=" + n, ("[x] " if n in out else "[ ] ") + clean(n), "Changes the mark. [x] stays out of the copy, [ ] goes into it.", short=f"{count[n]:,} files" if n in count else "") for n in names]
        picked = choose(screen, rows, "q: do not start the copy", start=at)
        if picked is None:
            return None
        if picked == "go":
            choice = "out"
        else:
            out ^= {picked[1:]}
            at = 1 + names.index(picked[1:])
    print()
    return [f"--without={n}" for n in names if n in out] if choice == "out" else []


def card(screen, info, lines):
    """The state of the project in a frame. A bar shows the size of each group of findings."""
    rows, wide = [[]], screen.width() - 5
    full, rest = ("━", "─") if screen.nice else ("#", "-")  # thin, because the bars are below each other
    for text, color in lines:
        if isinstance(color, tuple):
            _, count, top = color
            n = max(1, round(16 * count / top))
            rows.append([(f"{count:>6,}  ", "1"), (full * n, "36"), (rest * (16 - n), "2"), ("  " + clean(text), None)])
        else:
            rows += [[(part, color)] for part in textwrap.wrap(clean(text), wide) or [""]]
    answer = (info["check"] or {}).get("answer")
    return "\n".join(screen.panel([*rows, []], clean(info["name"])[:40], WORDS.get(answer, "NO CHECK YET"), COLORS.get(answer, "36").removeprefix("1;")))


def show_agent(screen, info):
    """The commands for the agent. We do not start it: only a person knows which agent, and which sandbox."""
    copy = info["copy"] if info["copy"] and not info["copy"]["changed"] else None
    folder = copy["folder"] if copy else info["path"]
    rows = [("1  Open a new terminal, and go to the folder:", None), ("     cd " + quote(folder), "1;36"),
            ("2  Start your agent there, in a sandbox. For Claude Code, the command is: claude", None)]
    if copy:
        rows += [("3  Write this first:", None), (f"     Read {copy.get('guide') or 'AGENT-SAFE.md'} first, and keep its rules.", "1;36"), ("4  When the agent is ready, come back here. The tool sees that it worked, and helps you to bring the work back.", None)]
    rows += [("", None), ("Do not start it in the original project: the secrets are there." if copy else "No tool finds each secret, so keep the sandbox.", "33")]
    print("\n".join(screen.panel([[], *([(part, code)] for text, code in rows for part in (textwrap.wrap(text, screen.width() - 5, subsequent_indent="   ") if code != "1;36" else [text]) or [""]), []], "START THE AGENT", "", "32")))
    long = [text.strip() for text, code in rows if code == "1;36" and len(text) > screen.width() - 5]
    if long:
        print("\n  The full command:\n" + "\n".join(long))


def say(folder, what):
    subprocess.run([str(flow.PROGRAM), "note", folder, what], stdin=subprocess.DEVNULL, check=False)


def bring(screen, folder):
    """First the list, then each change, then the files. The best step moves down with the person."""
    seen = False
    if start(["bring-back", folder]) not in (0, 1):
        return False
    while True:
        show = option("show", "See each change", "Shows each line that the agent changed. Nothing is written.", short="line by line")
        write = option("apply", "Write the good files in the project", "Writes the files that the list calls good. The old ones go to a folder beside the project.", short="simple source files only")
        rest = option("all", "Write all files, I looked at them", "Writes also the files that a person must look at first. Settings and programs can be in it.", short="also settings and new files")
        end = option("brought", "I am ready, nothing more to take", "The tool does not ask about this work again. The copy stays.", short="leave the rest in the copy")
        later = option(None, "Later", "Nothing is written. The tool asks again the next time.", short="nothing is lost")
        first, others = (write, [show, rest, end, later]) if seen else (show, [write, rest, end, later])
        first["why"] = "You saw the changes. Take the good ones." if seen else "You must know what the agent did before it goes into your project."
        print()
        choice = choose(screen, [first, *others], "q: later", (guide.TODAY, 3))
        if choice in (None, "brought"):
            if choice:
                say(folder, choice)
            return True
        print()
        code = start(["bring-back", folder, *{"show": ["--show"], "apply": ["--apply"], "all": ["--apply", "--all"]}[choice]])
        if code == 0 and choice != "show" or code not in (0, 1):
            return code == 0
        seen = True


def move(screen, folder, info):
    if start(["move-out", folder]) not in (0, 1):
        return False
    print()
    undo = [option("--undo", "Undo the last move", "Puts the files back as they were.", short="the files as before")] if info.get("moved") else []
    choice = choose(screen, [option("--apply", "Move them out now", "First saves the real values and the old files in the vault. Then changes the files of the list. You can undo it.", why="You saw the plan. First commit or save your own work, so that you can compare.", short=""),
                             option("--all", "See all places for a person", "Shows the full list of places that the tool cannot change safely.", short="the full list"), *undo,
                             option(None, "Later", "Nothing is written.", short="nothing changes")], "q: later", (guide.ALWAYS, 1))
    if not choice:
        return True
    print()
    return start(["move-out", folder, choice]) in (0, 1)


def test(screen, folder):
    print("\n".join(screen.panel([[], [("Open a new terminal, and start your program with the moved secrets:", None)], [("  agent-safe run " + quote(folder) + " -- YOUR COMMAND", "1;36")],
                                  [("For example: -- npm start, or -- docker compose up", "2")], []], "TEST THE PROGRAM", "", "32")))
    print()
    choice = choose(screen, [option(None, "I need more time", "Goes back. The tool asks again the next time.", why="Test it first. Use the parts that need a password or a key.", short=""),
                             option("tested", "It works", "The tool remembers it. Then you check the project again.", short="I tested it"),
                             option("undo", "It does not work: undo the move", "Puts the files back as they were. The values stay in the vault.", short="the files as before")], "q: go back", (guide.ALWAYS, 2))
    if choice == "tested":
        say(folder, "tested")
    elif choice:
        start(["move-out", folder, "--undo"])


def lists(screen, folder, info):
    """The questions that a tool cannot answer. A person sees the text and its code, on a page or here."""
    made, many = False, info["copy"].get("risks") or 0
    if not isinstance(info["copy"].get("asks"), list):
        print("  This copy is from an older version, which could not show the questions well. Make a new copy.")
        input("\n  Enter: go back ")
        return
    while True:
        print()
        page = option("page", "Make the page again" if made else "Open the questions as a page", "Makes one page with the code of each question. You choose a password for it now.", short="in the browser, with a password")
        here_ = option("here", "Answer them here", "Shows one question after the other in this terminal, with its code.", short="no browser needed")
        code = option("code", "Write the answer from the page", "Asks for the short answer that the page shows at its end, such as k7m-ok.", short="the last line of the page")
        first, others = (code, [here_, page]) if made else (page, [here_, code])
        first["why"] = "Answer all questions on the page. At its end, it shows a short answer." if made else f"{many:,} questions wait for you. You see the text and the code around it, so this takes some minutes."
        choice = choose(screen, [first, *others, option(None, "Later", "Goes back. The questions stay.", short="the agent cannot start yet")], "q: later", (guide.TODAY, 1))
        print()
        if choice is None:
            return
        if choice == "page":
            made = start(["review", folder]) == 0 or made
            continue
        words = ["--here"] if choice == "here" else ["--answer=" + input("  The answer: ").strip()]
        if start(["review", folder, *words]) == 0:
            return


def ask_all(screen, some, code):
    """One question after the other. Returns the same answer as the page, or None if the person stops."""
    bad, n = [], 0
    while n < len(some):
        c = some[n]
        rows = [[], [(clean(c["title"]), "1;33")], []]
        rows += [[(part, None)] for part in textwrap.wrap(clean(c["why"]), screen.width() - 5)]
        for file, lines in c["code"]:
            rows += [[], [(clean(file), "2")]]
            rows += [[(f"{number:>6}  ", "2"), (clean(before), None), (clean(mark), "1;30;43"), (clean(behind), None)] for number, before, mark, behind in lines]
        if len(c["files"]) > 1 or not c["code"]:
            rows += [[], *([(clean(f), "2")] for f in c["files"][:6]), *([[(f"and {len(c['files']) - 6} more files", "2")]] if len(c["files"]) > 6 else [])]
        print("\n".join(screen.panel([*rows, []], f"QUESTION {n + 1} OF {len(some)}", "", "33")) + "\n")
        back = [option("back", "Go back one question", "Asks the last question again.")] if n else []
        choice = choose(screen, [option("fine", c["fine"], "Goes to the next question.", short="it stays in the copy"), option("bad", c["bad"], "Changes only the copy. Your project keeps it.", short="not sure? Then choose this"), *back], "q: stop, and keep the questions", start=1)
        print()
        if choice is None:
            return None
        if choice == "back":
            n -= 1
            bad = [b for b in bad if b != n + 1]
            continue
        n += 1
        bad += [n] if choice == "bad" else []
    return "-".join([code, *(map(str, bad) if bad else ["ok"])])


def project(screen, folder):
    """The screen of one project. A person can leave it and come back later: the tool remembers where they were."""
    while True:
        try:
            info = wait(screen, "Look at the project", lambda: flow.ask(folder))
        except Incomplete as err:
            print(f"\n  STOP: {err}")
            input("\n  Enter: go back ")
            return
        plan = guide.advise(info)
        print("\n" + card(screen, info, plan["lines"]) + "\n", flush=True)
        choice = choose(screen, [*plan["items"], option(None, "Go back", "Goes to the first menu. The tool remembers where you were.")], "q to go back", (plan["track"], plan["stage"]))
        if choice in (None, "done"):
            return
        print()
        good = True
        if choice in ("report", "copy", "move") and flow.can_break():
            print(screen.paint("  You came by SSH, without tmux or screen. If the connection breaks, the work stops.\n", "33"))
        if choice == "report":
            good = start(["report", folder, "--quiet-next"]) in (0, 1, 2)  # 2: the next screen says what did not run
        elif choice == "back":
            good = bring(screen, folder)
        elif choice == "move":
            good = move(screen, folder, info)
        elif choice == "decide":
            good = start(["decide", folder]) in (0, 1, 2)  # 2: a part did not run, or this is not a person. The reason is above
            input("\n  Enter: go back to the project ")
        elif choice == "test":
            test(screen, folder)
        elif choice == "lists":
            lists(screen, folder, info)
        elif choice == "agent":
            show_agent(screen, info)
            input("\n  Enter: go back to the project ")
        elif choice == "leftover":
            place = quote(str(Path(folder).parent)) + "/.agent-safe-copy-*"
            print(f"  Is a different copy running now, in another terminal? Then wait for it.\n  If not, look at the folder, and delete it:\n\n    ls -lad {place}\n    rm -r {place}")
            input("\n  Enter: look again ")
        elif choice == "copy":
            without = ask_without(screen, info)
            if without is None:
                continue
            print(screen.paint("  Your project does not change. Ctrl-C stops the work, and leaves nothing.\n", "2"), flush=True)
            code = start(["clean-copy", folder, "--out", str(flow.free_name(Path(folder))), "--leave-out", "--quiet-next", *without])
            good = code in (0, 1)
            if code < 0:
                print("  The program was killed. A folder .agent-safe-copy-... can still be beside the project, with secrets in it.")
        else:
            start(["fix", folder])
        if not good:
            input("\n  This step did not finish. The reason is above. Enter: see what to do now ")


def here():
    """The folder where the person started the tool, if it can be a project."""
    try:
        path, own = Path.cwd().resolve(), Path.home().resolve()
    except (OSError, RuntimeError):
        return None
    if path == Path(path.anchor) or own.is_relative_to(path) or path.is_relative_to(integrity.ROOT):
        return None
    try:  # a folder with only other folders is more often a place for many projects
        with os.scandir(path) as entries:
            return str(path) if any(e.name == ".git" or e.is_file() and e.name[0] != "." for e in entries) else None
    except OSError:
        return None


def first_menu():
    """The projects are here already, so that the most usual way needs one key only."""
    now, old = here(), flow.recent()
    out, known = [], {root: (then, answer) for then, root, answer in old}

    def add(root, name):
        then, answer = known.get(root, (0, None))
        out.append(option("=" + root, name, f"Opens {clean(root)}, and shows the best next step.", short=f"{WORDS.get(answer, '?')}, checked {flow.ago(then)}" if then else "no check yet"))
    if now:
        add(now, f"This folder: {clean(Path(now).name)[:30]}")
    for _, root, _ in old[:3]:
        if root != now:
            add(root, clean(Path(root).name)[:40])
    out.append(option("project", "Choose a project folder" if not out else "A different folder", "Asks for the path. The Tab key completes it.", short="write its path"))
    out[0]["why"] = "You are in this folder now." if now else "This is your last project. The tool remembers where you were." if old else "Start here. The tool looks at the folder, and tells you each next step."
    return [*out, option("doctor", "Examine this tool", "Looks if the setup is correct, and if somebody changed a file.", short="is the setup correct?"),
            option("about", "What does it do?", "Shows what the tool does, and what it cannot do.", short="the full truth, on one screen"), option(None, "Stop", "Ends the tool.")]


def main(folder=None, screen=None):
    screen = screen or live.Screen()

    def stop(*_):  # so that each "finally" gives the terminal back
        raise SystemExit(2)
    for name in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(name, stop)
    try:
        if folder is not None:
            path = Path(folder).resolve()
            if not path.is_dir():
                raise Incomplete("The project folder does not exist.")
            project(screen, str(path))
            return 0
        screen.title(doctor.VERSION, move=True)
        while True:
            choice = choose(screen, first_menu())
            if choice is None:
                return 0
            if choice == "project":
                folder = ask_folder(screen)
                if folder is not None:
                    project(screen, folder)
            elif choice[0] == "=":
                project(screen, choice[1:])
            else:
                print(ABOUT if choice == "about" else "")
                if choice == "doctor":
                    start(["doctor"])
                input("\n  Enter: go back to the menu ")
            screen.title(doctor.VERSION)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
