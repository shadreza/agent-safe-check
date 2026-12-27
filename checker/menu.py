"""The terminal app: a menu for a person, and a screen with the next step for each project. It starts the normal commands and does nothing itself.

- It starts only our own program, with a list of words and without a shell. So a path cannot become a command.
- It asks for a folder only. It never asks for a password or a key.
- It cannot close a finding. That needs "agent-safe decide", with a name and a reason.
"""
import os
import select
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

from . import doctor, flow, live
from .core import Incomplete, clean

WORDS = {"yes": "YES", "person": "NOT YET", "no": "NO", "unknown": "NOT KNOWN"}
COLORS = {"yes": "32", "person": "33", "no": "1;31", "unknown": "35"}
CHOICES = (
    ("Work on a project", "Start here. Check it, clean it, then start the agent", "project"),
    ("Examine this tool", "Is the setup correct? Did somebody change a file?", "doctor"),
    ("What does it do?", "The full truth, on one screen", "about"),
    ("Stop", "", None),
)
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


def choose(screen, choices=CHOICES, last="q to stop"):
    """Select a line with the arrow keys or a number. Returns the third part of the line, or None."""
    import termios
    import tty
    stream, at = sys.stdin.fileno(), 0
    old = termios.tcgetattr(stream)
    wide = max(len(name) for name, _, _ in choices) + 2

    def draw(first=False):
        if not first:
            screen.out.write(f"\x1b[{len(choices) + 2}F\x1b[J")
        for i, (name, text, _) in enumerate(choices):
            on = i == at
            screen.out.write(screen.fit([(("  ❯ " if screen.nice else "  > ") if on else "    ", "1;36"), (f"{i + 1}  {name:<{wide}}", "1;36" if on else None), (text, None if on else "2")]) + "\n")
        screen.out.write("\n" + screen.fit([(f"    Arrow keys or a number, then Enter. {last}", "2")]) + "\n")
        screen.out.flush()
    try:
        tty.setcbreak(stream)
        screen.out.write("\x1b[?25l")
        draw(True)
        while True:
            k = key(stream)
            if k == "stop":
                return None
            if k == "enter":
                return choices[at][2]
            if k in ("up", "down"):
                at = (at + (1 if k == "down" else -1)) % len(choices)
            elif k.isdigit() and 1 <= int(k) <= len(choices):
                at = int(k) - 1
            draw()
    finally:
        termios.tcsetattr(stream, termios.TCSADRAIN, old)
        screen.out.write("\x1b[?25h")
        screen.out.flush()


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
    old = flow.recent()
    if old:
        print("\n  " + screen.paint("Your last projects", "1"))
        for n, (then, root, answer) in enumerate(old, 1):
            print(screen.fit([(f"  {n}  ", "1;36"), (f"{WORDS.get(answer, '?'):<10}", COLORS.get(answer)), (f"{flow.ago(then):<16}", "2"), (clean(root), None)]))
        print("\n  Write a number, or the path of a different folder. The Tab key completes it. Empty: go back")
    else:
        print("\n  Which folder? Write the path. The Tab key completes it. Empty: go back")
    while True:
        text = input("  Path: ").strip()
        if text.isdigit() and 1 <= int(text) <= len(old):
            return old[int(text) - 1][1]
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


def ask_without(info):
    """Which folders does the agent not need? Returns the words for the command. Enter takes the list that is shown."""
    last = (info["copy"] or {}).get("without") or []
    found = [(n, c) for n, c in info.get("leftovers") or [] if n not in last]
    usual = [*last, *(n for n, _ in found)]
    print("  Folders that the agent does not need stay out of the copy. Fewer files are safer and faster, and other scanners do not stop at old build files.")
    if usual:
        print("  These will stay out:")
        for name in last:
            print(f"    {clean(name)}  (as last time)")
        for name, count in found:
            print(f"    {clean(name)}  ({count:,} files)")
        print("  Enter: leave these out. A minus sign: copy all. Or write other paths, with a comma between them")
    else:
        print("  Write their paths with a comma between them. Enter: none")
    text = input("  Leave out: ").strip()
    folders = usual if not text else [] if text == "-" else [t.strip() for t in text.split(",") if t.strip()]
    print()
    return [f"--without={f}" for f in folders]


def steps(info):
    """What is true now, and what can a person do? Returns (lines, choices). The first choice is the best next step."""
    check, copy = info["check"], info["copy"]
    see = ("Look at the report", "In the browser. It also works over SSH", "fix")
    new = ("Make a clean copy", "For the agent, without the found secrets. No browser needed", "copy")
    test = ("Check the project" if not check else "Check again", "The full check. It only reads", "report")
    lines, choices = [], []
    if not check:
        lines.append(("This project has no check yet.", None))
        choices = [test, new]
    else:
        lines.append((f"Last check: {flow.ago(check['time'])}. {WORDS.get(check['answer'], '?')}: {check['sure']:,} certain, {check['possible']:,} possible", COLORS.get(check["answer"])))
        top = max((count for _, count in check["groups"]), default=1)
        lines += [(title, ("bar", count, top)) for title, count in check["groups"][:6]]
        if len(check["groups"]) > 6:
            lines.append((f"and {len(check['groups']) - 6} more groups in the report", "2"))
        lines.append(("", None))
        only_no_git = check["answer"] == "unknown" and not info["git"] and check["problems"] == 1
        if check["changed"]:
            lines.append(("The project or the tool changed after this check, so the list can be wrong.", "33"))
            choices = [test, new, see]
        elif check["answer"] == "unknown" and not only_no_git:
            lines.append(("A part of the check did not run. The report says why. Repair this first.", "33"))
            choices = [see, test, new]
        else:
            lines.append(("Nothing changed after this check. You do not need a new one.", "32"))
            if only_no_git and not check.get("nested"):
                lines.append(("It is NOT KNOWN only because this folder has no Git history. The findings are correct.", "2"))
            choices = [see, new, test] if check["answer"] == "yes" else [new, see, test]
    if check and check.get("nested"):
        n = check["nested"]
        lines.append((f"{n:,} folder{'s' if n > 1 else ''} in this project {'have' if n > 1 else 'has'} an own Git history. This check did not read it, and it can have old secrets. Check each one as its own project. The report names them.", "33"))
    if copy:
        lines += [("", None), (f"Clean copy: {copy['folder']}", "1"), (f"Made {flow.ago(copy['time'])}. " + ("The project or the tool changed after it, or it is from a different commit." if copy["changed"] else "The project did not change after it."), "33" if copy["changed"] else "32")]
        if not copy["changed"]:
            if copy.get("page"):
                lines.append((f"All lists of the copy: {copy['page']}", "2"))
            lines.append(("Next: start the agent in this folder, in a sandbox. " + ("But first a person must read the files and names that the copy listed." if copy.get("risks") else ""), "1"))
            choices = [("Make a new copy", new[1], "copy") if c is new else c for c in sorted(choices, key=lambda c: c is new)]
    if copy and copy.get("back"):
        lines.append(("When the agent is ready: bring its work back. The real values stay in their lines.", "2"))
        choices = [*choices, ("Bring the work back", "Look at what the agent did, then write it in the project", "back")]
    if check and check["answer"] in ("no", "unknown") and check["sure"]:
        lines.append(("The keys in the report still work. Cancel them at the provider. A copy does not do this.", "1;31"))
    if check and check["sure"]:
        choices = [*choices, ("Move the secrets out", "Out of the code, into variables. First only a plan", "move")]
    if info["leftover"]:
        lines.append(("A copy that was not finished is beside the project: .agent-safe-copy-... It can have secrets. Delete it.", "1;31"))
    return lines, [*choices, ("Go back", "", None)]


def card(screen, info, lines):
    """The state of the project in a frame. A bar shows the size of each group of findings."""
    rows, wide = [[], way(screen, info), []], screen.width() - 5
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


def way(screen, info):
    """The four parts of the way: check, clean copy, agent, bring back. As (text, color) parts."""
    check, copy = info["check"], info["copy"]
    done = [bool(check and not check["changed"]), bool(copy and not copy["changed"]), False, False]
    here = 2 if done[1] else 1 if done[0] else 0
    if done[0] and check["answer"] == "yes" and not done[1]:
        here = 2
    yes, now, later, line = "✓●○━" if screen.nice else "x*o-"
    parts = []
    for i, name in enumerate(("Check", "Clean copy", "Agent", "Bring back")):
        parts += [(f" {line * 3} ", "32" if done[i - 1] else "2")] if i else []
        parts.append((f"{yes if done[i] else now if i == here else later} {name}", "32" if done[i] else "1;36" if i == here else "2"))
    return parts


def project(screen, folder):
    """The screen of one project. A person can leave it and come back later: the tool remembers where they were."""
    while True:
        try:
            info = wait(screen, "Look at the project", lambda: flow.ask(folder))
        except Incomplete as err:
            print(f"\n  STOP: {err}")
            input("\n  Enter: go back ")
            return
        lines, choices = steps(info)
        print("\n" + card(screen, info, lines) + "\n", flush=True)
        choice = choose(screen, choices, "q to go back")
        if choice is None:
            return
        print()
        if choice != "fix" and flow.can_break():
            print(screen.paint("  You came by SSH, without tmux or screen. If the connection breaks, the work stops.\n", "33"))
        if choice == "report":
            start(["report", folder, "--quiet-next"])
        elif choice == "back":
            if start(["bring-back", folder]) in (0, 1):
                print("\n  1  See each change    2  Write the good files in the project    Enter: do nothing")
                answer = input("  Number: ").strip()
                if answer in ("1", "2"):
                    print()
                    start(["bring-back", folder, "--show" if answer == "1" else "--apply"])
        elif choice == "move":
            if start(["move-out", folder]) in (0, 1):
                print("\n  1  Do it: change the files of the project    2  See all places for a person    3  Undo the last move    Enter: do nothing")
                answer = input("  Number: ").strip()
                if answer in ("1", "2", "3"):
                    print()
                    start(["move-out", folder, {"1": "--apply", "2": "--all", "3": "--undo"}[answer]])
        elif choice == "copy":
            seconds, last = (info["check"] or {}).get("seconds"), (info["copy"] or {}).get("seconds")
            told = ("Your project does not change. The tool works on a new copy" + (f". The last copy needed {live.clock(last)}" if last else f". One check needed {live.clock(seconds)}. A copy needs about 3 to 6 times as long" if seconds else "") + ". Ctrl-C stops it, and leaves nothing.")
            print("\n".join(screen.paint("  " + line, "2") for line in textwrap.wrap(told, screen.width() - 4)) + "\n", flush=True)
            if start(["clean-copy", folder, "--out", str(flow.free_name(Path(folder))), "--leave-out", "--quiet-next", *ask_without(info)]) < 0:
                print("  The program was killed. A folder .agent-safe-copy-... can still be beside the project, with secrets in it. Delete it.")
        else:
            start(["fix", folder])
        input("\n  Enter: see the next step ")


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
            choice = choose(screen)
            if choice is None:
                return 0
            if choice == "project":
                folder = ask_folder(screen)
                if folder is not None:
                    project(screen, folder)
            else:
                print(ABOUT if choice == "about" else "")
                if choice == "doctor":
                    start(["doctor"])
                input("\n  Enter: go back to the menu ")
            screen.title(doctor.VERSION)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
