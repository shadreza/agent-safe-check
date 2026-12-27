"""The terminal app: a menu for a person. It starts the normal commands and does nothing itself.

- It starts only our own program, with a list of words and without a shell. So a path cannot become a command.
- It asks for a folder only. It never asks for a password or a key.
- It cannot close a finding. That needs "agent-safe decide", with a name and a reason.
"""
import os
import select
import signal
import subprocess
import sys
from pathlib import Path

from . import doctor, live

PROGRAM = Path(__file__).resolve().parent.parent / "agent-safe"
CHOICES = (
    ("Check a project", "Start here. You get the answer and a page with the repairs", "report"),
    ("Make a clean copy", "For an AI agent: no history, and each found secret is blanked", "clean-copy"),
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


def choose(screen):
    """Select a line with the arrow keys or a number."""
    import termios
    import tty
    stream, at = sys.stdin.fileno(), 0
    old = termios.tcgetattr(stream)

    def draw(first=False):
        if not first:
            screen.out.write(f"\x1b[{len(CHOICES) + 2}F\x1b[J")
        for i, (name, text, _) in enumerate(CHOICES):
            on = i == at
            screen.out.write(screen.fit([(("  ❯ " if screen.nice else "  > ") if on else "    ", "1;36"), (f"{i + 1}  {name:<20}", "1;36" if on else None), (text, None if on else "2")]) + "\n")
        screen.out.write("\n" + screen.fit([("    Arrow keys or a number, then Enter. q to stop", "2")]) + "\n")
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
                return CHOICES[at][2]
            if k in ("up", "down"):
                at = (at + (1 if k == "down" else -1)) % len(CHOICES)
            elif k.isdigit() and 1 <= int(k) <= len(CHOICES):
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
    child = subprocess.Popen([str(PROGRAM), *words])
    try:
        return child.wait()
    finally:
        signal.signal(signal.SIGINT, old)
        if child.poll() is None:  # the menu must stop, so the check must stop too
            child.terminate()
            child.wait(30)


def main(screen=None):
    screen = screen or live.Screen()

    def stop(*_):  # so that each "finally" gives the terminal back
        raise SystemExit(2)
    for name in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(name, stop)
    try:
        screen.title(doctor.VERSION, move=True)
        while True:
            choice = choose(screen)
            if choice is None:
                return 0
            if choice == "about":
                print(ABOUT)
            elif choice == "doctor":
                print()
                start(["doctor"])
            else:
                folder = ask_folder(screen)
                if folder is None:
                    screen.title(doctor.VERSION)
                    continue
                print()
                start([choice, folder])
            if choice == "report" and input("\n  Enter: go back to the menu. f, then Enter: open the report with the Fix button ").strip().lower() == "f":
                start(["fix", folder])
            if choice != "report":
                input("\n  Enter: go back to the menu ")
            screen.title(doctor.VERSION)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
