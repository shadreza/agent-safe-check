"""Examine the setup. Exit status: 0 if all parts work, 2 if not."""
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from . import integrity
from .core import Checker, home

VERSION = (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip()


def finds_a_secret():
    """Make a fake secret, and see if the checker finds it. A clean project must stay clean."""
    fake = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    old = os.environ.get("AGENT_SAFE_HOME")
    scanner = os.environ.get("AGENT_SAFE_SCANNER")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["AGENT_SAFE_SCANNER"] = scanner or str(home() / "bin/betterleaks")
        os.environ["AGENT_SAFE_HOME"] = str(Path(tmp) / "home")
        try:
            project = Path(tmp) / "project"
            project.mkdir()
            (project / "a.py").write_text("print(1)\n")
            clean = Checker(project).run("room")["verdict"]
            (project / "a.py").write_text(f"token = '{fake}'\n")
            return clean == "clean" and Checker(project).run("room")["verdict"] == "blocked"
        finally:
            for name, value in (("AGENT_SAFE_HOME", old), ("AGENT_SAFE_SCANNER", scanner)):
                os.environ.pop(name, None)
                if value is not None:
                    os.environ[name] = value


def main():
    off = integrity.lock_network()  # before the scanner starts
    scanner = Path(os.environ.get("AGENT_SAFE_SCANNER") or home() / "bin/betterleaks")
    git = subprocess.run(["git", "--version"], env={**os.environ, "PATH": integrity.safe_path()}, capture_output=True, text=True).stdout.strip() if shutil.which("git") else ""
    tests = [("Python 3.12 or newer", sys.version_info >= (3, 12), "Install a newer Python."),
             ("Git", bool(git), "Install Git."),
             ("The scanner", os.access(scanner, os.X_OK), "Run ./install.sh in the agent-safe-check folder."),
             ("The command agent-safe on the PATH", bool(shutil.which("agent-safe")), "Add ~/.local/bin to your PATH.")]
    if tests[2][1]:
        tests.append(("The scanner has the correct SHA-256", integrity.scanner_is_correct(scanner), "Do not use it. Run ./install.sh, and find out what changed it."))
    if all(ok for _, ok, _ in tests[:3]):
        tests.append(("The checker finds a fake secret", finds_a_secret(), "Install again. If this stays, tell the owner of the tool."))
    changed = integrity.changed_files()
    tests.append(("The files of the tool are the same as in SHA256SUMS", not changed, f"Changed: {', '.join(changed[:8])}. If you did not change them, do not use the tool. Get a new copy."))
    print(f"agent-safe {VERSION}, commit {integrity.commit() or 'not known'}")
    for name, ok, repair in tests:
        print(f"  {'ok  ' if ok else 'FAIL'}  {name}" + ("" if ok else f". {repair}"))
    print("  ok    The network is off during a check" if off else "  note  This system cannot close the network for one program. The tool has no part that sends data")
    return 0 if all(ok for _, ok, _ in tests) else 2
