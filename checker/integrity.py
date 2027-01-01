"""Protect the tool itself: is the scanner the correct program, did somebody change our files, and is the network off?

This finds a changed file. It does not stop a program that already runs as your user: that program can change this file too.
For a check that does not use our code, run "sha256sum -c SHA256SUMS" in this folder.
"""
import ctypes
import hashlib
import os
import platform
import socket
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = Path(__file__).with_name("scanner.sha256")
LIST = ROOT / "SHA256SUMS"
PARTS = ("agent-safe", "agent-safe-sync", "install.sh", "VERSION", "checker/**/*", "ci/**/*")
_locked = False


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pinned(system=None):
    """The fixed hash of the scanner for this system, or None."""
    system = (system or f"{platform.system()}-{platform.machine()}").replace("Linux-arm64", "Linux-aarch64")
    rows = [line.split() for line in PINS.read_text().splitlines() if line and not line.startswith("#")]
    return next((h for h, name in rows if name == system), None)


def scanner_is_correct(path):
    want = pinned()
    return want is not None and sha256(path) == want


def our_files():
    return sorted({p.relative_to(ROOT).as_posix() for part in PARTS for p in ROOT.glob(part)
                   if "__pycache__" not in p.parts})  # also folders: Python loads a folder "rules" before the file rules.py


def make_list():
    return "".join(f"{sha256(ROOT / name)}  {name}\n" for name in our_files() if (ROOT / name).is_file())


def changed_files():
    """Our files that are not the same as in SHA256SUMS, also new and missing ones."""
    try:
        want = {name: h for h, name in (line.split("  ", 1) for line in LIST.read_text().splitlines())}
    except (OSError, ValueError):
        return ["SHA256SUMS"]
    have = {name: sha256(ROOT / name) if (ROOT / name).is_file() else "" for name in our_files()}
    return sorted(name for name in want.keys() | have.keys() if want.get(name) != have.get(name))


def safe_path(project=None):
    """First the folders of the system, so that Git always comes from there if it exists.
    Then PATH, without the parts that a project can control: relative, empty, or in the project."""
    parts = [p for p in ("/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin") if os.path.isdir(p)]
    for part in os.environ.get("PATH", "").split(os.pathsep):
        if part.startswith("/") and not (project and Path(part).resolve().is_relative_to(project)):
            parts.append(part)
    return os.pathsep.join(parts) or "/usr/bin:/bin"


def _cut():
    """Leave the network, for this program and each program that it starts."""
    user, group = os.geteuid(), os.getegid()
    if user == 0:  # root needs no user space of its own, and would lose the files of other users in it
        os.unshare(os.CLONE_NEWNET)
        return
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    for name, text in (("setgroups", "deny"), ("uid_map", f"{user} {user} 1"), ("gid_map", f"{group} {group} 1")):
        with open(f"/proc/self/{name}", "w") as f:
            f.write(text)
    # The new space gives extra rights, for example to read files that are closed for this user. Give them back.
    libc = ctypes.CDLL(None)
    libc.capset((ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)())
    libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS: no program that we start can get more rights


def no_extra_rights():
    if os.geteuid() == 0:
        return True  # root has all rights before, too
    with open("/proc/self/status") as f:
        rights = dict(line.split(":", 1) for line in f if line.startswith("Cap"))
    return all(int(rights[name], 16) == 0 for name in ("CapEff", "CapPrm", "CapInh"))


def network_is_off():
    """True if this program has only the closed "lo" device."""
    with open("/proc/self/net/dev") as f:
        names = [line.split(":")[0].strip() for line in f if ":" in line]
    if names != ["lo"]:
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # an address for documents. It sends nothing
        return False
    except OSError:
        return True


def lock_network():
    """Linux only. The kernel closes the network, so no mistake or bad program in our tool can send data out.
    A child tries it first, because a try that stops in the middle cannot be undone."""
    global _locked
    if _locked or not hasattr(os, "unshare") or platform.system() != "Linux":
        return _locked
    child = os.fork()
    if child == 0:
        code = 1
        try:
            _cut()
            code = 0 if network_is_off() and no_extra_rights() else 1
        finally:
            os._exit(code)
    if os.waitpid(child, 0)[1] != 0:
        return False
    _cut()
    if not no_extra_rights():
        raise RuntimeError("extra rights")  # the child had none, so this must not happen. The check stops
    _locked = network_is_off()
    return _locked


def commit():
    """The Git commit of the tool, if it has one."""
    if not (ROOT / ".git").exists():
        return None
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {"PATH": safe_path()}
    run = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(ROOT), "rev-parse", "--show-toplevel", "--short=12", "HEAD"], env=env, capture_output=True, text=True)
    top, _, number = run.stdout.strip().rpartition("\n")
    return number if number and Path(top).resolve() == ROOT else None  # not the commit of a folder above the tool
