"""Several readers at the same time, one on each processor. Each one is a copy of this program, so it also has no network.

- All versions of one file go to the same reader, in their order, because the reader skips lines that it saw before.
- The results come back in the order of the work. So the report is the same as with one reader.
- Values go through a pipe in memory, never to the disk.
- If a reader stops, the check is "incomplete".
"""
import collections
import ctypes
import multiprocessing
import os
import signal
import time
from concurrent.futures import ProcessPoolExecutor

from . import judge, rules

IN_WORK = 128_000_000  # not more bytes than this wait in memory
PACK = 400_000  # small files go to a reader in one pack
_seen = {}


def _begin(parent):
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the main program answers to Ctrl-C
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    if os.uname().sysname == "Linux":
        ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG: stop when the main program stops
        if os.getppid() != parent:
            os._exit(1)


def read(name, data, group, seconds):
    """Returns (found, seconds). found is None if the text needed too much time. `group` is for old versions of files."""
    start = time.monotonic()
    old = None
    if group:
        if group not in _seen:
            _seen.clear()
            _seen[group] = {}
    found = []
    try:
        for n, text in enumerate(judge.views(data, rules.must_be_text(name))):
            if group:
                old = _seen[group].setdefault((name, n), set())
            found += [v for v in judge.read(text, name, old, start + seconds) if v not in found]
    except judge.TooSlow:
        found = None
    return found, time.monotonic() - start


def read_many(work):
    return [read(*one) for one in work]


def _ready():
    return True


class Readers:
    """Start this before any thread, because it copies the running program."""

    def __init__(self, count=None):
        self.count = count or max(1, min(8, (os.cpu_count() or 1) * 3 // 4))
        self.load = [0] * self.count
        self.place = {}
        self.waiting = collections.deque()  # [the pack, the number in the pack, size, done]
        self.packs = [dict(work=[], bytes=0, future=None) for _ in range(self.count)]
        self.bytes = 0
        fork = multiprocessing.get_context("fork")
        self.pools = [ProcessPoolExecutor(1, mp_context=fork, initializer=_begin, initargs=(os.getpid(),)) for _ in range(self.count)]
        for pool in self.pools:
            pool._launch_processes()  # all copies first. A copy of a program that already has threads can hang
        for future in [p.submit(_ready) for p in self.pools]:
            future.result(60)

    def give(self, name, data, group, seconds, done):
        """`done` gets the result later, in the order of the calls."""
        key = (group, name)
        if key not in self.place:
            self.place[key] = min(range(self.count), key=self.load.__getitem__)
        at = self.place[key]
        self.load[at] += len(data) + 1000
        pack = self.packs[at]
        self.waiting.append((pack, len(pack["work"]), len(data), done))
        pack["work"].append((name, data, group, seconds))
        pack["bytes"] += len(data) + 2000
        self.bytes += len(data)
        if pack["bytes"] > PACK:
            self._send(at)
        while self.waiting and (self.bytes > IN_WORK or (future := self.waiting[0][0]["future"]) and future.done()):
            self._next()

    def _send(self, at):
        pack = self.packs[at]
        if pack["work"]:
            pack["future"] = self.pools[at].submit(read_many, pack["work"])
            pack["work"] = None
            self.packs[at] = dict(work=[], bytes=0, future=None)

    def _next(self):
        pack, number, size, done = self.waiting.popleft()
        if pack["future"] is None:
            self._send(next(i for i, p in enumerate(self.packs) if p is pack))
        self.bytes -= size
        done(*pack["future"].result()[number])

    def wait(self):
        for at in range(self.count):
            self._send(at)
        while self.waiting:
            self._next()
        self.place.clear()
        self.load = [0] * self.count

    def spread(self, function, names, *args, key=None):
        """Call function(names, *args) for parts of the names, in all readers. Gives each result with its number of names."""
        if key:  # equal files go to the same reader, so that it can remember them
            parts = [[] for _ in range(self.count * 12)]
            for n in names:
                parts[key(n) % len(parts)].append(n)
        else:
            parts = [names[i::self.count * 12] for i in range(self.count * 12)]  # small parts, so that one large file does not stop the count
        futures = [(self.pools[i % self.count].submit(function, part, *args), len(part)) for i, part in enumerate(parts) if part]
        for future, count in futures:
            yield future.result(), count

    def close(self):
        busy = bool(self.waiting)
        self.waiting.clear()
        for pool in self.pools if busy else ():  # stopped in the middle: do not wait for a long text
            for process in list((getattr(pool, "_processes", None) or {}).values()):
                process.kill()
        for pool in self.pools:
            pool.shutdown(wait=True, cancel_futures=True)  # wait, or Python can write an error when the program ends
        self.pools = []


def start():
    """The readers, or None if this system cannot start them. Then one reader does the work."""
    try:
        return Readers()
    except Exception:  # each surprise: work with one reader
        return None
