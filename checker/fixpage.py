"""The report in the browser, with a Fix button that makes a clean copy.

The saved report has no script and cannot start a program. So this small server shows the same page with a button.

- It listens on this computer only (127.0.0.1), on a random port.
- The address in the terminal works one time. It gives the browser a cookie, and each other request needs the cookie.
  So a different user, who sees the address in the list of programs, cannot read the report later.
- The button must be on our own page. A different website cannot press it.
- The button has no input. It starts one fixed command, "agent-safe clean-copy", for the project of the terminal.
- This program does not read the files of the project. The command that it starts closes its own network first.
"""
import hmac
import html
import http.server
import os
import secrets
import signal
import subprocess
import threading
import time
import webbrowser
from pathlib import Path

from . import integrity, live, report
from .core import Incomplete

PROGRAM = Path(__file__).resolve().parent.parent / "agent-safe"
POLICY = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"


def find_page(checker, page=None):
    """The last report of this project."""
    if page:
        path = Path(page).resolve()
    else:
        number = checker.ident("report", checker.root)[:6]
        pages = sorted((Path.home() / "agent-safe-reports").glob(f"*-{number}.html"), key=lambda p: p.stat().st_mtime)
        if not pages:
            raise Incomplete("There is no report of this project. Run agent-safe report first, or use --page.")
        path = pages[-1]
    text = path.read_text(encoding="utf-8")
    if "<h1>AI safety report: " not in text or "<h2>" not in text:
        raise Incomplete("This file is not a report of agent-safe.")
    return text


def with_part(page, part):
    """Put our part in the page. A name from the project is escaped, so it cannot look like our mark. An old report has no mark."""
    before, mark, rest = page.partition(report.FIX_START)
    if mark:
        return before + part + rest.partition(report.FIX_END)[2]
    before, mark, rest = page.partition("<h2>")
    return before + part + mark + rest


def free_name(root):
    """PROJECT-clean, or PROJECT-clean-2 if it exists."""
    for n in range(1, 1000):
        path = root.with_name(f"{root.name}-clean" + (f"-{n}" if n > 1 else ""))
        if not os.path.lexists(path):
            return path
    raise Incomplete("There are too many copies beside the project.")


class Job:
    """One clean copy. Only one runs at a time."""

    def __init__(self, root):
        self.root, self.lock = root, threading.Lock()
        self.child, self.code, self.stage, self.lines, self.begin = None, None, "", [], 0

    def running(self):
        return self.child is not None and self.code is None

    def start(self):
        with self.lock:
            if self.running():
                return
            self.code, self.stage, self.lines, self.begin = None, "Start", [], time.monotonic()
            self.child = subprocess.Popen([str(PROGRAM), "clean-copy", str(self.root), "--out", str(free_name(self.root)), "--leave-out", "--plain", "--stages"],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            threading.Thread(target=self.follow, args=(self.child,), daemon=True).start()

    def follow(self, child):
        for line in child.stdout:
            if line.startswith(live.STAGE):
                self.stage = line[len(live.STAGE):].strip()
            else:
                self.lines.append(line.rstrip("\n"))
        self.code = child.wait()

    def stop(self):
        with self.lock:
            if self.child and self.child.poll() is None:
                self.child.terminate()  # it deletes the part of the copy that it made
                self.child.wait(60)

    def part(self):
        """The part of the page: the button, the work, or the result."""
        button = "<form method=post action=/fix><button>{}</button></form>"
        if self.child is None:
            inside = report.FIX_TEXT + f"<p class=soft>Project: <code>{html.escape(str(self.root))}</code></p>" + button.format("Fix: make a clean copy")
        elif self.running():
            inside = (f"<h3>The clean copy is in work</h3><p><b>{html.escape(self.stage)}</b></p><p>Time: {live.clock(time.monotonic() - self.begin)}. "
                      "The tool checks the copy several times, so this takes longer than the report. This page renews itself. Do not close the terminal.</p>")
        else:
            title = {0: "The clean copy is ready", 1: "The clean copy is ready, but a person must read some files first"}.get(self.code, "There is no clean copy")
            inside = f"<h3>{title}</h3><pre class=places tabindex=0 style='max-height:28rem;white-space:pre-wrap'>{html.escape(chr(10).join(self.lines))}</pre>" + button.format("Make a new copy")
        return report.FIX_START + inside + report.FIX_END


def server(page, job):
    """Returns the server and the address for the browser."""
    once, cookie = [secrets.token_urlsafe(32)], secrets.token_urlsafe(32)

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 20
        server_version, sys_version = "agent-safe", ""

        def log_message(self, *_):
            pass

        def reply(self, code, text="", **more):
            data = text.encode("utf-8", "replace")
            self.send_response(code)
            for name, value in {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(data)), "Content-Security-Policy": POLICY, "Cache-Control": "no-store",
                                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Connection": "close", **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def known(self):
            """Our own address, so that a website with a false name cannot use this server. And our cookie."""
            if self.headers.get_all("Host") != [host]:
                return False
            have = [c.strip().partition("=") for c in self.headers.get("Cookie", "").split(";")]
            return any(n == name and hmac.compare_digest(v.encode(), cookie.encode()) for n, _, v in have)

        def do_GET(self):
            start = self.path.removeprefix("/open/")
            if self.known():
                if self.path == "/":
                    if job.running():  # a small page, because a large report is slow to load each time
                        head = page.partition(report.FIX_START if report.FIX_START in page else "<h2>")[0]
                        return self.reply(200, head.replace("<head>", "<head><meta http-equiv=refresh content=3>", 1) + job.part() + "<p>The report comes back when the copy is ready.</p></main></body></html>")
                    return self.reply(200, with_part(page, job.part()))
                return self.reply(303, Location="/") if start != self.path else self.reply(404, "Not found")
            with lock:
                good = self.headers.get_all("Host") == [host] and start != self.path and once and hmac.compare_digest(start.encode(), once[0].encode())
                if good:
                    once.clear()
            if good:
                return self.reply(303, Location="/", **{"Set-Cookie": f"{name}={cookie}; HttpOnly; SameSite=Strict; Path=/"})
            self.reply(403, "This address works one time only. Run agent-safe fix again.")

        def do_POST(self):
            if not self.known() or self.headers.get("Origin") != f"http://{host}" or self.path != "/fix":
                return self.reply(403, "Not permitted")
            try:
                job.start()
            except (Incomplete, OSError):
                return self.reply(500, "The clean copy cannot start. Look at the folder beside the project.")
            self.reply(303, Location="/")

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    web.daemon_threads = True
    lock, host = threading.Lock(), f"127.0.0.1:{web.server_port}"
    name = f"agent-safe-{web.server_port}"  # a cookie belongs to the computer, not to the port
    return web, f"http://{host}/open/{once[0]}"


def main(checker, page=None, browser=True):
    text = find_page(checker, page)
    job = Job(checker.root)
    web, address = server(text, job)

    def stop(*_):
        raise KeyboardInterrupt
    for sign in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sign, stop)
    try:
        print(f"The report with the Fix button: {address}\nThis address works one time, on this computer only. Ctrl-C stops the page.", flush=True)
        if browser:
            os.environ["PATH"] = integrity.safe_path(checker.root)  # no browser from the project
            threading.Thread(target=webbrowser.open, args=(address,), daemon=True).start()
        web.serve_forever()
    except KeyboardInterrupt:
        for sign in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sign, signal.SIG_IGN)
        print("\nThe page is closed.")
    finally:
        job.stop()
        web.server_close()
    return 0
