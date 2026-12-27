"""The report in the browser, with a Fix button that makes a clean copy.

The saved report has no script and cannot start a program. So this small server shows the same page with a button.

- It listens on this computer only (127.0.0.1). A person on a different computer uses an SSH tunnel. The page is never open to the network.
- The address in the terminal works one time. It gives the browser a cookie, and each other request needs the cookie.
  If a second program uses the address, the page closes for both, because one of them can be a thief.
- The page has a random path, and the cookie is for this path only. A cookie goes to each port of a computer, so a different server must not get it.
- The browser gets the address from a file that only this user can read, not from its arguments, which other users can see.
- The button must be on our own page. A different website cannot press it.
- The button has no input. It starts one fixed command, "agent-safe clean-copy", for the project of the terminal.
- This program does not read the files of the project. The programs that it starts close their own network first.
"""
import hmac
import html
import http.server
import os
import secrets
import signal
import subprocess
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from . import flow, integrity, live, report
from .core import Incomplete

POLICY = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
KILLED = "The program that made the copy was killed. A folder .agent-safe-copy-... can still be beside the project, with secrets in it. Delete it."


def find_page(checker, info, page=None):
    """The path of the last report of this project."""
    if page:
        path = Path(page).resolve()
        if path.is_relative_to(checker.root):
            raise Incomplete("This report is in the project, so a program of the project can change it. Use a report outside the project.")
    elif info["check"] and info["check"]["page"]:
        path = Path(info["check"]["page"])
    else:
        number = checker.ident("report", checker.root)[:6]
        pages = sorted((Path.home() / "agent-safe-reports").glob(f"*-{number}.html"), key=lambda p: p.stat().st_mtime)
        if not pages:
            raise Incomplete("There is no report of this project. Run agent-safe report first, or use --page.")
        path = pages[-1]
    return path


def read_page(path):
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


def age(info, path):
    """Is the report still true? Only for the last report, because we know nothing about a different file."""
    check, copy = info["check"], info["copy"]
    out = ""
    if check and check["page"] and Path(check["page"]) == path:
        out = f"This report was made {flow.ago(check['time'])}. " + (
            "<b>The project changed after it.</b> The list below can be wrong, so make a new report. The clean copy is still correct, because it reads the project again."
            if check["changed"] else "The project did not change after it, so you do not need a new report.")
    if copy:
        out += f"<br>You made a clean copy {flow.ago(copy['time'])}: <code>{html.escape(copy['folder'])}</code>. " + ("The project changed after it." if copy["changed"] else "The project did not change after it.")
    return f"<p>{out}</p>" if out else ""


class Job:
    """One clean copy. Only one runs at a time."""

    def __init__(self, root, name="", note=""):
        self.root, self.name, self.note, self.lock = root, name, note, threading.Lock()
        self.child, self.code, self.stage, self.lines, self.begin = None, None, "", [], 0

    def running(self):
        return self.child is not None and self.code is None

    def start(self):
        with self.lock:
            if self.running():
                return
            self.code, self.stage, self.lines, self.begin = None, "Start", [], time.monotonic()
            self.child = subprocess.Popen([str(flow.PROGRAM), "clean-copy", str(self.root), "--out", str(flow.free_name(self.root)), "--leave-out", "--plain", "--stages"],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            threading.Thread(target=self.follow, args=(self.child,), daemon=True).start()

    def follow(self, child):
        for line in child.stdout:
            if line.startswith(live.STAGE):
                self.stage = line[len(live.STAGE):].strip()
            else:
                self.lines.append(line.rstrip("\n"))
        code = child.wait()
        if code < 0:
            self.lines.append(KILLED)
        self.note = ""
        self.code = code

    def stop(self):
        with self.lock:
            if self.child and self.child.poll() is None:
                self.child.terminate()  # it deletes the part of the copy that it made
                self.child.wait(60)

    def part(self):
        """The part of the page: the button, the work, or the result."""
        button = "<form method=post action=fix><button>{}</button></form>"
        if self.child is None:
            inside = report.FIX_TEXT + self.note + f"<p class=soft>Project: <code>{html.escape(self.name)}</code></p>" + button.format("Fix: make a clean copy")
        elif self.running():
            inside = (f"<h3>The clean copy is in work</h3><p><b>{html.escape(self.stage)}</b></p><p>Time: {live.clock(time.monotonic() - self.begin)}. "
                      "Your project does not change. The tool also checks the copy, so this takes longer than the report. This page renews itself. Do not close the terminal.</p>")
        else:
            title = {0: "The clean copy is ready", 1: "The clean copy is ready, but a person must read some files first"}.get(self.code, "There is no clean copy")
            inside = f"<h3>{title}</h3><pre class=places tabindex=0 style='max-height:28rem;white-space:pre-wrap'>{html.escape(chr(10).join(self.lines))}</pre>" + button.format("Make a new copy")
        return report.FIX_START + inside + report.FIX_END


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass  # a broken request must not write in the terminal


def server(page, job, ports=(0,)):
    """Returns the server and the address for the browser."""
    once, again, cookie, base = (secrets.token_urlsafe(32) for _ in range(4))
    base, lock = f"/{base}/", threading.Lock()
    now = dict(used=False, closed=False)

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 20
        server_version, sys_version = "agent-safe", ""

        def log_message(self, *_):
            pass

        def parse_request(self):
            return super().parse_request() and self.request_version != "HTTP/0.9"

        def reply(self, code, text="", *more):
            data = text.encode("utf-8", "replace")
            self.send_response(code)
            for name, value in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))), ("Content-Security-Policy", POLICY), ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "same-origin"), ("Connection", "close"), *more):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def has(self, name, value):
            have = [c.strip().partition("=") for c in self.headers.get("Cookie", "").split(";")]
            return any(n == name and hmac.compare_digest(v.encode(), value.encode()) for n, _, v in have)

        def ours(self):
            """Our own address, so that a website with a false name cannot use this server."""
            return self.headers.get_all("Host") == [host] and not now["closed"]

        def do_GET(self):
            if not self.ours():
                return self.reply(403, "Not permitted")
            if hmac.compare_digest(self.path.encode(), f"/open/{once}".encode()):
                return self.first()
            if not self.path.startswith(base) or not self.has(name, cookie):
                return self.reply(403, "Use the address in the terminal.")
            if self.path != base:
                return self.reply(404, "Not found")
            if job.running():  # a small page, because a large report is slow to load each time
                head = page.partition(report.FIX_START if report.FIX_START in page else "<h2>")[0]
                return self.reply(200, head.replace("<head>", "<head><meta http-equiv=refresh content=3>", 1) + job.part() + "<p>The report comes back when the copy is ready.</p></main></body></html>")
            self.reply(200, with_part(page, job.part()))

        def first(self):
            """The address of the terminal. The browser that used it can use it again, because it has a second cookie."""
            with lock:
                new, now["used"] = not now["used"], True
                if not new and not self.has(name, again):
                    now["closed"] = True
                    print("\nSTOP: two different programs used the address. If you did not do this, somebody can read this report.\n"
                          "The page is closed for both. Press Ctrl-C, and start it again.", flush=True)
                    return self.reply(403, "A different program used this address before, so the page is closed. Look at the terminal.")
            # Not a redirect: the browser gives a strict cookie only to a request that starts on our own page.
            page_ = f"<!doctype html><meta charset=utf-8><meta http-equiv=refresh content='0;url={base}'><title>agent-safe</title><a href='{base}'>Open the report</a>"
            self.reply(200, page_, *([("Set-Cookie", f"{name}={cookie}; HttpOnly; SameSite=Strict; Path={base}"),
                                      ("Set-Cookie", f"{name}={again}; HttpOnly; SameSite=Lax; Path=/open/")] if new else []))

        def do_POST(self):
            if not self.ours() or not self.has(name, cookie) or self.headers.get("Origin") != f"http://{host}" or self.path != base + "fix":
                return self.reply(403, "Not permitted")
            try:
                job.start()
            except (Incomplete, OSError):
                return self.reply(500, "The clean copy cannot start. Look at the folder beside the project.")
            self.reply(303, "", ("Location", base))

    web = None
    for port in ports:
        try:
            web = Server(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if web is None:
        raise Incomplete("This port is in use. Give a different one with --port.")
    host = f"127.0.0.1:{web.server_port}"
    name = f"agent-safe-{web.server_port}"
    return web, f"http://{host}/open/{once}"


def door(address):
    """A small file that sends the browser to the address. Only this user can read it. Not in a hidden folder, because some browsers cannot read one."""
    folder = Path.home() / "agent-safe-reports"
    folder.mkdir(mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=folder, prefix="open-", suffix=".html")
    with os.fdopen(fd, "w") as f:
        f.write(f"<!doctype html><meta charset=utf-8><meta http-equiv=refresh content='0;url={address}'><title>agent-safe</title><a href='{address}'>Open the report</a>\n")
    return Path(path)


def main(checker, page=None, browser=True, port=None):
    info = flow.ask(checker.root)
    path = find_page(checker, info, page)
    text = read_page(path)
    far = flow.remote()
    job = Job(checker.root, info["name"], age(info, path))
    ports = (port,) if port else (*range(flow.PORT, flow.PORT + 10), 0) if far else (0,)
    web, address = server(text, job, ports)
    way = None

    def stop(*_):
        raise KeyboardInterrupt
    for sign in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sign, stop)
    try:
        if far:
            print("The browser is on a different computer? Then do this:\n\n"
                  f"  1. On the computer where you sit, open a new terminal. Run this, and keep it open:\n\n       {flow.tunnel(web.server_port)}\n\n"
                  "     If you normally use a short SSH name for this computer, use it in place of the last word.\n\n"
                  f"  2. Open this address in the browser there:\n\n       {address}\n\n"
                  "No browser? Press Ctrl-C, and run: agent-safe open PROJECT. It makes the copy in this terminal.")
        else:
            print(f"The report with the Fix button: {address}")
        print("The address works for one browser only. Ctrl-C stops the page.", flush=True)
        if browser and not far:
            os.environ["PATH"] = integrity.safe_path(checker.root)  # no browser from the project
            os.environ.pop("BROWSER", None)  # it can name a program of the project
            way = door(address)
            threading.Thread(target=webbrowser.open, args=(way.as_uri(),), daemon=True).start()
        web.serve_forever()
    except KeyboardInterrupt:
        for sign in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sign, signal.SIG_IGN)
        print("\nThe page is closed.")
    finally:
        job.stop()
        web.server_close()
        if way:
            way.unlink(missing_ok=True)
    return 0
