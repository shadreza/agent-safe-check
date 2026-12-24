#!/usr/bin/env python3
"""Make a practice project that looks like normal client work, and measure what the checker finds in it.

  practice-project.py make FOLDER           a project with fake secrets in the usual places, also in the Git history
  practice-project.py make FOLDER --clean   the same project after a person moved each secret out
  practice-project.py score                 make both in a temporary folder, check them, and show the score
  practice-project.py make FOLDER --hotel   a larger project: a hotel booking system with 40 fake secrets and 15 decoys
  practice-project.py score --hotel         its score. An agent that did not know our rules wrote this project
  practice-project.py exam SCRIPT           the score of a project that a different script makes. Only totals, so it stays blind

A decoy looks like a secret, but it is not one.

The host names look real, because the scanner ignores addresses with example.com.
All secrets are fake and random. This tool makes them at run time, and it never prints one.
The score is honest: it also has plants that a scanner can miss, such as a simple password in a text.
Exit status of "score": 0 no alarm in the clean project and no value in a report, 1 a problem, 2 it did not work.
"""
import argparse
import base64
import json
import os
import secrets
import string
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LETTERS = string.ascii_letters + string.digits


def chars(n, alphabet=LETTERS):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def human():
    """A password that a person can remember. Scanners find these badly."""
    words = ["Sakura", "Tokyo", "Summer", "Coffee", "River", "Orange", "Winter", "Garden"]
    return f"{secrets.choice(words)}{secrets.choice(words)}{secrets.randbelow(9000) + 1000}!"


def private_key():
    body = base64.b64encode(secrets.token_bytes(1190)).decode()
    return "-----BEGIN " + "PRIVATE KEY-----\\n" + "\\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\\n-----END " + "PRIVATE KEY-----\\n"


def jwt():
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part({"sub": chars(12), "role": "service_role", "iat": 1760000000}), chars(43)])


AWS_ID = lambda: "AKIA" + chars(16, string.ascii_uppercase + "234567")  # noqa: E731
# (name, file, line with a secret, the same line after the repair, maker of the fake value)
PLANTS = [
    ("AWS key ID in code", "config/settings.py", 'AWS_ACCESS_KEY_ID = "{}"', 'AWS_REGION = os.environ["AWS_REGION"]', AWS_ID),
    ("AWS secret key in code", "config/settings.py", 'AWS_SECRET_ACCESS_KEY = "{}"', 'BUCKET = os.environ["BUCKET"]', lambda: chars(40)),
    ("session key in code", "config/settings.py", 'SECRET_KEY = "{}"', 'SECRET_KEY = os.environ["SECRET_KEY"]', lambda: chars(50)),
    ("simple password in code", "config/settings.py", 'DB_PASSWORD = "{}"', 'DB_PASSWORD = os.environ["DB_PASSWORD"]', human),
    ("simple default password", "config/settings.py", 'SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "{}")', 'SMTP_PASSWORD = os.environ["SMTP_PASSWORD"]', human),
    ("Stripe live key", "src/payments.js", 'const stripe = require("stripe")("{}");', "const stripe = require(\"stripe\")(process.env.STRIPE_KEY);", lambda: "sk_" + "live_" + chars(99)),
    ("Google key in the web page", "web/src/config.ts", 'export const MAPS_KEY = "{}";', "export const MAPS_KEY = import.meta.env.VITE_MAPS_KEY;", lambda: "AIza" + chars(35)),
    ("service token (JWT)", "web/src/config.ts", 'export const DB_TOKEN = "{}";', "export const DB_URL = import.meta.env.VITE_DB_URL;", jwt),
    ("Slack webhook", "src/notify.py", 'WEBHOOK = "https://hooks.slack.com/services/{}"', 'WEBHOOK = os.environ["SLACK_WEBHOOK"]',
     lambda: f"T{chars(10, string.ascii_uppercase + string.digits)}/B{chars(10, string.ascii_uppercase + string.digits)}/{chars(24)}"),
    ("database address, random password", "src/db.py", 'URL = "postgresql://app:{}@shop-db.c1x2y3.ap-northeast-1.rds.amazonaws.com:5432/shop"', 'URL = os.environ["DATABASE_URL"]', lambda: chars(24)),
    ("database address, simple password", "src/report.py", 'URL = "mysql://report:{}@shop-db.c1x2y3.ap-northeast-1.rds.amazonaws.com/shop"', 'URL = os.environ["REPORT_URL"]', lambda: human().rstrip("!")),
    ("password in compose", "docker-compose.yml", "      POSTGRES_PASSWORD: {}", "      POSTGRES_PASSWORD: ${DB_PASSWORD}", human),
    ("GitHub token in a script", "scripts/deploy.sh", "export GITHUB_TOKEN={}", ': "${GITHUB_TOKEN:?is not set}"', lambda: "ghp_" + chars(36)),
    ("password in a curl command", "scripts/deploy.sh", "curl -u deploy:{} https://ci.shop-internal.net/start", 'curl --netrc-file "$NETRC" https://ci.shop-internal.net/start', human),
    ("SendGrid key in a workflow", ".github/workflows/deploy.yml", "          SENDGRID_API_KEY: {}", "          SENDGRID_API_KEY: ${{ secrets.SENDGRID_API_KEY }}",
     lambda: f"SG.{chars(22)}.{chars(43)}"),
    ("password in the README", "README.md", "Test login: admin / {}", "Test login: ask the project owner.", human),
    ("key in a notebook result", "notebooks/sales.ipynb", '    "client = Client(token=\'{}\')\\n"', '    "client = Client(token=os.environ[\'GITHUB_TOKEN\'])\\n"', lambda: "ghp_" + chars(36)),
    ("Google service account", "config/firebase-admin.json", '  "private_key": "{}",', None, private_key),
    ("Terraform variable", "infra/prod.tfvars", 'db_password = "{}"', None, human),
    ("random password in .env", ".env", "DB_PASSWORD={}", None, lambda: chars(24)),
    ("Stripe key in .env", ".env", "STRIPE_KEY={}", None, lambda: "sk_" + "live_" + chars(99)),
    ("simple password in .env", ".env", "ADMIN_PASSWORD={}", None, human),
]
OLD = [  # deleted from the files, but still in the history
    ("history: AWS key ID in .env.prod", ".env.prod", "AWS_ACCESS_KEY_ID={}", None, AWS_ID),
    ("history: password in .env.prod", ".env.prod", "DB_PASSWORD={}", None, human),
    ("history: GitHub token in code", "src/old_sync.py", 'TOKEN = "{}"', None, lambda: "ghp_" + chars(36)),
]
FRAME = {  # text before and after the planted lines
    "config/settings.py": ("import os\n\nDEBUG = False\n", ""),
    "src/payments.js": ("", "\nmodule.exports = (amount) => stripe.charges.create({ amount, currency: \"jpy\" });\n"),
    "src/notify.py": ("import os\nimport urllib.request\n\n", "\n\ndef notify(data):\n    urllib.request.urlopen(WEBHOOK, data=data)\n"),
    "src/db.py": ("import os\n\n", ""), "src/report.py": ("import os\n\n", ""),
    "docker-compose.yml": ("services:\n  db:\n    image: postgres:17-alpine\n    environment:\n", "    volumes:\n      - data:/var/lib/postgresql/data\nvolumes:\n  data:\n"),
    "scripts/deploy.sh": ("#!/bin/sh\nset -eu\n", ""),
    ".github/workflows/deploy.yml": ("name: deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./scripts/deploy.sh\n        env:\n", ""),
    "README.md": ("# Shop\n\nA practice project. Each secret in it is fake.\n\n", ""),
    "notebooks/sales.ipynb": ('{\n "cells": [{"cell_type": "code", "execution_count": 1, "metadata": {}, "outputs": [], "source": [\n', "   ]}],\n \"metadata\": {}, \"nbformat\": 4, \"nbformat_minor\": 5\n}\n"),
    "config/firebase-admin.json": ('{\n  "type": "service_account",\n  "project_id": "shop-example",\n', '  "client_email": "admin@shop-example.iam.gserviceaccount.com"\n}\n'),
}


def normal_files():
    """Files with no secret, that look a little like secrets. An alarm here is a false alarm."""
    return {
        ".gitignore": ".env\n.env.prod\nnode_modules/\n",
        ".env.example": "DB_PASSWORD=change-me\nSTRIPE_KEY=sk_live_your_key_here\nADMIN_PASSWORD=\n",
        "package.json": '{\n  "name": "shop",\n  "version": "1.0.0",\n  "dependencies": { "stripe": "19.1.0" }\n}\n',
        "package-lock.json": json.dumps({"name": "shop", "lockfileVersion": 3, "packages": {"node_modules/stripe": {
            "version": "19.1.0", "integrity": "sha512-" + base64.b64encode(secrets.token_bytes(64)).decode()}}}, indent=2) + "\n",
        "src/login.py": 'def check(user, password):\n    """Compare the password hash."""\n    return user.verify(password)\n',
        "docs/release.md": f"Release commit: {secrets.token_hex(20)}\nRequest: 6f1c2f0e-6f0a-4c55-9b43-3f4b6c0f9a11\n",
        "app.py": "import os\n\n\ndef database():\n    return os.environ[\"DATABASE_URL\"]\n",
    }


def write(folder, name, text):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def build(plants, clean):
    """The files, and for each plant its name, file, line and value."""
    lines, key = {}, []
    for name, file, bad, good, maker in plants:
        before = FRAME.get(file, ("", ""))[0]
        rows = lines.setdefault(file, [])
        if clean:
            if good is not None:
                rows.append(good)
            continue
        value = maker()
        rows.append(bad.replace("{}", value))
        key.append(dict(name=name, file=file, line=before.count("\n") + len(rows), value=value))
    files = {f: FRAME.get(f, ("", ""))[0] + "\n".join(rows) + "\n" + FRAME.get(f, ("", ""))[1] for f, rows in lines.items() if rows}
    return files, key


def make(folder, clean=False):
    folder = Path(folder)
    if folder.exists() and any(folder.iterdir()):
        raise SystemExit("STOP: the folder is not empty.")
    if folder.resolve().is_relative_to(ROOT):
        raise SystemExit("STOP: make the practice project outside this repository.")
    folder.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TEMPLATE_DIR": ""}
    git = lambda *a: subprocess.run(["git", *a], cwd=folder, env=env, check=True, capture_output=True)  # noqa: E731
    git("init", "-q", "-b", "main")
    git("config", "user.name", "Practice")
    git("config", "user.email", "practice@example.invalid")
    key = []
    if not clean:
        files, key = build(OLD, False)
        for name, text in files.items():
            write(folder, name, text)
        git("add", "-A", "-f")
        git("commit", "-q", "-m", "first version")
        git("rm", "-q", *files)
        git("commit", "-q", "--allow-empty", "-m", "remove old settings")
        for k in key:
            k["old"] = True
    files, new = build(PLANTS, clean)
    for name, text in {**normal_files(), **files}.items():
        write(folder, name, text)
    git("add", "-A")  # .env stays out of Git, as in a normal project
    git("commit", "-q", "-m", "shop")
    return key + new


def check(folder, home):
    run = subprocess.run([str(ROOT / "agent-safe"), "check", str(folder), "--at", "join", "--json"], capture_output=True, text=True,
                         env={"AGENT_SAFE_SCANNER": str(Path.home() / ".local/share/agent-safe/bin/betterleaks"), **os.environ, "AGENT_SAFE_HOME": str(home)})
    if run.returncode not in (0, 1):
        raise SystemExit("STOP: the check did not run fully.")
    return json.loads(run.stdout), run.stdout + run.stderr


def grade(key, result):
    """value: the checker found this line. file: it only blocks the file. missed: no finding."""
    for k in key:
        k["grade"] = "missed"
        for f in result["findings"]:
            for p in f["places"]:
                if p["file"] == k["file"] and bool(p.get("commit")) >= k.get("old", False) and f["blocks"]:
                    if k.get("commit") and not k["commit"].startswith(p["commit"]):
                        continue
                    if p.get("line") == k["line"]:
                        k["grade"] = "value"
                    elif not p.get("line") and k["grade"] == "missed":
                        k["grade"] = "file"
    return key


def make_hotel(folder, script=ROOT / "tools/practice_hotel.py"):
    if Path(folder).resolve().is_relative_to(ROOT):
        raise SystemExit("STOP: make the practice project outside this repository.")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, "-B", str(script), str(folder), f"{tmp}/key"], check=True, stdout=subprocess.DEVNULL)
        key = json.loads(Path(tmp, "key").read_text())
    for k in key["plants"] + key["decoys"]:
        if k["file"] in (None, "(commit message)"):  # an alarm must be in the correct message
            k["where"] = "message"
            k["commit"] = subprocess.run(["git", "log", "--all", "--fixed-strings", f"--grep={k['value']}", "--format=%H"], cwd=folder,
                                         capture_output=True, text=True, check=True).stdout.split()[0]
    for k in key["plants"] + [d for d in key["decoys"] if d.get("where")]:
        k["old"] = k["where"] != "now"
        if k["where"] == "message":
            k["file"] = "(commit message)"
    return key["plants"], key["decoys"]


def score_hotel(script=ROOT / "tools/practice_hotel.py", blind=False):
    with tempfile.TemporaryDirectory() as tmp:
        plants, decoys = make_hotel(Path(tmp) / "hotel", script)
        result, text = check(Path(tmp) / "hotel", Path(tmp) / "home")
    grade(plants, result)
    alarms = [k for k in grade(decoys, result) if k["grade"] != "missed"]
    known = {(k["file"], k["line"]) for k in plants}
    other = [f for f in result["findings"] if f["blocks"] and f["kind"] == "secret" and not any((p["file"], p.get("line")) in known for p in f["places"])]
    for d in ("easy", "medium", "hard"):
        these = [k for k in plants if k["difficulty"] == d]
        print(f"{d}: {sum(k['grade'] != 'missed' for k in these)} of {len(these)} found")
    print(f"Secret alarms on a line with no plant: {len(other)}")
    if blind:  # only the totals, so that the exam stays closed
        print(f"Total: {sum(k['grade'] != 'missed' for k in plants)} of {len(plants)} found. {len(alarms)} of {len(decoys)} decoys give an alarm.")
        return 0
    for f in other:
        print(f"  extra {f['rule']} {f['places'][0]['file']}:{f['places'][0].get('line')}")
    for k in plants:
        shape = "".join("a" if c.islower() else "A" if c.isupper() else "9" if c.isdigit() else c for c in k["value"][:40]) if k["grade"] == "missed" else ""
        print(f"{k['grade']:7} {k['difficulty']:7} {k['where']:8} {k['name']:36} {k['file']}:{k['line']} {shape}")
    print(f"\n{len(plants)} plants: {sum(k['grade'] == 'value' for k in plants)} found by value, "
          f"{sum(k['grade'] == 'file' for k in plants)} only by file name, {sum(k['grade'] == 'missed' for k in plants)} missed.")
    print(f"{len(decoys)} decoys: {len(alarms)} false alarms.", *(f"\n  {k['name']} {k['file']}" for k in alarms))
    shown = sum(k["value"] in text for k in plants)
    print(f"Values shown in the report: {shown}")
    return 1 if shown else 0


def score():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        key = make(tmp / "leaky")
        make(tmp / "clean", clean=True)
        result, text = check(tmp / "leaky", tmp / "home1")
        shown = sum(k["value"] in text for k in key)
        grade(key, result)
        alarms = [f for f in check(tmp / "clean", tmp / "home2")[0]["findings"] if f["blocks"]]
    for k in key:
        print(f"{k['grade']:7} {k['name']:38} {k['file']}:{k['line']}")
    count = {g: sum(k["grade"] == g for k in key) for g in ("value", "file", "missed")}
    print(f"\n{len(key)} plants: {count['value']} found by value, {count['file']} only by file name, {count['missed']} missed.")
    print(f"Clean project: {len(alarms)} false alarms.", *(f"\n  {f['rule']} {f['places'][0]['file']}" for f in alarms))
    print(f"Values shown in the report: {shown}")
    return 1 if alarms or shown else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("folder")
    m.add_argument("--clean", action="store_true")
    m.add_argument("--hotel", action="store_true")
    s = sub.add_parser("score")
    s.add_argument("--hotel", action="store_true")
    e = sub.add_parser("exam", help="score a project that another script makes: SCRIPT FOLDER KEYFILE")
    e.add_argument("script")
    e.add_argument("--open", action="store_true", help="show each plant. After this, the exam is not blind")
    a = ap.parse_args()
    if a.cmd == "exam":
        return score_hotel(Path(a.script).resolve(), not a.open)
    if a.cmd == "score":
        return score_hotel() if a.hotel else score()
    if a.hotel and a.clean:
        ap.error("--hotel has no clean version yet")
    print(f"Made the project with {len(make_hotel(a.folder)[0] if a.hotel else make(a.folder, a.clean))} fake secrets: {a.folder}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
