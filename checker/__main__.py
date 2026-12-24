"""Command line for the checker. Exit status: 0 clean, 1 blocked, 2 incomplete."""
import argparse
import json
import os
import re
import signal
import sys
import tempfile
from pathlib import Path

from . import cleancopy, doctor, report
from .core import HOOK, Checker, Incomplete

EXIT = {"clean": 0, "blocked": 1, "incomplete": 2}


def show(result):
    print(f"Checkpoint: {result['checkpoint']}   Result: {result['verdict'].upper()}")
    for p in result["problems"]:
        print(f"  NOT CHECKED  {p}")
    if result["not_read"]:
        print(f"  Not read, except files in Git: {', '.join(result['not_read'][:8])}"
              + (f" and {len(result['not_read']) - 8} more" if len(result["not_read"]) > 8 else ""))
    if result["labels"]:
        print(f"  Put aside: {len(result['labels'])} texts that are labels, not values. The report shows each place")
    for i in result["findings"]:
        mark = ("BLOCK" if i["sure"] else "ASK  ") if i["blocks"] else "note " if i["severity"] == "note" else "ok   "
        print(f"\n  {mark}  {i['rule']}   {i.get('mask', '')}   id {i['id']}   status {i['status']}   owner {i['owner'] or 'none'}")
        print(f"         {i['message']}")
        for p in i["places"][:5]:
            where = p["file"] + (f":{p['line']}" if p.get("line") else "")
            print(f"         {where}" + (f"  commit {p['commit']}  {p['date']}  {p['author']}" if p.get("commit") else ""))
        if len(i["places"]) > 5:
            print(f"         and {len(i['places']) - 5} more places")


def save(path, text):
    """Write a new file, then move it to its place. This replaces a link, not its target."""
    fd, new = tempfile.mkstemp(dir=path.parent, prefix=".agent-safe-")  # only this user can read it
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(new, path)
    except BaseException:
        os.unlink(new)
        raise


def copy(a):
    def stop(*_):
        raise SystemExit(2)
    for name in (signal.SIGTERM, signal.SIGHUP):  # a closed terminal must not leave a part of a copy
        signal.signal(name, stop)
    r = cleancopy.make(a.project, a.out, a.ref)
    print(f"Clean copy of {r['commit']}: {r['folder']}")
    print(f"  Left out: {len(r['left_out'])} secret files" + "".join(f"\n    {n}" for n in r["left_out"][:30]))
    if r["skipped"]:
        print(f"  Left out: {r['skipped']} links or submodules")
    print(f"  Blanked: {sum(r['blanked'].values())} values. Examine these files, because the code can need a change:" + "".join(f"\n    {n} ({c})" for n, c in sorted(r["blanked"].items())[:50]))
    if r["decided"]:
        print(f"  Not blanked: {r['decided']} values, because a person decided about them")
    print("  The keys still work. Cancel them at the provider.")
    if r["risks"]:
        print("\nNOT YET: the copy has no found secret, but a person must read these files first:")
        for file, message in r["risks"]:
            print(f"    {file}: {message}")
        return 1
    print("\nThe checker found no open issue in the copy. Use it in the agent room, because no checker finds each secret.")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="agent-safe", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check a project at one checkpoint")
    c.add_argument("project")
    c.add_argument("--at", required=True, choices=["join", "room", "agent", "commit", "pr", "night"])
    c.add_argument("--base", help="for --at pr: the branch or commit to compare with")
    c.add_argument("--json", action="store_true")
    c.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    r = sub.add_parser("report", help="check a project fully, and write a page with the issues, the resolutions and the answer for AI agents")
    r.add_argument("project")
    r.add_argument("--out", help="the page (HTML). Default: ~/agent-safe-reports/PROJECT-NUMBER.html")
    r.add_argument("--json", action="store_true", help="print the report as data, and write no page")
    r.add_argument("--csv", action="store_true", help="also write a table for a spreadsheet, beside the page")
    r.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    y = sub.add_parser("clean-copy", help="make a copy for an AI agent: no Git history, no secret files, and each found secret is blanked")
    y.add_argument("project")
    y.add_argument("--out", help="the new folder. Default: PROJECT-clean beside the project")
    y.add_argument("--ref", default="HEAD", help="the branch or commit to copy. Default: HEAD")
    s = sub.add_parser("snapshot", help="record the run-later files before an agent starts")
    s.add_argument("project")
    d = sub.add_parser("decide", help="record a person's decision about one finding")
    d.add_argument("project")
    d.add_argument("id", nargs="+", help="one or more IDs with the same reason")
    d.add_argument("--status", required=True)
    d.add_argument("--owner", required=True)
    d.add_argument("--reason", required=True)
    d.add_argument("--days", type=int, default=90)
    d.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    h = sub.add_parser("install-hook", help="add the commit check to a project")
    h.add_argument("project")
    sub.add_parser("doctor", help="examine the setup")
    ap.add_argument("--version", action="version", version=f"agent-safe {doctor.VERSION}")
    a = ap.parse_args()
    if a.cmd == "doctor":
        return doctor.main()
    if a.cmd == "check" and (a.at == "pr") != bool(a.base):
        ap.error("--base is required with --at pr, and only there")
    try:
        if a.cmd == "clean-copy":
            return copy(a)
        checker = Checker(a.project, getattr(a, "name", None))
        if a.cmd == "check":
            result = checker.run(a.at, a.base)
            print(json.dumps(result, indent=2)) if a.json else show(result)
            return EXIT[result["verdict"]]
        if a.cmd == "report":
            # Only the folder is resolved. If the file is a link, the page replaces the link, not its target.
            wanted = Path(a.out) if a.out else Path.home() / "agent-safe-reports" / f"{checker.ident('report', checker.root)[:6]}.html"
            if not a.out and not a.json:
                wanted.parent.mkdir(mode=0o700, exist_ok=True)
            out = wanted.parent.resolve() / wanted.name
            if a.csv and out.suffix.lower() == ".csv":
                raise Incomplete("--out is the name of the page. The table gets the same name with .csv.")
            if not a.json and (out.is_relative_to(checker.root) or out.is_dir()):
                raise Incomplete("Write the report to a file outside the project. Use --out.")
            result = checker.run("join")
            data = report.build(result, checker.safe_name(checker.root.name))
            if a.json:
                print(json.dumps(data, indent=2))
            else:
                if not a.out:  # the name of the project, without a secret and with normal letters only
                    name = re.sub(r"[^A-Za-z0-9-]+", "-", data["project"]).strip("-")[:40]
                    out = out.with_name(f"{name or 'project'}-{out.name}")
                save(out, report.html(data))
                if a.csv:
                    table = out.with_suffix(".csv")
                    old = table.read_text(encoding="utf-8") if table.is_file() else ""
                    if old:
                        save(out.with_suffix(".old.csv"), old)  # the words of people must not be lost
                    save(table, report.sheet(data, old))
                c = data["counts"]
                print(f"Can an AI agent use this project? {data['answer_text']}\n{c['sure']} certain issues, {c['possible']} possible issues.\nReport: {checker.safe_name(str(out))}")
                if a.csv:
                    print(f"Table:  {checker.safe_name(str(out.with_suffix('.csv')))}")
            return EXIT[result["verdict"]]
        if a.cmd == "snapshot":
            checker.snapshot()
            print("Snapshot saved.")
        elif a.cmd == "decide":
            checker.decide(a.id, a.status, a.owner, a.reason, a.days)
            print("Decision saved.")
        else:
            gd = checker.git_dir()
            if not gd:
                raise Incomplete("Not a Git repository.")
            if checker.hooks_path() is not None:
                raise Incomplete("core.hooksPath is set, so Git does not use .git/hooks. Add the check to that folder by hand.")
            hook = gd / "hooks/pre-commit"
            if hook.parent.is_symlink():
                raise Incomplete("The hooks folder is a link. A person must examine it.")
            if hook.exists() or hook.is_symlink():
                raise Incomplete("A pre-commit hook exists. Add the check to it by hand.")
            hook.parent.mkdir(exist_ok=True)
            hook.write_text(HOOK)
            hook.chmod(0o755)
            print("Commit check installed.")
    except Incomplete as err:
        print(f"STOP: {err}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as err:  # not the text of the error: it can have a name from the project
        print(f"STOP: a file or folder cannot be used ({type(err).__name__}).", file=sys.stderr)
        return 2
    except Exception as err:  # not the text of the error: it can have a value
        print(f"STOP: the program stopped ({type(err).__name__}).", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
