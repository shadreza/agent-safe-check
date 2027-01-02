"""Can an AI agent use this project? Start with: agent-safe report PROJECT"""
import argparse
import getpass
import json
import os
import re
import signal
import sys
import tempfile
import time
from pathlib import Path

from . import accept, bringback, cleancopy, doctor, fixpage, flow, integrity, learn, live, menu, moveout, readers, report, review
from .core import HOOK, Checker, Incomplete, clean, home

EXIT = {"clean": 0, "blocked": 1, "incomplete": 2}


HELP = """which command do I need?
  You want a menu                              agent-safe
  You are a person, and you want the answer    agent-safe report PROJECT
  You want the next step for a project         agent-safe open PROJECT
  You want the report with a Fix button        agent-safe fix PROJECT
  You cannot repair everything today           agent-safe clean-copy PROJECT
  A finding is wrong, or its key is cancelled  agent-safe decide PROJECT
  An agent worked in a clean copy              agent-safe bring-back PROJECT
  The secrets must leave the code              agent-safe move-out PROJECT
  Start a program with the moved secrets       agent-safe run PROJECT -- COMMAND
  See which values are set, or set one         agent-safe vault PROJECT [NAME]
  Stop new secrets before each commit          agent-safe install-hook PROJECT
  Something does not work                      agent-safe doctor

"report" and "check --at join" do the same full check. "report" also writes a page with the resolutions.
"check" is for programs and hooks: it gives text or data, and an exit status.

exit status: 0 no open issue, 1 an open issue, 2 the check did not run fully"""


def begin(a, big=True, logo=True):
    """Close the network, then select how to show the work. Only a terminal gets the live view."""
    off = integrity.lock_network()

    def stop(number, _):
        for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):  # a second signal must not stop the clean-up
            signal.signal(name, signal.SIG_IGN)
        raise KeyboardInterrupt if number == signal.SIGINT else SystemExit(2)
    for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):  # a closed terminal must not leave a part of the work on the disk
        signal.signal(name, stop)
    if a.plain or getattr(a, "json", False) or not live.is_terminal(sys.stderr):
        work = live.Stages() if getattr(a, "stages", False) else live.Work()
        work.readers = readers.start() if big else None
        return work
    many = readers.start() if big else None  # before the screen starts its thread
    screen = live.Screen()
    screen.readers = many
    screen.after = {"clean-copy": "look at the list of names, then start the agent in the copy", "report": "read the answer, then make a clean copy for the agent",
                    "bring-back": "look at the list, then write the good files in the project"}.get(a.cmd, "")
    try:
        screen.past = flow.times(Checker(a.project), a.cmd == "clean-copy")
    except Incomplete:
        pass  # the check says what is wrong
    screen.name = {"move-out": "MOVE THE SECRETS OUT", "bring-back": "BRING THE WORK BACK", "clean-copy": "MAKE A CLEAN COPY", "report": "CHECK THE PROJECT", "decide": "DECIDE ABOUT THE FINDINGS"}.get(a.cmd, "agent-safe")
    changed = integrity.changed_files()
    facts = [(True, "Reads only", "It does not change your project, and it starts no program of it"),
             (True, "Network off", "The system closed it for this program and the scanner") if off else
             (None, "Network", "This system cannot lock it. The tool has no part that sends data"),
             (True, "No values", "You see counts and masks only. The full key is never shown or saved"),
             (True, "Own files", f"The same as in SHA256SUMS. Commit {integrity.commit() or 'not known'}") if not changed else
             (False, "Own files", f"CHANGED: {', '.join(changed[:3])}. If you did not do this, stop now")]
    screen.open(doctor.VERSION, facts if big and logo or changed else facts[:2] if big else facts[1:2], logo=big and logo)
    return screen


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


def look(a):
    """The questions of the last clean copy: make the closed page, ask them here, or take the answer."""
    checker = Checker(a.project)
    data = flow.load(checker)
    last = data.get("copy") or {}
    asks, folder = last.get("asks"), last.get("folder")
    if not isinstance(asks, list) or not folder or not Path(folder).is_dir():
        raise Incomplete("There is no clean copy with questions. Version 0.21.0 or later must make it.")
    if not asks:
        flow.note(checker, "looked")
        print("There is no question. The copy is ready.")
        return 0
    code = review.code_of(checker, asks, folder, last.get("time"))
    if a.here:
        a.answer = menu.ask_all(live.Screen(), review.cards(checker, folder, asks), code)
        if not a.answer:
            print("  Nothing changed. The questions wait for you.")
            return 1
    if a.answer:
        bad = review.parse(a.answer, code, len(asks))
        if bad is None:
            raise Incomplete(f"This is not an answer for these questions. It starts with {code}, for example {code}-ok or {code}-2-5.")
        known, answers = bringback.load_list(checker, folder), checker._json("answers.json")
        for n, q in enumerate(asks, 1):
            if q["kind"] == "name":
                answers[q["id"]] = "secret" if n in bad else "fine"
            else:
                answers.update({checker.ident("fine", q["id"], os.fsencode(f)): "out" if n in bad else "fine" for f in q["files"]})
        checker._save("answers.json", answers)
        changed, out, new = cleancopy.answer(a.project, folder, asks, bad, known)
        bringback.save_list(checker, folder, new)
        flow.remember(checker, copy={**last, "asks": [], "risks": 0, "time": int(time.time())}, looked=time.time() + 1)
        print(f"Thank you. {len(asks) - len(bad)} are fine." + (f" Blanked in {len(changed)} files. {len(out)} files are out of the copy." if bad else "") + "\nThe tool remembers your answers for the next copy. The copy is ready for the agent.")
        return 0
    if not sys.stdin.isatty():
        raise Incomplete("The page needs a password from a person. Start this in a terminal.")
    print("  The page shows code of your project. A password closes it. Only you know it, and the tool does not save it.\n")
    password = review.new_password()
    old = Path(last["page"]) if last.get("page") else None
    rest = re.search(r"(?s)<main>(.*)</main>", old.read_text("utf-8")).group(1) if old and old.is_file() else ""
    name = checker.safe_name(checker.root.name)
    out = Path.home() / "agent-safe-reports" / f"{re.sub(r'[^A-Za-z0-9-]+', '-', name).strip('-')[:40] or 'project'}-{checker.ident('report', checker.root)[:6]}-review.html"
    if out.parent.resolve().is_relative_to(checker.root):
        raise Incomplete("The folder for the page is in the project.")
    out.parent.mkdir(mode=0o700, exist_ok=True)
    save(out, review.page(name, review.body(code, name, review.cards(checker, folder, asks), last.get("libraries") or {}, rest), password, report.STYLE))
    print(f"  The page is ready: {checker.safe_name(str(out))}")
    if (far := flow.fetch(out)):
        print(f"\n  The browser is on a different computer? Run this there, and then open the file:\n\n    {far}")
    return 0


def copy(a, work):
    team = os.environ.get("AGENT_SAFE_TEAM_KEY")
    checker = Checker(a.project)
    if team:
        os.environ["AGENT_SAFE_TEAM_KEY"] = team  # the first checker removes it, and the copy needs it
    work.doing("Look at the state of the project")
    mark = flow.mark(checker) if a.ref == "HEAD" else ""  # before the copy: a change during the work must count as a change. A copy of an old commit is never "up to date"
    begin_ = time.monotonic()
    r = cleancopy.make(a.project, a.out, a.ref, work, a.leave_out, a.without, a.fresh)
    seconds = round(time.monotonic() - begin_)
    checker.values = r.pop("values")
    folder = flow.safe_path(checker, r.pop("place"))
    page = None
    if live.is_terminal(sys.stdout):  # thousands of lines push the answer out of a terminal, so all lists go to a page
        name = re.sub(r"[^A-Za-z0-9-]+", "-", checker.safe_name(checker.root.name)).strip("-")[:40] or "project"
        page = Path.home() / "agent-safe-reports" / f"{name}-{checker.ident('report', checker.root)[:6]}-copy.html"  # not the end of a report, because "fix" looks for that
        if page.resolve().is_relative_to(checker.root):
            page = None
        else:
            page.parent.mkdir(mode=0o700, exist_ok=True)
            save(page, report.copy_page(r, checker.safe_name(checker.root.name)))
    if folder:
        copies = flow.load(checker).get("copies")
        copies = {**(copies if isinstance(copies, dict) else {}), folder: dict(guide=r["guide"])}
        bringback.save_list(checker, folder, r["first"])
        parts = [round(t[2], 1) for t in work.tasks()] if isinstance(work, live.Screen) else None
        steps = {}
        for s in work.done:
            row = steps.setdefault(s["key"], [s["key"], 0, 0, 0])
            row[1:] = [row[1] + 1, row[2] + s["count"], round(row[3] + s["seconds"], 1)]
        flow.remember(checker, copies=dict(list(copies.items())[-20:]), copy=dict(asks=r["asks"], libraries=r["libraries"], guide=r["guide"], parts=parts, steps=list(steps.values()), rounds=r["rounds"], version=doctor.VERSION, back=True, time=int(time.time()), folder=folder, mark=mark, risks=len(r["asks"]), seconds=seconds, without=a.without if all(checker.safe_name(w) == w for w in a.without) else [], page=flow.safe_path(checker, page) if page else None))
    work.finish()
    work.close()

    def listed(lines, most=5):
        """All lines for a program or the page with the button. A person in a terminal gets the first ones, and the page."""
        lines = list(lines)
        some = lines[:most] if page and len(lines) > most + 1 else lines
        return "".join(f"\n    {n}" for n in some) + (f"\n    and {len(lines) - len(some):,} more, on the page" if len(some) < len(lines) else "")
    print(f"Clean copy of {r['commit'] or 'the files on the disk'}: {r['folder']}")
    print(f"  Left out: {len(r['left_out'])} secret files" + listed(r["left_out"]))
    if r["settings"]:
        print(f"  Settings files with all names, and a mark for each value: {len(r['settings'])}" + listed(r["settings"]))
    print(f"  The agent must read {r['guide']} first. It says what each mark is")
    for names, what in ((r["dirty"], "files that cannot be cleaned"), (r["history"], "files with the old history of Git or a similar tool. The tool did not read it"),
                        ([] if r["closed_stay"] else r["closed"], "archives that the tool cannot read fully, or that have old history"), (r["large"], "files larger than 100 MB. The tool cannot read them"), (r["not_copied"], "folders with packages. Install them again in the copy")):
        if names:
            print(f"  Left out: {len(names)} {what}" + listed(names))
    if r["without"]:
        print(f"  Left out: {r['not_wanted']:,} files, because you chose it" + listed(r["without"]))
    if r["skipped"]:
        print(f"  Left out: {r['skipped']} links, submodules, or files of a Git store")
    if r["nested"]:
        print(f"  Not read: the old history of {len(r['nested'])} repositories in the project. It is not in the copy" + listed(r["nested"]))
    if r["closed_stay"] and r["closed"]:
        print(f"  IN THE COPY, but the tool cannot read them fully: {len(r['closed'])} archives. A person must examine them, or use --leave-out" + listed(r["closed"]))
    if r["not_text"]:
        print(f"  In the copy: {r['not_text']} files that are not text, such as pictures and PDF files. The tool can miss a secret in them")
    ours, packages = report.blanked_parts(r["blanked"])
    print(f"  Blanked: {sum(c for _, c in ours):,} values in {len(ours):,} files of the project. Examine these files, because the code can need a change:" + listed(f"{n} ({c})" for n, c in ours))
    if packages:
        print(f"  Blanked: {sum(c for _, c in packages):,} values in {len(packages):,} files of packages (code of other people). If a package does not work, install it again in the copy:" + listed(f"{n} ({c})" for n, c in packages))
    if r["broken"]:
        print(f"  Do not work now, because a mark is in the place of a number or a different form: {len(r['broken']):,} files" + listed(r["broken"]))
    if r["others"]:
        print(f"  A different scanner can stop at {len(r['others']):,} lines. This tool put them aside, because they are labels or public IDs. Look at them, and accept them there:" + listed(f"{n}:{line}" for n, line in r["others"]))
    if r["decided"]:
        print(f"  Not blanked: {r['decided']} values, because a person decided about them")
    print("  The keys still work. Cancel them at the provider.")
    if page and isinstance(work, live.Screen):
        ready = not (r["risks"] or r["names"])
        code = "32" if ready else "33"
        numbers = [(sum(r["blanked"].values()), "values blanked", "36"), (len(r["left_out"]) + len(r["dirty"]) + len(r["large"]), "files left out", "36"),
                   (len(r["asks"]), "questions for you", "33" if r["asks"] else "32"), (sum(r["libraries"].values()), "names of libraries, no question", "2")]
        end = "\n".join(work.panel([[], *([(f"{n:>8,}", "1;" + c), (f"  {text}", None)] for n, text, c in numbers), [], [("What now", "1")], *([(f"  {n}  ", "36"), (text, None)] for n, text in enumerate((
                                       ("Answer the questions: agent-safe review PROJECT" if r["asks"] else "Nothing waits for you. The copy is ready"), "Start the agent in this folder, in a sandbox. It reads " + r["guide"], "Bring its work back: agent-safe bring-back PROJECT",
                                       "Cancel the old keys at the provider. They still work"), 1)), []],
                                   "CLEAN COPY", ("READY" if ready else "NOT YET: A PERSON MUST LOOK"), code))
    else:
        end = ""
    if r["names"]:
        print(f"  Not blanked: {len(r['names']):,} texts that look like a secret, but the code uses them as the name of a class, function or variable. A person must look at them. Best: agent-safe review PROJECT"
              + listed(n + (f":{line}" if line else "") for n, line in r["names"]))
    if page:
        print(f"\nAll lists: {checker.safe_name(str(page))}")
    if r["risks"] or r["names"]:
        print("\nNOT YET: the copy has no certain secret, but a person must read " + ("these files first:" if r["risks"] else "the places of these names first."))
        by = {}
        for file, message in r["risks"]:
            by.setdefault(message, []).append(file)
        for message, files in by.items():
            print(f"  {message}" + listed(sorted(files)))
        print("\n" + end if end else "", end="\n" if end else "")
        return 1
    print("\n" + end if end else "", end="\n" if end else "")
    print("\nThe checker found no open issue in the copy. Use it in the agent room, because no checker finds each secret.")
    return 0


def move(a, work):
    """Show how the secrets can leave the code. With --apply, do it. The values go to the vault, outside of the project."""
    checker = Checker(a.project, work=work)
    if a.undo:
        files, stay = moveout.undo(checker)
        if not stay:
            checker._save(flow.FILE, {k: v for k, v in flow.load(checker).items() if k not in ("moved", "tested", "left")})
        work.close()
        print(f"Back as before: {len(files)} files." + "".join(f"\n    {checker.safe_name(n)}" for n in files))
        if stay:
            print(f"Not changed: {len(stay)} files, because they changed after the move, or their old form is not there:" + "".join(f"\n    {checker.safe_name(n)}" for n in stay))
        print("The values are still in the vault.")
        return 1 if stay else 0
    data = flow.load(checker)
    items, wanted, person, packages, envs = moveout.plan(checker, moveout.values(moveout.folder(checker)), a.possible)
    checker.values |= set(wanted.values())
    checker.prepare_hiding()
    name_ = lambda n: checker.hide(clean(n))  # noqa: E731
    now = moveout.fingerprint(items)
    late = a.apply and data.get("move") != now
    checker._save(flow.FILE, {**flow.load(checker), "move": now})
    place = moveout.apply(checker, items, wanted, envs) if a.apply and not late and items else None
    if place:
        checker._save(flow.FILE, {**flow.load(checker), "left": len(person) + packages})
        flow.note(checker, "moved")
    work.close()
    print(f"{'Moved' if place else 'Can move'} out of the project: {sum(i['count'] for i in items):,} lines in {len(items):,} files" + (f", with {len(wanted):,} variables" if items else ""))
    for i in items:
        print(f"    {name_(i['name'])} ({i['count']})")
    if wanted and items:
        print("  Variables: " + ", ".join(sorted(wanted)[:40]) + (f" and {len(wanted) - 40} more" if len(wanted) > 40 else ""))
    if envs:
        print(f"  {len(envs)} settings files go to docker compose (env_file). Their secret lines go to a second file in the vault, and compose reads both. The public lines stay.")
    if person:
        print(f"\n  A person must change these places: {len(person):,}")
        by = {}
        for file, line, why in person:
            by.setdefault(why, []).append(name_(file) + (f":{line}" if line else ""))
        for why, rows in sorted(by.items(), key=lambda x: -len(x[1])):
            print(f"  - {why[0].upper() + why[1:]}:" + "".join(f"\n      {r}" for r in (rows if a.all else rows[:8])) + (f"\n      and {len(rows) - 8:,} more. See all: --all" if len(rows) > 8 and not a.all else ""))
    if packages:
        print(f"\n  Not changed: {packages:,} places in packages (code of other people). An update of the package deletes a change there.")
    if place:
        print(f"""
The values are in the vault, outside of the project. Only your user can read it: {place}
Start your program with them:  agent-safe run PROJECT -- COMMAND
Go back:                       agent-safe move-out PROJECT --undo

- Test the program now. Then look at the changes, and commit them.""" + ("""
- Start docker compose with "agent-safe run" too. A server, or a person of your team, needs an own folder with these files, and SECRETS_DIR must have its path.""" if envs else "") + """
- THE OLD SECRETS STILL WORK, and they can be in the Git history. Make new ones at the provider, and put them in the vault.
- The names that the program needs are in agent-safe.names. Commit this file. On a second computer: agent-safe vault PROJECT NAME
- An agent that runs as your user can read the vault. Use a sandbox, or give the vault to a different user: sudo tools/lock-vault.sh""")
    elif items:
        print(("\nThe project or the plan changed after the last list, so nothing was written. " if late else "\nNothing was written. ") + "Read the list. Then: agent-safe move-out PROJECT --apply" + (" --possible" if a.possible else ""))
    else:
        print("\nThere is nothing that this tool can move.")
    return 1 if person or not place and items else 0


def back(a, work):
    """Show what the agent did in a clean copy. With --apply, write it in the project."""
    checker = Checker(a.project, work=work)
    data = flow.load(checker)
    folder = str(Path(a.copy).resolve()) if a.copy else (data.get("copy") or {}).get("folder")
    known = (data.get("copies") or {}).get(folder)
    if not isinstance(known, dict) or not Path(folder).is_dir():
        raise Incomplete("There is no clean copy of this project that can come back. Version 0.16.0 or later must make it.")
    items = bringback.plan(checker.root, folder, bringback.load_list(checker, folder), str(known.get("guide")), work)
    print_ = bringback.fingerprint(items)
    if a.apply and data.get("shown") != print_:
        a.apply, late = False, True
    else:
        late = False
    checker._save(flow.FILE, {**flow.load(checker), "shown": print_})
    good = [i for i in items if bringback.simple(i)]
    rest = [i for i in items if not i["problem"] and i not in good]
    bad = [i for i in items if i["problem"]]
    chosen = good + rest if a.all else good
    work.finish()
    work.close()
    print(f"The work in {clean(folder)}: {len(items)} files")
    if a.show:
        for i in items:
            if not i["problem"]:
                print(f"\n=== {clean(i['name'])}")
                print("\n".join(bringback.difference(i)))
        print()
    word = {"changed": "changed", "new": "new    ", "deleted": "deleted"}
    if good:
        print(f"  Good to go back: {len(good)}" + "".join(f"\n    {word[i['what']]}  {clean(i['name'])}" for i in good))
    if rest:
        print(f"  A person must look first: {len(rest)}")
        for i in rest:
            why = i["why"] + ([f"a secret is in or beside line {', '.join(map(str, i['lines'][:5]))}{' and more' if len(i['lines']) > 5 else ''}. If it has a mark, put the real value there"] if i["lines"] else [])
            print(f"    {word[i['what']]}  {clean(i['name'])}: {'; '.join(why)}")
    if bad:
        print(f"  Cannot go back: {len(bad)}" + "".join(f"\n    {word[i['what']]}  {clean(i['name'])}: {i['problem']}" for i in bad))
    if late:
        print("\nNothing was written: this list is new, or it changed after you saw it. Read it, then use --apply again.")
    elif not a.apply:
        print("\nNothing was written. " + ("See each change: --show. Write the good files in the project: --apply. Also the ones that a person looked at: --apply --all" if items else "The agent changed nothing."))
    elif chosen:
        keep = bringback.apply(checker.root, chosen)
        print(f"\nWritten in the project: {len(chosen)} files. Lines that the agent did not change have their real values.")
        if keep:
            print(f"The old files are in {checker.safe_name(str(keep))}. They can have secrets. Delete this folder when all is good.")
    else:
        print("\nNothing was written, because no file can go back without a person.")
    if not items or a.apply and chosen and not bad and (a.all or not rest):
        flow.note(checker, "brought")  # nothing is left, so the menu does not ask again
    return 1 if late or bad or (rest and not (a.all and a.apply)) or any(i["lines"] for i in chosen if a.apply) else 0


def vault(a):
    """List the names, or set one value. It never shows a value."""
    checker = Checker(a.project)
    if not a.name:
        have = moveout.values(moveout.folder(checker))
        names = list(dict.fromkeys([*moveout.listed_names(checker.root), *have]))
        for name in names:
            print(f"  {'set    ' if name in have else 'MISSING'}  {name}")
        if not names:
            print("  This project needs no value yet. To move its secrets out: agent-safe move-out PROJECT")
        return 0 if all(n in have for n in names) else 1
    moveout.person_only()
    if not all(map(live.is_terminal, (sys.stdin, sys.stdout, sys.stderr))):
        raise Incomplete("Only a person can set a value, and this needs a terminal.")
    moveout.set_value(checker, a.name, getpass.getpass(f"  Value of {clean(a.name)} (you do not see it): "))
    print("  Saved in the vault.")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="agent-safe", description=__doc__, epilog=HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", metavar="COMMAND")
    r = sub.add_parser("report", help="START HERE. The full check, and a page with the answer, the issues and the resolutions")
    y = sub.add_parser("clean-copy", help="make a copy for an AI agent: no Git history, no secret files, and each found secret is blanked")
    c = sub.add_parser("check", help="for programs and hooks: the check at one checkpoint, without a page")
    c.add_argument("project")
    c.add_argument("--at", required=True, choices=["join", "room", "agent", "commit", "pr", "night"])
    c.add_argument("--base", help="for --at pr: the branch or commit to compare with")
    c.add_argument("--json", action="store_true")
    c.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    r.add_argument("project")
    r.add_argument("--out", help="the page (HTML). Default: ~/agent-safe-reports/PROJECT-NUMBER.html")
    r.add_argument("--json", action="store_true", help="print the report as data, and write no page")
    r.add_argument("--quiet-next", action="store_true", help=argparse.SUPPRESS)  # for the menu, which shows the next step itself
    r.add_argument("--csv", action="store_true", help="also write a table for a spreadsheet, beside the page")
    r.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    y.add_argument("project")
    y.add_argument("--out", help="the new folder. Default: PROJECT-clean beside the project")
    y.add_argument("--ref", default="HEAD", help="the branch or commit to copy. Default: HEAD")
    y.add_argument("--leave-out", action="store_true", help="if a file cannot be cleaned, leave it out of the copy. Without this, there is no copy")
    y.add_argument("--without", action="append", default=[], metavar="FOLDER", help="leave out a folder or file that the agent does not need, such as app/tmp. You can use it more than one time")
    for command in (r, y):
        command.add_argument("--fresh", action="store_true", help="read each file again, also the ones that did not change after the last check")
    y.add_argument("--quiet-next", action="store_true", help=argparse.SUPPRESS)  # for the menu
    y.add_argument("--stages", action="store_true", help=argparse.SUPPRESS)  # for the page with the button
    x = sub.add_parser("fix", help="open the last report in the browser, with a button that makes a clean copy")
    x.add_argument("project")
    x.add_argument("--page", help="the report, if it is not in ~/agent-safe-reports")
    x.add_argument("--no-browser", action="store_true", help="only print the address")
    x.add_argument("--port", type=int, help="a fixed port on this computer, for example for an SSH tunnel")
    o = sub.add_parser("open", help="where are we with this project, and what is the next step? For a person, in the terminal, also over SSH")
    o.add_argument("project")
    z = sub.add_parser("state")  # for the menu and the page. No help text, so it is not in the list
    z.add_argument("project")
    q = sub.add_parser("review", help="the questions of the last clean copy that only a person can answer: a page with a password, or here in the terminal")
    q.add_argument("project")
    q.add_argument("--here", action="store_true", help="ask in the terminal, and make no page")
    q.add_argument("--answer", help="the answer that the page shows at its end, such as k7m-ok or k7m-2-5")
    w = sub.add_parser("note")  # for the menu: a person says that a step is done
    w.add_argument("project")
    w.add_argument("what", choices=["looked", "tested", "brought"])
    b = sub.add_parser("bring-back", help="bring the work of an agent from a clean copy back to the project. The real values stay in their lines")
    b.add_argument("project")
    b.add_argument("--copy", help="the clean copy. Default: the last one")
    b.add_argument("--show", action="store_true", help="show each change")
    b.add_argument("--apply", action="store_true", help="write the good files in the project. The old ones go to a folder beside it")
    b.add_argument("--all", action="store_true", help="with --apply: also the files that a person must look at first")
    v = sub.add_parser("move-out", help="move the secrets out of the code: each one becomes an environment variable, and its value goes to a vault outside of the project. Without --apply, it only shows the plan")
    v.add_argument("project")
    v.add_argument("--apply", action="store_true", help="write the changes that the last list showed")
    v.add_argument("--undo", action="store_true", help="put the files of the last move back as they were")
    v.add_argument("--possible", action="store_true", help="also the texts that only look like a secret")
    v.add_argument("--all", action="store_true", help="show each place that a person must change")
    u = sub.add_parser("run", help="start a program with the values of the vault: agent-safe run PROJECT -- COMMAND")
    u.add_argument("project")
    u.add_argument("command", nargs=argparse.REMAINDER)
    k = sub.add_parser("vault", help="which values does this project need, and which are set here? With a NAME: set one value, with hidden typing")
    k.add_argument("project")
    k.add_argument("name", nargs="?")
    m = sub.add_parser("times", help="how long did each part of the last check and copy take? Numbers only, no names")
    m.add_argument("project")
    s = sub.add_parser("snapshot", help="record the run-later files before an agent starts")
    s.add_argument("project")
    d = sub.add_parser("decide", help="a person decides about the findings, one after the other. With an ID: record one decision")
    d.add_argument("project")
    d.add_argument("id", nargs="*", help="one or more IDs with the same reason. Without an ID, the tool shows each finding and asks")
    d.add_argument("--status")
    d.add_argument("--owner")
    d.add_argument("--reason")
    d.add_argument("--days", type=int, default=90)
    d.add_argument("--name", help="project name in the team decision folder (AGENT_SAFE_TEAM_DIR)")
    e = sub.add_parser("lessons", help="what your decisions say about the rules of this tool. Numbers only: no names, paths or values")
    e.add_argument("project", nargs="?", help="with --json: also what you said before about the same forms in this project")
    e.add_argument("--json", action="store_true", help="print the lessons as data")
    h = sub.add_parser("install-hook", help="add the commit check to a project")
    h.add_argument("project")
    sub.add_parser("doctor", help="examine the setup")
    ap.add_argument("--version", action="version", version=f"agent-safe {doctor.VERSION}")
    for command in (c, r, y, b, v):
        command.add_argument("--plain", action="store_true", help="no live view and no colors")
    a = ap.parse_args()
    if not a.cmd:
        if all(map(live.is_terminal, (sys.stdin, sys.stdout, sys.stderr))):
            return menu.main()
        ap.print_help()
        return 2
    if a.cmd == "open" and not all(map(live.is_terminal, (sys.stdin, sys.stdout, sys.stderr))):
        ap.error("open needs a terminal. For a program, use report or clean-copy")
    if a.cmd == "decide" and a.id and None in (a.status, a.owner, a.reason):
        ap.error("with an ID, decide needs --status, --owner and --reason")
    if a.cmd == "decide" and not a.id and (a.status or a.owner or a.reason):
        ap.error("--status, --owner and --reason need an ID. Without an ID, the tool asks for them")
    if a.cmd == "doctor":
        return doctor.main()
    if a.cmd == "check" and (a.at == "pr") != bool(a.base):
        ap.error("--base is required with --at pr, and only there")
    work = live.Work()
    try:
        if a.cmd == "open":
            return menu.main(a.project)
        if a.cmd == "state":
            integrity.lock_network()
            print(json.dumps(flow.state(Checker(a.project))))
            return 0
        if a.cmd == "review":
            integrity.lock_network()
            return look(a)
        if a.cmd == "note":
            flow.note(Checker(a.project), a.what)
            return 0
        if a.cmd == "lessons":
            integrity.lock_network()
            if a.json:
                shapes = Checker(a.project)._json(learn.SHAPES) if a.project else {}
                print(json.dumps(dict(rules=learn.rows(home()), hints=learn.hints(home(), shapes)), indent=2))
            else:
                print(learn.show(home()))
            return 0
        if a.cmd == "times":
            print("\n".join(flow.show_times(Checker(a.project))))
            return 0
        if a.cmd == "vault":
            integrity.lock_network()
            return vault(a)
        if a.cmd == "run":
            command = a.command[1:] if a.command[:1] == ["--"] else a.command
            if not command:
                raise Incomplete("Write the program behind --, for example: agent-safe run PROJECT -- npm start")
            moveout.run(Checker(a.project), command)
        if a.cmd == "decide" and not a.id:
            accept.person_only()
            a.plain = False
            work = begin(a, logo=False)
            return accept.main(Checker(a.project, a.name, work=work), work)
        if a.cmd in ("clean-copy", "check", "report", "bring-back", "move-out"):
            work = begin(a, big=a.cmd not in ("bring-back", "move-out") and (a.cmd != "check" or a.at in ("join", "night")), logo=not getattr(a, "quiet_next", False))  # the menu showed the logo before
        if a.cmd == "clean-copy":
            return copy(a, work)
        if a.cmd == "bring-back":
            return back(a, work)
        if a.cmd == "move-out":
            return move(a, work)
        checker = Checker(a.project, getattr(a, "name", None), work=work)
        if a.cmd == "fix":
            return fixpage.main(checker, a.page, not a.no_browser, a.port)
        if a.cmd == "check":
            result = checker.run(a.at, a.base)
            work.close()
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
            work.doing("Look at the state of the project")
            mark = None if a.json else flow.mark(checker)  # before the check: a change during the check must count as a change
            if not a.fresh:
                checker.use_memory()
            result = checker.run("join")
            checker.save_memory()
            work.doing("Write the report")
            data = report.build(result, checker.safe_name(checker.root.name))
            work.finish()
            work.close()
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
                flow.remember(checker, check=dict(time=int(time.time()), answer=data["answer"], sure=c["sure"], possible=c["possible"], page=flow.safe_path(checker, out), mark=mark,
                                                  seconds=round(sum(w["seconds"] for w in data["work"])), version=doctor.VERSION, nested=len(checker.nested), steps={s["key"]: round(s["seconds"], 1) for s in work.done}, problems=len(data["problems"]), groups=[[g["title"], len(g["findings"])] for g in data["groups"]]))
                if isinstance(work, live.Screen) and live.is_terminal(sys.stdout):
                    told = [f"{c['sure']} certain, {c['possible']} possible. {c['decided']} decided by a person, {c['notes']} notes."]
                    told += [f"{len(g['findings']):>5}  {g['title']}" for g in data["groups"]]
                    told += [f"NOT CHECKED: {p}" for p in data["problems"][:3]]
                    work.answer(data["answer"], data["answer_text"], told)
                    work.advice(data["groups"])
                    if not a.quiet_next:  # the menu has only one voice
                        print({"yes": "\nNext:   start the agent in a sandbox. No tool finds each secret.", "unknown": "\nNext:   make a clean copy for the agent. Only the Git history is missing here." if not checker.git_dir() and len(result["problems"]) == 1 else "\nNext:   read why a part did not run. Then check again.",
                           "person": "\nNext:   open the report. A person looks at each possible issue. It has the repairs too."}.get(data["answer"], "\nNext:   open the report. For each group it has the repairs, the most secure one first."))
                else:
                    print(f"Can an AI agent use this project? {data['answer_text']}\n{c['sure']} certain issues, {c['possible']} possible issues.")
                if checker.reused:
                    print(f"{checker.reused:,} files are the same as in an earlier check that found nothing in them, so they were not read again. To read all: --fresh")
                print(f"Report: {checker.safe_name(str(out))}")
                if not a.quiet_next:
                    print("Next:   agent-safe open PROJECT shows the next step, now or later. It works over SSH too")
                if a.csv:
                    print(f"Table:  {checker.safe_name(str(out.with_suffix('.csv')))}")
            return EXIT[result["verdict"]]
        if a.cmd == "snapshot":
            integrity.lock_network()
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
    except KeyboardInterrupt:
        work.close()
        print("STOP: you stopped the check. There is no answer.", file=sys.stderr)
        return 2
    except Incomplete as err:
        work.close()
        print(f"STOP: {err}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as err:  # not the text of the error: it can have a name from the project
        work.close()
        print(f"STOP: a file or folder cannot be used ({type(err).__name__}).", file=sys.stderr)
        return 2
    except Exception as err:  # not the text of the error: it can have a value
        work.close()
        print(f"STOP: the program stopped ({type(err).__name__}).", file=sys.stderr)
        return 2
    finally:
        work.close()  # also after a signal, so that the cursor comes back
    return 0


if __name__ == "__main__":
    sys.exit(main())
