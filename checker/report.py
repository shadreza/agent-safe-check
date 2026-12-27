"""The report of one project: the issues, the resolutions, and the answer to one question: can an AI agent use this project?

The report never has a secret value. It has places, and an ID for each finding.
Names from the project are not trusted: each one is escaped, and the page permits no script and no network.
"""
import csv
import datetime as dt
import io
from html import escape

from . import advice, doctor, integrity

ANSWERS = {
    "yes": ("YES, in the agent room", "The checker found no open issue. Use the agent room, because no checker finds each secret."),
    "person": ("NOT YET: a person must decide", "The checker found no certain secret, but some text looks like one."),
    "no": ("NO", "An agent that works in this project can read secrets, or start a program on the laptop."),
    "unknown": ("NOT KNOWN", "A part of the check did not run. Do not use an AI agent before the check is complete."),
}
LIMITS = ("No scanner finds each secret. In our last blind test, the checker found {score} fake secrets.",
          "The checker does not test if a key works, because a test sends the key out. The owner must test or cancel it at the provider.",
          "The answer is for the project at this time only. Check again after each large change, and for each pull request.")
SCORE = "40 of 50"


def answer(result):
    blocking = [f for f in result["findings"] if f["blocks"]]
    if result["verdict"] == "incomplete":
        return "unknown"
    if not blocking:
        return "yes"
    return "no" if any(f["sure"] for f in blocking) else "person"


def tool():
    """Facts about the tool itself, so that a reader can see which program made the report."""
    return dict(version=doctor.VERSION, commit=integrity.commit(), changed_files=integrity.changed_files(), network_off=integrity._locked)


def proof(r):
    """What the tool did, and what it did not do."""
    e, t = escape, r["tool"]
    rows = "".join(f"<tr><td>{e(w['step'])}<br><span class=soft>{e(w['what'])}</span></td><td>{w['count']:,} {e(w['unit'])}</td><td>{w['seconds']} s</td><td class={'t-yes' if w['complete'] else 't-no'}>{'Complete' if w['complete'] else 'Not complete' if w['ran'] else 'Did not run'}</td></tr>"
                   .replace("<td>0 </td>", "<td></td>") for w in r["work"])
    facts = [f"agent-safe {t['version']}" + (f", commit <code>{e(t['commit'])}</code>" if t["commit"] else ""),
             "The network was off. The system closed it for this program and the scanner. This does not close a socket file on this computer, such as the one of Docker." if t["network_off"] else "<b>The network was not locked on this computer.</b> The tool has no part that sends data, but the system did not enforce it.",
             "The files of the tool are the same as in its list <code>SHA256SUMS</code>." if not t["changed_files"] else f"<b>The files of the tool are not the same as in its list:</b> {e(', '.join(t['changed_files'][:8]))}. If you did not change them, do not trust this report.",
             "The scanner had the correct SHA-256 before each scan. If not, the answer is NOT KNOWN.",
             "The tool only read the project. It did not test a key, because a test sends the key out."]
    return (f"<h2>What the tool did</h2><div class=scroll><table><tr><th>Step</th><th>Count</th><th>Time</th><th>State</th></tr>{rows}</table></div>"
            "<ul>" + "".join(f"<li>{f}</li>" for f in facts) + "</ul>")


def build(result, name):
    """The report as data. --json prints it."""
    blocking = [f for f in result["findings"] if f["blocks"]]
    groups = []
    for key in advice.ORDER:
        found = [f for f in blocking if advice.group_of(f) == key]
        if not found:
            continue
        g = advice.GROUPS[key]
        found.sort(key=lambda f: (not f["sure"], f["places"][0]["file"], f["places"][0].get("line") or 0))
        cancel = sorted({p for f in found if (p := advice.provider(f["rule"]))})
        groups.append(dict(group=key, title=g.title, danger=g.danger, first=g.first, cancel=[dict(provider=n, where=w) for n, w in cancel],
                           options=[dict(o._asdict(), best=i == 0) for i, o in enumerate(g.options)],
                           findings=[dict(f, also_in_history=any(p.get("commit") for p in f["places"]) and key != "history") for f in found]))
    code = answer(result)
    return dict(project=name, date=dt.date.today().isoformat(), answer=code, answer_text=ANSWERS[code][0], reason=ANSWERS[code][1],
                verdict=result["verdict"], problems=result["problems"], not_read=result["not_read"], labels=result.get("labels", []),
                counts=dict(sure=sum(f["sure"] for f in blocking), possible=sum(not f["sure"] for f in blocking),
                            decided=sum(not f["blocks"] and f["severity"] == "block" for f in result["findings"]),
                            notes=sum(f["severity"] == "note" for f in result["findings"])),
                groups=groups, notes=[f for f in result["findings"] if f["severity"] == "note"],
                decided=[f for f in result["findings"] if f["severity"] == "block" and not f["blocks"]],
                limits=[x.format(score=SCORE) for x in LIMITS], work=result.get("work", []), tool=tool())


COLUMNS = ("ID", "Priority", "Project", "Group", "Type", "How sure", "Place", "Where", "More places", "Mask", "Do this first", "Most secure resolution", "Owner", "Response", "Comment")


def sheet(r, old=""):
    """One row for each finding, for a spreadsheet. People fill in the last three columns, and a new table keeps their words."""
    words = {row[0]: row[-3:] for row in csv.reader(io.StringIO(old)) if len(row) == len(COLUMNS)}
    out = io.StringIO()
    write = csv.writer(out, quoting=csv.QUOTE_ALL)
    write.writerow(COLUMNS)
    for g in r["groups"]:
        for f in g["findings"]:
            now = [p for p in f["places"] if not p.get("commit")]
            p = (now or f["places"])[0]
            where_ = "now and history" if now and len(now) < len(f["places"]) else "now" if now else "history only"
            cancel = next((c["where"] for c in g["cancel"] if advice.provider(f["rule"]) and c["provider"] == advice.provider(f["rule"])[0]), g["first"])
            row = [f["id"], "P0" if f["sure"] and now else "P1" if f["sure"] else "P2", r["project"], g["title"], advice.name_of(f["rule"]),
                   "certain" if f["sure"] else "possible", p["file"] + (f":{p['line']}" if p.get("line") else ""), where_, len(f["places"]) - 1, f.get("mask", ""),
                   cancel, g["options"][0]["title"], *words.get(f["id"], ("", "", ""))]
            # A spreadsheet runs a cell that starts like a formula. A file name can do this.
            write.writerow(["'" + c if isinstance(c, str) and c[:1] in tuple("=+-@\t\r\n＝＋－＠") else c for c in row])
    return out.getvalue()


STYLE = """
:root{--bg:#fbfaf7;--card:#fff;--ink:#1d2226;--soft:#5c666e;--line:#dfdcd3;--no:#a8261c;--nobg:#fbeae7;--ask:#7d5200;--askbg:#fdf2d8;--yes:#1c6640;--yesbg:#e5f3ea}
@media(prefers-color-scheme:dark){:root{--bg:#15181a;--card:#1d2124;--ink:#e8e6e0;--soft:#a3abb1;--line:#343a3f;--no:#ff9c8f;--nobg:#3a1d1a;--ask:#f2c566;--askbg:#35290f;--yes:#86d6a8;--yesbg:#173224}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:62rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}h1{font-size:1.15rem;margin:0;font-weight:600}h2{font-size:1.3rem;margin:3rem 0 .75rem}h3{font-size:1.12rem;margin:0 0 .4rem}
p{margin:.4rem 0;max-width:46rem}.soft{color:var(--soft)}.answer{margin:1.25rem 0 1.5rem;padding:1.5rem;border-radius:10px}
.answer strong{display:block;font-size:clamp(1.7rem,5vw,2.5rem);line-height:1.15;margin:.2rem 0 .5rem}
.no{background:var(--nobg)}.no strong,.t-no{color:var(--no)}.person,.unknown{background:var(--askbg)}.person strong,.unknown strong,.t-ask{color:var(--ask)}.yes{background:var(--yesbg)}.yes strong,.t-yes{color:var(--yes)}
.counts{display:flex;flex-wrap:wrap;gap:.5rem 2.25rem;margin:0;padding:0;list-style:none}.counts b{font-size:1.5rem;font-variant-numeric:tabular-nums;margin-right:.4rem}
section.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.4rem;margin:1.1rem 0}
.first{margin:.9rem 0;padding:.7rem .9rem;background:var(--askbg);border-radius:6px;max-width:none}
.scroll{overflow:auto;max-height:36rem}.places{overflow:auto;max-height:13rem;margin:.3rem 0;padding:.4rem .6rem;border:1px solid var(--line);border-radius:6px}
.scroll th{position:sticky;top:0;background:var(--bg)}.card .scroll th{background:var(--card)}
.fixnow{background:var(--card);border:2px solid var(--yes);border-radius:10px;padding:1.2rem 1.4rem;margin:1.5rem 0}.fixnow button{font:inherit;font-weight:600;padding:.6rem 1.2rem;border:0;border-radius:6px;background:var(--yes);color:var(--bg);cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:.92rem;margin:.6rem 0}th,td{text-align:left;vertical-align:top;padding:.5rem .8rem .5rem 0;border-top:1px solid var(--line)}th{color:var(--soft);font-weight:500;border-top:0}
code{font:.88em ui-monospace,monospace;overflow-wrap:anywhere}ol.fix{padding:0;margin:.8rem 0 0;list-style:none}ol.fix li{padding:.8rem 0;border-top:1px solid var(--line)}ol.fix p{margin:.2rem 0}
.best{font-size:.8rem;font-weight:600;color:var(--yes);background:var(--yesbg);padding:.12rem .5rem;border-radius:4px;margin-left:.5rem;white-space:nowrap}
details summary{cursor:pointer;color:var(--soft)}h4{margin:1.3rem 0 0;font-size:.95rem}
@media print{body{background:#fff}.scroll,.places{max-height:none;overflow:visible}section.card{break-inside:avoid}}
"""


def where(place):
    text = place["file"] + (f":{place['line']}" if place.get("line") else "")
    return f"<code>{escape(text)}</code>" + (f" <span class=soft>commit {escape(str(place['commit']))}</span>" if place.get("commit") else "")


def bundles(findings):
    """Findings of the same type in the same folder become one row, if there are four or more."""
    folders = {}
    for f in findings:
        file = f["places"][0]["file"]
        package = advice.VENDOR.search(file)
        folder = file[:package.end()] if package else file.rsplit("/", 1)[0] + "/" if "/" in file else ""
        folders.setdefault((f["rule"], f["sure"], folder), []).append(f)
    for (_, _, folder), same in folders.items():
        if len(same) >= 4:
            yield folder, same
        else:
            yield from ((None, [f]) for f in same)


def box(lines):
    """All lines, in a part of the page that scrolls. A person can also move in it with the keyboard."""
    return f"<div class=places tabindex=0>{'<br>'.join(lines)}</div>"


def places_of(f):
    """Each place. Nothing is left out."""
    lines = [where(p) for p in f["places"]]
    return "<br>".join(lines) if len(lines) <= 4 else f"<span class=soft>{len(lines):,} places</span>" + box(lines)


def table(findings, short=False):
    def row(f):
        sure = "" if short else "<td class=t-no>Certain</td>" if f["sure"] else "<td class=t-ask>Possible</td>"
        value = f"<br><code>{escape(f['mask'])}</code>" if f.get("mask") else ""
        return f"<tr><td>{places_of(f)}</td><td>{escape(advice.name_of(f['rule']))}{value}</td>{sure}<td><code>{f['id']}</code></td></tr>"

    def many(folder, same):
        inside = box(f"{where(p)} <code>{escape(f.get('mask', ''))}</code> <span class=soft>{f['id']}</span>" for f in same for p in f["places"])
        sure = "" if short else "<td class=t-no>Certain</td>" if same[0]["sure"] else "<td class=t-ask>Possible</td>"
        return (f"<tr><td><code>{escape(folder or '(top folder)')}</code><details><summary>{len(same)} findings of this type</summary>{inside}</details></td>"
                f"<td>{escape(advice.name_of(same[0]['rule']))}</td>{sure}<td class=soft>in the list</td></tr>")

    def page(some):
        head = "<tr><th>Place</th><th>Type and mask</th>" + ("" if short else "<th>How sure</th>") + "<th>ID</th></tr>"
        lines = [many(folder, same) if len(same) > 1 else row(same[0]) for folder, same in bundles(some)]
        return f"<div class=scroll tabindex=0><table>{head}{''.join(lines)}</table></div>"
    sure, possible = [f for f in findings if f["sure"]], [f for f in findings if not f["sure"]]
    if short or not (sure and len(possible) > 3):
        return page(sure + possible)
    return page(sure) + f"<details><summary>{len(possible)} possible ones. Examine them after the certain ones</summary>{page(possible)}</details>"


def decision(findings):
    """One command for all possible findings of a group. A person must look at them before."""
    ids = [f["id"] for f in findings if not f["sure"]]
    if len(ids) < 2:
        return ""
    return ("<details><summary>If a person looked at all possible ones, and all are false</summary><p><code>agent-safe decide PROJECT "
            + " ".join(ids) + " --status false-positive --owner NAME --reason \"...\"</code></p></details>")


def blanked_parts(blanked):
    """(the files of the project, the files of packages) with the number of values, sorted by name."""
    rows = sorted(blanked.items())
    return [r for r in rows if not advice.VENDOR.search(r[0])], [r for r in rows if advice.VENDOR.search(r[0])]


def copy_page(r, name):
    """All lists of a clean copy. The names are already without secrets. Like the report, it has no script."""
    e, ours_packages = escape, blanked_parts(r["blanked"])
    code = lambda names: [f"<code>{e(n)}</code>" for n in names]  # noqa: E731
    counted = lambda rows: [f"<code>{e(n)}</code> {c:,}" for n, c in rows]  # noqa: E731
    parts = [("A person must read these files first", "", [f"<code>{e(f)}</code> {e(m)}" for f, m in sorted(r["risks"])]),
             ("Names that stay", "They look like a secret, but the code uses them as the name of a class, function or variable. Look at each place.", [where(dict(file=n, line=line)) for n, line in r["names"]]),
             ("Blanked in the files of the project", "The code can need a change here.", counted(ours_packages[0])),
             ("Files that do not work now", "A mark is in the place of a number or a different form. Give the program a test value.", code(r.get("broken", []))),
             ("Lines where a different scanner can stop", "This tool put them aside: they are labels, or IDs that are public by design. Look at them. If they are fine, accept them in the other scanner.", [where(dict(file=n, line=line)) for n, line in r.get("others", [])]),
             ("Blanked in packages", "This is the code of other people. If a package does not work, install it again in the copy.", counted(ours_packages[1])),
             ("Left out: secret files", "", code(r["left_out"])), ("Left out: files that cannot be cleaned", "", code(r["dirty"])),
             ("Left out, because you chose it", f"{r.get('not_wanted', 0):,} files.", code(r.get("without", []))),
             ("Left out: old history of Git or a similar tool", "", code(r["history"])),
             ("In the copy, but the tool cannot read them fully" if r["closed_stay"] else "Left out: archives that the tool cannot read fully", "", code(r["closed"])),
             ("Left out: files larger than 100 MB", "", code(r["large"])), ("Left out: folders with packages", "Install them again in the copy.", code(r["not_copied"])),
             ("Repositories inside the project", "The tool did not read their old history. It is not in the copy. Check each one as its own project.", code(r["nested"]))]
    body = "".join(f"<h2>{e(title)} ({len(rows):,})</h2>" + (f"<p>{e(text)}</p>" if text else "") + box(rows).replace("class=places", "class=scroll") for title, text, rows in parts if rows)
    return (f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'"><title>Clean copy: {e(name)}</title><style>{STYLE}</style></head><body><main>
<h1>Clean copy: {e(name)}</h1><p class=soft>{dt.date.today().isoformat()}, agent-safe {doctor.VERSION}. This page has no secret values.</p><p>Folder: <code>{e(r['folder'])}</code></p>
<p><b>The old keys still work.</b> Cancel them at the provider.</p>{body}</main></body></html>\n""")


FIX_START, FIX_END = "<section class=fixnow>", "</section>"
FIX_TEXT = ("<h3>Work with an AI agent today</h3><p>Make a clean copy beside the project. Each secret that the tool found is replaced with a mark, such as <code>REDACTED_TACEDRATECART</code>. "
            "Key files, and files that cannot be cleaned, are left out. The copy is a new Git repository without the old history. Your project does not change.</p>"
            "<p><b>The old keys still work.</b> You must also cancel them.</p>")


def fix():
    """The page has no script, so it cannot start a program. "agent-safe fix" shows the same page with a button in this place."""
    return (f"{FIX_START}{FIX_TEXT}<p>On the computer with the project, run <code>agent-safe open PROJECT</code>. It shows the next step, and makes the copy in the terminal. This works over SSH, and also a week later.</p>"
            f"<p>For this page with a <b>Fix</b> button: <code>agent-safe fix PROJECT</code></p>{FIX_END}")


def html(r):
    e = escape
    c = r["counts"]
    out = [f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'"><title>AI safety report: {e(r['project'])}</title><style>{STYLE}</style></head><body><main>
<h1>AI safety report: {e(r['project'])}</h1><p class=soft>{r['date']}, agent-safe {doctor.VERSION}. This report has no secret values. A long key has a mask, such as as...sf. A password is always hidden.</p>
<div class="answer {r['answer']}">Can an AI agent use this project?<strong>{e(r['answer_text'])}</strong><p>{e(r['reason'])}</p></div>
<ul class=counts><li><b>{c['sure']}</b>certain issues</li><li><b>{c['possible']}</b>possible issues</li><li><b>{c['decided']}</b>decided by a person</li><li><b>{c['notes']}</b>notes</li></ul>"""]
    if r["groups"]:
        out.append(fix())
    if r["problems"]:
        out.append("<h2>Not checked</h2><ul>" + "".join(f"<li>{e(p)}</li>" for p in r["problems"]) + "</ul>")
    out.append("<h2>How to get to YES</h2>")
    if r["answer"] == "yes":
        out.append("<ol><li>Start the agent with <code>agent-safe-room</code>.</li><li>Read the change before you apply it.</li><li>Keep the check on each pull request.</li></ol>")
    else:
        steps = [f"<b>{e(g['title'])}</b> ({len(g['findings'])}): {e(g['first'])}" for g in r["groups"]]
        steps.append("For a value that is not a secret, a person records a decision: <code>agent-safe decide PROJECT ID --status false-positive --owner NAME --reason \"...\"</code>")
        steps.append("Make this report again. The answer changes only when each issue is repaired or decided.")
        out.append("<ol>" + "".join(f"<li>{s}</li>" for s in steps) + "</ol>")
    if r["groups"]:
        out.append("<h2>Issues and resolutions</h2>")
    for g in r["groups"]:
        cancel = "".join(f"<br><b>{e(x['provider'])}:</b> {e(x['where'])}" for x in g["cancel"])
        fixes = "".join(f"<li><b>{i}. {e(o['title'])}</b>{'<span class=best>Most secure</span>' if o['best'] else ''}<p>{e(o['how'])}</p><p class=soft>Good: {e(o['good'])} Bad: {e(o['bad'])}</p></li>"
                        for i, o in enumerate(g["options"], 1))
        history = any(f["also_in_history"] for f in g["findings"])
        out.append(f"<section class=card><h3>{e(g['title'])}</h3><p>{e(g['danger'])}</p><p class=first><b>Do this first:</b> {e(g['first'])}{cancel}</p>{table(g['findings'])}{decision(g['findings'])}"
                   + ("<p class=soft>Some of these are also in the Git history. A repair of the file does not remove them there, so you must cancel them.</p>" if history else "")
                   + f"<h4>Then select one resolution</h4><ol class=fix>{fixes}</ol></section>")
    if r["decided"]:
        out.append("<h2>Decided by a person</h2>" + table(r["decided"], True))
    if r["notes"]:
        out.append("<h2>Notes</h2><p>These do not stop the work. A weak password is not a secret, but no real system must use it. A settings file with public values can stay.</p>" + table(r["notes"], True))
    if r.get("work"):
        out.append(proof(r))
    out.append("<h2>Limits of this report</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in r["limits"])
               + (f"<li>Not read, except files in Git: {e(', '.join(r['not_read'])) + '.' if len(r['not_read']) <= 8 else box(map(e, r['not_read']))}</li>" if r["not_read"] else "")
               + (f"<li><details><summary>{len(r['labels'])} texts were put aside, because they are labels or placeholders. Look at the places</summary>"
                  + box(map(where, r["labels"])) + "</details></li>" if r["labels"] else "") + "</ul></main></body></html>\n")
    return "".join(out)
