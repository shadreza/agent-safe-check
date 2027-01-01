"""What the decisions of a person teach. It counts only the FORM of a finding: the rule, the kind of file, and the place.
It never saves a value, a name, a path, a project or an ID in the list of lessons.

The lessons change no answer. A finding blocks until a person decides about it, also if the same form was a false alarm
a hundred times. The lessons only help people: to decide faster, and to see which rule of this tool needs a repair."""
import json
import os
import re

FILE = "lessons.json"  # in the folder of the tool, for all projects of this computer
SHAPES = "shapes.json"  # in the folder of one project: ID -> form
WRONG = ("false-positive", "dev-only")  # the person says: this must not stop an agent
# Only these endings. A different ending can be a name.
ENDINGS = set("bash c cfg cjs conf cpp cs css csv dart env ex go gradle graphql h hcl htm html ini ipynb java js json jsx kt less lock lua md mdx mjs php pl "
              "plist properties proto ps1 py rb rs rst sass scala scss sh sql svelte swift tf toml ts tsx txt vue xml yaml yml zsh".split())
TEST = re.compile(r"/(tests?|__tests__|specs?|fixtures|e2e|cypress|mocks?)/|/(test_[^/]*|conftest\.py)$|[._-](test|spec)\.[a-z]+$")
TEXT = re.compile(r"/(messages|locales?|i18n|lang|translations)/")
DOCS = re.compile(r"/docs?/|\.(md|mdx|rst|html?|txt)$")
ENOUGH = 5  # from this number of false alarms of one form, a person looks at the rule


def place_of(name):
    p = "/" + name.lower()
    return "test" if TEST.search(p) else "text" if TEXT.search(p) else "docs" if DOCS.search(p) else "code"


def form(item):
    """The form of a finding, such as "generic-password|py|test|certain". Nothing of the project is in it."""
    first = next((p for p in item["places"] if not p.get("commit")), item["places"][0] if item["places"] else {})
    name = first.get("file") or ""
    end = name.rsplit(".", 1)[-1].lower() if "." in name.rsplit("/", 1)[-1] else ""
    where = "history" if first.get("commit") else place_of(name)
    rule = item["rule"] if re.fullmatch(r"[a-z0-9-]{1,60}", item["rule"] or "") else "other"
    return "|".join((rule, end if end in ENDINGS else "other", where, "certain" if item["sure"] else "possible"))


def load(home):
    """{form: {status: number}}. A damaged file is an empty list: the lessons are a help, and no answer depends on them."""
    try:
        data = json.loads((home / FILE).read_text("utf-8"))
        return {str(k): {str(s): int(n) for s, n in v.items() if int(n) > 0} for k, v in data.items() if k.count("|") == 3}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def remember(home, forms, status, before):
    """Count new decisions. forms: {ID: form}. before: {ID: old status}. The same decision again counts one time only."""
    data = load(home)
    for fid, name in forms.items():
        old = before.get(fid)
        if old == status:
            continue
        row = data.setdefault(name, {})
        if old and row.get(old):
            row[old] -= 1  # the person changed the decision
        row[status] = row.get(status, 0) + 1
    temp = home / f"{FILE}.{os.getpid()}.tmp"
    temp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", "utf-8")
    temp.replace(home / FILE)


def rows(home):
    """One row for each form, the most false alarms first."""
    out = []
    for name, n in load(home).items():
        rule, end, where, sure = name.split("|")
        wrong = sum(n.get(s, 0) for s in WRONG)
        real = n.get("revoked", 0)
        if n:
            out.append(dict(rule=rule, ending=end, place=where, sure=sure == "certain", false_alarms=wrong, real=real, reviewed=n.get("reviewed", 0),
                            look=wrong >= ENOUGH and not real))
    return sorted(out, key=lambda r: (-r["false_alarms"], r["rule"], r["ending"], r["place"]))


def hints(home, shapes):
    """For each open finding of a project: what did a person say about the same form before? {ID: {status: number}}"""
    known = load(home)
    return {fid: known[name] for fid, name in shapes.items() if known.get(name)}


def show(home):
    table = rows(home)
    if not table:
        return "No lessons yet. They come from your decisions."
    out = ["What your decisions say about the rules of this tool. There is no name, path or value in this list.", "",
           f"  {'false alarm':>11}  {'real':>4}  rule, kind of file, place"]
    for r in table:
        out.append(f"  {r['false_alarms']:>11}  {r['real']:>4}  {r['rule']}, {r['ending']}, {r['place']}, {'certain' if r['sure'] else 'possible'}" + ("   <- look at this rule" if r["look"] else ""))
    if any(r["look"] for r in table):
        out += ["", "Look at a marked rule: add the form of the text to NORMAL in tests/test_judge.py, repair checker/judge.py, and run the exams.",
                "This tool does not change its rules by itself."]
    return "\n".join(out)
