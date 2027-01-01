"""The screen where a person decides about findings: agent-safe decide PROJECT, without an ID.

- It reads the project again, so that each question is about the files of now.
- The first choice is always "leave it blocked". So a person who only presses Enter accepts nothing.
- Nothing is saved before the last question. Each decision has a name, a reason and an end date.
- It shows the place and the line, but no value that the tool found.
- Only a person may answer. It needs a real terminal, and it stops inside Claude Code. This is a stop sign and not a lock:
  a program that runs as your user can go around it. See docs/LIMITS.md.
"""
import getpass
import os
import sys
import textwrap

from . import live, menu, review
from .core import Incomplete, clean
from .moveout import read

DAYS = 90
SKIP = menu.option(None, "Leave it blocked", "Saves nothing about this finding, and goes to the next one.", short="if you are not sure")
FALSE = menu.option("false-positive", "It is not a secret", "The finding is a false alarm.", short="a false alarm")
REVOKED = menu.option("revoked", "It is cancelled", "The secret was real, and the provider does not accept it any more.", short="you cancelled it at the provider")
DEV = menu.option("dev-only", "It is for tests only", "The value is real, but it gives no access to real data.", short="no access to real data")
REVIEWED = menu.option("reviewed", "I read it, and it is fine", "The file can start a program or give orders, and you accept this.", short="you read the file")
CHOICES = {"secret": [SKIP, FALSE, DEV, REVOKED], "secret-file": [SKIP, FALSE], "secret-file-history": [SKIP, FALSE, REVOKED], "risk": [SKIP, REVIEWED, FALSE]}


def person_only():
    if not all(map(live.is_terminal, (sys.stdin, sys.stdout, sys.stderr))):
        raise Incomplete("Only a person can decide, so this needs a terminal. To decide about one finding, give its ID.")
    if os.environ.get("CLAUDECODE"):
        raise Incomplete("Only a person can decide. This is a terminal of Claude Code. Open your own terminal.")


def line_of(checker, fid, file, number):
    """The line of a finding with a mark in the place of each known value, or "" if the value is not there as plain text."""
    data = read(checker, file) if number else None
    rows = data.decode("utf-8").split("\n") if data else []
    value = checker.value_of.get(fid)
    if not value or number > len(rows) or value not in rows[number - 1]:
        return ""
    row = rows[number - 1]
    for known in sorted(filter(None, checker.value_of.values()), key=len, reverse=True):
        row = row.replace(known, "[hidden]")
    return review.show(row.strip())[:200]


def rows_of(checker, item, wide):
    """What a person must know about one finding, as rows for the frame."""
    rows = [[], [(clean(item["rule"]), "1;33"), ("   certain" if item["sure"] else "   possible", "2")], []]
    rows += [[(part, None)] for part in textwrap.wrap(clean(item["message"]), wide)]
    raw = checker.lines_of.get(item["id"], [])
    now = {(checker.safe_name(f), n): (f, n) for f, n in raw}
    for p in item["places"][:5]:
        where = clean(p["file"]) + (f":{p['line']}" if p.get("line") else "") + (f"   old commit {p['commit'][:10]}" if p.get("commit") else "")
        rows += [[], [(where, "36")]]
        code = "" if p.get("commit") or (p["file"], p.get("line")) not in now else line_of(checker, item["id"], *now[p["file"], p.get("line")])
        rows += [[("  " + part, None)] for part in textwrap.wrap(code, wide - 2)]
    if len(item["places"]) > 5:
        rows += [[], [(f"and {len(item['places']) - 5} more places", "2")]]
    return [*rows, []]


def files(item):
    return {p["file"] for p in item["places"]}


def ask(screen, checker, items):
    """Returns {ID: status}, or None if the person stops."""
    answers, left, count, n = {}, list(items), len(items), 0
    wide = screen.width() - 5
    while left:
        item = left.pop(0)
        n += 1
        print("\n".join(screen.panel(rows_of(checker, item, wide), f"FINDING {n} OF {count}", "", "33")) + "\n", flush=True)
        # "Leave it blocked" and the q key are different: q ends all questions.
        choices = [dict(c, do=c["do"] or "skip") for c in CHOICES[item["kind"]]]
        answer = menu.choose(screen, choices, "q to stop, and to save nothing")
        print()
        if answer is None:
            return None
        if answer == "skip":
            continue
        answers[item["id"]] = answer
        # Only findings with the same rule, in exactly the same files. Their lines are on the screen before the question.
        same = [i for i in left if (i["rule"], i["kind"], i["sure"]) == (item["rule"], item["kind"], item["sure"]) and files(i) == files(item)]
        if same:
            shown = [row for i in same for row in rows_of(checker, i, wide)[4:-1]]
            print("\n".join(screen.panel([*shown, []], f"{len(same)} MORE OF THE SAME TYPE IN THE SAME FILE", "", "33")) + "\n", flush=True)
            more = menu.choose(screen, [menu.option("one", "Ask me about each one", "Goes to the next finding."),
                                        menu.option("all", f"The same answer for these {len(same)}", "Gives each finding in the frame the answer that you gave now.")], "q to stop, and to save nothing")
            print()
            if more is None:
                return None
            if more == "all":
                answers.update({i["id"]: answer for i in same})
                left = [i for i in left if i not in same]
                n += len(same)
    return answers


def main(checker, work):
    """Returns the exit status: 0 if nothing blocks after it, 1 if something still blocks, 2 if the answer is not known."""
    result = checker.run("join")
    work.close()
    screen = live.Screen()
    for p in result["problems"]:
        print(f"  NOT CHECKED  {p}")
    items = [i for i in result["findings"] if i["blocks"]]
    if not items:
        print("  There is no finding to decide about." + (" But a part of the check did not run, so the answer is NOT KNOWN." if result["problems"] else ""))
        return 2 if result["problems"] else 0
    answers = ask(screen, checker, items)
    if not answers:
        print("  Nothing is saved. Each finding still blocks.")
        return 1
    print(f"  You decided about {len(answers)} of {len(items)} findings. Each decision ends after {DAYS} days, or if the value changes.\n")
    user = getpass.getuser()
    owner = clean(input(f"  Your name (Enter: {user}): ")).strip() or user
    reason = clean(input("  Why is this correct? ")).strip()
    if not reason:
        print("\n  A decision needs a reason. Nothing is saved.")
        return 1
    print()
    if menu.choose(screen, [menu.option("no", "Do not save", "Ends here. Each finding still blocks."), menu.option("yes", f"Save {len(answers)} decisions", "These findings do not block any more.")]) != "yes":
        print("\n  Nothing is saved. Each finding still blocks.")
        return 1
    for status in sorted(set(answers.values())):
        checker.decide([fid for fid, s in answers.items() if s == status], status, owner, reason, DAYS)
    rest = len(items) - len(answers)
    print(f"\n  Saved. {rest} findings still block." if rest else "\n  Saved. No finding blocks now." + (" But a part of the check did not run." if result["problems"] else ""))
    return 2 if result["problems"] else 1 if rest else 0
