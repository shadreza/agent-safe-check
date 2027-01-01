"""What is the one best thing to do now? This file only thinks: it reads nothing, writes nothing and draws nothing.

advise() gets the state of a project and returns the list of what a person can do. The first item is always the best one, and it is never blocked.
Each item says what Enter does, if the project changes, how long it takes, and what comes after it. So nobody must try a step to know it.
A test walks through all states. It proves that each best step leads to a new state, so that nobody goes in a circle.
"""
from . import flow, live

WORDS = {"yes": "YES", "person": "NOT YET", "no": "NO", "unknown": "NOT KNOWN"}
COLORS = {"yes": "32", "person": "33", "no": "1;31", "unknown": "35"}
SAFE = "Your project does not change."
TODAY = ("Check", "Clean copy", "Agent", "Bring back")  # an agent can work today
ALWAYS = ("Plan", "Move out", "Test", "Check")  # the project itself becomes clean


def item(do, name, what, changes=SAFE, time="", then="", why="", blocked="", skip=""):
    """`blocked`: why this is not possible or not good now. Then Enter does nothing. `skip`: why a person does not need it now. Enter still works."""
    return dict(skip=skip, do=do, name=name, what=what, changes=changes, time=time, then=then, why=why, blocked=blocked)


def about(seconds, usual=""):
    return f"About {live.clock(seconds)}, like the last time" if isinstance(seconds, (int, float)) and seconds > 0 else usual


def only_no_history(info):
    check = info["check"]
    return bool(check and check["answer"] == "unknown" and not info["git"] and check["problems"] == 1)


def best(info):
    """The name of the best step now, and the reason."""
    check, copy = info["check"], info["copy"]
    moved, brought = info.get("moved") or 0, info.get("brought") or 0
    if info["leftover"]:
        return "leftover", "A copy that did not finish is beside the project. It can have secrets, and no new copy can start before it is gone."
    if copy and info.get("worked"):
        return "back", f"Something changed {info['worked']:,} files or folders in the copy. This looks like the work of the agent, and it is not in your project yet."
    if moved and not info.get("tested"):
        return "test", (f"{info['left']:,} places still have a secret, because only a person can change them. The other secrets left the code. " if info.get("left") else "The found secrets left the code. ") + "Only a test shows that the program still works."
    if copy and not copy["changed"] and copy["time"] > max(brought, moved):
        if copy.get("risks") and not info.get("looked"):
            return "lists", f"The copy is ready. {copy['risks']:,} questions are left that only a person can answer."
        return "agent", "The copy is ready, and it is up to date."
    if not check:  # a copy that is up to date had a full check of its own
        return "report", "Nobody knows yet what is in this project. The check finds it, and it only reads."
    if copy and brought >= copy["time"] and brought > moved:
        if check["sure"] and not moved:
            return "move", "The work is back. Now make the project itself clean, and you do not need a copy the next time."
        return "done", "The work of the agent is in your project, and nothing waits for you."
    if check["changed"] and (moved > check["time"] or check["answer"] == "yes" or check["answer"] == "unknown" and not only_no_history(info)):
        return "report", "The project or the tool changed after the last check, so the old answer does not count now."
    if check["answer"] == "yes":
        return "agent", "The check found no open issue."
    if check["answer"] == "unknown" and not only_no_history(info):
        return "fix", "A part of the check did not run, so nobody knows the answer. The report says which part, and why."
    return "copy", ("The project or the tool changed, but you do not need a new check: the copy reads all files again by itself." if check["changed"] else
                    "The project has secrets, and an agent sends what it reads to its provider. In a copy without them, it can work today.")


def items(info, first):
    check, copy = info["check"] or {}, info["copy"] or {}
    copy_time = about(copy.get("seconds"), f"About {live.clock(3 * check['seconds'])} to {live.clock(8 * check['seconds'])}, from the time of the check" if check.get("seconds") else "Some minutes. A very large project can need an hour")
    broken = check.get("answer") == "unknown" and not check.get("changed") and not only_no_history(info)
    no_copy = "First delete the copy that did not finish." if info["leftover"] else "First repair the part of the check that did not run. A copy stops at the same place." if broken else ""
    out = [
        item("report", "Check again" if check else "Check the project", "Reads each file and the Git history, and looks for secrets and traps.", time=about(check.get("seconds"), "Some seconds for a small project, some minutes for a large one"),
             then="You see the answer, and the next step.", skip="" if not check else "A new copy reads all files again, so this only costs time." if check.get("changed") and first == "copy" else "Nothing changed after the last check." if not check.get("changed") else ""),
        item("copy", "Make a new copy" if copy else "Make a clean copy", "Writes a new folder beside the project. Each found secret becomes a mark there.", changes="Your project does not change, so it keeps all real values. No second place gets them.", time=copy_time, then="You look at a short list. Then the agent can start.", blocked=no_copy or ("First bring the work of the agent back." if first == "back" else ""),
             skip="The project did not change after the last copy." if copy and not copy.get("changed") else ""),
    ]
    if copy:
        out.append(item("lists", "Answer the questions", f"Shows {copy.get('risks') or 0:,} texts and files with their code. You say which ones are fine.", time="About " + ("one minute" if (copy.get("risks") or 0) < 6 else f"{(copy.get('risks') or 0) // 5 + 1} minutes"), then="Secrets are blanked at once, and the agent can start. The next copy does not ask again.",
                        blocked="" if copy.get("risks") else "There is no open question."))
    if copy or check.get("answer") == "yes":
        out.append(item("agent", "Start the agent", "Shows the commands to start your agent in the correct folder. The tool does not start it.", changes=SAFE if copy else "The agent works in your project.",
                        then="The agent works. Come back here, and the tool sees what it did." if copy else "The agent works.",
                        blocked="First answer the questions." if copy.get("risks") and not info.get("looked") and first == "lists" else ""))
    if copy.get("back"):
        out.append(item("back", "Bring the work back", "Shows what the agent did, and then asks you.", changes="Your project changes only after a second yes.", time="Some seconds", then="Your project has the new work, with its real values.",
                        blocked="" if info.get("worked") else "Nothing changed in the copy yet. First the agent must work there."))
    if check.get("sure") or info.get("moved"):
        out.append(item("move", "Move the secrets out", "Shows how each secret can leave the code and become a variable, and then asks you. The real values are saved in a vault first.", changes="Your project changes only after a second yes. You can undo it.", time=about(check.get("seconds"), "Like a check"),
                        then="You test the program. After this, the project itself is cleaner, not only a copy."))
    if (check.get("sure") or check.get("possible")) and not info["leftover"] and first != "done":  # the menu has one number key for each step
        out.append(item("decide", "Decide about the findings", "Shows each finding, and asks: a false alarm, a test value, cancelled, or leave it blocked?", time=about(check.get("seconds"), "Like a check") + ", and your answers",
                        then="A finding that you accepted does not block any more."))
    if info.get("moved"):
        out.append(item("test", "Test the program", "Shows the command that starts your program with the moved secrets.", then="You say if it works. If not, you can undo the move."))
    if check:
        out.append(item("fix", "Read the report", "Opens the page in the browser. It also works over SSH.", then="You know each place, and how to repair it. Ctrl-C brings you back here."))
    if first == "done":
        out.append(item("done", "This round is finished", "Goes back to the first menu.", then="Test your project, look at the changes, and commit them. For new work, make a new copy."))
    if info["leftover"]:
        out.append(item("leftover", "Delete the unfinished copy", "Shows the command. You delete it, because a different copy can be running now.", time="Some seconds", then="You can make a new copy."))
    return out


def advise(info):
    """dict(first, why, track, stage, lines, items). The items start with the best one."""
    first, why = best(info)
    some = items(info, first)
    now = next(i for i in some if i["do"] == first)
    now.update(why=why, blocked="", skip="")
    rest = sorted((i for i in some if i is not now), key=lambda i: (bool(i["blocked"]), bool(i["skip"])))
    track = ALWAYS if first in ("move", "test") or first == "report" and info.get("moved") else TODAY
    stage = {"move": 0, "test": 2, "report": 3}[first] if track is ALWAYS else {"report": 0, "fix": 0, "leftover": 1, "copy": 1, "lists": 1, "agent": 2, "back": 3, "done": 3}[first]
    return dict(first=first, why=why, track=track, stage=stage, lines=facts(info), items=[now, *rest])


def facts(info):
    """What is true now, as (text, color) lines. No advice is in here, so that there is only one voice."""
    check, copy, lines = info["check"], info["copy"], []
    if not check:
        return [("No check yet.", None), *([(f"Clean copy, made {flow.ago(copy['time'])}: {copy['folder']}", "33" if copy["changed"] else "32")] if copy else [])]
    lines.append((f"Checked {flow.ago(check['time'])}: {check['sure']:,} certain, {check['possible']:,} possible" + (". Something changed after it" if check["changed"] else ""), "33" if check["changed"] else COLORS.get(check["answer"])))
    top = max((count for _, count in check["groups"]), default=1)
    lines += [(title, ("bar", count, top)) for title, count in check["groups"][:4]]
    if len(check["groups"]) > 4:
        lines.append((f"and {len(check['groups']) - 4} more in the report", "2"))
    if check.get("nested"):
        n = check["nested"]
        lines.append((f"{n:,} folder{'s' if n > 1 else ''} in this project {'have' if n > 1 else 'has'} an own Git history. This check did not read it, and it can have old secrets. Check each one as its own project.", "33"))
    elif only_no_history(info):
        lines.append(("NOT KNOWN is only because this folder has no Git history. The findings are correct.", "2"))
    if copy:
        lines += [("", None), (f"Clean copy, made {flow.ago(copy['time'])}: {copy['folder']}", "33" if copy["changed"] else "32")]
    if check["sure"] and check["answer"] in ("no", "unknown"):
        lines.append(("The found keys still work until you cancel them at the provider.", "1;31"))
    return lines
