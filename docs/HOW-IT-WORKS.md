# How it works

## The idea

Two guards stand at one door.

- **Guard 1 knows shapes.** It is [Betterleaks](https://github.com/betterleaks/betterleaks), a known scanner. It knows that `ghp_...` is a GitHub key.
- **Guard 2 knows sentences.** It is our own reader. It understands "the login is admin / ...", a table with a password column, or a password in a command.

Then a judge looks at each finding: is it certain, possible, weak, or only a label?

```mermaid
flowchart LR
    P[Project] --> F[Files, history, commit messages, names]
    F --> S[Scanner: shapes]
    F --> R[Reader: context]
    F --> K[Rules: secret files, files that start programs, hidden orders]
    S --> J[Judge]
    R --> J
    K --> D
    J --> D[Decisions of people]
    D --> A[Answer and report]
    D --> C[Clean copy]
```

## The live view is honest

1. **Each number is a real count.** The tool counts the files before it reads them. A test makes sure that the count at the end is equal to the total.
2. **No count, no percentage.** The scanner gives no count while it reads the history. Then the screen says so, and a light moves.
3. **No names.** The name of a file can contain a secret, so you see counts only.
4. "Found until now" can become smaller at the end. The judge removes double findings.

## What it looks for

| Type | Example |
|---|---|
| Secret values | Keys, passwords, private keys, encoded passwords |
| Secret files | `.env`, `*.pem`, `credentials.json`, Terraform state |
| Files that can start a program | Settings of AI tools and editors, Git hooks, MCP servers |
| Ways out of a container | The Docker socket, host folders, privileged mode |
| Hidden orders to AI tools | Invisible characters, "ignore all previous instructions" |

A `.env` file with public values only does not block. The tool reads each line, and it has a list of what is **safe**. One unknown line blocks the file.

## Five safety rules

1. **Do not trust the project.** Its ignore files, comments, settings and hooks cannot change the answer.
2. **If a part did not run, the answer is NOT KNOWN.** It is never "clean".
3. **Never show or save a value.** Values stay in memory only.
4. **Never send anything out.** On Linux, the system closes the network for the tool and the scanner before the check starts.
   Only `agent-safe fix` keeps a connection, to the browser on the same computer. It does not read the files of the project. The copy runs in a different program, with the network closed.
5. **Only a person can close a finding.** Decisions are outside the project, so a project cannot approve itself.

## The code

| File | Work |
|---|---|
| `checker/core.py` | Runs Git and the scanner safely, makes IDs, keeps decisions |
| `checker/judge.py` | The reader and the judge |
| `checker/forms.py` | Forms with a password in a fixed place, and passwords in chats and mails |
| `checker/readers.py` | Several readers at the same time |
| `checker/rules.py` | Secret file names, dangerous files, hidden orders |
| `checker/scanner.toml` | Our settings for the scanner |
| `checker/cleancopy.py` | The clean copy |
| `checker/bringback.py` | The way back from a clean copy to the project |
| `checker/moveout.py` | Moves the secrets out of the code, and keeps the vault |
| `checker/flow.py` | Remembers the last check and copy, and sees if the project changed |
| `checker/inside.py` | Looks into archives, and knows the stores of version control tools |
| `checker/fixpage.py` | The page with the Fix button: a small server on this computer only |
| `checker/advice.py` | The text of the resolutions |
| `checker/report.py` | The page and the table |
| `checker/live.py` | The live view, and the record of the steps |
| `checker/review.py` | The questions for a person: the closed page, and the answers |
| `checker/accept.py` | The screen where a person decides about each finding |
| `checker/learn.py` | The lessons from decisions: numbers only. No answer depends on them |
| `checker/packages.py` | Is a file the code of other people? |
| `checker/guide.py` | Decides the one best next step. It only thinks: it reads and writes nothing |
| `checker/menu.py` | The terminal app, and the screen with the next step. It only starts the normal commands |
| `checker/art.py` | The pictures of the terminal |
| `checker/integrity.py` | The protection of the tool: hashes, and the network lock |
| `checker/scanner.sha256` | The fixed hash of the scanner for each system |
| `checker/doctor.py` | The setup check |
| `ci/` | The checks for GitHub and GitLab |
| `tools/` | The practice projects and the exams |

It uses the Python standard library only. The scanner is the one outside part. Its version and hash are fixed in `install.sh`.

## Come back later

After a check, the tool saves the answer, the time, the place of the report, and a mark: one hash of the names, sizes and times of the files, and of the commits.
If the mark is different later, something changed. The mark cannot say what changed. No secret value is saved, so the clean copy always reads the project again.

## How the clean copy works, and why it is quick

The project never changes. The tool writes a new folder, and blanks the secrets there.

1. Read the project one time. This finds the values.
2. Write the copy, and blank the values in all files.
3. Read only the files that changed, or that had a finding. Repeat until nothing is found.
4. Search the full copy for each value, then read the full commit one time as the last check.

If the last check finds something, the tool repairs it, and then reads only the files that have other bytes now. This repeats until nothing new is found.
At the end, the tool compares the final commit with its list: each file, with exactly these bytes, was read by a last check that found no secret in it. If one file is not on the list, it is read first.

Many projects have the same file in many folders. The tool reads the bytes one time, if the names mean the same for its rules. Tests prove that the result does not change.

`report` and `clean-copy` also remember the hashes of files without a finding, for 7 days. The last check of a copy does not use this memory.

A text that only looks like a secret stays if it is made of words and the code declares it as a class, function or variable. To blank such a name breaks the program. The command lists each one.
A certain secret never stays because of its name.

Before version 0.12.1, step 3 read all files in each round. A file is left out only if its name and its bytes (SHA-256) are the same as in a check that found nothing in it.

## What the agent gets, and how its work comes back

| In your project | In the copy |
|---|---|
| A found secret in a file | A mark, such as `REDACTED_TACEDRATECART`. The same value has the same mark everywhere |
| `.env` and similar files | All names stay. Each value that is not public is a mark |
| Key files, such as `.pem` and `.p12` | Not there. `AGENT-SAFE.md` names them |
| Old Git history | Not there |

The mark comes from the value and a random key on your computer (HMAC-SHA-256). The copy keeps the number of lines of each file. This makes the way back possible without a saved secret:

1. A line that the agent did not change comes from your project, with the real value.
2. A line that the agent wrote comes from the copy. A mark in it stays a mark, because the agent could write a line that sends the value away. You put the value there.
3. Only a simple source file, such as `.php`, `.js` or `.md`, goes back alone. A person must look at each other file, and at each change beside a real value.
4. The tool has its own hash of each file of the copy, because the agent can change the Git store of the copy.
5. If a file of the project changed after the copy, the tool does not write it. A new key in a marked line is no problem: it stays.

## What runs in a clean copy

| Part | Does it work? |
|---|---|
| Code without secrets, and tests with false values | Yes |
| A database that the files of the copy start, such as with `docker compose` | It can. The database and the program have the same mark as the password. The database must be new and empty |
| A program that needs a key of 32 characters for encryption | It can. A long value has a mark of 32 characters. It cannot read data that the real key encrypted |
| A key with a special form, such as 32 bytes in base64 | No. Give it a test value |
| Mail, cloud, payment and other outside services | No. They need a test key or a false server |
| A key file, such as `.pem` | No. It is not in the copy. Make a test key |
| A file with a mark in the place of a number | No. The tool names it |

Give a test value when the program starts, for example `NAME=value command`. Do not give the agent a real key. A test key must have no access to real data.

## IDs and decisions

Each finding has an ID, made from the value and a random key. The key is on your laptop, in `~/.local/share/agent-safe`.
So nobody can use an ID to guess a password. If the value changes, the ID changes, and a person must decide again.

Each decision is also a lesson. The tool counts the form of the finding: the rule, the kind of file and the place, such as `generic-password, py, test`.
`agent-safe lessons` shows the numbers. If one form is a false alarm many times, a person looks at that rule.
**The lessons never change an answer.** The tool does not unblock a finding or change a rule by itself. If it did, somebody could teach it to ignore a real key.

## Traps in the scanner, and our answer

We tested each one with fake keys.

| Trap | Our answer |
|---|---|
| An ignore file in the project hides findings | The scanner never sees the project folder. It gets a copy of the files |
| The comment `gitleaks:allow` hides a finding | We turn this off |
| A secret from a merge commit is missed | We read merge commits too |
| It skips lock files, PDF files, pictures and UTF-16 text | We turn off its skip list, and change UTF-16 to normal text |
| It does not read commit messages, tags and file names | We scan them as text |
| A project setting could start a program ([GHSA-93cv-92xc-php5](https://github.com/betterleaks/betterleaks/security/advisories/GHSA-93cv-92xc-php5)) | We use a repaired version, and a test makes sure |

## Why did we make it this way?

| Choice | Reason | Not chosen |
|---|---|---|
| Our own reader | Most misses had no shape. More scanner rules were too slow | An AI model in the cloud: it would send the secrets to a different company |
| "Possible" also blocks | A miss is worse than a question | A warning that people ignore |
| A clean copy | To clean an old history takes days | Rewrite the history of each project first |
| Mask only for long keys | Four letters of a short password help to guess it | Show the start and end of each value |
| Python standard library only | Fewer outside parts, less risk | A large framework |
