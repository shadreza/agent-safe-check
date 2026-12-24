# Limits and test results

No tool finds each secret. This page shows what this tool misses.

## How good is it?

We ask a different AI agent to write a project with fake secrets. This agent does not know our rules.
It also writes "decoys": text that looks like a secret, but is not one.
**Only the first run on a new project is an honest test.** After it, we look at the misses and repair them.

| Test project | Before the new reader | First run (blind) | After repairs (not blind) |
|---|---|---|---|
| Web shop, Japanese and English | 27 of 50 | 40 of 50 | 49 to 50 |
| **Logistics company** | **30 of 50** | **43 of 50** | 47 to 50 |

**The official number is 43 of 50.** Easy: 10 of 10. Medium: 18 of 20. Hard: 15 of 20.
In this test, 3 or 4 of 40 decoys gave a false alarm.

Clean copy: three test projects had 140 fake secrets. **One stayed in the copy.**

Run the tests yourself: `python3 tools/practice-project.py exam tools/exam_logistics.py`

## What it misses

1. A password with no number and no sign, in a normal sentence.
2. A key that is cut into parts, or that the code makes with a calculation.
3. An encrypted or damaged archive, and archives that are many levels deep. In other archives, it finds only keys with a known shape.
4. A secret in a picture.
5. A file larger than 100 MB. The report names it.
6. Folders such as `node_modules` and `venv`, if Git does not track them. The report names them.
7. Commits that no branch, tag or reflog has. GitHub can still have them.

## What it does not do

1. **It does not test if a key works.** A test sends the key out. The owner tests or cancels it at the provider.
2. It does not look for old packages or for mistakes in the code. Use Trivy and Semgrep for this.
3. It does not replace a sandbox. A "YES" is about files, not about the actions of an agent.
4. It does not protect against a program that already runs as your user.

## False alarms

An alarm can be wrong. In nine public projects, most wrong alarms were in documents, in tests and in copied packages.

| Public projects | Before the new reader | Now |
|---|---|---|
| One large project, current files | 768 | 76 |
| Six smaller projects, with their history | 30 | 69. 49 of them are in one project, most in copied packages |

So a noisy project is much better, and a quiet project is a little worse. The report puts alarms from one folder in one row.

A password that everybody can guess, such as `postgres`, is a note and not a block. **If a real system uses it, change it.**

## Time

The tool needs one to three seconds for each MB of text. If one file needs more than two minutes, or all files more than 30 minutes, the answer is NOT KNOWN.

## Systems

Tested on Linux x86_64 only. macOS, ARM and Windows with WSL2 are not tested.
The GitHub check was tested with a toy project. The GitLab check was tested on a laptop only.
