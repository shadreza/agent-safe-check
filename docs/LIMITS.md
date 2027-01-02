# Limits and test results

No tool finds each secret. This page shows what this tool misses.

## How good is it?

We ask a different AI agent to write a project with fake secrets. This agent does not know our rules.
It also writes "decoys": text that looks like a secret, but is not one.
**Only the first run on a new project is an honest test.** After it, we look at the misses and repair them.

| Test project | Older version | First run (blind) | After repairs (not blind) |
|---|---|---|---|
| Web shop, Japanese and English | 27 of 50 | 40 of 50 | 49 to 50 |
| Logistics company | 30 of 50 | 43 of 50 | 49 to 50 |
| Clinic, with German, French and Japanese | 37 of 50 (0.9.1) | 36 to 38 of 50 | 48 to 50 |
| **School, with Spanish, Italian and Portuguese** | **35 of 50 (0.9.1)** | **39 to 40 of 50** | 47 to 50 |

**The official number is 40 of 50.** Easy: 10 of 10. Medium: 19 of 20. Hard: 10 or 11 of 20.
In this test, 3 or 4 of 40 decoys gave a false alarm.
So expect that the tool misses about one of five secrets in a new project, and about half of the hard ones.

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

8. A password in an archive or an office document, if the tool does not find the same password in a normal file. It searches archives for known key shapes and for the values that it already found.
9. A known value in a different form, such as octal, base32 or cut over two lines. Text in a PDF file or a picture.
10. A clean copy of a folder without Git: the old history of a repository inside this folder is not read. This history does not go into the copy. Check each such folder as its own project.
11. A clean copy keeps a text that only looks like a secret, if the code declares it as the name of a class, function or variable. If a person used a real password as such a name, it stays. The command lists each of these texts.
12. A clean copy does not open an archive with a part larger than 50 MB. With `--leave-out`, it leaves the archive out and names it. Data that somebody hid behind a picture is not found.
13. A password that is also the name of a library, such as `libssh2`, is blanked only in the lines where the tool found it. This needs a declaration in the code, and the name in 20 or more program files. The command lists it.

14. A different scanner has other rules, so it can stop at a line in the copy that this tool accepted, for example `key_len = ED25519_KEY_LEN + 19`. Look at the line. If it is normal code, accept it in that scanner, or leave the folder out with `--without`.

15. `bring-back` does not say if the work of the agent is good or safe. A bad agent can write normal code that uses a real value in your project, for example code that reads a setting and sends it. Read each change before you start the program.
16. `bring-back` compares files with up to 60,000 lines.

17. A value that is easy to guess can be found with a mark: somebody writes many guesses in the project, and the next copy marks the right one. A random key is safe. So do not take a list of words or numbers back from an agent.
18. In `.env`, a name of a setting, a user name, and a value that is a simple word or a small number stay in the copy.
19. `bring-back` keeps the old files, but `kill -9` or a full disk in the middle can leave a part of the work. Then take the old files from the folder beside the project.
20. In `.env`, the address of a database keeps its host, its user and the name of the database. A mark shows if the value had 32 characters or more.
21. The list of files that a mark broke is not complete. The tool parses JSON, TOML and Python only. In PHP, JavaScript and similar code it only looks for a mark without quotes. It starts no program.
22. In a list of public certificates (`.pem` with 20 or more), a line such as `## SHA256: ...` with a wrong value, and a password of small letters in a title, are not found.
23. `move-out` moves certain secrets only. With `--possible`, it also moves texts that only look like a secret. It does not start the program, so a person must test it.
24. `move-out` gives each variable the full value. If a variable is missing, PHP gets `false` and Node gets `undefined`. Python, shell and Docker Compose stop with an error.
25. `move-out` cannot know if a JavaScript file goes to the browser. It looks at the folder and the code. Look at each changed `.js` file.
26. A program that runs as your user can write a false memory of the last check. Then `report` does not read a file that has a secret. If you do not trust the computer, use `--fresh`. `check` for programs and pipelines never uses the memory, and the last check of a clean copy does not use it.
27. A name that a library declares is not a question, if your own code uses it only as a name. In your own documents, comments, settings and texts in quotes, it is a question.
28. The page of a review has a lock that we built from the parts of Python and the browser (PBKDF2 and HMAC). A short or known password does not protect it.
29. `docker run --env-file` reads quotes as a part of the value. In a copy, an empty setting such as `API_KEY=` can have two quotes, so this command does not see it as empty. Docker Compose does.
30. `move-out` reads `env_file` as one path or as a list of paths. With a variable in the path, `[a, b]` or an anchor, a person must do it. The locked vault does not work with docker compose, because its program runs as a different user.
31. If a linked worktree of the project is outside the project folder, its files, its staged files, its private refs and its own settings (`config.worktree`) are not read.
32. A folder without Git has no history to read. The report says so. A repository in a subfolder is checked with `check` and `report` as a project of its own, and the decisions of the top project apply. A submodule, a bare repository and a broken Git folder still block.
33. The text of a form, such as `Please enter password` or `Confirm Password`, is a label in each file. If a real password is such a text, it is not found.
34. `agent-safe run` and `agent-safe vault PROJECT NAME` stop inside Claude Code only. A different agent, or a program that removes the mark of Claude Code, can start them and read each value. Give the vault to a different user, or forbid these commands.
35. `agent-safe.names` has the names that `move-out` moved from the code. It does not have the names of a Docker Compose settings file, or names that a person added to the code.

## What it does not do

1. **It does not test if a key works.** A test sends the key out. The owner tests or cancels it at the provider.
2. It does not look for old packages or for mistakes in the code. Use Trivy and Semgrep for this.
3. It does not replace a sandbox. A "YES" is about files, not about the actions of an agent.
4. It does not protect against a program that already runs as your user. Such a program can also change this tool, and then the tool can lie about itself.
   It can also write a decision. `agent-safe decide` without an ID needs a terminal and stops inside Claude Code, but this is a stop sign and not a lock. So also forbid `agent-safe decide` in the settings of your agent.
5. It can close the network on Linux only, and not on each Linux system. The first lines of the live view and the report say if it is closed.
   The lock does not close a socket file on the same computer, such as the one of Docker, and the root user can open it again. So do not run this tool as root.
6. If a project has an active Python environment, close it first (`deactivate`). A bad project can put a false `agent-safe` in it.
7. Do not change the project during a check. A program that moves a file away and back can hide it.
8. A very careful attacker can still hide a message in invisible letters, or a key in a false signature of a commit. The tool finds the known ways.
9. If somebody kills the tool with `kill -9`, copies of the files can stay in a temporary folder with the name `agent-safe-...`. Delete it.
10. `--at pr --base NAME` trusts the name. A person who can change the project can move a branch name. In a pipeline, use the full commit ID from GitHub or GitLab, as our templates do.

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
