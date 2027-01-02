# Changes

## Not released

- **The project holds the names of its values:** `move-out` writes `agent-safe.names`. `agent-safe vault PROJECT` shows what is set and what is missing, and sets one value with hidden typing. `agent-safe run` names each missing value.
- `agent-safe run` and `vault` with a name stop inside Claude Code.
- **A work copy of a repository in a subfolder is known:** an AI that works on a project with several repositories uses `git worktree`. Such a copy gave the finding `nested-repository` and stopped the work. Now the check of its repository reads it, also its staged files. The links must agree in both directions. If not, the finding stays.
- **The tool remembers your decisions as lessons:** `agent-safe lessons`. It counts the rule, the kind of file and the place, and shows which rule gives many false alarms. It saves no name, path or value. The lessons change no answer: each finding blocks until a person decides.
- `agent-safe-sync` asks for each password at the start, then works alone. It runs only for a person at a terminal, and stops inside Claude Code.

## 0.23.0, 2027-01-02

- **One command installs or updates the tool on all your machines:** `agent-safe-sync`, from any folder. It pushes your commits first, and uses SSH. The names of the machines are in a file outside this repository.
- **A person can decide about findings on a screen now:** `agent-safe decide PROJECT`, or "Decide about the findings" in the menu. It shows each finding with its line, but without its value. Enter alone accepts nothing.
- Fewer false alarms: the text of a form, such as `Please enter password`, in each file. Before, this worked only in a translation file.
- Fewer false alarms: translation texts in a file such as `src/i18n.js`, and branch names in the list that `git fetch` writes.
- **A folder without Git is not "NOT KNOWN" for that reason now.** It has no history to read, and the report says so. A bare repository still is "NOT KNOWN".
- **A repository in a subfolder is checked, not blocked.** The tool reads its files, history, staged files, Git settings and hooks. Its findings have the folder name in front.
- Two false alarms are gone: a shell pattern of permitted characters, such as `[!a-z0-9]`, and a resource name, such as `'things' => ['things/2392']`.
- **A linked worktree of the same repository does not stop the check now**, such as `.claude/worktrees/NAME` of Claude Code. The tool also reads its staged files, its private refs and its settings. A worktree or a `.git` file of a different repository still stops the check.

## 0.22.0, 2026-12-28

**`move-out` works for projects with Docker Compose now.** On the first real project it moved nothing, because compose gave the settings file to a container (`env_file`).

- The secret lines of such a file go to a second file in the vault, exactly as they are. The public lines stay in the project. The compose file reads both: `"${SECRETS_DIR:?...}/NAME.env"`. A test proves that each container gets the same settings as before.
- `agent-safe run` sets `SECRETS_DIR`. Without it, docker compose stops with a message.
- In a document (`.md`, `.txt`, `.rst`), the name of the variable takes the place of the secret, such as `<SLACK_TOKEN>`.
- A normal word that is also a password somewhere is not on the list for a person in each file.
- If nothing can move, the text does not name variables.

## 0.21.2, 2026-12-28

- **Fewer false alarms of other scanners:** a common rule (`generic-api-key` of Gitleaks) reads an empty `API_KEY=` in a `.env` file, and takes the next line as the key. In a copy, such a line is `API_KEY=""` with six spaces behind it now, so the rule stops there. The value is still empty for Node, Docker Compose, PHP and the shell.

## 0.21.1, 2026-12-28

**Update before you use the review.** Attack run 17 found 18 holes, 6 of them important. All are repaired. Make a new copy.

- **Repaired, important:** an answer to the questions ran Git in the store of the copy, and followed links in it. An agent that worked in the copy could start a program with this, or make the tool delete a file of the project. The tool now compares each file with its own list, runs no Git in the old store, and follows no link.
- **Repaired, important:** a dangerous file with "!" in its path, or with a strange or very long name, was not a question. If a finding belongs to no file, there is no copy now.
- **Repaired, important:** a file with a name such as "x (old version)" could count as read, with a key in it.
- **Repaired, important:** "It is fine" counts only for this text, in this place. Before, a different file with the same hidden letter was fine too.
- Own code in a folder such as `libs/ours` is no library if the text is also in a document, a comment, a settings file or in quotes.
- Equal files in folders with different rules are read separately.
- A question shows the rare and dangerous signs first, and says if it does not show all places. An old page cannot answer a new copy. In the terminal, the cursor is on the safe answer.
- Code behind a value in quotes stays, such as `')));`. A sign such as `\u003d` in a JSON file stays valid. A short password is not replaced inside a longer name.
- In a `.env` file, a random text behind a name such as `AUTH_CLIENT_ID` or `SITE_KEY` is a mark now. It is public by design, but other scanners stop at it. A switch such as `true`, and a number such as `TOKEN_EXPIRE_MINUTES=60`, stay, so that the program starts.
- After a copy, the tool lists the lines where a different scanner can stop.
- The list of dangerous names of variables counts small letters too, and has more names.

## 0.21.0, 2026-12-28

**The review of a clean copy is made for a person now.** `agent-safe review PROJECT`, or "Answer the questions" in the menu.

- **Only real questions.** A name that a library declares is no question. Files with the same question are one question. A large real project had 241 places to look at, and nearly all were in libraries.
- **Each question shows the text and the code around it,** and has two buttons. Letters that nobody can see are shown with their names.
- **A password closes the page,** because it shows code. The tool does not save the password. The page loads nothing and sends nothing.
- **The answer changes the copy:** a secret is blanked, and a file is taken out, in some seconds. The next copy does not ask the same question again.
- `--here` asks the questions in the terminal, without a browser.
- **Repaired, important for PHP:** the names that Composer makes, such as `ComposerStaticInit...`, were blanked, and a part of the line behind them. Then the program in the copy did not start.
- Repaired: a mark in the middle of `\\n` made a JSON file not valid.
- Repaired: in the menu, "I need more time" had the sign DO THIS NOW.

## 0.20.1, 2026-12-28

- **The question about folders is a clear selection now,** with one best answer: leave them out, choose one by one, or copy all. It says that your project keeps all folders, and what each folder is. Before, a person had to write a text.
- If there is nothing to leave out, the tool does not ask.
- The menu says where the real values are: a clean copy leaves them in your project, and `move-out` saves them in the vault before it changes a file.
- `AGENT-SAFE.md` names the folders that were left out, so that the agent does not remove code that uses them.
- A small `tmp` folder in the tests of a library is not in the list.

## 0.20.0, 2026-12-28

**A clean copy needs much less time.** In a test with the same files six times, as many old projects have them, a copy needed 0:42 and not 2:11 with version 0.16.0. Both copies were the same, byte for byte, except for the marks and the guide.

- Equal files are read one time. The result goes to all their names. A test proves that the findings are the same as before.
- The full copy is checked one time. After a repair, only files with other bytes are read. At the end, the tool proves that each file of the final commit, with exactly these bytes, was read by a last check that found no secret.
- `report` and `clean-copy` remember which files had no finding, for 7 days and only for the same version of the tool. They do not read such a file again if its bytes are the same. The memory has hashes only. `--fresh` reads all files. The last check of a copy never uses this memory.
- After a finding, the tool looks through the names of all files one time, not one time for each place.

**Repaired, from attack run 16** (44 ideas, 3 holes, none high):

- An agent could give its files an old time, and then the menu said that nothing changed in the copy. The menu now uses a time that a normal program cannot set.
- After `move-out`, the menu said that the secrets left the code, also if some places still wait for a person. It now says how many.
- The starter of the locked vault refuses names of variables that can change how a program starts, such as `LD_PRELOAD`.

## 0.19.0, 2026-12-27

**The tool now always says what to do now, and what not to do.**

- **One best step.** Each screen has one line with DO THIS NOW, and the cursor is on it. Who only presses Enter gets from a new project to a copy for the agent, and later to the end.
- **No surprise after Enter.** A box says what Enter does, if your project changes, how long it takes, and what comes then. It changes when you move the cursor.
- **Not now, and not needed now.** These steps say why, for example: "Nothing changed after the last check."
- **A moving picture of the way:** a cart rolls to the step of now. `AGENT_SAFE_STILL=1` stops all movement in the menu.
- The first menu has the folder where you are, and your last projects. You do not write the path again.
- The tool sees that the agent worked in the copy, and proposes to bring the work back. After it, it proposes to move the secrets out, then to test, then to check.
- After a change of the project or of the tool, it does not send you to a new check before a copy, because the copy reads all files itself.
- Repaired: after a check of a folder without Git, the text said "check again". This was wrong.
- Repaired: if Git ignores a folder that the menu proposes to leave out, such as `tmp`, the copy stopped.
- A test walks through all states of a project, and proves that the best steps always come to an end.

## 0.18.0, 2026-12-27

**Do not give an agent a clean copy that version 0.17.0 made. Make a new one.** Attack run 15 found that a second secret in the address of a database could stay in it.

**New: the tool can repair the project, not only report.** `agent-safe move-out PROJECT` moves the secrets out of the code:

- First it shows a plan and writes nothing. `--apply` writes only this plan. `--undo` puts the files back.
- In PHP, Node, Python, shell, Docker Compose and `.env` files, a secret becomes a read of an environment variable. The same value has the same name in all files. `"Bearer KEY"` works too.
- The values go to a vault outside of the project. `agent-safe run PROJECT -- COMMAND` starts a program with them, so the project works as before.
- What it cannot change safely goes on a list for a person, with the reason: a property of a PHP class, code for the browser, JSON, key files, packages.
- `sudo tools/lock-vault.sh` gives the vault to root, and the program runs as its own user. Then a program of your user, such as an agent, cannot read the values.
- It does not cancel a key, and it does not change the Git history.

**Repaired, from attack run 15:**

- Important: a second secret in the user, host, path or query of a database address in `.env` stayed in a clean copy, and with a false mark `check` accepted it. Now only simple parts stay.
- Important: a value that only the last check found could stay in a zip file.
- Important: a password with a sign such as `%40` in an address stayed in its plain form in other files. Now both forms have one mark.
- Important, `bring-back`: letters that nobody can see were "good to go back", and `--show` did not show them.
- `bring-back`: each new file needs a person now. A file that the owner saves during the work stays, and the work stops.
- `check` and `report` say it if a different type of archive stands behind a gz, bz2 or xz file. Thousands of empty streams do not stop the tool.
- A short mark has 13 letters, so two values do not get the same mark. A name such as `git~1` does not stop a copy. A page `AGENT-SAFE.md` of the project is read as an order for an AI tool.
- Important: the strict rule for `.env` ran only if the check knew a secret in the file. Now it always runs. Names such as `DB_SENHA`, `WIFI_PSK` and `MNEMONIC` count as secret.

## 0.17.0, 2026-12-27

**A clean copy can do more work by itself.** It still has no real key, so a service outside of the computer does not accept it.

- **The address of a database keeps its form.** `DATABASE_URL=mysql://shop:password@db/shop` in a `.env` file has a mark for the password only. Before, the full address was one mark, and no program could read it. If a different part of the address can be secret, the full address is still one mark.
- **A value of 32 characters or more has a mark of 32 characters.** Many programs stop if a key for encryption is shorter. So a mark shows if the value was long.
- **The tool names the files that a mark broke,** such as `define('PIN', 12345678)`, where a number became a word. They are in the terminal, on the page and in `AGENT-SAFE.md`. It tests JSON, TOML and Python files, and looks for marks without quotes in other code.
- `AGENT-SAFE.md` has a new part, "Run this copy": what works with marks, and how to give the program test values.

## 0.16.1, 2026-12-27

- **Quicker clean copy:** if the last check finds something, the tool repairs it and repeats the check with only the files that changed or had a finding. When nothing new appears, it reads the full copy one more time. Before, each repeat opened, saved and searched all files. Only a check of the full copy that finds nothing can end the work.
- `agent-safe times PROJECT` shows each last check of a clean copy: how many files it covered, and how many findings, new values, repaired files and left out files it had. Numbers only.

## 0.16.0, 2026-12-28

**Do not give an agent a clean copy that version 0.14.0 or 0.15.0 made, if the project has a `.env` file. Do not use `bring-back` of 0.15.0. Make a new copy.** Attack run 14 found 17 holes, 6 of them important. Each one is repaired or, for a small rest, written in `docs/LIMITS.md`.

- **Repaired, important:** in `.env`, a password in a default such as `${NAME:-password}`, or in a comment, stayed in the copy. Now only a line that is known as public stays. The check of the project sees the first two forms too.
- **Repaired, important, `bring-back`:** the rows of a real key could land in a text of the agent. A row comes back only behind the mark of its key.
- **Repaired, important, `bring-back`:** the agent could put false data in the Git store of the copy, and change a file of the owner. The tool now has its own list with a hash of each file, outside the copy.
- **Repaired, important, `bring-back`:** many files that start a program were in the list "good". Now the rule is the other way round: only a simple source file is good. Each other file needs a person, such as settings, programs, orders for AI tools, and files that are not text. A Git store never comes back.
- A change beside a real value, or in its place, needs a person.
- `--apply` writes only what the last list showed. If the copy changed after it, the tool shows the list again.
- `--show` shows signs that a person cannot see, and says it if a file is not text.
- **New:** `agent-safe times PROJECT` shows how long each part of the last check and copy took. It has numbers only, so you can share it.
- The menu proposes to leave out `tmp`, `temp`, `.cache` and `graphify-out` folders outside of packages, and Enter accepts it. Before, Enter copied them.
- If a file cannot be written, all files are as before. A slow comparison and a pipe in the copy do not stop the tool.
- **Repaired, also in `report` and `check`:** an archive behind a gzip, bz2 or xz file was not read. It is now a finding.
- Repaired: a name in `AGENT-SAFE.md` that can be an order, changed packages without a word, a key with text behind it, a `.env` in an old Japanese encoding, a password with "CA" in a list of certificates, and a damaged memory file.

## 0.15.0, 2026-12-27

- **The work of an agent can come back to the project:** `agent-safe bring-back PROJECT`. A line that the agent did not change comes from the project, with its real value. So no secret is saved, and the agent never has one. It first shows a list and writes nothing. `--show` shows each change, and `--apply` writes the good files. The old files go to a folder beside the project.
- A file that can start a program, a deleted file, and a new line with a mark need a person, and `--all`. The tool never puts a real value in a line that the agent wrote.
- **Each value has its own mark,** such as `REDACTED_TACEDRATEC`, not only `REDACTED`. The same value has the same mark in all files, and in the next copy. So the agent sees which places use the same key. Without the key of your computer, nobody can test a guess against a mark.
- **A settings file such as `.env` stays in the copy** with all its names. Each value that is not public is a mark. Before, the full file was left out.
- **`AGENT-SAFE.md` in the copy** tells the agent the rules, what each mark is, where it is used, and which files are missing.
- **The screen shows the whole work:** the progress of all parts, the time until now, the time that is left, the plan with the time of each part, and what comes next. The times come from the last run, so they say "about". The first run shows no time that is left.
- The result of a copy says what to do now, and the menu has "Bring the work back".

## 0.14.0, 2026-12-27

**Do not use a clean copy that version 0.13.0 or 0.13.1 made. Make a new one.** Attack run 13 found 11 holes, 4 of them important. All are repaired, and each one has a test.

- **Repaired, important, also in `report` and `check`:** a `.pem` file with 20 or more public certificates could hide a key in a comment or a title. Now such a line must be normal text, or the real fingerprint of a certificate in the file. Versions 0.13.0 and 0.13.1 have this fault, so make the report again.
- **Repaired, important, also in `report` and `check`:** a zip file behind another zip file was not read, and nobody heard it. This is an old fault. Such a file is now a finding: "Archive that was not read fully".
- **Repaired, important:** a found password could stay in a clean copy as a "name", and the command did not list it. Now a text, a comment, or a data file such as JSON is no declaration. The command lists each value that stays, wherever the tool found it.
- **Repaired, important:** a certain password in many settings files counted as the name of a library. Only program files count now, and the command lists this too.
- **New: leave out folders that the agent does not need.** `agent-safe clean-copy PROJECT --without app/tmp`. The menu asks for them, and shows folders such as `tmp` and `logs`. A secret in such a folder is still blanked in all other files. Example: the source of a library in a `tmp` folder is not a part of the project, but a different scanner can stop at its code.
- Repaired: a damaged zip file, a `.lzma` or `.deb` file, an installer script and zlib data with a known value go out of a copy, and are named.
- Repaired: "Nothing changed after this check" was false after a new Git hook, a lost commit, a new text in `.git`, new packages, or the end of a decision.
- Repaired: a copy of an old commit was "up to date", and the page of a copy could stop `agent-safe fix`.
- Repaired: a known value in base64 or hexadecimal form in a UTF-16 file, a password in URL form in a saved path, a user name from a variable in the SSH command, and too much memory for a small zip with a very large part.

## 0.13.1, 2026-12-27

- **A panel shows the work,** and it is always there: a frame with WORKING, a sign that moves, what the tool does now, a large progress bar, and a graph of the real speed. Before, the screen was empty between two steps, for example after "The judge", while the tool searched the names of all files.
- A clean copy shows its four parts, and which one runs now: Check, Write, Blank, Last check.
- Blanking and searching show a real count and a percentage. If no count comes for 15 seconds, the panel says how long.
- A line with FINISHED and the total time shows the end of the work. A clean copy ends with a card: how many values are blanked, how many files are left out, and what a person must look at.
- **The menu shows each project as a card:** the answer, where you are, and a bar for each group of findings. A sign moves while the tool looks at the project. The logo comes only one time.

## 0.13.0, 2026-12-27

A clean copy of a very large real project showed these faults.

- **The names of classes, functions and variables stay in a clean copy.** A name such as `ApiV1beta1PageToken` can look like a secret. Before, the tool blanked it in all files, and left out each file with this name. That broke packages. Now it stays if it is only a possible secret, it is made of words, and the code declares it. The command lists each one, and the answer is NOT YET, because a person must look at them.
- A password that is also the name of a library, such as `password = "libssh2"`, is blanked only in the lines where the tool found it.
- **The search is much faster** with thousands of values and with large files. Later searches look for new values, and in the files that changed.
- **A second last check reads only the bytes that the first one did not read.** Each file of the finished copy is still read in the commit.
- **The terminal shows a short result.** All lists are on a page in `~/agent-safe-reports`. A program, and the page with the Fix button, still get all lines.
- Files of the project and files of packages are in two lists, because a package can be installed again.
- A list of public certificate authorities, such as `cacert.pem`, is not a secret file. It stays in the copy. A file with a private key or other text in it is still a secret file.
- **Repaired:** the menu said that only the Git history of the folder was missing, also if folders inside the project have their own Git history. It now says that nobody checked these.

## 0.12.1, 2026-12-27

- **The clean copy is much faster.** After the first full check, a round reads only the files that changed. The blanking and the search use all readers. A test project with 6,000 files needs 15 seconds, before 43, with the same result. The last check still reads each file of the copy.
- A project with Git: the files come out of Git in groups, not with one program for each file.
- The screen says how many files a round reads.
- **Repaired, important:** a copy with more than about 6,700 files could stop at the very end, with no copy. Git started its own clean-up during the last check.

## 0.12.0, 2026-12-27

**Do not use a clean copy that version 0.11.0 made.** An attack test showed that a found secret could stay in it. Make a new one.

- **The tool remembers where you were.** `agent-safe open PROJECT`, or the menu, shows the last check, says if the project changed after it, and offers the best next step. You need a new check only if something changed.
- **Over SSH:** the clean copy works in the terminal, with no browser. For the page, `agent-safe fix` shows the SSH command and the address for your own computer. The page is never open to the network. New option: `--port`.
- **Repaired, critical:** in a project without Git, a value that only the last check found stayed in other files of the copy.
- **Repaired, important:** a password in a comment on the first line of a file with a byte order mark (BOM) was not found. Many Windows editors write this mark. So make the report of a project without Git again.
- **Repaired, important:** Git stores without `HEAD` or `refs`, Git bundles, and the stores of Mercurial, Subversion and similar tools do not go into a copy.
- **Repaired, important:** a known value in an office document or an archive is found. An archive that the tool cannot read is named, and `--leave-out` leaves it out.
- **Repaired, important:** the variable `BROWSER` could start a program of the project.
- Repaired: the page gave its cookie to other ports of the computer, and a different user could see its address. If two programs use the address, the page closes.
- Repaired: a folder that became a link during the copy, a zip file that stopped `--leave-out`, a secret in the name of the project folder, forms such as `%40` in a file name, a killed copy without a message, and slow work on one very large file.

## 0.11.0, 2026-12-27

- **The report shows each place and each row.** Before, it showed 4 places and "and 43 more places". Long lists are now in a part of the page that scrolls.
- **A Fix button:** `agent-safe fix PROJECT` opens the last report in the browser. The button makes a clean copy beside the project, and the page shows the result. The menu has it too, after a check.
- **`clean-copy` works for a project without Git.** It copies the files as they are now, without folders such as `node_modules`. Before, it stopped.
- **`clean-copy --leave-out`:** a file that cannot be cleaned, such as an archive with a key, is left out and named. Without it, there is no copy, as before. The Fix button uses it.
- **Much faster for large projects:** the search for many values in many files reads each file one time.
- `clean-copy` names all files that it changed or left out. Before, it stopped after 50 and 30 names with no message.

## 0.10.0, 2026-12-26

- **A live view.** You see each step, real counts, and what was found until now. If a part gives no count, the screen says so. It never shows a name from the project.
- **The report has a new part, "What the tool did":** each step, its count, its time, and the state of the tool itself.
- **Faster:** several readers work at the same time, one on each processor. The result is the same.
- **Repaired, important:** two Git settings and a false commit cache in a project could hide a part of the history, and the answer was YES. This was also in 0.9.1.
- **Repaired, important:** a tag that points directly to a file was not read. Text in old Russian, Chinese or European encodings was not read, and nobody said so.
- Repaired: text in the store of Git LFS, in a merge conflict, in the name of an author and in extra headers of a commit is now read.
- More types of invisible characters are found.
- The report shows how many files are not text.
- Repaired: a program with the name `git` or `python3` in the project could run, if the project was in `PATH`.
- Repaired: a closed terminal left temporary copies on the disk.
- Repaired: an old version larger than 100 MB was left out with no message.
- **A better reader:** two new blind exams showed 14 and 10 misses. The tool now knows about 20 more forms, for example passwords in PowerShell, network switches, notebooks, chats and mails. The official blind score is 40 of 50. On the same exam, 0.9.1 finds 35.
- **"Do this first":** below the answer, the terminal shows the first action for the three most important groups. The page has all repairs.
- **Large backups are faster:** equal pictures and backup files are scanned one time, and each finding shows all their names.
- Orders for AI tools are "possible" and not "certain", because a file can also warn about such an order. The report shows the line.
- **Build folders** have their own group, with their own repair. The tool still reads them, because a build can contain a key.
- **Fewer false findings:** pictures, backups and build files have no "invisible characters". A list with 50 or more random texts in one file is one finding, and one decision.
- **Fewer rows for large files:** four or more files larger than 100 MB in one folder, such as backups, are one finding. It still stops the answer, and a new file needs a new decision.
- Measures such as `11-second`, colors, versions and cut texts of Windows programs near the word "pass" are not passwords. A setting with the name "password" still keeps its value. Normal direction signs in Arabic and Hebrew text are not "invisible characters".
- A very long line is not cut in the middle of a name. Before, a part of a random text could look like a password setting.
- An empty file that is closed for you does not stop the answer. A closed file with content still does.
- If a part cannot be read, the live view says it immediately, not only at the end.
- **The network is off** during a check, on Linux. The system closes it for the tool and the scanner. If this is not possible, the tool says so.
- **The scanner is compared with its SHA-256 before each scan.** Before, this happened only at the installation. A changed scanner is not used, and the answer is NOT KNOWN.
- **`SHA256SUMS`:** the report, the live view and `doctor` name each changed file of the tool.
- Python loads no packages of the user, no `PYTHON*` variables and no saved bytecode.
- **A terminal app:** `agent-safe` without a command opens a menu. Select the work, give the folder, and it starts.
- **Pictures:** a large logo, and a robot at a gate. The gate is open, closed or in doubt, as the answer is.

## 0.9.1, 2026-12-25

- Repaired: a random key that ends like a number, such as `0x7`, was missed in an address or a header. In a test with fake keys, this was about 1 in 13,000.

## 0.9.0, 2026-12-25

The first version in its own repository. It is a pilot version.

- `report`: one answer, and resolutions for each group of problems. Also a table for a spreadsheet.
- `clean-copy`: a copy for an AI agent, without history and without found secrets.
- A reader that understands the context of a secret, also in Japanese.
- Masks for long keys. Passwords are always hidden.
- `decide` can close many findings with one command.
- Search for hidden characters and dangerous orders to AI tools.
- `install.sh` for Linux and macOS, and `doctor` to examine the setup.
- Checks for GitHub and GitLab.
- A test makes sure that no text pattern can run for hours.

**Not tested yet:** macOS, ARM, and Windows with WSL2.
