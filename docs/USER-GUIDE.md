# User guide

## Which command do I need?

**Start with `report`.** It is for people. The other commands are for special work.

| You want | Command |
|---|---|
| A menu, and no commands to learn | `agent-safe` |
| To continue: where was I, and what is the next step? | `agent-safe open PROJECT` |
| The answer: can an AI agent use this project? | `agent-safe report PROJECT` |
| A copy for the agent, because you cannot repair everything today | `agent-safe clean-copy PROJECT` |
| The report in the browser, with a button that makes this copy | `agent-safe fix PROJECT` |
| To close a finding, after you looked at it | `agent-safe decide PROJECT ID ...` |
| To answer the questions of a clean copy | `agent-safe review PROJECT` |
| To move the secrets out of the code, so that the project still works | `agent-safe move-out PROJECT` |
| To start a program with these secrets | `agent-safe run PROJECT -- COMMAND` |
| To stop new secrets before each commit | `agent-safe install-hook PROJECT` |
| To examine the tool itself | `agent-safe doctor` |

`report` and `check --at join` do the same full check. `report` also writes a page with the repairs. `check` is for programs and hooks.

**The menu** starts these commands for you, and shows your last projects. It cannot close a finding, because that needs a name and a reason. It never asks for a password or a key of your project. For the review page, you choose a new password.

One line has **DO THIS NOW**. It is the best step, and the cursor is on it already. The box below the list says what Enter does, before you press it. To stop the movement on the screen, set `AGENT_SAFE_STILL=1`.

## 1. Make a report

```sh
agent-safe report PROJECT                  # writes a page in ~/agent-safe-reports
agent-safe report PROJECT --out FILE.html  # writes the page to a different place
agent-safe report PROJECT --csv            # also writes a table for a spreadsheet
```

The report must be outside the project, because an agent can read each file in the project.
It has no secret values, but it shows where secrets are. **Do not put it in a public place.**

A small project takes some seconds. A very large one can take many minutes. The screen shows each step and real counts. While you see **WORKING** and a sign that moves, the tool works. At the end it says **FINISHED**.
To stop, press Ctrl-C. Then there is no answer, and no report.

For a terminal without colors, use `--plain`, or set `NO_COLOR=1`.

### Do I need a new report each time?

No. The tool remembers the last check. `agent-safe open PROJECT` compares the project with it:

| The screen says | Meaning | Best next step |
|---|---|---|
| Nothing changed after this check | The report is still true | Make the clean copy, or repair |
| The project or the tool changed after this check | The list can be wrong | Check again |
| A part of the check did not run | The answer is not known | Read why in the report |

You can make a clean copy in each case. **The copy never trusts an old report:** it reads the project again, because the tool saves no secret value.

## Answer the questions of a clean copy

The tool is not sure about some texts and files. Only a person can say if a text is a name in the code or a secret.

```sh
agent-safe review PROJECT          # makes a page. You choose a password for it
agent-safe review PROJECT --here   # or: the same questions in the terminal
```

1. Open the page in a browser, and write the password. The page shows each text with the code around it.
2. Click one of the two buttons for each question. Not sure? Choose the second one: the copy is safer, and your project keeps the text.
3. At its end, the page shows a short answer, such as `k7m-ok` or `k7m-2-5`. Write it in the menu.

The page is safe to copy to a different computer, if the password is good. Do not send the password with it.

## Move the secrets out of the code

This repairs the project itself. A clean copy is for today. This is for always.

```sh
agent-safe move-out PROJECT              # the plan. Nothing is written
agent-safe move-out PROJECT --apply      # change the files, and put the values in the vault
agent-safe run PROJECT -- COMMAND        # start the program with the values, for example: -- docker compose up
agent-safe vault PROJECT                 # which values does the program need, and which are set here?
agent-safe vault PROJECT NAME            # set one value. You do not see what you type
agent-safe move-out PROJECT --undo       # put the files back
```

1. Commit your work first, so that you can see each change with `git diff`.
2. Look at the plan. Then use `--apply`, and test the program with `agent-safe run`.
3. Change the places on the list for a person. The list gives the reason for each one.
4. **Make new keys at the provider.** The old ones still work, and they are in the Git history. Put the new ones in the vault: `agent-safe vault PROJECT NAME`.
5. On a server, give the program the same variables in the normal way of the server. For PHP-FPM, that is `env[NAME]` in the pool, because PHP-FPM deletes the variables by default.

**The project holds the names only.** `move-out --apply` writes the file `agent-safe.names`. Commit it. It has no value.
On a second computer, `agent-safe vault PROJECT` shows what is missing. `agent-safe run` stops and names each missing value. A value that the environment already has counts, so a server needs no vault.
Docker Compose settings files are not in `agent-safe.names`.

**Only a person:** `run`, and `vault` with a name, stop inside Claude Code. This is a stop sign, not a lock. Also forbid them in the settings of your agent, and forbid it to read `~/.local/share/agent-safe/vault`.

**Docker Compose with `env_file`:** the secret lines of the settings file go to a second file in the folder `env` of the vault, and the compose file reads both files. Start it with `agent-safe run PROJECT -- docker compose up`.
Each person of the team, and each server, needs an own folder with these files, and the variable `SECRETS_DIR` with its path. Give the files to them in a secure way, not in Git and not in a chat.

**Who can read the vault?** Only your user, and so also an agent that runs as your user without a sandbox. To stop this, give the vault to root:

```sh
sudo tools/lock-vault.sh VAULT_FOLDER          # move-out shows the folder. Linux only
sudo tools/lock-vault.sh --open VAULT_FOLDER   # give it back
```

Then the program runs as the user `agent-safe-vault`, and needs your sudo password. This does not help if your user has sudo without a password, or is in the group `docker`: the script says so.
An agent can still change the code, and changed code can print a secret when you start it. So read the changes of an agent before you start the program.

## 2. Read the report

| Part | What it tells you |
|---|---|
| The large answer | If an AI agent can use the project |
| How to get to YES | The steps, in the correct order |
| Issues and resolutions | Each group of problems, with two or three repairs |
| Notes | Small things that do not stop the work |
| What the tool did | Each step with its count and time, and if the network was off |
| Limits | What the tool did not read |

**Build folders** such as `target` or `dist` have their own group. The tool reads them, because a build can contain a key. The best repair is to delete the folder before an agent starts.

| Word | Meaning |
|---|---|
| **Certain** | It is a secret. Repair it |
| **Possible** | It looks like a secret. Look at the place, then decide |
| **ID** | The number of the finding. You need it to record a decision |
| **Mask** | `as...sf` shows the start and the end of a long key. It helps you find the key at the provider |

## 3. Repair a real secret

Do it in this order:

1. **Cancel the key** at the provider, or change the password.
   A deleted key text is still in the Git history and in each copy. Only a cancelled key is safe.
2. **Look at the access log** of the service. Did a stranger use the key?
3. **Move the new value** out of the project. The report shows the best place.
4. **Record it:** `agent-safe decide PROJECT ID --status revoked --owner NAME --reason "Cancelled on 2026-12-25"`
5. **Make the report again.**

> "We do not use this key any more" is not the same as "cancelled". Look at the provider.

## 4. Close a false finding

Look at the place first. Then start this command in your own terminal:

```sh
agent-safe decide PROJECT
```

It shows each open finding, with its place and its line. You say: leave it blocked, a false alarm, for tests only, or cancelled.
The first choice is always "leave it blocked". At the end, you give a name and a reason, and nothing is saved before this.
The menu has the same step: "Decide about the findings".

With an ID, the command does not ask:

```sh
agent-safe decide PROJECT ID --status false-positive --owner NAME --reason "A test value"
agent-safe decide PROJECT ID ID ID --status false-positive --owner NAME --reason "Code of a public package"
```

| Status | Use it for |
|---|---|
| `false-positive` | It is not a secret |
| `revoked` | It was a secret, and it is cancelled |
| `dev-only` | A value for development only. It must have low value |
| `reviewed` | A dangerous file that a person read |

A decision ends after 90 days. Use `--days` for a different time, up to 365.
If the value changes, the decision does not count for the new value.

**Only a person records a decision. An AI agent must not do it.**

## 5. Make a clean copy

Think of a photocopy with black bars.

```sh
agent-safe clean-copy PROJECT                 # makes PROJECT-clean beside the project
agent-safe clean-copy PROJECT --out FOLDER --ref BRANCH
agent-safe clean-copy PROJECT --without app/tmp --without logs   # folders that the agent does not need
```

- The copy has the committed files only. It has no old Git history and no key files. A settings file such as `.env` stays, with a mark for each value.
- A project without Git: the copy has the files as they are now. Folders such as `node_modules` stay out, so install the packages again.
- Each found secret is a mark, such as `REDACTED_TACEDRATECART`. The same value has the same mark in all files. The command shows these files, because their code can need a change.
- A name in the code that looks like a secret stays, and the command lists it. Look at each one before an agent uses the copy.
- In a terminal you see a short result. All lists are on a page in `~/agent-safe-reports`, with the name `PROJECT-NUMBER-copy.html`.
- If a secret is still there at the end, the tool deletes the copy. With `--leave-out`, it leaves out only the file with this secret, and names it.
- A value with a decision of a person stays in the copy. The command shows how many.

**The old keys still work.** The copy does not cancel them.

### After the agent worked: bring the work back

```sh
agent-safe bring-back PROJECT            # a list of what the agent did. Nothing is written
agent-safe bring-back PROJECT --show     # each change
agent-safe bring-back PROJECT --apply    # write the good files in the project
```

Your real values stay in their lines. Read the changes before you start the project, because the agent wrote them.
`--apply` writes only what the last list showed, so look at the list first.
Many files need a person first: each file that is not simple source code, a deleted file, a new line with a mark, and a change beside a real value. Look at them, then use `--apply --all`. In a new line with a mark, write the real value yourself, or better, read it from a setting.

### The Fix button

```sh
agent-safe fix PROJECT               # opens the last report of this project
agent-safe fix PROJECT --page FILE   # opens a report that you saved in a different place
```

Click **Fix**. The tool makes a new copy beside the project, with `--leave-out`, and shows the result on the page. It never writes over an older copy.
The saved page has no button, because it has no script and cannot start a program. So keep the terminal open, and press Ctrl-C at the end.

### The project is on a different computer

Example: you sit at computer A. The project is on computer B, and you use B over SSH.

**The simple way, without a browser:** on B, run `agent-safe open PROJECT`, and select "Make a clean copy".

**The page with the button:** think of a closed pipe from A to B. Only you can look into it.

1. On B, run `agent-safe fix PROJECT`. It shows one command and one address.
2. On A, open a new terminal, and run the command. It starts with `ssh -N`. It shows nothing, and this is correct. Keep it open.
3. On A, open the address in the browser. The address works for one browser only.

- If A cannot use the port, stop the page and select a different one: `agent-safe fix PROJECT --port 47700`.
- If you use a short SSH name for B, write it in place of `user@address`.
- **Never open the page to the network** with a firewall rule or a public tunnel. The report shows where the secrets are.
- A large project needs a long time. Start `tmux` on B first, so that a broken connection does not stop the work.

### Bring the work back

To bring the work back, make a patch in the copy. Read it, then apply it in the project:

```sh
cd PROJECT-clean
git add -A
git diff --cached > ../work.patch
cd ../PROJECT
git apply --reject ../work.patch
```

If the project does not use Git, `git apply` works too. A file that was left out is not in the patch.
If a change is beside a `REDACTED` text, Git cannot apply it. It writes that part to a file with the ending `.rej`. Do this part by hand, then delete the file.

## 6. Stop new secrets before each commit

```sh
agent-safe install-hook PROJECT
```

Now Git checks the staged files before each commit. A person can skip this check, so also use the [pull request check](PULL-REQUEST-CHECK.md).

## All commands

| Command | Work |
|---|---|
| `agent-safe report PROJECT` | Full check, with a report |
| `agent-safe clean-copy PROJECT` | A copy for an AI agent |
| `agent-safe open PROJECT` | The last check, and the best next step |
| `agent-safe fix PROJECT` | The last report in the browser, with a button for the copy |
| `agent-safe check PROJECT --at join` | Full check, in the terminal |
| `agent-safe check PROJECT --at room` | The current files only, without the history |
| `agent-safe check PROJECT --at commit` | The staged files |
| `agent-safe check PROJECT --at pr --base origin/main` | The files, and the new commits |
| `agent-safe snapshot PROJECT`, then `check --at agent` | Before and after an agent works: which files that can start a program did it change? |
| `agent-safe decide PROJECT` | Look at each open finding, and decide |
| `agent-safe lessons` | What your decisions say about the rules of the tool. Numbers only |
| `agent-safe decide PROJECT ID ...` | Record a decision without questions |
| `agent-safe install-hook PROJECT` | Check each commit |
| `agent-safe doctor` | Examine the setup |

| Exit status | Meaning |
|---|---|
| 0 | No open problem |
| 1 | An open problem |
| 2 | The check did not run fully. Treat it as a stop |

## If something does not work

| Problem | Do this |
|---|---|
| `agent-safe: command not found` | Add `~/.local/bin` to your PATH, and open a new terminal |
| "The scanner is not installed" | Run `./install.sh` |
| "This is a shallow clone" | Run `git fetch --unshallow` in the project |
| "The folder for the copy exists" | Move the old copy, or use `--out` |
| A different problem | Run `agent-safe doctor`, and send its text to the owner of the tool |

## Remove it

Delete `~/.local/bin/agent-safe`, `~/.local/share/agent-safe`, `~/agent-safe-reports` and this folder.
`~/.local/share/agent-safe` also has your decisions.
