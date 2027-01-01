# agent-safe-check

**Can an AI agent use this project?** This tool gives the answer.

> **This is a beta version.** It is tested on Linux only, and it does not find each secret. Read [Limits](docs/LIMITS.md).

An AI agent reads each file in a project. If a file has a password or a key, the agent can read it and send it to a different company.
So check the project first. Think of a guard at the door: nobody goes in before the guard looks at the bag.

![The first page of a report](docs/report.png)

## Install

You need Git and Python 3.12 or newer.

```sh
git clone https://github.com/shadreza/agent-safe-check.git
cd agent-safe-check
./install.sh
```

The last lines must all say `ok`. To examine the setup again, run `agent-safe doctor`.

**Many machines?** Write the SSH name of each one on its own line in `~/.config/agent-safe/hosts`. Then one command installs or updates all of them, with the branch that you have here:

```sh
agent-safe-sync      # from any folder: pushes your commits, then installs here and on the others. "agent-safe-sync help" shows the smaller steps
```

Decisions and vaults stay on each machine.

The first time on a machine, run `./install.sh`. It puts `agent-safe-sync` on the PATH. This command uses the network. It is not a part of the checker. It asks for each password at the start, and only a person can start it.

| System | State |
|---|---|
| Linux x86_64 | Tested |
| Linux ARM, macOS | The installer supports them. **Not tested yet** |
| Windows | Use WSL2 with Ubuntu 24.04. **Not tested yet** |

## How you use it

Go to the folder of your project and type `agent-safe`. The line with **DO THIS NOW** is the best next step, so press Enter:

![The menu](docs/menu.png)

The screen of the project shows where you are, what to do now, and what not to do now. Before you press Enter, the box says what will happen. Stop when you want: the tool remembers it, and sees if the project changed.
It works over SSH too:

![The screen of a project](docs/project.png)

If you know the commands, you do not need the menu. It starts the same commands.

```mermaid
flowchart TD
    P([Your project]) --> R["<b>1. Check it</b><br/>agent-safe report PROJECT"]
    R --> Q{"<b>2. Read the answer</b><br/>Can an AI agent use it?"}
    Q -->|YES| A(["<b>Start the agent</b><br/>in a sandbox"])
    Q -->|NOT YET| L["<b>A person looks</b><br/>Is it a real secret?"]
    Q -->|NO| F["<b>3. Repair it</b><br/>Cancel each key.<br/>Follow the report"]
    Q -->|NOT KNOWN| D["<b>Find the cause</b><br/>agent-safe doctor"]
    L -->|It is a secret| F
    L -->|It is not a secret| N["<b>Record it</b><br/>agent-safe decide"]
    F --> G["<b>4. Check it again</b>"]
    N --> G
    D --> G
    G --> R

    classDef good fill:#d9f2e1,stroke:#1a7f45,color:#0b3d20
    classDef stop fill:#fbdcdc,stroke:#b42318,color:#5c120c
    classDef wait fill:#fdf0cf,stroke:#a86a00,color:#4d3100
    class A good
    class F stop
    class L,N,D wait
```

You see the work while it runs. Each number is a real count, and no name or key is on the screen:

![The live view](docs/live.png)

| Step | Do this |
|---|---|
| 1. **Check** | Run `agent-safe report PROJECT`. It shows where the report page is |
| 2. **Read** | Open the page. The large answer is at the top. The most secure repair is first |
| 3. **Repair** | Follow the report. **Cancel each real key** at its provider. To delete the text is not enough |
| 4. **Check again** | Run the same command, until the answer is YES |

### You cannot repair everything today?

Make a copy for the agent. Think of a photocopy with black bars on the secrets.

```sh
agent-safe clean-copy PROJECT    # makes PROJECT-clean beside the project
```

It also works for a folder without Git. The copy has no old Git history and no secret files. Each secret that the tool found is blanked. Give the agent the copy, not the project.
**The old keys still work, so cancel them also.**

**Later, or on a different computer over SSH:** `agent-safe open PROJECT` shows the next step, and makes the copy in the terminal.
Do you prefer a button? `agent-safe fix PROJECT` opens the last report in your browser, with a **Fix** button.

### Try it first with a practice project

It has fake secrets only. Run this in the `agent-safe-check` folder:

```sh
python3 tools/practice-project.py make ~/practice-shop
agent-safe report ~/practice-shop        # the answer is NO
agent-safe clean-copy ~/practice-shop    # makes ~/practice-shop-clean
```

## The four answers

![A robot waits at a gate. The gate shows the answer](docs/answers.png)

| Answer | Meaning |
|---|---|
| **YES, in the agent room** | No open problem. Run the agent in a sandbox, because no tool finds each secret |
| **NOT YET** | Some text looks like a secret. A person must decide |
| **NO** | There is a real secret, or a file that can start a program |
| **NOT KNOWN** | A part of the check did not run |

## What it promises

- It only **reads** your project.
- It sends **nothing** out. On Linux, the system closes the network for the tool before the check, and the screen shows it.
- It never shows a full secret. A long key looks like `as...sf`. A password is `[hidden]`.
- It examines **itself**: the scanner and the files of the tool must have the correct SHA-256. Read [Security](SECURITY.md).

## What it does not promise

**It does not find each secret.** In our last blind test, it found 40 of 50 fake secrets. Read [Limits](docs/LIMITS.md) before you trust a "YES".

## Documents

| Document | Read it when |
|---|---|
| [User guide](docs/USER-GUIDE.md) | You check a project |
| [Team guide](docs/TEAM-GUIDE.md) | You decide who does what, or a key leaked |
| [Pull request check](docs/PULL-REQUEST-CHECK.md) | You want GitHub or GitLab to stop new secrets |
| [How it works](docs/HOW-IT-WORKS.md) | You want to know the design, or change the code |
| [Limits](docs/LIMITS.md) | You want to know what it misses |
| [Security](SECURITY.md) | You found a hole in this tool |
| [Contributing](CONTRIBUTING.md) | You change this tool |
| [Changes](CHANGELOG.md) | You want to know what is new |

## License

Copyright 2026 Shad Reza. [Apache License 2.0](LICENSE).

You can use, change and share this tool, also in a company. Keep the license and the copyright line, and say which files you changed.
There is **no warranty**: a "YES" lowers the risk, but it is not a guarantee.

The installer downloads the scanner [Betterleaks](https://github.com/betterleaks/betterleaks) from its own page. It has the MIT license, and it is not in this repository.
