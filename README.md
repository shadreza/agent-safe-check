# agent-safe-check

**Can an AI agent use this project?** This tool gives the answer.

An AI agent reads each file in a project. If a file has a password or a key, the agent can read it and send it to a different company.
So check the project first. Think of a guard at the door: nobody goes in before the guard looks at the bag.

![The first page of a report](docs/report.png)

## Install

You need Git and Python 3.12 or newer.

```sh
git clone git@github.com:shadreza/agent-safe-check.git
cd agent-safe-check
./install.sh
```

The last lines must all say `ok`. To examine the setup again, run `agent-safe doctor`.

| System | State |
|---|---|
| Linux x86_64 | Tested |
| Linux ARM, macOS | The installer supports them. **Not tested yet** |
| Windows | Use WSL2 with Ubuntu 24.04. **Not tested yet** |

## Use it in four steps

```sh
agent-safe report PROJECT        # 1. Check the project, and make a report
```

2. **Open the report.** It shows each problem and how to repair it. The most secure repair is first.
3. **Cancel each real key** at its provider. To delete the text is not enough.
4. **Make a copy for the agent**, if you cannot repair everything today:

```sh
agent-safe clean-copy PROJECT    # no Git history, no secret files, found secrets are blanked
```

## The four answers

| Answer | Meaning |
|---|---|
| **YES, in the agent room** | No open problem. Run the agent in a sandbox, because no tool finds each secret |
| **NOT YET** | Some text looks like a secret. A person must decide |
| **NO** | There is a real secret, or a file that can start a program |
| **NOT KNOWN** | A part of the check did not run |

## What it promises

- It only **reads** your project.
- It sends **nothing** out. The check needs no network.
- It never shows a full secret. A long key looks like `as...sf`. A password is `[hidden]`.

## What it does not promise

**It does not find each secret.** In our last blind test, it found 43 of 50 fake secrets. Read [Limits](docs/LIMITS.md) before you trust a "YES".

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
