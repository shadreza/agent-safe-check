# Security

## You found a hole in this tool

A hole is, for example: the tool says "YES" for a key that it normally finds, it shows a secret, or a project can start a program during a check.

1. **Do not write a public issue.** Tell the owner, Shad Reza, in a private message.
2. Say how to repeat it, with a **fake** key. Never send a real one.
3. Until it is repaired, do not trust a "YES" for a similar project.

A secret that the tool does not find is not a hole, but we want to know it. Send the **form** of the text with a fake value.

## You found a real key

Cancel it now. Read [A key leaked](docs/TEAM-GUIDE.md#a-key-leaked-what-now).

## How we test the tool

- Each guard has a test. Many tests also remove the guard, and prove that the test then fails.
- Each test that uses a fake secret also makes sure that no output shows it.
- An AI "thief" attacks the tool after a change of a guard. In its last two runs, it found 19 holes. All are repaired, and each repair has a test.

## Outside parts

| Part | Version | Protection |
|---|---|---|
| Betterleaks | 1.10.1 | The SHA-256 is fixed in `install.sh`. A different file is not installed |
| Python, Git | From your system | Keep them up to date |

Before a new scanner version: read its [advisories](https://github.com/betterleaks/betterleaks/security/advisories), and wait until it is 14 days old.
