# Security

## You found a hole in this tool

A hole is, for example: the tool says "YES" for a key that it normally finds, it shows a secret, or a project can start a program during a check.

1. **Do not write a public issue.** On the page of this repository, open **Security**, then **Report a vulnerability**. Only the owner, Shad Reza, can read it.
2. Say how to repeat it, with a **fake** key. Never send a real one.
3. Until it is repaired, do not trust a "YES" for a similar project.

A secret that the tool does not find is not a hole, but we want to know it. Send the **form** of the text with a fake value.

## You found a real key

Cancel it now. Read [A key leaked](docs/TEAM-GUIDE.md#a-key-leaked-what-now).

## Protection against a changed tool

A hacked tool is worse than no tool. Think of the seal on a medicine bottle: if it is broken, do not use it.

| Danger | Protection |
|---|---|
| The scanner has a bad download | `install.sh` installs only a file with the correct SHA-256 |
| A program changes the scanner later | The tool compares the SHA-256 before each scan. If it is wrong, the scanner does not run |
| Somebody changes the code of the tool | The live view, the report and `doctor` compare each file with `SHA256SUMS` |
| A bad Python package on your computer | Python loads its own library and our folder only. We use no outside package |
| The tool or the scanner sends your keys out | On Linux, the system closes the network for both before the check. The screen shows it |
| A website or a different user presses the Fix button | The page answers on 127.0.0.1 only, also over SSH. Its address works for one browser, and if a second program uses it, the page closes. Each click needs a cookie for this page only. The button has no input |
| A bad GitHub Action | Each action has a fixed commit ID, not a name that can move |

**Examine the tool without our code:**

```sh
git status --short        # must show nothing
sha256sum -c SHA256SUMS   # each line must say OK. On macOS: shasum -a 256 -c SHA256SUMS
git rev-parse HEAD        # compare this number with the one that the owner tells you
```

**What this cannot do.** The list of hashes is in the same place as the code. A person who takes the GitHub account can change both. Only the commit number from a different place, or a signature, shows this.
So the owner of the repository must do these things on GitHub:

1. Use a passkey or a security key for the account.
2. Protect `main`: a pull request, one review, and a green test for each change.
3. Sign each version with a key that is not on GitHub.

## How we test the tool

- Each guard has a test. Many tests also remove the guard, and prove that the test then fails.
- Each test that uses a fake secret also makes sure that no output shows it.
- An AI "thief" attacks the tool after a change of a guard. In its last six runs, it found 66 holes. They are repaired, and the important repairs have a test. A few are limits that we cannot remove, and [Limits](docs/LIMITS.md) names them.

## Outside parts

| Part | Version | Protection |
|---|---|---|
| Betterleaks | 1.10.1 | The SHA-256 is fixed in `install.sh` and `checker/scanner.sha256`. A different file is not installed, and does not run |
| Python, Git | From your system | Keep them up to date |

Before a new scanner version: read its [advisories](https://github.com/betterleaks/betterleaks/security/advisories), and wait until it is 14 days old.
