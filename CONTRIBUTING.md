# Contributing

## Rules

1. **Fake secrets only.** Make them when the test runs. Never write one in a file.
2. **Never print or save a secret value**, also not in an error message.
3. **If a check did not run, the answer is "incomplete".** Never "clean".
4. **Do not trust the project that is checked.**
5. **Each guard needs a test.** Remove the guard one time, and see that the test fails.
6. **No client names**, account numbers or addresses in this repository.
7. **No new outside package** without a decision of the owner.
8. Write short sentences and simple words (ASD-STE100).

## Make a change

```sh
git switch -c my-change
./tests/run.sh          # all tests, one to three minutes
```

1. Write a test that fails. Then make the change.
2. Run all tests.
3. Write one line in [CHANGELOG.md](CHANGELOG.md).
4. Run `tools/checksums.sh`. It writes the new list of hashes of the tool.
5. Open a pull request. One other person reads it.

To test on macOS: GitHub, Actions, test, Run workflow.

## The tool found a wrong secret, or missed one

1. Add the form of the text to `tests/test_judge.py`: `NORMAL` for a false alarm, `SECRETS` for a miss.
2. Repair `checker/judge.py`.
3. Run the exams, because one repair can break a different case:

```sh
python3 tools/practice-project.py exam tools/exam_shop.py
python3 tools/practice-project.py exam tools/exam_logistics.py
python3 tools/practice-project.py exam tools/exam_clinic.py
python3 tools/practice-project.py exam tools/exam_school.py
```

This tool finds "secrets" in its own tests and tools. They are examples and templates.

## Make a new version

1. Change `VERSION`, and write the changes in `CHANGELOG.md`.
2. Run all tests on Linux and macOS.
3. Merge, then make a signed tag: `git tag -s v0.11.0 -m v0.11.0`. Git must know your signing key.
4. Tell the teams. The pull request check of a project uses a fixed commit, so each team changes it on purpose.

## License of your change

If you send a change, it gets the same license as this tool: [Apache License 2.0](LICENSE). Send only work that you may give away.
