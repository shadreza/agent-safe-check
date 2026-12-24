# agent-safe-check

This tool answers one question: can an AI agent use this project? Owner: Shad Reza.

Read `CONTRIBUTING.md` before you change something. Its rules are for AI agents too.
Read `docs/HOW-IT-WORKS.md` for the design, and `docs/LIMITS.md` before you write about results.

- Run `./tests/run.sh` before you say that a change works.
- Never run `agent-safe decide`. Only a person approves a finding.
- After a change of a guard, attack it yourself. Then write a test for each hole.
- Say what is tested, and what is not.
