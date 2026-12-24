# Team guide

## Who does what

| Person | Work |
|---|---|
| Engineer | Makes the report, and repairs the findings |
| Project lead | Decides about each "possible" finding. Says if AI tools are permitted |
| Owner of the key | Cancels the key. For a client key, the client agrees first |
| Owner of this tool | Repairs the tool, and makes new versions |

An AI agent can repair code. It must not record a decision, and it must not cancel a key.

## Start with a project

```mermaid
flowchart LR
    A[Make the report] --> B{Answer}
    B -->|YES| E[Start the agent in a sandbox]
    B -->|NOT YET| C[A person decides] --> A
    B -->|NO| D[Cancel the keys and repair] --> A
    D -->|Work must start today| F[Make a clean copy] --> E
```

1. **Ask first.** The owner of the project must permit AI tools. A "YES" of this tool is not a permission.
2. **Make the report** with the full Git history.
3. **Cancel the real keys.** Start with the certain ones in the current files.
4. **Decide** about the possible ones.
5. **Add the [pull request check](PULL-REQUEST-CHECK.md)**, so that no new secret comes in.
6. **Check again** each month, and after each large change.

## Which finding is first?

The table from `--csv` has a priority for each finding.

| Priority | Finding | Time |
|---|---|---|
| **P0** | Certain, and in the current files | Today, before any AI tool |
| **P1** | Certain, but only in the history | This week |
| **P2** | Possible | A person looks at it this week |

## Share the work in a spreadsheet

1. Run `agent-safe report PROJECT --csv`.
2. Import the table into your spreadsheet. Give access only to people who need it.
3. Fill in Owner, Response and Comment.

If you make the table again in the same place, the tool keeps these three columns for each finding that is still open. The table before it stays as `.old.csv`.
Never write a key in the spreadsheet, in a chat or in a ticket.

## A key leaked. What now?

A key leaked if it was in Git, in a chat, in an AI session, in a log or in a screenshot. Also in a private place.

| Time | Do this |
|---|---|
| **0 to 15 minutes** | Tell the owner of the key and the project lead. Say the type and the place, never the key. **Cancel the key** |
| **15 to 60 minutes** | Read the access log and the bill of the service. Did a stranger use it? |
| **Today** | Make a new key with the smallest rights and a spending limit. Store it outside the project |
| **This week** | Find out why it occurred. Add a check, so that it cannot occur again |

For a client key, tell the client at once.

## Decisions for the full team

Normally, decisions stay on one laptop. To share them, use a separate private repository. [Pull request check](PULL-REQUEST-CHECK.md) shows how.
