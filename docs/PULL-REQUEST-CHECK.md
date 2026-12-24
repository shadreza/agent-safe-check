# Pull request check (GitHub and GitLab)

Think of a school test. The pupil must not write the answer key.
The check uses its own files from the default branch, never files from the pull request.

The check stops a change that brings a new secret.

**State:** GitHub was tested on 2026-12-24 with a toy project. GitLab was tested on a laptop only.

## Parts

| File | Work |
|---|---|
| `ci/check-pr.sh` | Checks one pull request. You can also run it on a laptop |
| `ci/agent-safe-pr.yml` | The GitHub workflow to copy into a project |
| Decision repository | One JSON file for each project, for example `project-a.json`. Private. Only people can write to it |
| Team key | 64 random hexadecimal characters. All people and CI use the same key, so all get the same finding IDs |

## Set up (a person does this)

1. Make a private repository for the decisions. Protect its main branch. Require one review.
2. Make the team key: `openssl rand -hex 32`. Keep it in the vault and in the GitHub secret `AGENT_SAFE_TEAM_KEY`.
3. Make two read-only deploy keys: one for the checker repository, one for the decision repository.
4. Copy the workflow to the default branch of the project. Fill in the names and the full commit ID.
5. Add a ruleset: require the check `agent-safe`, and require a review of `.github/`.
6. Open a pull request with a fake secret. Make sure that it cannot merge.

## Record a team decision

```sh
export AGENT_SAFE_TEAM_DIR=~/agent-safe-decisions
export AGENT_SAFE_TEAM_KEY=...        # from the vault
agent-safe check PROJECT --at join --name project-a
agent-safe decide PROJECT ID --name project-a --status revoked --owner NAME --reason "..."
```

Then commit the changed file in the decision repository, and ask for a review.

## Limits

1. A person who can push a branch can write a workflow that reads repository secrets. For client projects, use a GitHub environment that permits only `main`. Not tested yet.
2. A pull request from a fork stops at the first step. This is intended.
3. A pull request can add a different workflow with the same job name. GitHub says that equal names give unclear results. The review of `.github/` must stop this.
4. The team key is not a secret of high value, but with it a person can test guesses for weak passwords against the IDs.
5. The check reads all files, so an old finding with no decision stops each pull request. Do the `join` check and the decisions first.
6. Also turn on GitHub push protection. It stops many secrets before they arrive. Our check runs after the push.

## GitLab

The trap is the same: a merge request can change `.gitlab-ci.yml`. The answer is different.
GitLab can take the job file from **another project** that only a few people can change.
Then the merge request has no judge file to change.

| | GitHub | GitLab |
|---|---|---|
| Where the judge file is | Default branch of the same repository | A separate project |
| Lock that stops a merge | Ruleset. Private repositories need a paid plan | "Pipelines must succeed". The GitLab documents list this page for Free, Premium and Ultimate |
| Push protection for secrets | Paid for private repositories | Ultimate only |
| Access to our private projects | Deploy keys | The job token, with an allowlist. The person who starts the pipeline must be able to read them |

### Set up

1. Make the projects `agent-safe-check`, `agent-safe-decisions` and `agent-safe-ci` in one group.
2. Put `ci/gitlab-agent-safe.yml` in `agent-safe-ci`. Replace `GROUP` and `FULL_COMMIT_ID`. Only two or three people can write there.
3. In the first two projects: Settings, CI/CD, Job token permissions. Add the project that you check.
4. In the project that you check:
   - Settings, CI/CD, General pipelines, CI/CD configuration file: `gitlab-agent-safe.yml@GROUP/agent-safe-ci`
   - Settings, CI/CD, Variables: `AGENT_SAFE_TEAM_KEY`, masked and hidden. Do not select "protected", because a merge request pipeline then cannot read it.
   - Settings, Merge requests, Merge checks: **Pipelines must succeed**. Do not select "Skipped pipelines are considered successful".
   - Restrict pipeline variables, so that a person cannot change variables of the job by hand.
5. Open a merge request with a fake secret. Make sure that GitLab does not permit the merge.

### Limits

1. The custom file replaces the normal `.gitlab-ci.yml`. The other jobs of the project must be included from that separate file.
2. A project maintainer can change the settings above. Give this role to few people.
3. A merge request from a fork runs in the fork, with the settings of the fork. Do not accept merge requests from forks.
