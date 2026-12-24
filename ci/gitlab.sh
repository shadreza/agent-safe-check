#!/bin/sh
# Check one GitLab merge request. The job file and this script come from other projects,
# so a merge request cannot change them.
#
#   ci/gitlab.sh PROJECT_NAME
#
# GitLab sets CI_PROJECT_DIR, CI_COMMIT_SHA and CI_MERGE_REQUEST_DIFF_BASE_SHA.
set -eu
[ $# = 1 ] || { sed -n '2,8p' "$0"; exit 2; }
tool=$(dirname "$(dirname "$(readlink -f "$0")")")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The runner can write a token into the Git settings of its own copy. So the checker gets a clean copy.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
[ "$(git -c safe.directory='*' -C "$CI_PROJECT_DIR" rev-parse --is-shallow-repository)" = false ] ||
  { echo "STOP: the copy is shallow. Set GIT_DEPTH to 0." >&2; exit 2; }
git init -q "$work/project"
git -c safe.directory='*' -c protocol.file.allow=always -C "$work/project" fetch -q "$CI_PROJECT_DIR" HEAD
git -c core.hooksPath=/dev/null -C "$work/project" checkout -q --detach FETCH_HEAD
[ "$(git -C "$work/project" rev-parse HEAD)" = "$CI_COMMIT_SHA" ] || { echo "STOP: this is not the commit of the merge request." >&2; exit 2; }
"$tool/ci/check-pr.sh" "$work/project" "$CI_MERGE_REQUEST_DIFF_BASE_SHA" "$1"
