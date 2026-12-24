#!/bin/sh
# Check one pull request. This script and the checker come from the tool repository,
# never from the pull request, so a pull request cannot change its own judge.
#
#   ci/check-pr.sh PROJECT_DIR BASE_COMMIT PROJECT_NAME
#
# Optional: AGENT_SAFE_TEAM_DIR and AGENT_SAFE_TEAM_KEY for the decisions of the team.
# Without them, each finding stops the pull request.
# Exit status: 0 clean, 1 blocked, 2 incomplete. Only 0 permits a merge.
set -eu
[ $# = 3 ] || { sed -n '2,10p' "$0"; exit 2; }
tool=$(dirname "$(dirname "$(readlink -f "$0")")")
project=$(readlink -f "$1")
case "$tool/" in "$project"/*) echo "STOP: the checker is inside the project." >&2; exit 2 ;; esac
case "$2" in *[!0-9a-f]* | "") echo "STOP: BASE_COMMIT must be a full commit ID." >&2; exit 2 ;; esac
exec "$tool/agent-safe" check "$project" --at pr --base "$2" --name "$3"
