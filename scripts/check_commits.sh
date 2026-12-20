#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks every commit in BASE..HEAD:
#   - DCO: a "Signed-off-by:" trailer matching the commit's author name and email;
#   - Conventional Commits: the subject is "<type>[(scope)][!]: <description>".
#
# usage: scripts/check_commits.sh BASE HEAD

set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 BASE HEAD" >&2
    exit 2
fi

types='build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test'
status=0

while IFS= read -r commit; do
    author="$(git log -1 --format='%an <%ae>' "$commit")"
    subject="$(git log -1 --format='%s' "$commit")"
    short="$(git rev-parse --short "$commit")"
    if ! git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" |
        grep -qxF "$author"; then
        echo "$short: missing 'Signed-off-by: $author' (DCO)" >&2
        status=1
    fi
    if ! printf '%s\n' "$subject" | grep -qE "^($types)(\([a-z0-9_./-]+\))?!?: .+"; then
        echo "$short: subject is not a Conventional Commit: '$subject'" >&2
        status=1
    fi
done < <(git rev-list --no-merges "$1..$2")

exit "$status"
