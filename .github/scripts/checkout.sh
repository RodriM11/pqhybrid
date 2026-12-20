#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks out the repository in CI. The repository uses SHA-256 object IDs, so the clone is
# initialised with that object format explicitly instead of relying on actions/checkout.
#
# Environment: REPO (owner/name), TOKEN, REF (commit to check out), DEPTH (default 1),
#              EXTRA_REF (optional second commit to fetch, e.g. a pull request's base).

set -euo pipefail

git init -q --object-format=sha256 .
git config --local gc.auto 0
git remote add origin "https://github.com/${REPO}.git"
auth="$(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
git config --local http.https://github.com/.extraheader "AUTHORIZATION: basic ${auth}"

refs=("$REF")
if [ -n "${EXTRA_REF:-}" ]; then
    refs+=("$EXTRA_REF")
fi
git fetch -q --no-tags --depth="${DEPTH:-1}" origin "${refs[@]}"
git checkout -q --detach "$REF"
git log -1 --format='Checked out %H (%s)'
