#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fails if a tracked file lacks an SPDX-License-Identifier in its first five lines.
# Files that cannot carry a header (the licence text itself) are exempt.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

status=0
while IFS= read -r f; do
    case "$f" in
        LICENSE) continue ;;
    esac
    if ! head -n 5 "$f" | grep -q 'SPDX-License-Identifier:'; then
        echo "missing SPDX-License-Identifier: $f" >&2
        status=1
    fi
done < <(git ls-files)
exit "$status"
