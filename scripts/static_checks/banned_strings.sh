#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

# tf-m-tools contains binary files which generate false positives
# in agrep search
BANNED_STRINGS_EXCLUDE_DIRS=(   \
    "lib/ext/tf-m-tools"        \
)

set_default CHANGED_FILES \
"$(get_repo_changes name-only "${GIT_BEFORE_TAG}" "${GIT_TAG}" "${BANNED_STRINGS_EXCLUDE_DIRS[@]}")"

COMMIT_FILE=$(mktemp)
git -C ${SOURCE_DIR} log --no-merges ${GIT_BEFORE_TAG}..${GIT_TAG} > ${COMMIT_FILE}
CHANGED_FILES="${CHANGED_FILES}$(printf '\n%s' "$COMMIT_FILE")"

for banned_file in $(find "${SOURCE_DIR}" -name "banned_strings.txt"); do
    banned_dir="$(cd "$(dirname "$banned_file")" && pwd)"

    # Build the per-banned-file scan list: exclude anything under banned_dir
    # and skip binary files to avoid false positives from agrep.
    mapfile -t scan_files < <(
        printf '%s\n' "${CHANGED_FILES}" | while IFS= read -r f; do
            [ -n "$f" ] || continue
            [ -e "$f" ] || continue

            # Resolve to absolute path for robust prefix matching.
            abs_f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"

            case "$abs_f" in
                "$banned_dir"/*) continue ;;
                *.svg) continue ;;
            esac

            if grep -Iq . "$f" || [ ! -s "$f" ]; then
                printf '%s\n' "$f"
            fi
        done
    )

    # Nothing to scan for this banned_file
    [ "${#scan_files[@]}" -gt 0 ] || continue

    while IFS= read -r line; do
        [ -n "$line" ] || continue

        word=$(echo "${line}" | cut -d":" -f1)
        fuzzy=$(echo "${line}" | cut -d":" -f2)

        matches="$(agrep -i -${fuzzy} "$word" "${scan_files[@]}" 2>&1 || true)"
        if ! test -z "${matches}"
        then
            echo "Found matches for banned string $word":
            echo "${matches}"
            exit 1
        fi
    done < "$banned_file"
done
