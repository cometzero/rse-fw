#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

MAX_LINE_LENGTH=100

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

is_in_submodule() {
    local abs_path="$1"
    local rel_path

    rel_path=$(realpath --relative-to="${SOURCE_DIR}" "${abs_path}")

    while IFS= read -r submodule_path; do
        [ -n "${submodule_path}" ] || continue

        case "${rel_path}" in
            "${submodule_path}"|"${submodule_path}"/*)
                return 0
                ;;
        esac
    done < <(
        git -C "${SOURCE_DIR}" config -f .gitmodules \
            --get-regexp '^submodule\..*\.path$' 2>/dev/null | awk '{print $2}'
    )

    return 1
}

set_default CHANGED_FILES \
"$(get_repo_changes name-only "${GIT_BEFORE_TAG}" "${GIT_TAG}")"

mapfile -t changed_python_files < <(
    printf '%s\n' "${CHANGED_FILES}" | while IFS= read -r file; do
        [ -n "${file}" ] || continue
        [ -e "${file}" ] || continue

        case "${file}" in
            *.py) ;;
            *) continue ;;
        esac

        if is_in_submodule "${file}"; then
            continue
        fi

        printf '%s\n' "${file}"
    done
)

if [ "${#changed_python_files[@]}" -eq 0 ]; then
    echo "Skipped - no changed Python files outside submodules"
    exit 0
fi

if ! command -v pycodestyle >/dev/null 2>&1; then
    echo "error: pycodestyle is required" >&2
    exit 1
fi

tmp_output=$(mktemp)
trap 'rm -f "${tmp_output}"' EXIT

if pycodestyle --max-line-length "${MAX_LINE_LENGTH}" "${changed_python_files[@]}" \
    >"${tmp_output}" 2>&1; then
    exit 0
fi

cat "${tmp_output}"

finding_count=$(grep -cve '^[[:space:]]*$' "${tmp_output}" || true)
echo
echo "Python style summary: ${finding_count} finding(s)"

exit 1
