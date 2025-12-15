#!/usr/bin/env bash
set -eo pipefail

# pull_submodules.sh
#
# Reads .gitmodules, checks each submodule path.
# If the submodule directory is missing or empty, clone it using the
# URL (and optional branch) from .gitmodules.

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
source ${SOURCE_DIR}/tools/util.sh

GITMODULES_FILE="${SOURCE_DIR}/.gitmodules"

if [ ! -f "${GITMODULES_FILE}" ]; then
    echo "No .gitmodules file found in $(pwd); nothing to do."
    exit 0
fi

echo "Pulling submodules based on ${GITMODULES_FILE}"

# Enumerate all submodule paths from .gitmodules
git config --file "${GITMODULES_FILE}" --get-regexp '^submodule\..*\.path$' \
  | while read -r key path; do
        # key:  submodule.<name>.path
        # path: relative path to the submodule working tree
        name="${key#submodule.}"   # <name>.path
        name="${name%.path}"       # <name>

        url="$(git config --file "${GITMODULES_FILE}" "submodule.${name}.url" || true)"
        branch="$(git config --file "${GITMODULES_FILE}" "submodule.${name}.branch" || true)"

        if [ -z "${url}" ]; then
            echo "WARNING: No URL for submodule '${name}' (path: ${path}); skipping."
            continue
        fi

        echo "Submodule '${name}' at path '${path}' (url: ${url}${branch:+, branch: ${branch}})"

        # Consider the submodule "checked out" if the directory exists and is non-empty.
        if [ -d "${path}" ] && [ -n "$(ls -A "${path}" 2>/dev/null || true)" ]; then
            echo "  - Already checked out; skipping clone."
            continue
        fi

        echo "  - Not checked out; cloning..."

        # Ensure parent directory exists
        mkdir -p "$(dirname "${path}")"

        # Remove any empty / partial directory
        rm -rf "${path}"

        git clone "${url}" "${path}"

        # Shallow clone, including submodules (also shallow)
        if [ -n "${branch}" ]; then
            git clone \
                --depth 1 \
                --recurse-submodules \
                --shallow-submodules \
                --branch "${branch}" \
                "${url}" "${path}"
        else
            git clone \
                --depth 1 \
                --recurse-submodules \
                --shallow-submodules \
                "${url}" "${path}"
        fi

        (
            cd "${path}"
            git clean -fdx || true
        )

        echo "  - Submodule '${name}' initialized at '${path}'"
    done
