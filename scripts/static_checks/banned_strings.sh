#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

is_submodule_path() {
  # Returns 0 if $1 exactly matches any submodule path in .gitmodules
  [ -f .gitmodules ] || return 1
  git config -f .gitmodules --get-regexp '^submodule\..*\.path$' 2>/dev/null \
    | awk '{print $2}' \
    | grep -Fxq -- "$1"
}

get_changed_paths() {
    git -C ${SOURCE_DIR} diff --name-only --no-merges "${GIT_BEFORE_TAG}..${GIT_TAG}"
}

# tf-m-tools contains binary files which generate false positives
# in agrep search
BANNED_STRINGS_EXCLUDE_DIRS=(   \
    "lib/ext/tf-m-tools"        \
)

set_default CHANGED_FILES \
"$(get_repo_changes name-only "${GIT_BEFORE_TAG}" "${GIT_TAG}" "${BANNED_STRINGS_EXCLUDE_DIRS[@]}")"

COMMIT_FILE=$(mktemp)
git -C ${SOURCE_DIR} log ${GIT_BEFORE_TAG}..${GIT_TAG} > ${COMMIT_FILE}
CHANGED_FILES="${CHANGED_FILES}$(printf '\n%s' "$COMMIT_FILE")"

for banned_file in $(find "${SOURCE_DIR}" -name "banned_strings.txt"); do
    banned_dir="$(cd "$(dirname "$banned_file")" && pwd)"

    # Build the per-banned-file scan list: exclude anything under banned_dir
    scan_files="$(
        printf '%s\n' ${CHANGED_FILES} | while IFS= read -r f; do
            [ -n "$f" ] || continue
            # Resolve to absolute path if possible for robust prefix matching
            if [ -e "$f" ]; then
                abs_f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
            else
                # If file doesn't exist (deleted/renamed), skip it
                continue
            fi

            case "$abs_f" in
                "$banned_dir"/*) : ;;   # skip
                *) printf '%s\n' "$f" ;;
            esac
        done
    )"

    # Nothing to scan for this banned_file
    [ -n "$scan_files" ] || continue

    while IFS= read -r line; do
        [ -n "$line" ] || continue

        word=$(echo "${line}" | cut -d":" -f1)
        fuzzy=$(echo "${line}" | cut -d":" -f2)

        matches="$(agrep -i -${fuzzy} "$word" ${scan_files} 2>&1 || true)"
        if ! test -z "${matches}"
        then
            echo "Found matches for banned string $word":
            echo "${matches}"
            exit 1
        fi
    done < "$banned_file"
done
