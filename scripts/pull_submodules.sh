#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

# pull_submodules.sh
#
# Reads .gitmodules, checks each submodule path.
# If the submodule directory is missing or empty, initializes it.
#
# If running in GitLab CI, rewrites SSH-style Git URLs to HTTPS and
# uses the job token for authentication.

SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
SOURCE_DIR="$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/.."}")"
source "${SOURCE_DIR}/tools/util.sh"

GITMODULES_FILE="${SOURCE_DIR}/.gitmodules"

if [ ! -f "${GITMODULES_FILE}" ]; then
    echo "No .gitmodules file found in $(pwd); nothing to do."
    exit 0
fi

if test -e "${SOURCE_DIR}/.git"; then
    set_default SUBMODULE_STATUS "$(git -C "${SOURCE_DIR}" submodule status)"
fi
set_default SUBMODULE_FETCH_DEPTH 10

submodule_should_recurse() {
    # mcuboot carries its own nested submodules, but rse_fw does not use them.
    if [ "$1" = "lib/ext/mcuboot/repo" ]; then
        return 1
    fi

    return 0
}

submodule_update() {
    # Update one submodule, optionally recursing into its nested submodules.
    local repo_root="$1"
    local path_rel="$2"

    if submodule_should_recurse "${path_rel}"; then
        git_with_rewrite -C "${repo_root}" submodule update --init --recursive -- "${path_rel}"
    else
        git_with_rewrite -C "${repo_root}" submodule update --init -- "${path_rel}"
    fi
}

git_with_rewrite() {
    # Wraps `git clone` so SSH-style GitLab URLs are rewritten to HTTPS with CI_JOB_TOKEN.
    #
    # Usage:
    #   git_clone_with_insteadof --filter=blob:none -- "$url" "$dest"
    #
    # Notes:
    # - Does not modify global/system git config.
    # - In CI, rewrites:
    #     git@<host>:...        -> https://gitlab-ci-token:<token>@<host>/...
    #     ssh://git@<host>/...  -> https://gitlab-ci-token:<token>@<host>/...
    # - Outside CI (or without token), just runs `git clone` unchanged.

    local host="${CI_SERVER_HOST:-}"
    local token="${CI_JOB_TOKEN:-}"

    # If we cannot apply auth rewrite, fall back to plain clone
    if [[ -z "$host" || -z "$token" ]]; then
      git "$@"
      return $?
    fi

    git \
        -c "url.https://gitlab-ci-token:${token}@${host}/.insteadOf=git@${host}:" \
        -c "url.https://gitlab-ci-token:${token}@${host}/.insteadOf=ssh://git@${host}/" \
        "$@"
}

# -----------------------------
# Iterate through .submodule_status
# (No git calls inside loop for name/url resolution)
# -----------------------------
while IFS= read -r line; do
    [ -z "${line}" ] && continue

    # version is the first whitespace-separated token in `git submodule status`
    version="$(printf '%s\n' "${line}" | awk '{print $1}' | sed 's/-//g')"

    # Path is the second whitespace-separated token in `git submodule status`
    path_rel="$(printf '%s\n' "${line}" | awk '{print $2}')"
    [ -z "${path_rel}" ] && continue

    sub_path="${SOURCE_DIR}/${path_rel}"

    # Consider the submodule "checked out" if the directory contains a .git dir
    if test -e "${sub_path}/.git"
    then
        continue
    fi

    echo "  - ${path_rel} at ${sub_path} not checked out; initializing..."

    mkdir -p "$(dirname "${sub_path}")"
    rm -rf "${sub_path}"

    if test -e ${SOURCE_DIR}/.git
    then
        submodule_update "${SOURCE_DIR}" "${path_rel}"
    else
        url=$(git config -f ${SOURCE_DIR}/.gitmodules --get submodule.${path_rel}.url)
        if [[ ("$url" == ./*) || ("$url" == ../*) ]]; then
            if [ -z "${SUPERPROJECT_URL}" ]; then
                echo "SUPERPROJECT_URL must be defined to resolve relative submodules"
                exit 1
            fi

            url=$(echo "${SUPERPROJECT_URL%.git}/$url" | \
                  sed -E 's#/\./#/#g; :a; s#([^:]/)[^/]+/\.\./#\1#g; ta')
        fi

        echo "Resolved submodule URL for ${path_rel}: ${url}"
        echo "    URL: ${url}"
        echo "    VERSION: ${version}"
        echo "    PATH: ${path_rel}"

        git_with_rewrite -C "${SOURCE_DIR}" clone --depth=1 -- "$url" "$path_rel"

        if ! git_with_rewrite -C "${SOURCE_DIR}/${path_rel}" fetch --depth="${SUBMODULE_FETCH_DEPTH}" origin "${version}"; then
            echo "ERROR: failed to fetch submodule commit"
            echo "    PATH:    ${path_rel}"
            echo "    URL:     ${url}"
            echo "    VERSION: ${version}"
            echo "    Checking whether commit exists on remote..."

            if git_with_rewrite ls-remote "$url" "$version" | grep -q "$version"; then
                echo "    Commit ${version} exists on remote."
                echo "    Likely cause: remote/server-side fetch failure or shallow-fetch issue."
            else
                echo "    Commit ${version} was NOT found on remote ${url}"
                echo "    Likely cause: submodule pointer refers to deleted or rewritten history."
            fi

            exit 1
        fi

        git_with_rewrite -C "${SOURCE_DIR}/${path_rel}" checkout --detach "${version}"
        if submodule_should_recurse "${path_rel}"; then
            git_with_rewrite -C "${SOURCE_DIR}/${path_rel}" submodule update --init --recursive
        fi
    fi

    echo "  - Submodule '${path_rel}' initialized at '${sub_path}'"
done <<< "${SUBMODULE_STATUS}"
