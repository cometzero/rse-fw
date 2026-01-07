#!/usr/bin/env bash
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

in_gitlab_ci() {
    [[ -n "${GITLAB_CI:-}" ]]
}

# Convert common SSH Git URL forms to HTTPS.
# Supports:
#   git@gitlab.com:group/proj.git
#   ssh://git@gitlab.com/group/proj.git
#   git@gitlab.example.com:group/proj
to_https_url() {
    local url="$1" host path

    # ssh://git@host/group/proj(.git)
    if [[ "$url" =~ ^ssh://git@([^/]+)/(.+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        path="${BASH_REMATCH[2]}"
        echo "https://${host}/${path}"
        return 0
    fi

    # git@host:group/proj(.git)
    if [[ "$url" =~ ^git@([^:]+):(.+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        path="${BASH_REMATCH[2]}"
        echo "https://${host}/${path}"
        return 0
    fi

    # Already https/http (or other); return as-is
    echo "$url"
}

# Inject CI job token into an https URL in a GitLab-compatible way.
# Prefer gitlab-ci-token as username. Token is in CI_JOB_TOKEN.
with_job_token() {
    local https_url="$1"

    # If not https, do nothing
    if [[ ! "$https_url" =~ ^https:// ]]; then
        echo "$https_url"
        return 0
    fi

    # If already has credentials, leave it alone
    if [[ "$https_url" =~ ^https://[^/@]+@ ]]; then
        echo "$https_url"
        return 0
    fi

    # If token absent, leave it alone (may still work via preconfigured creds)
    if [[ -z "${CI_JOB_TOKEN:-}" ]]; then
        echo "$https_url"
        return 0
    fi

    # Insert credentials after scheme:
    # https://gitlab-ci-token:CI_JOB_TOKEN@host/group/proj.git
    echo "${https_url/https:\/\//https:\/\/gitlab-ci-token:${CI_JOB_TOKEN}@}"
}

# If in GitLab CI, ensure git will use the job token for HTTPS access.
# This avoids needing to embed the token directly into every URL by using an insteadOf rule.
configure_gitlab_ci_auth() {
    if ! in_gitlab_ci; then
        return 0
    fi

    if [[ -z "${CI_JOB_TOKEN:-}" ]]; then
        echo "WARNING: GITLAB_CI is set but CI_JOB_TOKEN is empty; submodule auth may fail."
        return 0
    fi

    # Configure a global rewrite:
    # any https://<host>/... becomes https://gitlab-ci-token:<token>@<host>/...
    # Use CI_SERVER_HOST when available; fall back to parsing CI_SERVER_URL.
    local host="${CI_SERVER_HOST:-}"
    if [[ -z "$host" && -n "${CI_SERVER_URL:-}" ]]; then
        host="${CI_SERVER_URL#https://}"
        host="${host#http://}"
        host="${host%%/*}"
    fi

    if [[ -n "$host" ]]; then
        git config --global url."https://gitlab-ci-token:${CI_JOB_TOKEN}@${host}/".insteadOf "https://${host}/"
    fi

    # Make sure git does not prompt in CI
    export GIT_TERMINAL_PROMPT=0
}

configure_gitlab_ci_auth

# Generate .submodule_status when we have a git checkout
if test -e "${SOURCE_DIR}/.git"; then
    git -C "${SOURCE_DIR}" submodule status > "${SOURCE_DIR}/.submodule_status"
fi

SUBMODULE_STATUS_FILE="${SOURCE_DIR}/.submodule_status"

# -----------------------------
# Parse .gitmodules once (no git calls in loop)
# Build maps:
#   SUBMODULE_URL_BY_PATH["path/rel"] = "url"
# -----------------------------
declare -A SUBMODULE_URL_BY_PATH

# This awk parses blocks like:
# [submodule "name"]
#   path = foo/bar
#   url  = git@host:group/repo.git
#
# It emits: <path>\t<url>
while IFS=$'\t' read -r _path _url; do
    [ -n "${_path}" ] && [ -n "${_url}" ] && SUBMODULE_URL_BY_PATH["${_path}"]="${_url}"
done < <(
    awk '
        BEGIN { name=""; path=""; url="" }
        /^\[submodule[[:space:]]+"[^"]+"\]$/ {
            # flush previous block if complete
            if (path != "" && url != "") {
                printf "%s\t%s\n", path, url
            }
            name=$0
            path=""; url=""
            next
        }
        /^[[:space:]]*path[[:space:]]*=/ {
            sub(/^[[:space:]]*path[[:space:]]*=[[:space:]]*/, "", $0)
            path=$0
            next
        }
        /^[[:space:]]*url[[:space:]]*=/ {
            sub(/^[[:space:]]*url[[:space:]]*=[[:space:]]*/, "", $0)
            url=$0
            next
        }
        END {
            if (path != "" && url != "") {
                printf "%s\t%s\n", path, url
            }
        }
    ' "${GITMODULES_FILE}"
)

# -----------------------------
# Iterate through .submodule_status
# (No git calls inside loop for name/url resolution)
# -----------------------------
while IFS= read -r line; do
    [ -z "${line}" ] && continue

    # Path is the second whitespace-separated token in `git submodule status`
    path_rel="$(printf '%s\n' "${line}" | awk '{print $2}')"
    [ -z "${path_rel}" ] && continue

    sub_path="${SOURCE_DIR}/${path_rel}"

    url="${SUBMODULE_URL_BY_PATH[${path_rel}]:-}"
    if [ -z "${url}" ]; then
        echo "WARNING: No URL found in .gitmodules for submodule path '${path_rel}'; skipping."
        continue
    fi

    # Consider the submodule "checked out" if the directory exists and is non-empty.
    if [ -d "${sub_path}" ] && [ -n "$(ls -A "${sub_path}" 2>/dev/null || true)" ]; then
        continue
    fi

    echo "  - ${path_rel} at ${sub_path} not checked out; initializing..."

    mkdir -p "$(dirname "${sub_path}")"
    rm -rf "${sub_path}"

    if in_gitlab_ci; then
        https_url="$(to_https_url "$url")"
        auth_url="$(with_job_token "$https_url")"
        git -C "${SOURCE_DIR}" clone "${auth_url}" -- "${path_rel}"
        git -C "${SOURCE_DIR}/path_rel" submodule update --init --recursive
    else
        git -C "${SOURCE_DIR}" submodule update --init --recursive -- "${path_rel}"
    fi

    echo "  - Submodule '${path_rel}' initialized at '${sub_path}'"
done < "${SUBMODULE_STATUS_FILE}"
