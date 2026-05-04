#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/.."}")
source "${SOURCE_DIR}/tools/util.sh"

script_is_allowed_to_fail() {
    local script_name
    script_name="$(basename "$1")"
    local allowed_script

    for allowed_script in ${ALLOW_FAILURE_SCRIPTS}; do
        if [ "${allowed_script}" = "${script_name}" ]; then
            return 0
        fi
    done

    return 1
}

exit_code=0

while IFS= read -r script; do
    echo "Running ${script}"

    if env GIT_TAG=${GIT_TAG} \
           GIT_BEFORE_TAG=${GIT_BEFORE_TAG} \
           "$script" "$@"
    then
        continue
    fi

    if script_is_allowed_to_fail "${script}"; then
        echo "Ignoring failure from ${script}"
        continue
    fi

    exit_code=1
done < <(find "${SOURCE_DIR}/scripts/post_build_static_checks/" -name "*.sh" | sort)

exit ${exit_code}
