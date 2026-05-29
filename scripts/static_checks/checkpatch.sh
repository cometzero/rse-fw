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

# Set the chechpatch executable
set_default CHECKPATCH "/opt/checkpatch/checkpatch.pl"

# Paths that should be excluded from the checkpatch
# run
CHECKPATCH_EXCLUDE_PATHS=(   \
    "lib/ext/tf-m-tools"    \
    "lib/ext/mldsa-native"    \
    "lib/ext/t_cose"    \
    "lib/ext/eventlog"    \
    "interface/include/mbedtls" \
    "interface/include/tf-psa-crypto" \
    "tests/test_plan.html" \
)

if ! test -e ${CHECKPATCH}
then
    echo "Skipped - checkpatch.pl not found at ${CHECKPATCH}"
    exit 0
fi

CHECKPATCH_LOG=$(mktemp)
trap 'rm -f "${CHECKPATCH_LOG}"' EXIT

set +e
get_repo_changes full "${GIT_BEFORE_TAG}" "${GIT_TAG}" "${CHECKPATCH_EXCLUDE_PATHS[@]}" | \
    $CHECKPATCH \
        --terse \
        --no-tree \
        --codespell \
        --ignore COMPLEX_MACRO \
        --ignore AVOID_EXTERNS \
        --ignore VOLATILE \
        --ignore PREFER_KERNEL_TYPES \
        --ignore LEADING_SPACE \
        --ignore CODE_INDENT \
        --ignore SUSPECT_CODE_INDENT \
        --ignore BRACES \
        --ignore CONST_STRUCT \
        --ignore INITIALISED_STATIC \
        --ignore SPDX_LICENSE_TAG \
        --ignore C99_COMMENT_TOLERANCE \
        --ignore ARRAY_SIZE \
        --ignore QUOTED_WHITESPACE_BEFORE_NEWLINE \
        --ignore FILE_PATH_CHANGES \
        --ignore NEW_TYPEDEFS \
        --ignore MULTILINE_DEREFERENCE \
        --ignore PREFER_ALIGNED \
        --ignore PREFER_SECTION \
        --show-types \
        --showfile | tee "${CHECKPATCH_LOG}"
PIPE_STATUSES=("${PIPESTATUS[@]}")
set -e

if test "${PIPE_STATUSES[0]}" -ne 0 || test "${PIPE_STATUSES[2]}" -ne 0
then
    exit 1
fi

if test "${PIPE_STATUSES[1]}" -eq 0
then
    exit 0
fi

if grep -Eq '(^|[[:space:]])ERROR:[A-Z0-9_]+' "${CHECKPATCH_LOG}"
then
    exit 1
fi

if grep -Eq '(^|[[:space:]])WARNING:[A-Z0-9_]+' "${CHECKPATCH_LOG}"
then
    exit 0
fi

exit "${PIPE_STATUSES[1]}"
