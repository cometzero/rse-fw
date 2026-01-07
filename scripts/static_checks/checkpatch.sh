#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

# Set the chechpatch executable
set_default CHECKPATCH "/opt/checkpatch/checkpatch.pl"

if ! test -e ${CHECKPATCH}
then
    echo "Skipped - checkpatch.pl not found at ${CHECKPATCH}"
    exit 0
fi

set_default GIT_TAG HEAD
set_default GIT_END_TAG ${GIT_TAG}~1

set +e
git -C ${SOURCE_DIR} diff --no-ext-diff ${GIT_TAG}..${GIT_END_TAG} -- $PATCHFILES | \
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
        --showfile
if test $? -eq 2
then
    exit 1
else
    exit 0
fi
