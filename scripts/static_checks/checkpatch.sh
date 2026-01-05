#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

# Set the chechpatch executable
set_default CHECKPATCH "/opt/checkpatch/checkpatch.pl"

if ! test -e ${chechpatch}
then
    echo "Skipped - checkpatch.pl not found at ${CHECKPATCH}"
    exit
fi

set_default TAG HEAD
set_default END_TAG ${TAG}~1

YEAR=$(date +%Y)

if test "${TAG}" = "STAGED"
then
    PATCHFILES=$(git diff --staged --name-only)
else
    PATCHFILES=$(git diff ${TAG}..${END_TAG} --name-only)
fi

git -C ${SOURCE_DIR} diff --no-ext-diff ${TAG}..${END_TAG} -- $PATCHFILES | \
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
