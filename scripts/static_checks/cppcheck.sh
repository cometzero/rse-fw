#!/bin/bash
#-------------------------------------------------------------------------------
# Copyright (c) 2021, Arm Limited and Contributors. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

if ! test -e ${BUILD_DIR}/bin
then
    echo "Skipped - BUILD_DIR not found"
    exit 0
fi

set_default GIT_TAG HEAD
set_default GIT_END_TAG ${GIT_TAG}~1

if ! command -v cppcheck &> /dev/null
then
    echo "Skipped - cppcheck not found"
    exit 0
fi

FILTERED_COMMANDS_FILE=$(mktemp --suffix='.json')

if ! test -z "${USE_DOT_CHANGED_FILES_FILE}" && test -e ${SOURCE_DIR}/.changed_files
then
    set_default CHANGED_FILES "$(cat ${SOURCE_DIR}/.changed_files)"
else
    set_default CHANGED_FILES "$(git diff --name-only ${GIT_TAG}..${GIT_END_TAG})"
fi

jq --rawfile files <(echo "$CHANGED_FILES") '
      ($files | gsub("\r";"") | split("\n") | map(select(length>0))) as $paths
      | map(select(
          .file as $f
          | ($paths | any(. as $p | ($f | endswith($p))))
        ))
    ' ${BUILD_DIR}/build-spe/compile_commands.json > ${FILTERED_COMMANDS_FILE}

if test "$(jq length ${FILTERED_COMMANDS_FILE})" -ne 0
then
    cppcheck \
        --enable=all \
        --library=${SCRIPT_DIR}/arm-cortex-m.cfg \
        --inline-suppr \
        --project=${FILTERED_COMMANDS_FILE} \
        --quiet \
        --suppress=checkersReport \
        --suppress=variableScope \
        --suppress=preprocessorErrorDirective:*/tfm_spm_log.h:34 \
        --suppress=preprocessorErrorDirective:*/cmsis_compiler.h:279 \
        --suppress=preprocessorErrorDirective:*/check_config.h:35 \
        --suppress=missingIncludeSystem \
        --suppress=unmatchedSuppression \
        --suppress=missingInclude:*/tfm_core.h:11 \
        --suppress=missingInclude:*/tfm_secure_api.h:11 \
        --suppress=unusedFunction \
        --suppress=redundantInitialization:*/security_cnt.c \
        --suppress=unreadVariable:*/tfm_crypto_func_api.c \
        --suppress=unreadVariable:*/tfm_crypto_secure_api.c
fi
