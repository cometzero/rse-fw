#!/bin/bash
#-------------------------------------------------------------------------------
# Copyright (c) 2021, Arm Limited and Contributors. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

if ! test -e ${BUILD_DIR}/bin
then
    echo "Skipped - ${BUILD_DIR}/bin does not exist"
    exit 0
fi

if ! command -v cppcheck &> /dev/null
then
    echo "Skipped - cppcheck not found on path"
    exit 0
fi

FILTERED_COMMANDS_FILE="${FILTERED_COMMANDS_FILE:-$(mktemp --suffix='.json')}"
CHANGED_FILES="$(get_repo_changes name-only "${GIT_BEFORE_TAG}" "${GIT_TAG}")"

# Filter compile_commands.json to only include entries for changed files, and only C/C++ files.
# Also exclude external code as they are not maintained by us and may generate a large number of warnings.
#
# Steps are:
# 1. Read the list of changed files into $files jq variable.
# 2. Remove carriage returns and split into an array of paths.
# 3. Remove empty lines from the array.
# 4. For each entry in compile_commands.json, check if the file matches any of the changed files.
# 5. Check if the file has a C/C++ extension.
# 6. Output the filtered list to $FILTERED_COMMANDS_FILE.
#
jq --rawfile files <(echo "${CHANGED_FILES}") '
      ($files | gsub("\r";"") | split("\n") | map(select(length>0))) as $paths
      | map(select(
          .file as $f
          | ($paths | any(. as $p | ($f | endswith($p))))
        ))
      | map(select(.file | test("\\.(c|cc|cpp|cxx)$")))
    ' ${BUILD_DIR}/build-spe/compile_commands.json > ${FILTERED_COMMANDS_FILE}

if test "$(jq length ${FILTERED_COMMANDS_FILE})" -ne 0
then
    CPPCHECK_CMD=(
        cppcheck
        --error-exitcode=1
        --enable=all
        --library=${SCRIPT_DIR}/../static_checks/arm-cortex-m.cfg
        --inline-suppr
        --project=${FILTERED_COMMANDS_FILE}
        --quiet
        --suppress=checkersReport
        --suppress=variableScope
        --suppress=preprocessorErrorDirective:*/crt_start.c:7
        --suppress=preprocessorErrorDirective:*/tfm_spm_log.h:34
        --suppress=preprocessorErrorDirective:*/cmsis_compiler.h:279
        --suppress=preprocessorErrorDirective:*/check_config.h:35
        --suppress=missingIncludeSystem
        --suppress=unmatchedSuppression
        --suppress=missingInclude:*/tfm_core.h:11
        --suppress=missingInclude:*/tfm_secure_api.h:11
        --suppress=missingInclude:*/bootutil/sign_key.h:29
        --suppress=unusedFunction
        --suppress=redundantInitialization:*/security_cnt.c
        --suppress=unreadVariable:*/tfm_crypto_func_api.c
        --suppress=unreadVariable:*/tfm_crypto_secure_api.c
        --suppress=constParameterPointer:*/tfm_crypto_api.c
        --suppress=preprocessorErrorDirective:*/mldsa/src/ct.h:362
        --suppress=constParameterPointer:*/psa_crypto_driver_wrappers.h
        --suppress=*:*/tf-psa-crypto/*
        --suppress=*:*/t_cose/*
    )

    printf 'Running command:\n%s\n\n' "${CPPCHECK_CMD[*]}"
    "${CPPCHECK_CMD[@]}"
    echo "** no cppcheck errors found **"
else
    echo "FILTERED_COMMANDS_FILE is empty, not running cppcheck"
fi
