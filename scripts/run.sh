#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
source ${SOURCE_DIR}/tools/util.sh

if ! test -e ${BUILD_DIR}/bin
then
    ${SOURCE_DIR}/scripts/build.sh $@
fi

set_default RUN_DIR "${BUILD_DIR}/run"
set_default UART_LOG_DIR "${RUN_DIR}/uart"
set_default RUN_PLATFORM fvp

if test -e "${PLATFORM_DIR}/run/${RUN_PLATFORM}.sh"
then
    source "${PLATFORM_DIR}/run/${RUN_PLATFORM}.sh"
elif test -e "${SOURCE_DIR}/scripts/run/${RUN_PLATFORM}/${TFM_PLATFORM}.sh"
then
    source "${SOURCE_DIR}/scripts/run/${RUN_PLATFORM}/${TFM_PLATFORM}.sh"
fi

source ${SOURCE_DIR}/scripts/run/${RUN_PLATFORM}/${RUN_PLATFORM}.sh

if test "${VERIFY_CALIPTRA_MEASUREMENTS:-0}" = "1"
then
    echo "====================== Verifying Caliptra measurements ======================"
    python3 ${SOURCE_DIR}/scripts/run/fvp/arm/rse/common/caliptra/caliptra_verify_measurements.py \
        --fvp-log "${RUN_DIR}/uart/fvp.log" \
        --bin-dir "${BUILD_DIR}/bin"
fi
