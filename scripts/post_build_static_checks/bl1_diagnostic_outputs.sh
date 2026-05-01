#!/bin/bash
#-------------------------------------------------------------------------------
# Copyright (c) 2026, Arm Limited and Contributors. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/../.."}")
CHECKER="${SOURCE_DIR}/platform/ext/target/arm/rse/common/scripts/check_bl1_diagnostic_outputs.py"
BUILD_SPE_DIR="${BUILD_DIR}/build-spe"
REQUIRED_MAPS=(
    "${BUILD_SPE_DIR}/bin/bl1_loader.map"
    "${BUILD_SPE_DIR}/bin/bl1_main.map"
)

for required_map in "${REQUIRED_MAPS[@]}"; do
    if ! test -e "${required_map}"
    then
        echo "Skipped - required BL1 map ${required_map} does not exist"
        exit 0
    fi
done

if ! command -v python3 >/dev/null 2>&1
then
    echo "ERROR: python3 not found on PATH" >&2
    exit 2
fi

if ! test -f "${CHECKER}"
then
    echo "ERROR: BL1 diagnostic output checker not found: ${CHECKER}" >&2
    exit 2
fi

CMD=(
    python3
    "${CHECKER}"
    --build-dir="${BUILD_SPE_DIR}"
)

printf 'Running command:\n%s\n\n' "${CMD[*]}"
"${CMD[@]}"
