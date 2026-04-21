#!/bin/bash
#-------------------------------------------------------------------------------
# Copyright (c) 2026, Arm Limited and Contributors. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/.."}")
REQUIRED_MAPS=(
    "${BUILD_DIR}/build-spe/bin/bl1_loader.map"
    "${BUILD_DIR}/build-spe/bin/bl1_main.map"
)

for required_map in "${REQUIRED_MAPS[@]}"; do
    if ! test -e "${required_map}"
    then
        "${SOURCE_DIR}/scripts/build.sh" "$@"
        break
    fi
done

env SOURCE_DIR="${SOURCE_DIR}" \
    BUILD_DIR="${BUILD_DIR}" \
    "${SCRIPT_DIR}/static_checks/bl1_rom_error_codes.sh"
