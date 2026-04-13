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

if ! test -e "${BUILD_DIR}/build-spe/bin"
then
    "${SOURCE_DIR}/scripts/build.sh" "$@"
fi

env SOURCE_DIR="${SOURCE_DIR}" \
    BUILD_DIR="${BUILD_DIR}" \
    "${SCRIPT_DIR}/static_checks/bl1_rom_error_codes.sh"
