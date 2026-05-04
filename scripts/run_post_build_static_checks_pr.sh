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

if ! test -e "${BUILD_DIR}/bin"
then
    "${SOURCE_DIR}/scripts/build.sh" "$@"
fi

GIT_TAG=HEAD
GIT_BEFORE_TAG=$(git -C "${SOURCE_DIR}" merge-base HEAD origin/main)

env SOURCE_DIR="${SOURCE_DIR}" \
    BUILD_DIR="${BUILD_DIR}" \
    GIT_TAG="${GIT_TAG}" \
    GIT_BEFORE_TAG="${GIT_BEFORE_TAG}" \
    CLEAN= \
    "${SCRIPT_DIR}/run_post_build_static_checks.sh"
