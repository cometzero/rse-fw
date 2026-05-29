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

setup_python_venv ${BUILD_DIR}/venv

python3 ${SOURCE_DIR}/tests/validate_plan.py \
    ${SOURCE_DIR}/tests/test_plan.json \
    ${SOURCE_DIR}/tests/test_plan.schema.json
