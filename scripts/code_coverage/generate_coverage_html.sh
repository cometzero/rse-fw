#!/usr/bin/env bash
#
# Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"${SCRIPT_DIR}/../.."}")
source "${SOURCE_DIR}/tools/util.sh"

RUN_DIR=$(realpath "${RUN_DIR:-$(pwd)}")
BUILD_DIR=$(realpath "${BUILD_DIR:-${RUN_DIR}}")
set_default CACHE_DIR "${BUILD_DIR}/cache"

set_default CODE_COVERAGE_XML_FILE "${RUN_DIR}/coverage/coverage.xml"
set_default CODE_COVERAGE_HTML_DIR "${RUN_DIR}/coverage/html"
set_default CODE_COVERAGE_REPORT_FILE_NAME "index.html"

setup_python_venv "${BUILD_DIR}/venv" "${SOURCE_DIR}"

exec python3 "${SCRIPT_DIR}/render_coverage_html.py" \
    --source-dir "${SOURCE_DIR}" \
    --coverage-xml "${CODE_COVERAGE_XML_FILE}" \
    --output-dir "${CODE_COVERAGE_HTML_DIR}" \
    --report-file-name "${CODE_COVERAGE_REPORT_FILE_NAME}" \
    "$@"
