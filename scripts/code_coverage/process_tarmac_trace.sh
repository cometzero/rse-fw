#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

if test -z ${TARMAC_TRACE_OUTPUT_FILE_RAW}; then
    echo "TARMAC_TRACE_OUTPUT_FILE_RAW must be defined!"
    exit 1
fi

set_default TFM_TOOLS_DIR "${SOURCE_DIR}/lib/ext/tf-m-tools/repo"
# By default only filter BL1_main
set_default ELF_FILTER "bl1_main"

"${TFM_TOOLS_DIR}"/code_coverage/tfm_generate_coverage_report.sh --source_dir "${SOURCE_DIR}" \
                                                                 --build_dir "${BUILD_DIR}" \
                                                                 --filter_elfs "${ELF_FILTER}" \
                                                                 --output_file "${TARMAC_TRACE_OUTPUT_FILE_SHORT}" \
                                                                 "${TARMAC_TRACE_OUTPUT_FILE_RAW}"

# Raw file no longer required, remove to prevent large disk usage
rm "${TARMAC_TRACE_OUTPUT_FILE_RAW}"

genhtml --branch-coverage "${TARMAC_TRACE_OUTPUT_FILE_SHORT}" \
        --output-directory "${CODE_COVERAGE_HTML_OUTPUT_DIR}" \
        --ignore-errors inconsistent

${BUILD_DIR}/venv/bin/lcov_cobertura ${TARMAC_TRACE_OUTPUT_FILE_SHORT} --base-dir ${SOURCE_DIR} --output ${CODE_COVERAGE_HTML_OUTPUT_DIR}/coverage.xml
