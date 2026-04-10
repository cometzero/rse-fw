#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

set_default TFM_TOOLS_DIR "${SOURCE_DIR}/lib/ext/tf-m-tools/repo"
set_default CODE_COVERAGE_INPUT_DIR "${CI_PROJECT_DIR:-${SOURCE_DIR}}/runs"

find_lcov_cobertura() {
    if test -n "${LCOV_COBERTURA:-}" && test -x "${LCOV_COBERTURA}"; then
        echo "${LCOV_COBERTURA}"
        return 0
    fi

    if command -v lcov_cobertura >/dev/null 2>&1; then
        command -v lcov_cobertura
        return 0
    fi

    if test -n "${BUILD_DIR:-}" && test -x "${BUILD_DIR}/venv/bin/lcov_cobertura"; then
        echo "${BUILD_DIR}/venv/bin/lcov_cobertura"
        return 0
    fi

    if test -d "${CI_PROJECT_DIR:-}/builds"; then
        found_tool=$(find "${CI_PROJECT_DIR}/builds" -path '*/venv/bin/lcov_cobertura' -type f | sort | head -n 1)
        if test -n "${found_tool}"; then
            echo "${found_tool}"
            return 0
        fi
    fi

    echo "Unable to find lcov_cobertura" >&2
    return 1
}

input_files=()
while IFS= read -r file; do
    input_files+=("${file}")
done < <(find "${CODE_COVERAGE_INPUT_DIR}" -name "$(basename "${TARMAC_TRACE_OUTPUT_FILE_SHORT}")" | sort)

if test ${#input_files[@]} -eq 0; then
    echo "No intermediate coverage files found in ${CODE_COVERAGE_INPUT_DIR}"
    exit 1
fi

mkdir -p "$(dirname "${TARMAC_TRACE_OUTPUT_FILE_SHORT}")"
mkdir -p "${CODE_COVERAGE_HTML_OUTPUT_DIR}"

merge_tool="${TFM_TOOLS_DIR}/code_coverage/qa-tools/coverage-tool/coverage-reporting/merge.py"
temp_dir=$(mktemp -d)
trap 'rm -rf "${temp_dir}"' EXIT

merge_args=(python3 "${merge_tool}")
idx=0
for input_file in "${input_files[@]}"; do
    staged_input="${temp_dir}/coverage_${idx}.info"
    cp "${input_file}" "${staged_input}"
    merge_args+=(-a "${staged_input}")
    idx=$((idx + 1))
done

merged_info_file="${temp_dir}/merged.info"
merge_args+=(-o "${merged_info_file}")
"${merge_args[@]}"

cp "${merged_info_file}" "${TARMAC_TRACE_OUTPUT_FILE_SHORT}"

lcov_cobertura_tool="$(find_lcov_cobertura)"

genhtml --branch-coverage "${TARMAC_TRACE_OUTPUT_FILE_SHORT}" \
        --output-directory "${CODE_COVERAGE_HTML_OUTPUT_DIR}" \
        --ignore-errors inconsistent

"${lcov_cobertura_tool}" "${TARMAC_TRACE_OUTPUT_FILE_SHORT}" --base-dir "${SOURCE_DIR}" --output "${CODE_COVERAGE_HTML_OUTPUT_DIR}/coverage.xml"
