#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -euo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/../.."}")
BUILD_DIR=$(realpath "${BUILD_DIR:-"$SOURCE_DIR/build"}")
PYTHON_BIN="${BUILD_DIR}/venv/bin/python3"
KNOWN_DM_SKIP_REASON="DM mode boot is currently broken"
KNOWN_RMA_SKIP_REASON="RMA mode boot is currently broken"

if ! test -x "${PYTHON_BIN}"; then
    PYTHON_BIN="python3"
fi

get_unused_port() {
    "${PYTHON_BIN}" - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

cmake_cache_file=""
for candidate in "${BUILD_DIR}/build-spe/CMakeCache.txt" "${BUILD_DIR}/CMakeCache.txt"; do
    if test -e "${candidate}"; then
        cmake_cache_file="${candidate}"
        break
    fi
done

if test -z "${cmake_cache_file}"; then
    echo "Failed to locate CMakeCache.txt under ${BUILD_DIR}" >&2
    exit 1
fi

platform_name="$(awk -F= '$1 ~ /^TFM_PLATFORM:/ { print $2; exit }' "${cmake_cache_file}")"
iris_target_args=()
flash_image=""
cm_provisioning_blob=""
dm_provisioning_blob=""
boot_in_dm_lcs="$(awk -F= '$1 ~ /^RSE_BOOT_IN_DM_LCS:BOOL/ { print $2; exit }' "${cmake_cache_file}")"
rdv3r1_dma_ics_env=()

for candidate in \
    "${BUILD_DIR}/bin/flash.bin" \
    "${BUILD_DIR}/bin/fip.bin" \
    "${BUILD_DIR}/bin/fip_gpt.bin"
do
    if test -e "${candidate}"; then
        flash_image="${candidate}"
        break
    fi
done

if test -z "${flash_image}"; then
    echo "Failed to locate a boot flash image under ${BUILD_DIR}/bin" >&2
    exit 1
fi

for candidate in \
    "${BUILD_DIR}/bin/provisioning/cm_provisioning_0_message.bin" \
    "${BUILD_DIR}/bin/provisioning/cm_provisioning_message.bin"
do
    if test -e "${candidate}"; then
        cm_provisioning_blob="${candidate}"
        break
    fi
done

for candidate in \
    "${BUILD_DIR}/bin/provisioning/dm_provisioning_0_message.bin" \
    "${BUILD_DIR}/bin/provisioning/dm_provisioning_message.bin"
do
    if test -e "${candidate}"; then
        dm_provisioning_blob="${candidate}"
        break
    fi
done

if test -z "${cm_provisioning_blob}" || test -z "${dm_provisioning_blob}"; then
    echo "Failed to locate provisioning blobs under ${BUILD_DIR}/bin/provisioning" >&2
    exit 1
fi

case "${platform_name}" in
    *rdv3r1*)
        iris_target_args+=(--iris_rse_component_string socket0.css0.sysctrl.rse)
        rdv3r1_dma_ics_env+=(RSE_RDV3R1_FORCE_DMA_ICS_WITH_OTP_FILE=1)
        ;;
esac

run_boot_test() {
    local lcs="$1"
    local tp_mode="$2"
    local iris_port
    local -a extra_env=()
    shift 2

    iris_port="$(get_unused_port)"

    if test "${lcs}" = "LCM_LCS_SE"; then
        extra_env+=("${rdv3r1_dma_ics_env[@]}")
    fi

    env -u CLEAN \
        "${extra_env[@]}" \
        SOURCE_DIR="${SOURCE_DIR}" \
        BUILD_DIR="${BUILD_DIR}" \
        "${PYTHON_BIN}" \
        "${SCRIPT_DIR}/test_boot.py" \
        --flash_image "${flash_image}" \
        --cm_provisioning_blob "${cm_provisioning_blob}" \
        --dm_provisioning_blob "${dm_provisioning_blob}" \
        --iris_port "${iris_port}" \
        --lcs "${lcs}" \
        --tp_mode "${tp_mode}" \
        "${iris_target_args[@]}" \
        "$@"
}

run_lcs_boot_test() {
    local lcs="$1"
    local tp_mode="$2"
    local skip_reason="$3"
    shift 3

    echo "Running boot test for ${lcs} in ${tp_mode}"
    if test -n "${skip_reason}"; then
        echo "Expecting skip: ${skip_reason}"
    fi

    run_boot_test "${lcs}" "${tp_mode}" "$@"
}

run_lcs_boot_test LCM_LCS_SE LCM_TP_MODE_TCI "" "$@"

if test "${boot_in_dm_lcs:-OFF}" = "ON"; then
    run_lcs_boot_test LCM_LCS_DM LCM_TP_MODE_TCI "${KNOWN_DM_SKIP_REASON}" "$@"
fi

run_lcs_boot_test LCM_LCS_RMA LCM_TP_MODE_TCI "${KNOWN_RMA_SKIP_REASON}" "$@"
