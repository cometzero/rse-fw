#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -emo pipefail

echo "Running $FVP: $(${FVP} --version | head -n 2)"

# Cache params once
FVP_LIST_PARAMS="$(${FVP} --list-params)"
FVP_PARAM_NAMES="$(printf '%s\n' "${FVP_LIST_PARAMS}" | awk '{print $1}')"
FVP_PARAM_PATHS="$(printf '%s\n' "${FVP_PARAM_NAMES}" | sed 's/=.*//')"

declare -A FVP_PARAM_EXISTS=()
declare -a FVP_DIAGNOSTIC_PARAMS=()
declare -a FVP_UART_PARAMS=()
declare -a FVP_TELNET_PARAMS=()
declare -a FVP_DISABLE_VIS_PARAMS=()

while IFS= read -r param_name; do
    test -n "${param_name}" || continue

    FVP_PARAM_EXISTS["${param_name}"]=1

    case "${param_name,,}" in
        *.diagnostics)
            FVP_DIAGNOSTIC_PARAMS+=("${param_name}")
            ;;
        *uart*out_file)
            FVP_UART_PARAMS+=("${param_name}")
            ;;
        *.start_telnet)
            FVP_TELNET_PARAMS+=("${param_name}")
            ;;
        *disable-visualisation|*disable_visualisation)
            FVP_DISABLE_VIS_PARAMS+=("${param_name}")
            ;;
    esac
done <<< "${FVP_PARAM_PATHS}"

# Discover RSE prefixes once
RSE_PREFIXES="$(printf '%s\n' "${FVP_PARAM_PATHS}" \
  | grep -E '(\.rse\.|rseil\.|rseil\.rse\.)' \
  | sed -E -e 's/(.*rseil\.rse)\..*/\1/; t done' -e 's/(.*rseil)\..*/\1/; t done' -e 's/(.*\.rse)\..*/\1/' -e ':done' \
  | sort -u)"
set_default PRIMARY_RSE_PREFIX $(echo "$RSE_PREFIXES" | grep -v "rseil$" | head -n 1)

# Expand any parameters passed in
eval "FVP_ARGS=\"$FVP_ARGS\""

set_default RUN_DIR "${BUILD_DIR}/run"

PROVISIONING_MESSAGE_MODE="default"
if test -n "${PROVISIONING_MESSAGE:-}"; then
    PROVISIONING_MESSAGE_MODE="single"
elif test -n "${PROVISIONING_MESSAGE_0:-}"; then
    PROVISIONING_MESSAGE_MODE="indexed"
fi

set_default PROVISIONING_MESSAGE "${BUILD_DIR}/bin/provisioning/combined_provisioning_message.bin"
set_default PROVISIONING_MESSAGE_0 "${BUILD_DIR}/bin/provisioning/combined_provisioning_0_message.bin"
set_default PROVISIONING_MESSAGE_1 "${BUILD_DIR}/bin/provisioning/combined_provisioning_1_message.bin"
set_default PROVISIONING_MESSAGE_2 "${BUILD_DIR}/bin/provisioning/combined_provisioning_2_message.bin"
set_default PERSISTENT_DATA_FILE "${BUILD_DIR}/bin/persistent_data_preload.bin"

if test "${PROVISIONING_MESSAGE_MODE}" = "default" && ! test -e "${PROVISIONING_MESSAGE}"; then
    PROVISIONING_MESSAGE_MODE="indexed"
fi

# Keep backward compatibility with existing callers while using the new name
# internally for the source OTP image.
if test -n "${OTP_FILE:-}" && test -z "${OTP_INPUT_FILE:-}"; then
    OTP_INPUT_FILE="${OTP_FILE}"
fi

if test -n "${OTP_INPUT_DIR:-}" && test -z "${OTP_OUTPUT_DIR:-}"; then
    OTP_OUTPUT_DIR="${OTP_INPUT_DIR}"
fi
set_default OTP_OUTPUT_DIR "${RUN_DIR}/otp_state"
set_default LOG_DIR "${OTP_OUTPUT_DIR}"
set_default UART_LOG_DIR "${RUN_DIR}/uart"

mkdir -p "${LOG_DIR}"
mkdir -p "${OTP_OUTPUT_DIR}"
mkdir -p "${UART_LOG_DIR}"
find "${UART_LOG_DIR}" -mindepth 1 -delete

# ---- Helpers ---------------------------------------------------------------

# True if parameter exists in --list-params output as "<name>=..."
fvp_param_exists() {
    local name="$1"
    [[ -n "${FVP_PARAM_EXISTS[${name}]:-}" ]]
}

# Append "--parameter name=value" if param exists and value is non-empty
fvp_add_param_if_exists() {
    local name="$1"
    local value="$2"

    test -n "${value}" || return 0
    if fvp_param_exists "${name}"; then
        FVP_ARGS="${FVP_ARGS} --parameter ${name}=${value}"
    else
        echo Not setting $name to $value
    fi
}

# Append "--data target=file@addr" (no reliable existence check for many --data endpoints)
fvp_add_data() {
    local target="$1"
    local spec="$2"
    FVP_ARGS="${FVP_ARGS} --data ${target}=${spec}"
}

port_is_in_use() {
    local port="$1"
    ruby -e '
        require "socket"
        begin
            TCPServer.new("127.0.0.1", Integer(ARGV[0])).close
            exit 1
        rescue Errno::EADDRINUSE
            exit 0
        end
    ' "$port"
}

default_rse_trace_prefixes() {
    printf '%s\n' "${RSE_PREFIXES}" | awk '!seen[$0]++'
}

trace_pythonpath() {
    printf '%s' "${SOURCE_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
}

ensure_native_trace_decoder() {
    local trace_python="${BUILD_DIR}/venv/bin/python3"
    local native_trace_pythonpath

    native_trace_pythonpath="$(trace_pythonpath)"
    if PYTHONPATH="${native_trace_pythonpath}" \
        "${trace_python}" -c 'import _iris_trace_decoder' &>/dev/null
    then
        return 0
    fi

    echo "Building native IRIS trace decoder"
    (
        cd "${SOURCE_DIR}"
        PYTHONPATH="${native_trace_pythonpath}" \
            "${trace_python}" setup.py build_ext --inplace
    )

    PYTHONPATH="${native_trace_pythonpath}" \
        "${trace_python}" -c 'import _iris_trace_decoder' &>/dev/null
}

get_rse_test_sram_offset() {
    local elf_path="${BUILD_DIR}/bin/rse_bl1_tests.elf"
    local platform_base_header="${SOURCE_DIR}/platform/ext/target/arm/rse/common/partition/platform_base_address.h"
    local vector_addr
    local vm0_base

    if ! test -e "${elf_path}"; then
        return 1
    fi

    vector_addr="$(
        arm-none-eabi-nm "${elf_path}" 2>/dev/null \
            | awk '$3 == "__Vectors" { print $1; exit }'
    )"
    vm0_base="$(
        sed -n 's/^#define VM0_BASE_S[[:space:]]*0x\([0-9A-Fa-f]\+\).*/\1/p' "${platform_base_header}" \
            | head -n 1
    )"

    if test -z "${vector_addr}" || test -z "${vm0_base}"; then
        return 1
    fi

    printf '0x%x' "$((16#${vector_addr} - 16#${vm0_base}))"
}

get_rse_rom_layout_value() {
    local macro_name="$1"

    "${SOURCE_DIR}/scripts/build/get_rse_rom_layout_value.py" \
        "${BUILD_DIR}/build-spe/compile_commands.json" \
        "${macro_name}"
}

# Apply a parameter to every discovered RSE instance
# Usage: rse_add_param_all "<suffix>" "<value>"
# Example: rse_add_param_all "unmapped_range.warn_on_reads" "1"
rse_add_param_all() {
    local suffix="$1"
    local value="$2"

    local rse_prefix
    for rse_prefix in ${RSE_PREFIXES}; do
        fvp_add_param_if_exists "${rse_prefix}.${suffix}" "${value}"
    done
}

# ---- Diagnostics -----------------------------------------------------------

configure_rse_diagnostics() {
    local rse_prefix diag d val

    for rse_prefix in ${RSE_PREFIXES}; do
        for diag in "${FVP_DIAGNOSTIC_PARAMS[@]}"; do
            case "${diag}" in
                "${rse_prefix}".*)
                    d="${diag#${rse_prefix}.}"
                    d="${d^^}"
                    d="${d//./_}"
                    ;;
                *)
                    continue
                    ;;
            esac

            test -n "${d}" || continue
            eval "val=\${${d}:-}"
            fvp_add_param_if_exists "${diag}" "${val}"
        done
    done
}

# ---- RSE configuration -----------------------------------------------------

prepare_rse_otp_image() {
    local rse_prefix="$1"
    local otp_output_file="${OTP_OUTPUT_DIR}/${rse_prefix}"

    rm -rf "${otp_output_file}"
    cp "${OTP_INPUT_FILE}" "${otp_output_file}"
    printf '%s\n' "${otp_output_file}"
}

get_provisioning_message_for_rse() {
    local rse_index="$1"
    local provisioning_message_var="PROVISIONING_MESSAGE_${rse_index}"
    local provisioning_message=""

    case "${PROVISIONING_MESSAGE_MODE}" in
        indexed)
            eval "provisioning_message=\${${provisioning_message_var}:-}"
            ;;
        *)
            provisioning_message="${PROVISIONING_MESSAGE}"
            ;;
    esac

    printf '%s\n' "${provisioning_message}"
}

persistent_data_preload_enabled() {
    test -z "${NO_PERSISTENT_DATA_PRELOAD:-}" \
        && test -n "${PERSISTENT_DATA_FILE:-}" \
        && test -e "${PERSISTENT_DATA_FILE}"
}

get_persistent_data_sram_offset() {
    local persistent_data_sram_offset

    persistent_data_sram_offset="$(
        get_rse_rom_layout_value "PERSISTENT_DATA_BASE - VM1_BASE_S"
    )" || return 1
    printf '0x%x\n' "$((persistent_data_sram_offset))"
}

configure_one_rse() {
    local rse_prefix="$1"
    local rse_index="$2"
    local provisioning_message
    local provisioning_message_sram_offset=""
    local otp_output_file=""

    provisioning_message="$(get_provisioning_message_for_rse "${rse_index}")"

    if test "${SIC}" != "OFF"; then
        if test "${SIC}" = "encrypted"; then
            fvp_add_param_if_exists "${rse_prefix}.sic.SIC_AUTH_ENABLE"   "1"
            fvp_add_param_if_exists "${rse_prefix}.sic.SIC_DECRYPT_ENABLE" "1"
        fi

        set_default VMADDRWIDTH 16
        fvp_add_param_if_exists "${rse_prefix}.VMADDRWIDTH" "16"

        provisioning_message_sram_offset="0x5000"
    else
        if test "${VMADDRWIDTH}" = "18"; then
            provisioning_message_sram_offset="0x20000"
        else
            set_default VMADDRWIDTH 19
            provisioning_message_sram_offset="0x60000"
        fi
    fi

    # Ensure VMADDRWIDTH is set to selected default
    fvp_add_param_if_exists "${rse_prefix}.VMADDRWIDTH" "${VMADDRWIDTH}"

    if test -z "${NO_PROVISIONING_PRELOAD:-}" \
        && test -e "${provisioning_message}" \
        && test -n "${provisioning_message_sram_offset}"; then
        fvp_add_data "${rse_prefix}.sram1" \
                     "${provisioning_message}@${provisioning_message_sram_offset}"
    fi

    # OTP/NVM
    if test -n "${OTP_INPUT_FILE:-}"; then
        otp_output_file="$(prepare_rse_otp_image "${rse_prefix}")"
        fvp_add_param_if_exists "${rse_prefix}.lcm_nvm.raw_image"       "${otp_output_file}"
        fvp_add_param_if_exists "${rse_prefix}.lcm_nvm.read_from_file"   "1"
        fvp_add_param_if_exists "${rse_prefix}.lcm_nvm.use_image_file"   "1"
        # FIXME these occasionally cause OTP writes to be ignored
        fvp_add_param_if_exists "${rse_prefix}.lcm_nvm.update_raw_image" "1"
        echo "Using inital NVM image from $(realpath "${OTP_INPUT_FILE}")"
        echo "Output NVM image at $(realpath "${otp_output_file}")"
    else
        fvp_add_param_if_exists "${rse_prefix}.lcm_nvm.use_image_file" "0"
    fi

    # ECC
    if test -n "${ECC:-}"; then
        fvp_add_param_if_exists "${rse_prefix}.cpu.rse_ecc_support"            "2"
        fvp_add_param_if_exists "${rse_prefix}.ecc_checker_0.enable_ecc_check" "1"
        fvp_add_param_if_exists "${rse_prefix}.ecc_checker_1.enable_ecc_check" "1"
    fi

    # BL1 tests are always preloaded into SRAM.
    if test -e "${BUILD_DIR}/bin/rse_bl1_tests.bin"; then
        local rse_test_sram_offset

        rse_test_sram_offset="$(get_rse_test_sram_offset)" || rse_test_sram_offset="0x400"
        fvp_add_data "${rse_prefix}.sram0" \
                     "${BUILD_DIR}/bin/rse_bl1_tests.bin@${rse_test_sram_offset}"
    fi

    if persistent_data_preload_enabled; then
        fvp_add_data "${rse_prefix}.sram1" \
                     "${PERSISTENT_DATA_FILE}@$(get_persistent_data_sram_offset)"
    fi

    # Common RSE settings (per-instance)
    fvp_add_param_if_exists "${rse_prefix}.atu.enable_dbg_write_to_ro_reg" "1"
    fvp_add_param_if_exists "${rse_prefix}.lcm.enable_dbg_write_to_ro_reg" "1"
    fvp_add_param_if_exists "${rse_prefix}.intchecker.enable_dbg_write_to_ro_reg" "1"
    fvp_add_param_if_exists "${rse_prefix}.kmu.enable_dbg_write_to_ro_reg" "1"
    fvp_add_param_if_exists "${rse_prefix}.unmapped_range.warn_on_reads"  "1"
    fvp_add_param_if_exists "${rse_prefix}.unmapped_range.warn_on_writes" "1"
    fvp_add_param_if_exists "${rse_prefix}.atu.ATUPAW"                    "5"
    fvp_add_param_if_exists "${rse_prefix}.atu.ATUPS"                     "13"
    fvp_add_param_if_exists "${rse_prefix}.cpu.ITGUMAXBLKS"               "5"
    fvp_add_param_if_exists "${rse_prefix}.cpu.DTGUMAXBLKS"               "5"
    fvp_add_param_if_exists "${rse_prefix}.intchecker.ICBC_RESET_VALUE"   "0x0000011B"
    fvp_add_param_if_exists "${rse_prefix}.ROM_SIZE"                      "18"
    fvp_add_param_if_exists "${rse_prefix}.CMU0_NUM_DB_CH"                "16"
    fvp_add_param_if_exists "${rse_prefix}.CFGDTCMSZ"                     "8"
    fvp_add_param_if_exists "${rse_prefix}.CFGITCMSZ"                     "8"
    fvp_add_param_if_exists "socket0.board0.rse2rse_mhu0.NUM_CH"          "16"
    fvp_add_param_if_exists "socket0.board1.rse2rse_mhu0.NUM_CH"          "16"

    if test -z "${NO_PROVISIONING_PRELOAD:-}" || persistent_data_preload_enabled; then
        fvp_add_param_if_exists "${rse_prefix}.RESET_SYNDROME_INIT_VAL"       "0x80000000"
        fvp_add_param_if_exists "${rse_prefix}.otpw.GP_AON_0_INIT_VAL"        "0x80000000"
        fvp_add_param_if_exists "${rse_prefix}.GP_AON_0_INIT_VAL"             "0x80000000"
        fvp_add_param_if_exists "socket0.css0.sysctrl.otpw.GP_AON_0_INIT_VAL" "0x80000000"
        fvp_add_param_if_exists "${rse_prefix}.GRETREG_RESET"                 "0x2"
    fi

    fvp_add_param_if_exists "${FLASHLOADER_COMPONENT}.fname" "${FLASH_IMAGE}"
    fvp_add_param_if_exists "${FLASHLOADER_COMPONENT}.fnameWrite" "${FLASH_IMAGE_WRITEBACK:-}"
    fvp_add_param_if_exists "${FLASHLOADER_COMPONENT}.write_flash_after_reset" "${FLASH_WRITE_AFTER_RESET:-}"
    fvp_add_param_if_exists "${rse_prefix}.rom.raw_image" "${BUILD_DIR}/bin/rom.bin"

    # Caliptra parameters
    set_default CALIPTRA_ROM_IMAGE "${BUILD_DIR}/bin/caliptra-rom-with-log.bin"
    if ! test -e "${CALIPTRA_ROM_IMAGE}"; then
        CALIPTRA_ROM_IMAGE="${BUILD_DIR}/bin/caliptra-rom.bin"
    fi
    fvp_add_param_if_exists "${rse_prefix}.caliptra_ss.caliptra_core.rom_path" "${CALIPTRA_ROM_IMAGE}"
    fvp_add_param_if_exists "${rse_prefix}.caliptra_ss.ignore_OTP" "0"
}

configure_rse_instances() {
    local rse_prefix
    local rse_index=0
    for rse_prefix in ${RSE_PREFIXES}; do
        configure_one_rse "${rse_prefix}" "${rse_index}"
        rse_index=$((rse_index + 1))
    done
}

configure_tarmac_trace_args () {
    local trace_name
    local base_fvp_name

    set_default TARMAC_TRACE_PLUGIN "${FVP}_plugins/TarmacTrace.so"
    base_fvp_name="$(basename ${FVP})"
    # Strip FVP_ and only configure tracing for primary RSE
    trace_name="${base_fvp_name#FVP_}.${PRIMARY_RSE_PREFIX}.cpu"

    FVP_ARGS="${FVP_ARGS} \
        --plugin ${TARMAC_TRACE_PLUGIN} \
        -C TRACE.TarmacTrace.trace-inst-stem=${trace_name} \
        -C TRACE.TarmacTrace.trace-file=${TARMAC_TRACE_OUTPUT_FILE_RAW} \
    "
}

mkdir -p "${UART_LOG_DIR}"
find "${UART_LOG_DIR}" -maxdepth 1 -type f -delete
for uart_param in "${FVP_UART_PARAMS[@]}"
do
    uart="${uart_param%.out_file}"
    fvp_add_param_if_exists "${uart}.out_file" "${UART_LOG_DIR}/${uart}_output.txt"
    fvp_add_param_if_exists "${uart}.unbuffered_output" "1"
    touch ${UART_LOG_DIR}/${uart}_output.txt
    stdbuf -o L tail -f ${UART_LOG_DIR}/${uart}_output.txt | stdbuf -o 0 awk "{print \"[${uart}]: \" \$0 }" | tee -a ${UART_LOG_DIR}/uart.txt &
    PGRPS+=("$!")
done

for terminal_param in "${FVP_TELNET_PARAMS[@]}"
do
    terminal="${terminal_param%.start_telnet}"
    fvp_add_param_if_exists "${terminal}.quiet" "1"
    fvp_add_param_if_exists "${terminal}.start_telnet" "0"
done

if test -z ${VISUALIZE}
then
    for disable_vis in "${FVP_DISABLE_VIS_PARAMS[@]}"
    do
        fvp_add_param_if_exists "${disable_vis}" "1"
    done
fi

# ---- Main ------------------------------------------------------------------

set_default FLASHLOADER_COMPONENT board.flashloader0
set_default SIC "$(parse_from_cmakecache RSE_XIP)"

configure_rse_diagnostics
configure_rse_instances
FVP_ARGS="${FVP_ARGS} ${RSE_EXTRA_FVP_ARGS} ${RSE_USER_FVP_ARGS}"

start_iris_trace_capture() {
    local trace_log="${LOG_DIR}/iris_trace.log"
    local capture_args=()
    local target

    IRIS_TRACE_READY_DIR="$(mktemp -d "${LOG_DIR}/iris_trace.ready.XXXXXXXXXX")"
    IRIS_TRACE_READY_FILE="${IRIS_TRACE_READY_DIR}/ready"

    if test -n "${PROBE_RUN:-}"
    then
        capture_args+=(--keep-paused)
    elif test -n "${IRIS_START_PAUSED:-}"
    then
        capture_args+=(--release-model)
    fi

    if test -n "${IRIS_TRACE_TARGETS:-}"
    then
        for target in $(printf '%s' "${IRIS_TRACE_TARGETS}" | tr ',;' ' '); do
            capture_args+=(--target "${target}")
        done
    else
        while IFS= read -r target; do
            test -n "${target}" || continue
            capture_args+=(--target-prefix "${target}")
        done <<EOF
$(default_rse_trace_prefixes)
EOF
    fi

    echo "Starting IRIS trace capture on 127.0.0.1:${IRIS_PORT}"
    setup_python_venv "${BUILD_DIR}/venv" "${SOURCE_DIR}"
    ensure_native_trace_decoder
    "${BUILD_DIR}/venv/bin/python3" \
        "${SOURCE_DIR}/scripts/code_coverage/capture_iris_trace.py" \
        --port "${IRIS_PORT}" \
        --coverage-xml "${CODE_COVERAGE_XML_FILE}" \
        --ready-file "${IRIS_TRACE_READY_FILE}" \
        "${capture_args[@]}" \
        > >(tee -a "${trace_log}") \
        2> >(tee -a "${trace_log}" >&2) &
    IRIS_TRACE_PID="$!"
}

wait_for_iris_trace_capture() {
    if test -z "${IRIS_TRACE_PID:-}"
    then
        return 0
    fi

    for _ in $(seq 1 300)
    do
        if test -e "${IRIS_TRACE_READY_FILE}"
        then
            rm -rf "${IRIS_TRACE_READY_DIR}"
            unset IRIS_TRACE_READY_DIR
            unset IRIS_TRACE_READY_FILE
            return 0
        fi
        if ! kill -0 "${IRIS_TRACE_PID}" &>/dev/null
        then
            echo "IRIS trace capture exited before becoming ready" >&2
            wait "${IRIS_TRACE_PID}"
            return 1
        fi
        sleep 0.1
    done

    echo "Timed out waiting for IRIS trace capture to become ready" >&2
    return 1
}

echo "====================== Starting output ======================"
# The FVP working directory must be writable so the model can create temporary runtime files
WORKDIR="$(mktemp -d)"
set_default FVP_LOG_PATH "${UART_LOG_DIR}/fvp.log"
: > "${FVP_LOG_PATH}"

cleanup() {
    set +m
    for pg in "${PGRPS[@]}"; do kill -TERM -- "-$pg" &>/dev/null || true; done
    if test -n "${IRIS_TRACE_PID:-}"; then
        kill -TERM "${IRIS_TRACE_PID}" &>/dev/null || true
        for _ in $(seq 1 30); do
            if ! kill -0 "${IRIS_TRACE_PID}" &>/dev/null; then
                break
            fi
            sleep 1
        done
    fi
    if test -n "${IRIS_TRACE_PID:-}"; then
        kill -0 "${IRIS_TRACE_PID}" &>/dev/null \
            && kill -KILL "${IRIS_TRACE_PID}" &>/dev/null || true
    fi
    if test -n "${FVP_PGRP:-}"; then
        kill -TERM -- "-${FVP_PGRP}" &>/dev/null || true
        sleep 1
        kill -0 -- "-${FVP_PGRP}" &>/dev/null && kill -KILL -- "-${FVP_PGRP}" &>/dev/null || true
    fi
    if test -n "${IRIS_TRACE_READY_DIR:-}"; then
        rm -rf "${IRIS_TRACE_READY_DIR}"
    fi
    rm -rf $WORKDIR
}

trap cleanup EXIT

if test -n "${TRACE:-}" || test -n "${IRIS:-}" || test -n "${IRIS_PORT:-}" || test -n "${IRIS_START_PAUSED:-}"
then
    if test -n "${TRACE:-}"
    then
        set_default IRIS_START_PAUSED 1
    fi

    if test -z "${IRIS_PORT:-}"
    then
        IRIS_PORT=$(get_unused_port)
    elif port_is_in_use "${IRIS_PORT}"
    then
        echo "ERROR: IRIS port ${IRIS_PORT} is already in use" >&2
        exit 1
    fi

    FVP_ARGS="${FVP_ARGS} \
        --iris-server \
        --iris-port ${IRIS_PORT} \
        --print-port-number \
        --iris-allow-remote \
    "

    if test -z "${IRIS_START_PAUSED:-}"
    then
        FVP_ARGS="${FVP_ARGS} \
            --run \
        "
    fi
fi

echo "${FVP} ${FVP_ARGS}" > ${LOG_DIR}/run_fvp_with_args.sh

pushd "$WORKDIR" > /dev/null
(
    stdbuf -o L -e L "${FVP}" ${FVP_ARGS} < /dev/null 2>&1 \
        | tee -a "${FVP_LOG_PATH}" \
        | stdbuf -o 0 awk '{print "\033[35m[FVP]: " $0 "\033[0m"; fflush() }'
) &
FVP_PGRP="$!"
popd > /dev/null

if test -n "${TRACE:-}"
then
    start_iris_trace_capture
    wait_for_iris_trace_capture
fi

if ! test -z "${COMPANION_SCRIPT}"
then
    echo "Running ${COMPANION_SCRIPT}"
    if test -z "${INTERACTIVE_COMPANION_SCRIPT}"
    then
        env LOG_PATH=${LOG_DIR}/script.log \
            stdbuf -o L bash -c "${COMPANION_SCRIPT}" | stdbuf -o 0 awk '{print "\033[36m[Script]: " $0 "\033[0m"}'&
            PGRPS+=("$!")
    elif test -n "${COMPANION_SCRIPT_STOP_ON_FVP_EXIT}"
    then
        bash -c "${COMPANION_SCRIPT}" &
        COMPANION_SCRIPT_PGRP="$!"
        PGRPS+=("$!")
        (
            while kill -0 -- "-${FVP_PGRP}" &>/dev/null; do sleep 0.1; done
            kill -TERM -- "-${COMPANION_SCRIPT_PGRP}" &>/dev/null || true
        ) & PGRPS+=("$!")
        fg %- || true
    else
        bash -c "${COMPANION_SCRIPT}"
    fi
fi

if test -n "${PROBE_RUN:-}"
then
    wait "${FVP_PGRP}"
elif test -z "${INTERACTIVE_COMPANION_SCRIPT}"
then
    wait_until_end "${UART_LOG_DIR}"
fi

trap - EXIT

cleanup

cp -f "${FVP_LOG_PATH}" "${LOG_DIR}/"

cat ${UART_LOG_DIR}/uart.txt >> ${LOG_PATH}

printf "\e[0m"
echo "====================== Finished output ======================"

if grep -R FAIL "${UART_LOG_DIR}" &>/dev/null
then
    exit 1
fi

if ! test -z "${COMPANION_SCRIPT}" && grep FAIL ${LOG_DIR}/script.log &>/dev/null
then
    exit 1
fi
