#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

OTP_FILE=${BUILD_DIR}/dcsu_cod_combined_provisioning_otp.bin
SOC_UID_FILE=${BUILD_DIR}/bin/provisioning/soc_uid.bin
BL2_SIGN_BUILD_DIR=${BUILD_DIR}/build-spe/bl1/bl1_main
BL2_SIGN_BUILD_MAKE=${BL2_SIGN_BUILD_DIR}/CMakeFiles/bl2_signed_bin.dir/build.make
BL2_SIGNED_LOCAL=${BL2_SIGN_BUILD_DIR}/bl2_signed.bin
ABS_SOURCE_DIR=$(realpath "${SOURCE_DIR}")
ABS_BUILD_DIR=$(realpath "${BUILD_DIR}")

run_provisioning_flow() {
    local iris_port
    local run_log_dir
    local companion_script

    iris_port=$(get_unused_port)
    run_log_dir=$(mktemp -d)

    companion_script="source ${SOURCE_DIR}/tools/util.sh && \
                      ensure_companion_venv() { \
                          if ! test -e \"${BUILD_DIR}/venv/bin/activate\"; then python3 -m venv \"${BUILD_DIR}/venv\"; fi; \
                          source \"${BUILD_DIR}/venv/bin/activate\"; \
                          pip install pyyaml; \
                      }; \
                      ensure_companion_venv && \
                      sleep 5 && \
                      python3 ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/provisioning_flows.py \
                          --iris_dcsu_component_string socket0.css0.sysctrl.dcsu \
                          --iris_port ${iris_port} \
                          ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/cod_comb.yaml \
                          ${BUILD_DIR} && \
                      sleep 10 # Allow provisioning to complete"

    env -u CLEAN \
        LOG_DIR="${run_log_dir}" \
        OTP_FILE="${OTP_FILE}" \
        IRIS=1 \
        IRIS_PORT="${iris_port}" \
        INTERACTIVE_COMPANION_SCRIPT=1 \
        COMPANION_SCRIPT="${companion_script}" \
        ${SOURCE_DIR}/scripts/run.sh "$@"
}

regenerate_bl2_signed_image() {
    local create_cmd
    local soc_uid_hex

    if ! test -e "${SOC_UID_FILE}"; then
        echo "FAIL: Expected SoC UID file ${SOC_UID_FILE} was not generated"
        exit 1
    fi

    if ! test -e "${BL2_SIGN_BUILD_MAKE}"; then
        echo "FAIL: Missing build recipe ${BL2_SIGN_BUILD_MAKE}"
        exit 1
    fi

    soc_uid_hex="0x$(od -An -tx1 -v "${SOC_UID_FILE}" | tr -d ' \n')"

    create_cmd=$(grep 'cd .*create_bl1_main_load_img.py' "${BL2_SIGN_BUILD_MAKE}" | head -n 1)
    if test -z "${create_cmd}"; then
        echo "FAIL: Could not find BL2 signing command in ${BL2_SIGN_BUILD_MAKE}"
        exit 1
    fi

    if [[ -n "${OUTSIDE_DOCKER_SOURCE_PATH:-}" && "${create_cmd}" == *"${OUTSIDE_DOCKER_SOURCE_PATH}"* ]]; then
        create_cmd="${create_cmd//${OUTSIDE_DOCKER_SOURCE_PATH}/${ABS_SOURCE_DIR}}"
        create_cmd="${create_cmd//${OUTSIDE_DOCKER_BUILD_PATH}/${ABS_BUILD_DIR}}"
    elif [[ "${create_cmd}" == *"/workspace/"* ]]; then
        create_cmd="${create_cmd//\/workspace\//${ABS_SOURCE_DIR}/}"
        create_cmd="${create_cmd//\/build\/build-spe/${ABS_BUILD_DIR}/build-spe}"
        create_cmd="${create_cmd//\/build\/venv/${ABS_BUILD_DIR}/venv}"
    fi

    bash -lc "${create_cmd} --soc_uid ${soc_uid_hex}"

    cp "${BL2_SIGNED_LOCAL}" "${BUILD_DIR}/build-spe/bin/bl2_signed.bin"
    cp "${BL2_SIGNED_LOCAL}" "${BUILD_DIR}/bin/bl2_signed.bin"
}

rebuild_flash_image() {
    srec_cat \
        "${BUILD_DIR}/bin/bl2_signed.bin" -Binary -offset 0x0 \
        "${BUILD_DIR}/bin/bl2_signed.bin" -Binary -offset 0x20000 \
        "${BUILD_DIR}/bin/tfm_s_signed.bin" -Binary -offset 0x40000 \
        "${BUILD_DIR}/bin/tfm_s_signed.bin" -Binary -offset 0x100000 \
        -o "${BUILD_DIR}/bin/flash.bin" -Binary
}

run_personalized_image() {
    local run_log_dir

    run_log_dir=$(mktemp -d)

    env -u CLEAN \
        LOG_DIR="${run_log_dir}" \
        OTP_FILE="${OTP_FILE}" \
        NO_PROVISIONING_PRELOAD=1 \
        ${SOURCE_DIR}/scripts/run.sh "$@"
}

rm -f "${SOC_UID_FILE}" "${OTP_FILE}"
touch "${OTP_FILE}"

run_provisioning_flow "$@"
regenerate_bl2_signed_image
rebuild_flash_image
run_personalized_image "$@"
