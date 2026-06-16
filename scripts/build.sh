#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

export_compile_commands() {
    if test -e ${BUILD_DIR}/build-spe/compile_commands.json
    then
        cp ${BUILD_DIR}/build-spe/compile_commands.json ${SOURCE_DIR}

        if ! test -z "${OUTSIDE_DOCKER_SOURCE_PATH}"
        then
            sed -i "s~/workspace/~${OUTSIDE_DOCKER_SOURCE_PATH}/~g" ${SOURCE_DIR}/compile_commands.json
        fi

        if ! test -z "${OUTSIDE_DOCKER_BUILD_PATH}"
        then
            sed -i "s~/build/~${OUTSIDE_DOCKER_BUILD_PATH}/~g" ${SOURCE_DIR}/compile_commands.json
        fi
    fi

}
trap export_compile_commands EXIT

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
source ${SOURCE_DIR}/tools/util.sh

${SOURCE_DIR}/scripts/pull_submodules.sh

if test -z "${SERIAL}"
then
    PARALLEL_FLAG="-j"
fi

if which ccache &>/dev/null
then
    set_default CCACHE_DIR ${CACHE_DIR}/ccache
    export CCACHE_DIR=${CCACHE_DIR}
    export CCACHE_BASEDIR=${SOURCE_DIR}
    mkdir -p ${CCACHE_DIR}
    CCACHE_ARGS="-DCMAKE_C_COMPILER_LAUNCHER=ccache"
fi

setup_python_venv ${BUILD_DIR}/venv "${SOURCE_DIR}"

if test "${TFM_GENERATE_CORIM_REFERENCE_VALUES}" == "ON"
then
    # Install Go binaries
    set_default GO_DIR ${BUILD_DIR}/go
    mkdir -p ${GO_DIR}
    export GOPATH=${GO_DIR}
    export PATH=${GO_DIR}/bin:$PATH
    # With this flag go command will create new directories in the module cache with
    # read-write permissions instead of making them read-only, so the module cache
    # may be deleted with commands like rm -r without changing permissions first
    export GOFLAGS="${GOFLAGS} -modcacherw"

    # Install veraison/cocli
    set_default COCLI_VERSION v1.0.0-alpha0
    go install github.com/veraison/cocli@${COCLI_VERSION}
fi

get_rse_rom_layout_value() {
    local macro_name="$1"
    "${SOURCE_DIR}/scripts/build/get_rse_rom_layout_value.py" \
        "${BUILD_DIR}/build-spe/compile_commands.json" \
        "${macro_name}"
}

print_rom_layout() {
    local bl1_loader_base="$1"
    local bl1_loader_size="$2"
    local bl1_main_base="$3"
    local bl1_main_size="$4"
    local rom_dma_ics_base="$5"
    local rom_dma_ics_size="$6"
    local rom_size="$7"
    local rom_limit

    rom_limit=$((bl1_loader_base + rom_size))

    printf '%s\n' \
           "" \
           "ROM layout:" \
           "  0x$(printf '%05x' "${bl1_loader_base}")                                                                       0x$(printf '%05x' $((rom_limit - 1)))" \
           "  +-------------------+---------------------------------------------+-----------------+" \
           "  | BL1_loader        | BL1_main                                    | DMA ICS         |" \
           "  | offset: 0x$(printf '%05x' "${bl1_loader_base}")   | offset: 0x$(printf '%05x' "${bl1_main_base}")                             | offset: 0x$(printf '%05x' "${rom_dma_ics_base}") |" \
           "  | size:   0x$(printf '%05x' "${bl1_loader_size}")   | size:   0x$(printf '%05x' "${bl1_main_size}")                             | size:   0x$(printf '%05x' "${rom_dma_ics_size}") |" \
           "  +-------------------+---------------------------------------------+-----------------+" \
           "  ROM size: 0x$(printf '%x' "${rom_size}")" \
           ""
}

# Default toolchain
TOOLCHAIN="GNUARM"

# Make sure if any build argument uses ${SOURCE_DIR} or variants it gets
# expanded at this point. Required when trying to build_in_docker.sh
expanded_args=()
for arg in "$@"; do
    arg="${arg//\\\$\{SOURCE_DIR\}/${SOURCE_DIR}}"
    arg="${arg//\$\{SOURCE_DIR\}/${SOURCE_DIR}}"
    arg="${arg//\\\$SOURCE_DIR/${SOURCE_DIR}}"
    arg="${arg//\$SOURCE_DIR/${SOURCE_DIR}}"
    case "$arg" in
        TOOLCHAIN=*)
            TOOLCHAIN="${arg#TOOLCHAIN=}"
            ;;
        *)
            expanded_args+=("$arg")
            ;;
    esac
done

echo "#!/bin/bash
${SCRIPT_DIR}/build.sh "${expanded_args[@]}"
" > ${BUILD_DIR}/rebuild.sh
chmod +x ${BUILD_DIR}/rebuild.sh

export CLICOLOR_FORCE=1

if test -e "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/pre_build.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/pre_build.sh"
elif test -e "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}/pre_build.sh"
then
    source "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}/pre_build.sh"
fi

log_cmd cmake -S ${SOURCE_DIR}/lib/ext/tf-m-tests/repo/tests_reg/spe -B $(realpath ${BUILD_DIR}) \
         -DCONFIG_TFM_SOURCE_PATH=${SOURCE_DIR} \
         ${CCACHE_ARGS} \
         ${CMAKE_EXTRA_ARGS} \
         -DTFM_TOOLCHAIN_FILE=${SOURCE_DIR}/toolchain_${TOOLCHAIN}.cmake \
         -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
         "${expanded_args[@]}"

log_cmd cmake --build ${BUILD_DIR} ${PARALLEL_FLAG} -- install

if test "$(parse_from_cmakecache "TFM_LOAD_NS_IMAGE")" == "ON"
then
    log_cmd cmake -S ${SOURCE_DIR}/lib/ext/tf-m-tests/repo/tests_reg -B ${NS_BUILD_DIR} \
                  ${CCACHE_ARGS} \
                  ${CMAKE_EXTRA_ARGS} \
                  "${expanded_args[@]}" \
                  -DTFM_TOOLCHAIN_FILE=${BUILD_DIR}/api_ns/cmake/toolchain_ns_${TOOLCHAIN}.cmake \
                  -DCONFIG_SPE_PATH=${BUILD_DIR}/api_ns

    log_cmd cmake --build ${NS_BUILD_DIR} ${PARALLEL_FLAG}
fi

if test -e "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/configure_build.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/configure_build.sh"
fi

ROM_BL1_LOADER_CODE_SIZE=$(get_rse_rom_layout_value ROM_BL1_LOADER_CODE_SIZE)
BL1_MAIN_ROM_OFFSET="${ROM_BL1_LOADER_CODE_SIZE}"
ROM_SIZE=$(get_rse_rom_layout_value ROM_SIZE)
ROM_DMA_ICS_SIZE=$(get_rse_rom_layout_value ROM_DMA_ICS_SIZE)
ROM_DMA_ICS_OFFSET=$((ROM_SIZE - ROM_DMA_ICS_SIZE))
ROM_LIMIT=$((ROM_SIZE))
BL1_MAIN_ROM_SIZE=$((ROM_DMA_ICS_OFFSET - BL1_MAIN_ROM_OFFSET))

print_rom_layout \
    0 \
    "${ROM_BL1_LOADER_CODE_SIZE}" \
    "${BL1_MAIN_ROM_OFFSET}" \
    "${BL1_MAIN_ROM_SIZE}" \
    "${ROM_DMA_ICS_OFFSET}" \
    "${ROM_DMA_ICS_SIZE}" \
    "${ROM_SIZE}"

srec_cat \
            ${BUILD_DIR}/bin/bl1_loader.bin -Binary -offset 0x0 \
            ${BUILD_DIR}/bin/bl1_main.bin -Binary -offset ${BL1_MAIN_ROM_OFFSET} \
            ${BUILD_DIR}/bin/rom_dma_ics.bin -Binary -offset ${ROM_DMA_ICS_OFFSET} -fill 0x00 ${ROM_DMA_ICS_OFFSET} ${ROM_LIMIT} \
            -o ${BUILD_DIR}/bin/rom.bin -Binary

sector_size=512
fip_max_size=8388608
num_sectors_fip=`expr $fip_max_size / $sector_size`

source ${SOURCE_DIR}/scripts/package_flash_image.sh

if test "$(parse_from_cmakecache "TFM_PARTITION_FIRMWARE_UPDATE")" == "ON" && test -e "${FW_UPDATE_PACKAGER}"
then
    source ${FW_UPDATE_PACKAGER}
fi
