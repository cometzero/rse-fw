#!/bin/bash

# Calculate 16 alignment for an argument
# note: using echo to return a value is not the ideal solution but due to the
#       simplicity of this function, it helps to avoid to have extra complexity
#       to return the value to the caller
# func usage:  VARIABLE=$( calc_alignment16 <VALUE TO BE 16-ALIGNED> )
calc_alignment16() {
# $1 ... Input value to be aligned to 16 boundary
    local USER_VALUE=$1
    local ALIGNMENT_FACTOR=16
    echo "$(( ((USER_VALUE + (ALIGNMENT_FACTOR-1)) & ~(ALIGNMENT_FACTOR-1)) ))"
}

do_generate_gpt() {
# $1 ... Input FIP file
# $2 ... Output GPT image file

    fip_bin="$1"
    gpt_image="$2"
    # Use AP FW UUID from TS for FIP
    fip_type_uuid="2451cd6e-90fe-4b15-bf10-a69bce2d4486"
    # metadata partition type UUID, specified by the document:
    # Platform Security Firmware Update for the A-profile Arm Architecture
    # version: 1.0BET0
    metadata_type_uuid="8a7a84a0-8387-40f6-ab41-a8b9a5a60d23"
    location_uuid=`uuidgen`
    FIP_A_uuid=`uuidgen`
    FIP_B_uuid=`uuidgen`
    private_mdata_type_uuid="ecb55dc3-8ab7-4a84-56ab-42db74990aeb"

    fwu_enabled=0
    if [ "$(parse_from_cmakecache "TFM_PARTITION_FIRMWARE_UPDATE")" = "ON" ]
    then
        fwu_enabled=1
    fi

    # get FIP size rounded up to nearest megabyte and convert to bytes
    sync
    fip_bin_size=$(ls -l --block-size=1M $fip_bin | cut -d' ' -f5)
    fip_bin_size=`expr $fip_bin_size \* 1024 \* 1024`

    # maximum metadata size 512B. This is the current size of the metadata rounded up to an integer number of sectors.
    metadata_max_size=4096
    metadata_file=$METADATA_BIN

    # private metadata maximum size is the same as for the normal metadata
    private_metadata_max_size=512

    # create GPT image. The GPT contains 2 FIP partitions: FIP_A and FIP_B, and 2 metadata partitions: FWU-Metadata and Bkup-FWU-Metadata.
    # the GPT layout is the following:
    # -----------------------
    # Protective MBR
    # -----------------------
    # Primary GPT Header
    # -----------------------
    # FIP_A
    # -----------------------
    # FIP_B (when buiding with FWU support)
    # -----------------------
    # FWU-Metadata
    # -----------------------
    # Bkup-FWU-Metadata
    # -----------------------
    # private_metadata_1
    #------------------------
    # Secondary GPT Header
    # -----------------------

    sector_size=512
    gpt_header_size=33 # valid only for 512-byte sectors
    num_sectors_fip=`expr $fip_bin_size / $sector_size`
    num_sectors_metadata=`expr $metadata_max_size / $sector_size`
    num_sectors_private_metadata=`expr $private_metadata_max_size / $sector_size`
    start_sector_1=$( calc_alignment16 `expr 1 + $gpt_header_size` ) # size of MBR is 1 sector
    start_sector_2=$( calc_alignment16 `expr $start_sector_1 + $num_sectors_fip` )
    start_sector_3=$( calc_alignment16 $(($start_sector_2 + ($num_sectors_fip * $fwu_enabled))) )
    start_sector_4=$( calc_alignment16 `expr $start_sector_3 + $num_sectors_metadata` )
    start_sector_5=$( calc_alignment16 `expr $start_sector_4 + $num_sectors_metadata` )
    num_sectors_gpt=$( calc_alignment16 `expr $start_sector_5 + $num_sectors_private_metadata + $gpt_header_size` )
    gpt_size=`expr $num_sectors_gpt \* $sector_size`

    fwu_partition=""
    if [[ $fwu_enabled -eq 1 ]]
    then
        fwu_partition="--new 2:$start_sector_2:+$num_sectors_fip \
               --change-name 2:FIP_B \
               --typecode 2:$fip_type_uuid \
               --partition-guid 2:$FIP_B_uuid"
    fi

    # create raw image
    dd if=/dev/zero of=$gpt_image bs=$gpt_size count=1

    # create the GPT layout
    sync
    sgdisk $gpt_image \
           --set-alignment 16 \
           --disk-guid $location_uuid \
           \
           --new 1:$start_sector_1:+$num_sectors_fip \
           --change-name 1:FIP_A \
           --typecode 1:$fip_type_uuid \
           --partition-guid 1:$FIP_A_uuid \
           \
           ${fwu_partition} \
           \
           --new 3:$start_sector_3:+$num_sectors_metadata \
           --change-name 3:FWU-Metadata \
           --typecode 3:$metadata_type_uuid \
           \
           --new 4:$start_sector_4:+$num_sectors_metadata \
           --change-name 4:Bkup-FWU-Metadata \
           --typecode 4:$metadata_type_uuid \
           \
           --new 5:$start_sector_5:+$num_sectors_private_metadata \
           --change-name 5:private_metadata_1 \
           --typecode 5:$private_mdata_type_uuid

    # populate the GPT partitions
    sync
    dd if=$fip_bin of=$gpt_image bs=$sector_size seek=$(gdisk -l $gpt_image | grep " FIP_A$" | awk '{print $2}') count=$num_sectors_fip conv=notrunc
    if [[ $fwu_enabled -eq 1 ]]; then
        sync
        dd if=$fip_bin of=$gpt_image bs=$sector_size seek=$(gdisk -l $gpt_image | grep " FIP_B$" | awk '{print $2}') count=$num_sectors_fip conv=notrunc
    fi
    sync
    dd if=$metadata_file of=$gpt_image bs=$sector_size seek=$(gdisk -l $gpt_image | grep " FWU-Metadata$" | awk '{print $2}') count=$num_sectors_metadata conv=notrunc
    sync
    dd if=$metadata_file of=$gpt_image bs=$sector_size seek=$(gdisk -l $gpt_image | grep " Bkup-FWU-Metadata$" | awk '{print $2}') count=$num_sectors_metadata conv=notrunc

    echo "Built $gpt_image"
}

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

# uv caches under ~/.cache; force it into our writable cache volume.
set_default UV_CACHE_DIR ${CACHE_DIR}/uv
export UV_CACHE_DIR
mkdir -p ${UV_CACHE_DIR}

# pip tries ~/.cache/pip; redirect it as well to avoid permission warnings.
set_default PIP_CACHE_DIR ${CACHE_DIR}/pip
export PIP_CACHE_DIR
mkdir -p ${PIP_CACHE_DIR}

python3 -m venv ${BUILD_DIR}/venv
source ${BUILD_DIR}/venv/bin/activate
python3 -m pip install uv
python3 -m uv pip install -r ${SOURCE_DIR}/tools/requirements.txt
python3 -m uv pip install --force-reinstall ${SOURCE_DIR} || true

# Make sure if any build argument uses ${SOURCE_DIR} or variants it gets
# expanded at this point. Required when trying to build_in_docker.sh
expanded_args=()
for arg in "$@"; do
    arg="${arg//\\\$\{SOURCE_DIR\}/${SOURCE_DIR}}"
    arg="${arg//\$\{SOURCE_DIR\}/${SOURCE_DIR}}"
    arg="${arg//\\\$SOURCE_DIR/${SOURCE_DIR}}"
    arg="${arg//\$SOURCE_DIR/${SOURCE_DIR}}"
    expanded_args+=("$arg")
done

echo "#!/bin/bash
${SCRIPT_DIR}/build.sh "${expanded_args[@]}"
" > ${BUILD_DIR}/rebuild.sh
chmod +x ${BUILD_DIR}/rebuild.sh

export CLICOLOR_FORCE=1

if test -e "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/pre_build.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/pre_build.sh"
elif test -e "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}_pre_build.sh"
then
    source "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}_pre_build.sh"
fi

log_cmd cmake -S ${SOURCE_DIR}/lib/ext/tf-m-tests/repo/tests_reg/spe -B $(realpath ${BUILD_DIR}) \
         -DCONFIG_TFM_SOURCE_PATH=${SOURCE_DIR} \
         ${CCACHE_ARGS} \
         ${CMAKE_EXTRA_ARGS} \
         -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
         "${expanded_args[@]}"

log_cmd cmake --build ${BUILD_DIR} ${PARALLEL_FLAG} -- install

if test "$(parse_from_cmakecache "TFM_LOAD_NS_IMAGE")" == "ON"
then
    log_cmd cmake -S ${SOURCE_DIR}/lib/ext/tf-m-tests/repo/tests_reg -B ${NS_BUILD_DIR} \
                  ${CCACHE_ARGS} \
                  ${CMAKE_EXTRA_ARGS} \
                  "${expanded_args[@]}" \
                  -DCONFIG_SPE_PATH=${BUILD_DIR}/api_ns

    log_cmd cmake --build ${NS_BUILD_DIR} ${PARALLEL_FLAG}
fi

if test -e "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/build.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/build.sh"
elif test -e "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}_build.sh"
then
    source "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}_build.sh"
fi

if test -e ${BUILD_DIR}/bin/rse_bl1_tests.bin && \
   test $(parse_from_cmakecache RSE_TEST_BINARY_IN_SRAM) != "ON"
then
    srec_cat \
             ${BUILD_DIR}/bin/bl1_1.bin -Binary -offset 0x0 \
             ${BUILD_DIR}/bin/rse_bl1_tests.bin -Binary -offset 0x10000 \
             ${BUILD_DIR}/bin/rom_dma_ics.bin -Binary -offset 0x1F000 \
             -o ${BUILD_DIR}/bin/rom.bin -Binary
else
    if test "$(parse_from_cmakecache "RSE_BL1_LOADER")" == "ON"
    then
        srec_cat \
                 ${BUILD_DIR}/bin/bl1_loader.bin -Binary -offset 0x0 \
                 ${BUILD_DIR}/bin/bl1_main.bin -Binary -offset 0x5000 \
                 ${BUILD_DIR}/bin/rom_dma_ics.bin -Binary -offset 0x1F000 -fill 0x00 0x1F000 0x20000 \
                 -o ${BUILD_DIR}/bin/rom.bin -Binary
    else
        srec_cat \
                ${BUILD_DIR}/bin/bl1_1.bin -Binary -offset 0x0 \
                ${BUILD_DIR}/bin/rom_dma_ics.bin -Binary -offset 0x1F000 \
                -o ${BUILD_DIR}/bin/rom.bin -Binary
    fi
fi

sector_size=512
fip_max_size=8388608
num_sectors_fip=`expr $fip_max_size / $sector_size`

set_default SIC $(parse_from_cmakecache RSE_XIP)

if ! test -z "${FIP}"
then
    cp ${FIP} ${BUILD_DIR}/bin/fip.bin
    if test "$SIC" == "encrypted"
    then
        fiptool update --align 8192 --rse-bl2 ${BUILD_DIR}/bin/bl2_signed.bin ${BUILD_DIR}/bin/fip.bin
        fiptool update --align 8192 --rse-s ${BUILD_DIR}/bin/tfm_s_encrypted.bin ${BUILD_DIR}/bin/fip.bin
        fiptool update --align 8192 --rse-sic-tables-s ${BUILD_DIR}/bin/tfm_s_sic_tables_signed.bin ${BUILD_DIR}/bin/fip.bin
        if test -e ${NS_BUILD_DIR}/bin/tfm_ns_encrypted.bin
        then
            fiptool update --align 8192 --rse-ns ${NS_BUILD_DIR}/bin/tfm_ns_encrypted.bin ${BUILD_DIR}/bin/fip.bin
            fiptool update --align 8192 --rse-sic-tables-ns ${NS_BUILD_DIR}/bin/tfm_ns_sic_tables_signed.bin ${BUILD_DIR}/bin/fip.bin
        fi
    elif test "$SIC" != "OFF"
    then
        fiptool update --align 8192 --rse-bl2 ${BUILD_DIR}/bin/bl2_signed.bin ${BUILD_DIR}/bin/fip.bin
        fiptool update --align 8192 --rse-s ${BUILD_DIR}/bin/tfm_s.bin ${BUILD_DIR}/bin/fip.bin
        fiptool update --align 8192 --rse-sic-tables-s ${BUILD_DIR}/bin/tfm_s_sic_tables_signed.bin ${BUILD_DIR}/bin/fip.bin
        if test -e ${NS_BUILD_DIR}/bin/tfm_ns.bin
        then
            fiptool update --align 8192 --rse-ns ${NS_BUILD_DIR}/bin/tfm_ns.bin ${BUILD_DIR}/bin/fip.bin
            fiptool update --align 8192 --rse-sic-tables-ns ${NS_BUILD_DIR}/bin/tfm_ns_sic_tables_signed.bin ${BUILD_DIR}/bin/fip.bin
        fi
    else
        fiptool update --align 8192 --rse-bl2 ${BUILD_DIR}/bin/bl2_signed.bin ${BUILD_DIR}/bin/fip.bin
        fiptool update --align 8192 --rse-s ${BUILD_DIR}/bin/tfm_s_signed.bin ${BUILD_DIR}/bin/fip.bin
        if test -e ${NS_BUILD_DIR}/bin/tfm_ns_signed.bin
        then
            fiptool update --align 8192 --rse-ns ${NS_BUILD_DIR}/bin/tfm_ns_signed.bin ${BUILD_DIR}/bin/fip.bin
        fi
    fi

    if [ "$(parse_from_cmakecache RSE_GPT_SUPPORT)" = "ON" ]
    then
        do_generate_gpt ${BUILD_DIR}/bin/fip.bin ${BUILD_DIR}/bin/fip_gpt.bin
    fi
else
    srec_cat \
            ${BUILD_DIR}/bin/bl2_signed.bin -Binary -offset 0x0 \
            ${BUILD_DIR}/bin/bl2_signed.bin -Binary -offset 0x20000 \
            ${BUILD_DIR}/bin/tfm_s_signed.bin -Binary -offset 0x40000 \
            ${BUILD_DIR}/bin/tfm_s_signed.bin -Binary -offset 0x100000 \
            -o ${BUILD_DIR}/bin/flash.bin -Binary
fi

if test "$(parse_from_cmakecache "TFM_PARTITION_FIRMWARE_UPDATE")" == "ON" && test -e "${FW_UPDATE_PACKAGER}"
then
    source ${FW_UPDATE_PACKAGER}
fi