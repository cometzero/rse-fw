#!/bin/bash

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
python3 -m uv pip install ${SOURCE_DIR} || true

echo "#!/bin/bash
${SCRIPT_DIR}/build.sh $@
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
         $@

log_cmd cmake --build ${BUILD_DIR} ${PARALLEL_FLAG} -- install

if test "$(parse_from_cmakecache "TFM_LOAD_NS_IMAGE")" == "ON"
then
    log_cmd cmake -S ${SOURCE_DIR}/lib/ext/tf-m-tests/repo/tests_reg -B ${NS_BUILD_DIR} \
                  ${CCACHE_ARGS} \
                  ${CMAKE_EXTRA_ARGS} \
                   $@ \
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
    srec_cat \
             ${BUILD_DIR}/bin/bl1_1.bin -Binary -offset 0x0 \
             ${BUILD_DIR}/bin/rom_dma_ics.bin -Binary -offset 0x1F000 \
             -o ${BUILD_DIR}/bin/rom.bin -Binary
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
else
    srec_cat \
            ${BUILD_DIR}/bin/bl2_signed.bin -Binary -offset 0x0 \
            ${BUILD_DIR}/bin/bl2_signed.bin -Binary -offset 0x20000 \
            ${BUILD_DIR}/bin/tfm_s_signed.bin -Binary -offset 0x40000 \
            ${BUILD_DIR}/bin/tfm_s_signed.bin -Binary -offset 0x100000 \
            -o ${BUILD_DIR}/bin/flash.bin -Binary
fi

if [ "$(parse_from_cmakecache RSE_GPT_SUPPORT)" = "ON" ] && ! test -z "${FIP_GPT}"
then
    cp ${FIP_GPT} ${BUILD_DIR}/bin/fip_gpt.bin
    dd if=${BUILD_DIR}/bin/fip.bin of=${BUILD_DIR}/bin/fip_gpt.bin bs=512 seek=$(gdisk -l ${BUILD_DIR}/bin/fip_gpt.bin | grep " FIP_A$" | awk '{print $2}') count=$num_sectors_fip conv=notrunc
    dd if=${BUILD_DIR}/bin/fip.bin of=${BUILD_DIR}/bin/fip_gpt.bin bs=512 seek=$(gdisk -l ${BUILD_DIR}/bin/fip_gpt.bin | grep " FIP_B$" | awk '{print $2}') count=$num_sectors_fip conv=notrunc
fi
