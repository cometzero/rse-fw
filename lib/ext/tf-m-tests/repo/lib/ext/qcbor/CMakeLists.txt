#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(QCBOR_PATH ${CONFIG_TFM_SOURCE_PATH}/lib/ext/qcbor/repo CACHE PATH "Path to qcbor")

####################### Non Secure qcbor library ###############################

add_library(tfm_qcbor_ns STATIC EXCLUDE_FROM_ALL)

target_sources(tfm_qcbor_ns
    PRIVATE
        ${QCBOR_PATH}/src/ieee754.c
        ${QCBOR_PATH}/src/qcbor_encode.c
        ${QCBOR_PATH}/src/qcbor_decode.c
        ${QCBOR_PATH}/src/UsefulBuf.c
)

target_include_directories(tfm_qcbor_ns
    PUBLIC
        $<BUILD_INTERFACE:${QCBOR_PATH}/inc>
        ${CONFIG_SPE_PATH}/qcbor/inc
    PRIVATE
        $<BUILD_INTERFACE:${QCBOR_PATH}/src>
)

target_compile_definitions(tfm_qcbor_ns
    PUBLIC
        $<$<BOOL:${QCBOR_OPT_DISABLE_FLOAT_HW_USE}>:QCBOR_DISABLE_FLOAT_HW_USE>
        $<$<BOOL:${QCBOR_OPT_DISABLE_FLOAT_PREFERRED}>:QCBOR_DISABLE_PREFERRED_FLOAT>
        $<$<BOOL:${QCBOR_OPT_DISABLE_FLOAT_ALL}>:USEFULBUF_DISABLE_ALL_FLOAT>
)

# The math library is needed for floating-point support.
# To avoid need for it #define QCBOR_DISABLE_FLOAT_HW_USE
if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
    # Using GCC
    target_link_libraries(tfm_qcbor_ns
        PRIVATE
            $<$<NOT:$<BOOL:${QCBOR_OPT_DISABLE_FLOAT_HW_USE}>>:m>
    )
endif()
