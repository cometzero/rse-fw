#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(LIBFDT_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to FDT library")

add_library(libfdt STATIC EXCLUDE_FROM_ALL
    ${LIBFDT_PATH}/libfdt/fdt.c
    ${LIBFDT_PATH}/libfdt/fdt_addresses.c
    ${LIBFDT_PATH}/libfdt/fdt_empty_tree.c
    ${LIBFDT_PATH}/libfdt/fdt_ro.c
    ${LIBFDT_PATH}/libfdt/fdt_rw.c
    ${LIBFDT_PATH}/libfdt/fdt_strerror.c
    ${LIBFDT_PATH}/libfdt/fdt_sw.c
    ${LIBFDT_PATH}/libfdt/fdt_wip.c
    ${LIBFDT_PATH}/tfa_layer/common/fdt_wrappers.c
)

target_include_directories(libfdt
    PUBLIC
        ${LIBFDT_PATH}/libfdt
        ${LIBFDT_PATH}/tfa_layer/include/common
)

target_link_libraries(libfdt
    PRIVATE
        tfm_log_headers
)

target_compile_definitions(libfdt
    PRIVATE
        LOG_LEVEL=${TFM_BL2_LOG_LEVEL}
)
