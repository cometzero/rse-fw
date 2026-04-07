#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#-------------------------------------------------------------------------------

set(LIB_DTPM_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to libdtpm")

add_library(lib_tpm STATIC EXCLUDE_FROM_ALL
    ${LIB_DTPM_PATH}/src/tpm2_chip.c
    ${LIB_DTPM_PATH}/src/tpm2_cmds.c
    ${LIB_DTPM_PATH}/src/tpm2_fifo.c
    ${LIB_DTPM_PATH}/src/tpm2_fifo_spi.c
)

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/include/debug.h
    ${LIB_DTPM_PATH}/include/debug.h
    COPYONLY
)

target_include_directories(lib_tpm
    PUBLIC
    ${LIB_DTPM_PATH}/include
    ${LIB_DTPM_PATH}/include/platform
    ${LIB_DTPM_PATH}/include/transport
    ${CMAKE_SOURCE_DIR}/platform/ext/driver/spi
)

target_link_libraries(lib_tpm
    PRIVATE
        tfm_log_headers
)

target_compile_definitions(lib_tpm
    PRIVATE
        LOG_LEVEL=${TFM_SPM_LOG_LEVEL}
        $<$<STREQUAL:${TFM_SPM_LOG_LEVEL},LOG_LEVEL_VERBOSE>:EVLOG_LOG_LEVEL=EVLOG_LEVEL_VERBOSE>
        $<$<NOT:$<STREQUAL:${TFM_SPM_LOG_LEVEL},LOG_LEVEL_VERBOSE>>:EVLOG_LOG_LEVEL=EVLOG_LEVEL_NONE>
)
