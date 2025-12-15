#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(CMSIS_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to CMSIS")

add_library(cmsis INTERFACE)

set_target_properties(cmsis PROPERTIES EXCLUDE_FROM_ALL TRUE)

target_include_directories(cmsis
    INTERFACE
    $<BUILD_INTERFACE:${CMSIS_PATH}/CMSIS/Core/Include>
    $<BUILD_INTERFACE:${CMSIS_PATH}/CMSIS/Core/Include/m-profile>
    $<BUILD_INTERFACE:${CMSIS_PATH}/CMSIS/Driver/Include>
)
