#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

# Default configuration of CMSIS repository
set(CMSIS_PATH ${CMAKE_SOURCE_DIR}/lib/ext/cmsis/repo CACHE PATH "Path to cmsis")

add_library(cmsis INTERFACE)

set_target_properties(cmsis PROPERTIES EXCLUDE_FROM_ALL TRUE)

target_include_directories(cmsis
    INTERFACE
        $<BUILD_INTERFACE:${CMSIS_PATH}/CMSIS/Driver/Include>
)
