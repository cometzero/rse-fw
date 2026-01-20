#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(CMOCK_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to CMock")

add_library(cmock STATIC ${CMOCK_PATH}/src/cmock.c)

target_link_libraries(cmock unity)

target_include_directories(cmock PUBLIC ${CMOCK_PATH}/src)
