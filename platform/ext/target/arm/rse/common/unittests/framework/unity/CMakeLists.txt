#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(UNITY_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to Unity")

add_subdirectory(repo)

target_compile_definitions(unity PUBLIC
    UNITY_USE_COMMAND_LINE_ARGS
    UNITY_SUPPORT_TEST_CASES
    UNITY_INCLUDE_PRINT_FORMATTED
)
