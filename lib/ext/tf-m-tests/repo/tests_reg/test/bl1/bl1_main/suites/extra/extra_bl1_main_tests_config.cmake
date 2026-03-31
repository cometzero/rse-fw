#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

########################## load extra BL1_main test suites source #################

# load source
get_filename_component(EXTRA_BL1_MAIN_TEST_SUITE_NAME
    ${EXTRA_BL1_MAIN_TEST_SUITE_PATH} NAME_WLE)

# load subdirectories
set(TEMP_BINARY_EXTRA_BL1_MAIN_TEST_SUITE
    "${CMAKE_CURRENT_BINARY_DIR}/${EXTRA_BL1_MAIN_TEST_SUITE_NAME}")
add_subdirectory(${EXTRA_BL1_MAIN_TEST_SUITE_PATH}
    ${TEMP_BINARY_EXTRA_BL1_MAIN_TEST_SUITE})
