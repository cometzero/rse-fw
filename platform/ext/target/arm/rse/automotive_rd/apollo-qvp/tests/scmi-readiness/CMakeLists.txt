# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 3.18)
project(scmi_readiness_test C)
enable_testing()

get_filename_component(tfm_root "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../../.." ABSOLUTE)
set(common "${tfm_root}/platform/ext/common/scmi")
set(TFM_EXTRAS_REPO_PATH "${tfm_root}/lib/ext/tf-m-extras/repo" CACHE PATH
    "TF-M Extras source directory")
add_executable(scmi_readiness_test scmi_readiness_test.c
    "${common}/scmi_common.c" "${common}/protocols/scmi_power_domain.c")
target_include_directories(scmi_readiness_test PRIVATE
    . ../../scmi "${common}" "${common}/protocols" "${TFM_EXTRAS_REPO_PATH}/partitions/scmi")
target_compile_definitions(scmi_readiness_test PRIVATE SCMI_COMMS_FOR_BL2_POLLING_MODE)
target_compile_options(scmi_readiness_test PRIVATE -Wall -Wextra)
add_test(NAME scmi_readiness COMMAND scmi_readiness_test)
set_tests_properties(scmi_readiness PROPERTIES TIMEOUT 5)
