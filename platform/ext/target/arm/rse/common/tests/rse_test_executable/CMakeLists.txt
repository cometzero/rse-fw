#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(rse_bl1_tests_platform INTERFACE)

if (RSE_SUPPORT_ROM_LIB_RELOCATION)
    target_compile_options(rse_bl1_tests_platform
        INTERFACE
            # Prevent BL1_2 from using r9
            -ffixed-r9
            # Inlining causes gcc to generate reads and writes to r9. This is
            # probably a bug, but work around it by not inlining functions.
            -fno-inline
    )
endif()

################################################################################

add_executable(rse_bl1_tests)

if (TARGET platform_bl1_1)
    target_sources(platform_bl1_1
        PRIVATE
            $<$<BOOL:${PLATFORM_DEFAULT_BL1_TEST_EXECUTION}>:${CMAKE_CURRENT_SOURCE_DIR}/run_test_executable.c>
    )

    target_include_directories(platform_bl1_1
        PUBLIC
            $<$<BOOL:${PLATFORM_DEFAULT_BL1_TEST_EXECUTION}>:${CMAKE_CURRENT_SOURCE_DIR}>
    )
endif()

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_sources(${bl1_main_target}
        PRIVATE
            $<$<BOOL:${PLATFORM_DEFAULT_BL1_TEST_EXECUTION}>:${CMAKE_CURRENT_SOURCE_DIR}/run_test_executable.c>
    )

    target_include_directories(${bl1_main_target}
        PUBLIC
            $<$<BOOL:${PLATFORM_DEFAULT_BL1_TEST_EXECUTION}>:${CMAKE_CURRENT_SOURCE_DIR}>
    )
endforeach()

################################################################################

set_target_properties(rse_bl1_tests
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

add_convert_to_bin_target(rse_bl1_tests)

target_add_scatter_file(rse_bl1_tests
    $<$<C_COMPILER_ID:ARMClang>:${CMAKE_CURRENT_SOURCE_DIR}/rse_tests.sct>
    $<$<C_COMPILER_ID:GNU>:${CMAKE_CURRENT_SOURCE_DIR}/rse_tests.ld>
    $<$<C_COMPILER_ID:IAR>:${CMAKE_CURRENT_SOURCE_DIR}/rse_tests.icf>
    $<$<C_COMPILER_ID:Clang>:${CMAKE_CURRENT_SOURCE_DIR}/rse_tests.ldc>
)

target_link_options(rse_bl1_tests
    PRIVATE
        $<$<C_COMPILER_ID:GNU>:-Wl,-Map=${CMAKE_BINARY_DIR}/bin/rse_bl1_tests.map>
        $<$<C_COMPILER_ID:ARMClang>:--map>
        $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_BINARY_DIR}/bin/rse_bl1_tests.map>
        $<$<C_COMPILER_ID:Clang>:-Wl,-Map=${CMAKE_BINARY_DIR}/bin/rse_bl1_tests.map>
)

target_sources(rse_bl1_tests
    PRIVATE
        ../../device/source/startup_rse_bl.c
        ../../device/source/system_core_init.c
        ./rse_test_executable.c
        $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
        ../../sam_interrupts.c
        $<$<C_COMPILER_ID:GNU,Clang>:${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_start.c>
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
)

target_include_directories(rse_bl1_tests
    PRIVATE
        ${CMAKE_SOURCE_DIR}/secure_fw/include
)

target_link_libraries(rse_bl1_tests
    PRIVATE
        $<$<BOOL:${TEST_BL1_LOADER}>:bl1_loader_tests>
        $<$<BOOL:${TEST_BL1_1}>:bl1_1_tests>
        $<$<BOOL:${TEST_BL1_2}>:bl1_2_tests>
        $<$<TARGET_EXISTS:platform_bl1_main_interface>:platform_bl1_main_interface>
        $<$<TARGET_EXISTS:bl1_main_shared_lib_interface>:bl1_main_shared_lib_interface>
        $<$<TARGET_EXISTS:platform_bl1_1_interface>:platform_bl1_1_interface>
        tfm_log
)

if (TEST_BL1_MAIN)
    target_link_libraries(rse_bl1_tests
        PRIVATE
            bl1_main_tests
            tfm_test_suite_extra_bl1_main
            bl1_main_test_suite_crypto
            bl1_main_test_suite_random
            bl1_main_test_suite_integration
            bl1_main_image_lib
            bl1_main_shared_lib
            bl1_main_psa_crypto
            bl1_cc3xx_psa_driver_api
            bl1_cc3xx
            platform_bl1_main
            platform_bl1_2
            gcc
    )
endif()

target_compile_definitions(rse_bl1_tests
    PRIVATE
        $<$<BOOL:${TEST_BL1_LOADER}>:TEST_BL1_LOADER>
        $<$<BOOL:${TEST_BL1_MAIN}>:TEST_BL1_MAIN>
        $<$<BOOL:${TEST_BL1_1}>:TEST_BL1_1>
        $<$<BOOL:${TEST_BL1_2}>:TEST_BL1_2>
)

# The provisioning code should link the ROM lib from ROM, not from SRAM. This
# variable set only applies in this file scope
set(CODE_SHARING_INPUT_FILE_SUFFIX ${CODE_SHARING_OUTPUT_FILE_SUFFIX})

if (TEST_BL1_1)
    target_link_shared_code(rse_bl1_tests
        bl1_1
    )
endif()

if (TEST_BL1_MAIN)
    target_link_shared_code(rse_bl1_tests
        bl1_main
    )
endif()

if (TEST_BL1_2)
    target_link_shared_code(rse_bl1_tests
        bl1_main
    )
endif()
