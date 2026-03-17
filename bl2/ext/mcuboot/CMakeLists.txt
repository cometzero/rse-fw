#------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

include(hex_generator)

# FIXME: There's a bug in CMake which causes the empty value of GIT_SUBMODULES to be handled
# incorrectly (https://gitlab.kitware.com/cmake/cmake/-/issues/20579,
# https://gitlab.kitware.com/cmake/cmake/-/issues/25972). As a result Git submodules are still
# processed in MCUboot. As a temporary workaround specify the "docs" folder (not containing
# any submodules) - the fix is available from CMake version 3.31.0,
# related policy: https://cmake.org/cmake/help/latest/policy/CMP0174.html

add_library(mcuboot_config INTERFACE)

# Add/process CBOR encoded measured boot data (MCUBOOT_MEASURED_BOOT) only if
# the store encoded measurements config is enabled. Otherwise, unencoded
# measurements are stored in the shared data area and must be processed at
# runtime.
if (CONFIG_TFM_BOOT_STORE_MEASUREMENTS AND CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS)
    set(MCUBOOT_MEASURED_BOOT ON)
endif()

add_subdirectory("${MCUBOOT_PATH}/boot/bootutil" bootutil)

target_include_directories(bootutil
    PUBLIC
        include
        config
)

target_link_libraries(bootutil
    PUBLIC
        mcuboot_config
        platform_bl2
        bl2_crypto
)

target_compile_options(bootutil
    PRIVATE
        ${BL2_COMPILER_CP_FLAG}
)

target_compile_definitions(bootutil
    PRIVATE
        $<$<BOOL:${DEFAULT_MCUBOOT_FLASH_MAP}>:DEFAULT_MCUBOOT_FLASH_MAP>
)

target_include_directories(mcuboot_config
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}> # for mcuboot_config.h only
)

target_include_directories(bl2
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

set(BL2_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/bl2_main.c
    ${CMAKE_CURRENT_SOURCE_DIR}/flash_map_extended.c
    ${CMAKE_CURRENT_SOURCE_DIR}/flash_map_legacy.c
)

if(PLATFORM_DEFAULT_IMAGE_ENCRYPTION)
list(APPEND BL2_SOURCES $<$<BOOL:${MCUBOOT_ENC_IMAGES}>:${CMAKE_CURRENT_SOURCE_DIR}/keys_enc.c>)
endif()

if(PLATFORM_DEFAULT_ROTPK)
    if(MCUBOOT_BUILTIN_KEY)
        list(APPEND BL2_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/keys_builtin.c)
    elseif(MCUBOOT_HW_KEY)
        list(APPEND BL2_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/keys_hw.c)
    else()
        list(APPEND BL2_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/keys.c)
    endif()
endif()

target_sources(bl2 PRIVATE ${BL2_SOURCES})

target_compile_definitions(bl2
    PRIVATE
        MCUBOOT_SIGNATURE_TYPE=${MCUBOOT_SIGNATURE_TYPE}
        $<$<BOOL:${MCUBOOT_BUILTIN_KEY}>:TFM_S_KEY_ID=${TFM_S_KEY_ID}>
        $<$<BOOL:${MCUBOOT_BUILTIN_KEY}>:TFM_NS_KEY_ID=${TFM_NS_KEY_ID}>
        MAX_KEYS_PER_IMAGE=${MCUBOOT_ROTPK_MAX_KEYS_PER_IMAGE}
        $<$<BOOL:${MCUBOOT_IMAGE_MULTI_SIG_SUPPORT}>:MCUBOOT_IMAGE_MULTI_SIG_SUPPORT>
        $<$<BOOL:${MCUBOOT_IMAGE_BINDING}>:MCUBOOT_IMAGE_BINDING>
        $<$<BOOL:${MCUBOOT_ROTPK_SIGN_POLICY}>:MCUBOOT_ROTPK_SIGN_POLICY>
)

target_link_libraries(bl2
    PUBLIC
        bootutil
)

if (MCUBOOT_ALIGN_VAL GREATER 8)
set (MCUBOOT_BOOT_MAX_ALIGN ${MCUBOOT_ALIGN_VAL})
else()
set (MCUBOOT_BOOT_MAX_ALIGN 8)
endif()

configure_file(include/mcuboot_config/mcuboot_config.h.in
               ${CMAKE_CURRENT_BINARY_DIR}/mcuboot_config/mcuboot_config.h
               @ONLY)
