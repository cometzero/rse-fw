#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------
#
# CMake toolchain file for "Arm Toolchain for Embedded"
# Download page: https://github.com/arm/arm-toolchain/releases
#
set(CMAKE_SYSTEM_NAME Generic)

# Specify the cross compiler
set(CMAKE_C_COMPILER clang)
set(CMAKE_C_COMPILER_FORCED TRUE)
set(CMAKE_C_STANDARD 11)

set(CMAKE_ASM_COMPILER clang)
set(CMAKE_ASM_COMPILER_FORCED TRUE)

set(CMAKE_C_COMPILER_TARGET "arm-none-eabi")
set(CMAKE_ASM_COMPILER_TARGET "arm-none-eabi")

# This variable name is a bit of a misnomer. The file it is set to is included
# at a particular step in the compiler initialisation. It is used here to
# configure the extensions for object files. Despite the name, it also works
# with the Ninja generator.
set(CMAKE_USER_MAKE_RULES_OVERRIDE ${CMAKE_CURRENT_LIST_DIR}/set_extensions.cmake)

# CMAKE_C_COMPILER_VERSION is not initialised at this moment so do it manually.
execute_process(
    COMMAND ${CMAKE_C_COMPILER} -dumpversion
    RESULT_VARIABLE ATFE_VERSION_RESULT
    OUTPUT_VARIABLE CMAKE_C_COMPILER_VERSION
    ERROR_VARIABLE ATFE_VERSION_ERROR
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_STRIP_TRAILING_WHITESPACE
)
if(NOT ATFE_VERSION_RESULT EQUAL 0)
    message(FATAL_ERROR
        "Failed to query the ATfE version: ${ATFE_VERSION_ERROR}")
endif()
if(CMAKE_C_COMPILER_VERSION VERSION_LESS 22.1.0)
    message(FATAL_ERROR
        "Please use ATfE version 22.1.0 or later")
endif()

set(ATFE_LLVMLIBC_CONFIG_FLAG "--config=llvmlibc.cfg")
execute_process(
    COMMAND ${CMAKE_C_COMPILER}
            ${ATFE_LLVMLIBC_CONFIG_FLAG}
            --target=${CMAKE_C_COMPILER_TARGET}
            --print-file-name=libc.a
    RESULT_VARIABLE ATFE_LLVMLIBC_RESULT
    OUTPUT_VARIABLE ATFE_LLVMLIBC_ARCHIVE
    ERROR_VARIABLE ATFE_LLVMLIBC_ERROR
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_STRIP_TRAILING_WHITESPACE
)
if(NOT ATFE_LLVMLIBC_RESULT EQUAL 0
   OR NOT IS_ABSOLUTE "${ATFE_LLVMLIBC_ARCHIVE}"
   OR NOT EXISTS "${ATFE_LLVMLIBC_ARCHIVE}"
   OR NOT ATFE_LLVMLIBC_ARCHIVE MATCHES "llvmlibc")
    message(FATAL_ERROR
        "ATfE must provide llvmlibc.cfg and the LLVM libc archive. "
        "Compiler output: '${ATFE_LLVMLIBC_ARCHIVE}'. "
        "Compiler error: '${ATFE_LLVMLIBC_ERROR}'")
endif()

# ===================== Set toolchain CPU =============================

if(CONFIG_TFM_ENABLE_MVE)
    set(TFM_SYSTEM_PROCESSOR_FEATURED "cortex-m55+nofp")
else()
    set(TFM_SYSTEM_PROCESSOR_FEATURED "cortex-m55+nodsp+nofp+nomve")
endif()

file(REAL_PATH "${CMAKE_SOURCE_DIR}/../" TOP_LEVEL_PROJECT_DIR)

add_compile_options(
    $<$<COMPILE_LANGUAGE:C>:${ATFE_LLVMLIBC_CONFIG_FLAG}>
    -mcpu=${TFM_SYSTEM_PROCESSOR_FEATURED}
    -mfpu=none
    -mfloat-abi=soft
    -fdiagnostics-color=always
    -Wno-ignored-optimization-argument
    -Wno-unused-command-line-argument
    -Wall
    -Wimplicit-fallthrough
    -Wno-error=cpp
    -Wno-unused-function
    -fdata-sections
    -ffunction-sections
    -fno-builtin
    -fshort-enums
    -fno-short-wchar
    -funsigned-char
    # Strip /workspace/
    -fmacro-prefix-map=${TOP_LEVEL_PROJECT_DIR}/=
    # Strip /workspace/trusted-firmware-m
    -fmacro-prefix-map=${CMAKE_SOURCE_DIR}/=
)

add_link_options(
    ${ATFE_LLVMLIBC_CONFIG_FLAG}
    -mcpu=${TFM_SYSTEM_PROCESSOR_FEATURED}
    -mfpu=none
    -mfloat-abi=soft
    # The RSE platform provides startup while LLVM libc provides the C library.
    -nostartfiles
    LINKER:-lcrt0-none
    LINKER:-check-sections
    LINKER:-fatal-warnings
    LINKER:--gc-sections
    LINKER:--print-memory-usage
    LINKER:--Map=bin/tfm_ns.map
)

if (CONFIG_TFM_FLOAT_ABI STREQUAL "hard" OR CONFIG_TFM_ENABLE_FP OR CONFIG_TFM_ENABLE_MVE_FP)
    message(WARNING "Floating-point operations are not supported.")
endif()

#
# Pointer Authentication Code and Branch Target Identification (PACBTI) Options
#
if(NOT ${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_DISABLED)
    if (TFM_SYSTEM_ARCHITECTURE STREQUAL "armv8.1-m.main")
        if (${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_NONE)
            set(BRANCH_PROTECTION_OPTIONS "none")
        elseif(${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_STANDARD)
            set(BRANCH_PROTECTION_OPTIONS "standard")
        elseif(${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_PACRET)
            set(BRANCH_PROTECTION_OPTIONS "pac-ret")
        elseif(${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_PACRET_LEAF)
            set(BRANCH_PROTECTION_OPTIONS "pac-ret+leaf")
        elseif(${CONFIG_TFM_BRANCH_PROTECTION_FEAT} STREQUAL BRANCH_PROTECTION_BTI)
            set(BRANCH_PROTECTION_OPTIONS "bti")
        endif()
        add_compile_options(-mbranch-protection=${BRANCH_PROTECTION_OPTIONS})
        message(NOTICE "BRANCH_PROTECTION enabled with: ${BRANCH_PROTECTION_OPTIONS}")
    else()
        message(FATAL_ERROR "Your architecture does not support BRANCH_PROTECTION")
    endif()
endif()

# Specify the scatter file used to link `target`.
# Behaviour for handling scatter files is so wildly divergent between compilers
# that this macro is required.
#
# Vendor platform can set a scatter file as property INTERFACE_LINK_DEPENDS of platform_ns.
# `target` can fetch the scatter file from platform_ns.
#
# Alternatively, NS build can call target_add_scatter_file() with the install directory of
# scatter files.
#     target_add_scatter_file(target, install_dir)
#
# target_add_scatter_file() fetch a scatter file from the install directory.
macro(target_add_scatter_file target)

    # Try if scatter_file is passed from platform_ns
    get_target_property(scatter_file
                        platform_ns
                        INTERFACE_LINK_DEPENDS
    )

    # If scatter_file is not passed from platform_ns
    # Try if any scatter file is exported in install directory
    # The intall directory is passed as an optinal argument
    if(${scatter_file} STREQUAL "scatter_file-NOTFOUND")
        set(install_dir ${ARGN})
        list(LENGTH install_dir nr_install_dir)

        # If nr_install_dir == 1, search for sct file under install dir
        if(${nr_install_dir} EQUAL 1)
            file(GLOB scatter_file "${install_dir}/*.ldc")
        endif()
    endif()

    if(NOT EXISTS ${scatter_file})
        message(FATAL_ERROR "Unable to find NS scatter file ${scatter_file}")
    endif()

    add_library(${target}_scatter OBJECT)
    target_sources(${target}_scatter PRIVATE ${scatter_file})

    # Cmake cannot use generator expressions in the
    # set_source_file_properties command, so instead we just parse the regex
    # for the filename and set the property on all files, regardless of if
    # the generator expression would evaluate to true or not.
    string(REGEX REPLACE ".*>:(.*)>$" "\\1" SCATTER_FILE_PATH "${scatter_file}")
    set_source_files_properties(${SCATTER_FILE_PATH}
        PROPERTIES
        LANGUAGE C
        KEEP_EXTENSION True # Avoid *.o extension for the preprocessed file
    )

    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS $<TARGET_OBJECTS:${target}_scatter>)

    target_link_libraries(${target}_scatter PRIVATE platform_region_defs)

    target_compile_options(${target}_scatter PRIVATE -E -xc)

    target_link_options(${target} PRIVATE -T $<TARGET_OBJECTS:${target}_scatter>)

    add_dependencies(${target} ${target}_scatter)

endmacro()

# Macro for converting the output *.axf file to finary files: bin, elf, hex
macro(add_convert_to_bin_target target)
    get_target_property(bin_dir ${target} RUNTIME_OUTPUT_DIRECTORY)

    add_custom_target(${target}_bin
        ALL SOURCES ${bin_dir}/${target}.bin
        SOURCES ${bin_dir}/${target}.elf
        SOURCES ${bin_dir}/${target}.hex
    )

    add_custom_command(OUTPUT ${bin_dir}/${target}.bin
        OUTPUT ${bin_dir}/${target}.elf
        OUTPUT ${bin_dir}/${target}.hex
        DEPENDS ${target}
        COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:${target}> ${bin_dir}/${target}.bin
        COMMAND ${CMAKE_OBJCOPY} -O elf32-littlearm $<TARGET_FILE:${target}> ${bin_dir}/${target}.elf
        COMMAND ${CMAKE_OBJCOPY} -O ihex $<TARGET_FILE:${target}> ${bin_dir}/${target}.hex
    )

    add_imported_target(${target}_hex ${target}_bin "${bin_dir}/${target}.hex")
endmacro()
