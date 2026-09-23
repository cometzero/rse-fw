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

set(CMAKE_C_COMPILER clang)
set(CMAKE_C_COMPILER_FORCED TRUE)
set(CMAKE_C_COMPILER_TARGET "arm-none-eabi")
set(CMAKE_C_STANDARD 11)

set(CMAKE_ASM_COMPILER clang)
set(CMAKE_ASM_COMPILER_FORCED TRUE)
set(CMAKE_ASM_COMPILER_TARGET "arm-none-eabi")

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
include(imported_target)

# This variable name is a bit of a misnomer. The file it is set to is included
# at a particular step in the compiler initialisation. It is used here to
# configure the extensions for object files. Despite the name, it also works
# with the Ninja generator.
set(CMAKE_USER_MAKE_RULES_OVERRIDE ${CMAKE_CURRENT_LIST_DIR}/cmake/set_extensions.cmake)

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

# Compiler and linker optoins common to all modules

if(CONFIG_TFM_ENABLE_MVE)
    set(TFM_SYSTEM_PROCESSOR_FEATURED "cortex-m55+nofp")
else()
    set(TFM_SYSTEM_PROCESSOR_FEATURED "cortex-m55+nodsp+nofp+nomve")
endif()

set(COMPILER_CMSE_FLAG
    -mcmse
    -mfix-cmse-cve-2021-35465
)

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
    $<$<AND:$<COMPILE_LANGUAGE:C>,$<BOOL:${CONFIG_TFM_WARNINGS_ARE_ERRORS}>>:-Werror>
    -Wno-error=documentation
    -Wno-error=implicit-fallthrough
    -Wno-error=cpp
    -Wno-unused-function
    -Wno-unknown-attributes
    -fdata-sections
    -ffunction-sections
    -fno-builtin
    -fshort-enums
    -fno-short-wchar
    -funsigned-char
    -fno-exceptions
    -fno-unwind-tables
    -fno-asynchronous-unwind-tables
    -fno-rtti
    # Strip /workspace/
    -fmacro-prefix-map=${TOP_LEVEL_PROJECT_DIR}/=
    # Strip /workspace/trusted-firmware-m
    -fmacro-prefix-map=${CMAKE_SOURCE_DIR}/=
    -meabi gnu
)

add_link_options(
    ${ATFE_LLVMLIBC_CONFIG_FLAG}
    -mcpu=${TFM_SYSTEM_PROCESSOR_FEATURED}
    -mfpu=none
    -mfloat-abi=soft
    -nostdlib
    -lclang_rt.builtins
    LINKER:-check-sections
    LINKER:-fatal-warnings
    LINKER:--gc-sections
)

set(LINKER_VENEER_OUTPUT_FLAG -Wl,--cmse-implib,--out-implib=)

if(NOT CONFIG_TFM_MEMORY_USAGE_QUIET)
    add_link_options(LINKER:--print-memory-usage)
endif()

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

# tfm_s specific compile and link options
add_library(tfm_s_build_flags INTERFACE)

# BL2 specific compile and link options
add_library(bl2_build_flags INTERFACE)

# BL1 specific compile and link options
add_library(bl1_build_flags INTERFACE)

# Macro for adding scatter files. Supports multiple files
macro(target_add_scatter_file target)
    target_link_options(${target} PRIVATE -T $<TARGET_OBJECTS:${target}_scatter>)

    add_library(${target}_scatter OBJECT)
    foreach(scatter_file ${ARGN})
        target_sources(${target}_scatter PRIVATE ${scatter_file}
        )
        # Cmake cannot use generator expressions in the
        # set_source_file_properties command, so instead we just parse the regex
        # for the filename and set the property on all files, regardless of if
        # the generator expression would evaluate to true or not.
        string(REGEX REPLACE ".*>:(.*)>$" "\\1" SCATTER_FILE_PATH "${scatter_file}")
        set_source_files_properties(${SCATTER_FILE_PATH}
            PROPERTIES
            LANGUAGE C
            KEEP_EXTENSION True # Don't use .o extension for the preprocessed file
        )
    endforeach()

    add_dependencies(${target} ${target}_scatter)

    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS $<TARGET_OBJECTS:${target}_scatter>)

    target_link_libraries(${target}_scatter
        platform_region_defs
        psa_interface
        tfm_config
    )

    target_compile_options(${target}_scatter PRIVATE -E -P -xc)

    # LLD linker in Arm Toolchain for Embedded does not support READONLY section attribute
    target_compile_definitions(${target}_scatter
        PRIVATE
            READONLY=TYPE=SHT_PROGBITS
    )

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

# Set of macrots for sharing code between BL2 and RunTime, targeted for sharing MbedTLS library
macro(target_share_symbols target)
    get_target_property(TARGET_TYPE ${target} TYPE)
    if (NOT TARGET_TYPE STREQUAL "EXECUTABLE")
        message(FATAL_ERROR "${target} is not an executable. Symbols cannot be shared from libraries.")
    endif()

    foreach(symbol_file ${ARGN})
        FILE(STRINGS ${symbol_file} SYMBOLS LENGTH_MINIMUM 1)
        list(APPEND KEEP_SYMBOL_LIST ${SYMBOLS})
    endforeach()

    set(STRIP_SYMBOL_KEEP_LIST ${KEEP_SYMBOL_LIST})

    # Force the target to not remove the symbols if they're unused.
    list(TRANSFORM KEEP_SYMBOL_LIST PREPEND "-Wl,--undefined=")
    target_link_options(${target} PRIVATE ${KEEP_SYMBOL_LIST})

    list(TRANSFORM STRIP_SYMBOL_KEEP_LIST PREPEND  --keep-symbol=)
    # strip all the symbols except those proveded as arguments
    add_custom_target(${target}_shared_symbols
        COMMAND ${CMAKE_OBJCOPY}
            $<TARGET_FILE:${target}>
            --wildcard ${STRIP_SYMBOL_KEEP_LIST}
            --strip-all
            $<TARGET_FILE_DIR:${target}>/${target}${CODE_SHARING_OUTPUT_FILE_SUFFIX}
    )

    # Ensure ${target} is built before $<TARGET_FILE:${target}> is used to generate ${target}_shared_symbols
    add_dependencies(${target}_shared_symbols ${target})
    # Allow the global clean target to rm the ${target}_shared_symbols created
    set_target_properties(${target}_shared_symbols PROPERTIES
        ADDITIONAL_CLEAN_FILES $<TARGET_FILE_DIR:${target}>/${target}${CODE_SHARING_OUTPUT_FILE_SUFFIX}
    )
endmacro()

macro(target_link_shared_code target)
    foreach(symbol_provider ${ARGN})
        if (TARGET ${symbol_provider})
            get_target_property(SYMBOL_PROVIDER_TYPE ${symbol_provider} TYPE)
            if (NOT SYMBOL_PROVIDER_TYPE STREQUAL "EXECUTABLE")
                message(FATAL_ERROR "${symbol_provider} is not an executable. Symbols cannot be shared from libraries.")
            endif()
        endif()

        # Ensure ${symbol_provider}_shared_symbols is built before ${target}
        add_dependencies(${target} ${symbol_provider}_shared_symbols)
        # ${symbol_provider}_shared_symbols - a custom target is always considered out-of-date
        # To only link when necessary, depend on ${symbol_provider} instead
        set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS $<TARGET_OBJECTS:${symbol_provider}>)
        target_link_options(${target} PRIVATE
            LINKER:--just-symbols=$<TARGET_FILE_DIR:${symbol_provider}>/${symbol_provider}${CODE_SHARING_INPUT_FILE_SUFFIX}
        )
    endforeach()
endmacro()

macro(target_strip_symbols target)
    set(SYMBOL_LIST "${ARGN}")
    list(TRANSFORM SYMBOL_LIST PREPEND --strip-symbol=)

    add_custom_command(
        TARGET ${target}
        POST_BUILD
        COMMAND ${CMAKE_OBJCOPY}
        ARGS $<TARGET_FILE:${target}> --wildcard ${SYMBOL_LIST} $<TARGET_FILE:${target}>
    )
endmacro()

macro(target_strip_symbols_from_dependency target dependency)
    set(SYMBOL_LIST "${ARGN}")
    list(TRANSFORM SYMBOL_LIST PREPEND  --strip-symbol=)

    add_custom_command(
        TARGET ${target}
        PRE_LINK
        COMMAND ${CMAKE_OBJCOPY}
        ARGS $<TARGET_FILE:${dependency}> --wildcard ${SYMBOL_LIST} $<TARGET_FILE:${dependency}>
    )
endmacro()

macro(target_weaken_symbols target)
    set(SYMBOL_LIST "${ARGN}")
    list(TRANSFORM SYMBOL_LIST PREPEND  --weaken-symbol=)

    add_custom_command(
        TARGET ${target}
        POST_BUILD
        COMMAND ${CMAKE_OBJCOPY}
        ARGS $<TARGET_FILE:${target}> --wildcard ${SYMBOL_LIST} $<TARGET_FILE:${target}>
    )
endmacro()

macro(target_weaken_symbols_from_dependency target dependency)
    set(SYMBOL_LIST "${ARGN}")
    list(TRANSFORM SYMBOL_LIST PREPEND  --weaken-symbol=)

    add_custom_command(
        TARGET ${target}
        PRE_LINK
        COMMAND ${CMAKE_OBJCOPY}
        ARGS $<TARGET_FILE:${dependency}> --wildcard ${SYMBOL_LIST} $<TARGET_FILE:${dependency}>
    )
endmacro()
