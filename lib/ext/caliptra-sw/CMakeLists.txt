#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_program(CARGO_EXECUTABLE cargo REQUIRED)

set(CALIPTRA_SW_SOURCE_DIR
    ${CMAKE_CURRENT_SOURCE_DIR}/repo
)
set(CALIPTRA_CARGO_TARGET_DIR
    ${CMAKE_CURRENT_BINARY_DIR}/cargo-target
)
set(CALIPTRA_CARGO_HOME
    ${CMAKE_CURRENT_BINARY_DIR}/cargo-home
)
set(CALIPTRA_ROM_BUILD_MODE
    "--rom-with-log"
    CACHE STRING
    "Caliptra ROM build mode passed to caliptra-builder"
)
set(CALIPTRA_ROM_PREBUILT
    ""
    CACHE FILEPATH
    "Optional prebuilt Caliptra ROM binary to copy into the build instead of generating one"
)

if (CALIPTRA_ROM_BUILD_MODE STREQUAL "--rom-with-log")
    set(CALIPTRA_ROM_OUTPUT_FILE
        ${CMAKE_BINARY_DIR}/bin/caliptra-rom-with-log.bin
    )
elseif (CALIPTRA_ROM_BUILD_MODE STREQUAL "--rom-no-log")
    set(CALIPTRA_ROM_OUTPUT_FILE
        ${CMAKE_BINARY_DIR}/bin/caliptra-rom.bin
    )
else()
    message(FATAL_ERROR
        "Unsupported CALIPTRA_ROM_BUILD_MODE='${CALIPTRA_ROM_BUILD_MODE}'. "
        "Expected --rom-with-log or --rom-no-log."
    )
endif()

file(GLOB_RECURSE CALIPTRA_ROM_BUILD_DEPS CONFIGURE_DEPENDS
    ${CALIPTRA_SW_SOURCE_DIR}/Cargo.toml
    ${CALIPTRA_SW_SOURCE_DIR}/Cargo.lock
    ${CALIPTRA_SW_SOURCE_DIR}/builder/Cargo.toml
    ${CALIPTRA_SW_SOURCE_DIR}/builder/bin/*
    ${CALIPTRA_SW_SOURCE_DIR}/builder/src/*
    ${CALIPTRA_SW_SOURCE_DIR}/rom/dev/*
)

file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_custom_target(caliptra_rom_bin
    ALL
    SOURCES ${CALIPTRA_ROM_OUTPUT_FILE}
)

if (CALIPTRA_ROM_PREBUILT)
    if (NOT EXISTS ${CALIPTRA_ROM_PREBUILT})
        message(FATAL_ERROR
            "CALIPTRA_ROM_PREBUILT='${CALIPTRA_ROM_PREBUILT}' does not exist."
        )
    endif()

    get_filename_component(CALIPTRA_ROM_PREBUILT_ABS
        ${CALIPTRA_ROM_PREBUILT}
        ABSOLUTE
    )

    message(STATUS
        "Using prebuilt Caliptra ROM binary: ${CALIPTRA_ROM_PREBUILT_ABS}"
    )

    add_custom_command(
        OUTPUT ${CALIPTRA_ROM_OUTPUT_FILE}
        DEPENDS ${CALIPTRA_ROM_PREBUILT_ABS}
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CALIPTRA_ROM_PREBUILT_ABS}
            ${CALIPTRA_ROM_OUTPUT_FILE}
        VERBATIM
    )
else()
    add_custom_command(
        OUTPUT ${CALIPTRA_ROM_OUTPUT_FILE}
        DEPENDS ${CALIPTRA_ROM_BUILD_DEPS}
        WORKING_DIRECTORY ${CALIPTRA_SW_SOURCE_DIR}
        COMMAND ${CMAKE_COMMAND} -E make_directory
            ${CALIPTRA_CARGO_TARGET_DIR}
            ${CALIPTRA_CARGO_HOME}
        COMMAND ${CMAKE_COMMAND} -E env
            CARGO_TARGET_DIR=${CALIPTRA_CARGO_TARGET_DIR}
            CARGO_HOME=${CALIPTRA_CARGO_HOME}
            ${CARGO_EXECUTABLE} run
                --manifest-path ${CALIPTRA_SW_SOURCE_DIR}/Cargo.toml
                -p caliptra-builder
                --release
                --
                ${CALIPTRA_ROM_BUILD_MODE}
                ${CALIPTRA_ROM_OUTPUT_FILE}
        VERBATIM
    )
endif()
