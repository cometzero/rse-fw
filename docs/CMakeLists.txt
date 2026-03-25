#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

project("RSE Documentation" LANGUAGES NONE)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_program(PANDOC_EXECUTABLE NAMES pandoc)
find_program(PANDOC_INCLUDE_EXECUTABLE NAMES pandoc-include)
find_program(PDFLATEX_EXECUTABLE NAMES pdflatex)
find_program(KPSEWHICH_EXECUTABLE NAMES kpsewhich)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" DIRECTORY)
set(DOCS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}" CACHE PATH
    "Documentation source directory to wrap and build")
if(NOT IS_ABSOLUTE "${DOCS_SOURCE_DIR}")
    get_filename_component(DOCS_SOURCE_DIR "${DOCS_SOURCE_DIR}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
endif()
get_filename_component(DOCS_DIR_NAME "${DOCS_SOURCE_DIR}" NAME)
set(DOC_NAME "rse_${DOCS_DIR_NAME}")
set(TOC_TITLE "${DOC_NAME}")
string(REPLACE "_" "\\_" TOC_TITLE_PDF "${TOC_TITLE}")

set(COMMON_PANDOC_FLAGS
    "--toc;--highlight-style;tango;--number-sections;-f;markdown-auto_identifiers"
    CACHE STRING
    "Common pandoc flags used to build the documentation"
)

set(PDF_PANDOC_FLAGS
    "-V;urlcolor=NavyBlue;-V;geometry:margin=1in"
    CACHE STRING
    "Pandoc flags used to build the documentation PDF"
)

set(HTML_PANDOC_FLAGS
    "--standalone;--embed-resources;-t;html5"
    CACHE STRING
    "Pandoc flags used to build the documentation HTML"
)

file(GLOB_RECURSE ALL_MARKDOWN_FILES
    CONFIGURE_DEPENDS
    RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
    "*.md"
)

set(DOC_MARKDOWN_FILES)
foreach(markdown_file IN LISTS ALL_MARKDOWN_FILES)
    if(markdown_file MATCHES "(^|/)markdown/")
        list(APPEND DOC_MARKDOWN_FILES "${markdown_file}")
    endif()
endforeach()
list(SORT DOC_MARKDOWN_FILES)

file(GLOB_RECURSE DOC_INPUTS
    CONFIGURE_DEPENDS
    LIST_DIRECTORIES false
    "${DOCS_SOURCE_DIR}/*"
)

file(GLOB_RECURSE DOC_SOURCE_REFERENCES
    CONFIGURE_DEPENDS
    LIST_DIRECTORIES false
    "${REPO_ROOT}/lib/ext/tf-m-extras/repo/partitions/rse_image_verification/*"
    "${REPO_ROOT}/lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/*"
    "${REPO_ROOT}/platform/ext/target/arm/rse/common/sfcp/*"
    "${REPO_ROOT}/platform/ext/target/arm/rse/common/bringup_helpers/*"
    "${REPO_ROOT}/platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/*"
    "${REPO_ROOT}/bl1/bl1_main/include/crypto_key_defs.h"
)

set(COMBINED_MARKDOWN "${CMAKE_CURRENT_BINARY_DIR}/${DOC_NAME}.md")
set(OUTPUT_PDF "${CMAKE_CURRENT_BINARY_DIR}/${DOC_NAME}.pdf")
set(OUTPUT_HTML_DIR "${CMAKE_CURRENT_BINARY_DIR}/public")
set(OUTPUT_HTML "${OUTPUT_HTML_DIR}/index.html")
set(HTML_TEMPLATE "${CMAKE_CURRENT_SOURCE_DIR}/html/template.html5")
set(HTML_STYLESHEET "${CMAKE_CURRENT_SOURCE_DIR}/html/rse-docs.css")

set(PDF_BUILD_AVAILABLE FALSE)
if(PDFLATEX_EXECUTABLE)
    if(KPSEWHICH_EXECUTABLE)
        execute_process(
            COMMAND "${KPSEWHICH_EXECUTABLE}" lmodern.sty
            OUTPUT_VARIABLE PDF_LMODERN_PATH
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
    endif()

    if(PDF_LMODERN_PATH)
        set(PDF_BUILD_AVAILABLE TRUE)
    else()
        message(WARNING "pdflatex was found, but lmodern.sty is unavailable. The pdf target will only generate the combined markdown.")
    endif()
else()
    message(WARNING "pdflatex was not found. The pdf target will only generate the combined markdown.")
endif()

add_custom_command(
    OUTPUT "${COMBINED_MARKDOWN}"
    COMMAND
        "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate_docs_wrapper.py"
        "${DOCS_SOURCE_DIR}"
        --repo-root "${REPO_ROOT}"
        --output "${COMBINED_MARKDOWN}"
        --pandoc-include-executable "${PANDOC_INCLUDE_EXECUTABLE}"
    DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate_docs_wrapper.py"
        ${DOC_INPUTS}
        ${DOC_SOURCE_REFERENCES}
    COMMENT "Generating RSE documentation wrapper markdown"
    VERBATIM
)

add_custom_target(docs_markdown DEPENDS "${COMBINED_MARKDOWN}")

if(PANDOC_EXECUTABLE AND PANDOC_INCLUDE_EXECUTABLE)
    add_custom_command(
        OUTPUT "${OUTPUT_HTML}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${OUTPUT_HTML_DIR}"
        COMMAND
            "${CMAKE_COMMAND}" -E env
            "PYTHONWARNINGS=ignore::SyntaxWarning"
            "${PANDOC_EXECUTABLE}"
            "${COMBINED_MARKDOWN}"
            ${COMMON_PANDOC_FLAGS}
            ${HTML_PANDOC_FLAGS}
            --template "${HTML_TEMPLATE}"
            --css "${HTML_STYLESHEET}"
            -V "lang:en"
            -V "pagetitle:${TOC_TITLE}"
            -V "toc-title:${TOC_TITLE}"
            --filter "${PANDOC_INCLUDE_EXECUTABLE}"
            -o "${OUTPUT_HTML}"
        WORKING_DIRECTORY "${REPO_ROOT}"
        DEPENDS
            "${COMBINED_MARKDOWN}"
            "${HTML_TEMPLATE}"
            "${HTML_STYLESHEET}"
        COMMENT "Building combined RSE documentation HTML"
        VERBATIM
    )

    add_custom_target(html ALL DEPENDS "${OUTPUT_HTML}")

    if(PDF_BUILD_AVAILABLE)
        add_custom_command(
            OUTPUT "${OUTPUT_PDF}"
            COMMAND
                "${CMAKE_COMMAND}" -E env
                "PYTHONWARNINGS=ignore::SyntaxWarning"
                "${PANDOC_EXECUTABLE}"
                "${COMBINED_MARKDOWN}"
                ${COMMON_PANDOC_FLAGS}
                ${PDF_PANDOC_FLAGS}
                -V "toc-title:${TOC_TITLE_PDF}"
                --pdf-engine "${PDFLATEX_EXECUTABLE}"
                --filter "${PANDOC_INCLUDE_EXECUTABLE}"
                -o "${OUTPUT_PDF}"
            WORKING_DIRECTORY "${REPO_ROOT}"
            DEPENDS "${COMBINED_MARKDOWN}"
            COMMENT "Building combined RSE documentation PDF"
            VERBATIM
        )

        add_custom_target(pdf ALL DEPENDS "${OUTPUT_PDF}")
        add_dependencies(pdf html)
    else()
        add_custom_target(pdf ALL DEPENDS "${COMBINED_MARKDOWN}")
    endif()
else()
    message(WARNING "pandoc and/or pandoc-include were not found. The pdf and html targets will only generate the combined markdown.")
    add_custom_target(pdf ALL DEPENDS "${COMBINED_MARKDOWN}")
    add_custom_target(html ALL DEPENDS "${COMBINED_MARKDOWN}")
endif()

add_custom_target(docs DEPENDS pdf html)
