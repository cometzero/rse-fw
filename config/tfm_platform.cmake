#-------------------------------------------------------------------------------
# Copyright (c) 2022-2023, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(TARGET_PATH "${CMAKE_CURRENT_LIST_DIR}/../platform/ext/target")

if (NOT IS_ABSOLUTE "${TFM_PLATFORM}" AND NOT IS_DIRECTORY "${TARGET_PATH}/${TFM_PLATFORM}")
    # If TFM_PLATFORM is not a relative path to ${TARGET_PATH}, then it could
    # be a platform name, for example an521. First try to resolve via
    # platform_name.txt (file content == TFM_PLATFORM). If no match is found,
    # fall back to the legacy cpuarch.cmake directory-name heuristic.

    # -------------------------------------------------------------------------
    # 1) New resolution method: platform_name.txt content match
    # -------------------------------------------------------------------------
    file(GLOB_RECURSE _PLATFORM_NAME_FILES
         LIST_DIRECTORIES false
         "${TARGET_PATH}/*/platform_name.txt")

    set(_MATCHING_PLATFORM_DIRS "")

    foreach(_PN_FILE IN LISTS _PLATFORM_NAME_FILES)
        file(READ "${_PN_FILE}" _PN_CONTENT)
        string(STRIP "${_PN_CONTENT}" _PN_CONTENT)

        if (_PN_CONTENT STREQUAL "${TFM_PLATFORM}")
            get_filename_component(_PN_DIR "${_PN_FILE}" DIRECTORY)
            list(APPEND _MATCHING_PLATFORM_DIRS "${_PN_DIR}")
        endif()
    endforeach()

    list(LENGTH _MATCHING_PLATFORM_DIRS _PLATFORM_NUM)

    if (_PLATFORM_NUM EQUAL 1)
        list(GET _MATCHING_PLATFORM_DIRS 0 PLATFORM_ABS_PATH)
        set(TFM_PLATFORM "${PLATFORM_ABS_PATH}" CACHE STRING "Target platform set as an absolute path." FORCE)

    elseif (_PLATFORM_NUM GREATER 1)
        message(FATAL_ERROR
            "Two or more platforms named '${TFM_PLATFORM}' are found in TF-M "
            "(multiple matching platform_name.txt under ${TARGET_PATH}): ${_MATCHING_PLATFORM_DIRS}")

    else()
        # ---------------------------------------------------------------------
        # 2) Legacy resolution method: cpuarch.cmake directory-name heuristic
        # ---------------------------------------------------------------------
        # Get the list of cpuarch.cmake paths
        file(GLOB_RECURSE _CPUARCH_PATHS "${TARGET_PATH}/*/cpuarch.cmake")

        # Filter to those whose path contains "/${TFM_PLATFORM}/"
        list(FILTER _CPUARCH_PATHS INCLUDE REGEX "/${TFM_PLATFORM}/")

        list(LENGTH _CPUARCH_PATHS _CPUARCH_NUM)

        if (_CPUARCH_NUM EQUAL 1)
            get_filename_component(PLATFORM_ABS_PATH "${_CPUARCH_PATHS}" DIRECTORY)
            set(TFM_PLATFORM "${PLATFORM_ABS_PATH}" CACHE STRING "Target platform set as an absolute path." FORCE)

        elseif (_CPUARCH_NUM EQUAL 0)
            message(FATAL_ERROR
                "Platform '${TFM_PLATFORM}' is not found in TF-M. "
                "No matching platform_name.txt content and no cpuarch.cmake path match under ${TARGET_PATH}.")

        else()
            message(FATAL_ERROR
                "Two or more platforms '${TFM_PLATFORM}' are found in TF-M via cpuarch.cmake heuristic: ${_CPUARCH_PATHS}")
        endif()
    endif()
endif()

# If TFM_PLATFORM is an absolute path which maybe inputed by developer or
# transformed from platform name by the process above, it will be converted to
# relative path here.
if (IS_ABSOLUTE "${TFM_PLATFORM}")
    file(RELATIVE_PATH TFM_PLATFORM_RELATIVE_PATH ${TARGET_PATH} ${TFM_PLATFORM})
    set(TFM_PLATFORM "${TFM_PLATFORM_RELATIVE_PATH}" CACHE STRING "Target platform set as an relative path." FORCE)
endif()

set(TARGET_PLATFORM_PATH    ${TARGET_PATH}/${TFM_PLATFORM})

if (NOT EXISTS ${TARGET_PLATFORM_PATH}/CMakeLists.txt)
    Message(FATAL_ERROR "Unknown TFM_PLATFORM : \"${TFM_PLATFORM}\"")
endif()
