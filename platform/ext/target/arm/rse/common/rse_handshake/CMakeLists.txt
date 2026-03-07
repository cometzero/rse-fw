#-------------------------------------------------------------------------------
# Copyright (c) 2023-2024, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_include_directories(${bl1_main_target}
        PRIVATE
            .
    )
endforeach()

foreach(bl1_main_target IN ITEMS bl1_main bl1_main_unpatchable)
    if (TARGET ${bl1_main_target})
        target_sources(${bl1_main_target}
            PRIVATE
                rse_handshake.c
        )
    endif()
endforeach()
