#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(bl1_main_image_lib STATIC)

target_include_directories(bl1_main_image_lib
    PUBLIC
        ./interface
)

target_sources(bl1_main_image_lib
    PRIVATE
        ./image.c
)

target_link_libraries(bl1_main_image_lib
    PUBLIC
        platform_common_interface
)

target_link_libraries(bl1_main_image_lib
    PRIVATE
        platform_bl1_main_interface
        platform_region_defs
        cmsis_stack_override
        cmsis
        bl1_main_shared_lib_interface
)
