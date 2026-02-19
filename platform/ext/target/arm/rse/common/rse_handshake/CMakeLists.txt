#-------------------------------------------------------------------------------
# Copyright (c) 2023-2024, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

target_include_directories(platform_bl1_main
    PRIVATE
        .
)

target_sources(platform_bl1_main
    PRIVATE
        rse_handshake.c
)
