#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

#========================= Platform BL2 =======================================#

target_sources(platform_bl2
    PRIVATE
        fip_parser.c
        host_flash_atu.c
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/gpt.c>
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc/soft_crc.c>
)

target_include_directories(platform_bl2
    PUBLIC
        .
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../fwu>
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc>
)

target_include_directories(platform_bl1_main_interface
    INTERFACE
        .
)

target_sources(platform_bl1_main
    PRIVATE
        fip_parser.c
        host_flash_atu.c
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/gpt.c>
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc/soft_crc.c>
)

target_include_directories(platform_bl1_main
   PRIVATE
       $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../fwu>
       $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc>
)

#========================= Platform S =======================================#

target_sources(platform_s
    PRIVATE
        fip_parser.c
        host_flash_atu.c
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/gpt.c>
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc/soft_crc.c>
)

target_include_directories(platform_s
    PUBLIC
        .
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../fwu>
        $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc>
)
