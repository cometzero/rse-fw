#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

#========================= Platform BL2 =======================================#

if (BL2)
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
endif()

target_include_directories(platform_bl1_main_interface
    INTERFACE
        .
)

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_sources(${bl1_main_target}
        PRIVATE
            fip_parser.c
            host_flash_atu.c
            $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/gpt.c>
            $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc/soft_crc.c>
    )

    target_include_directories(${bl1_main_target}
       PRIVATE
           $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../fwu>
           $<$<BOOL:${RSE_GPT_SUPPORT}>:${CMAKE_CURRENT_SOURCE_DIR}/../soft_crc>
    )
endforeach()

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
