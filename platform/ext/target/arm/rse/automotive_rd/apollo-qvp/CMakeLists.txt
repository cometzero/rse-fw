#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

cmake_policy(SET CMP0076 NEW)
set(CMAKE_CURRENT_SOURCE_DIR ${CMAKE_CURRENT_LIST_DIR})
set(RSE_COMMON_SOURCE_DIR    ${CMAKE_CURRENT_LIST_DIR}/../../common)

add_subdirectory(${RSE_COMMON_SOURCE_DIR} common)

target_compile_definitions(platform_common_interface
                           INTERFACE
                               APOLLO_QVP_VARIANT_FVP=0
                               APOLLO_QVP_VARIANT_RTL=1
                               APOLLO_QVP_RTL_VARIANT_FPGA=0
                               APOLLO_QVP_RTL_VARIANT_EMU=1)

if (TFM_PLATFORM_VARIANT STREQUAL "fvp")
      target_compile_definitions(platform_common_interface
                                 INTERFACE TFM_PLATFORM_VARIANT=0)
elseif (TFM_PLATFORM_VARIANT STREQUAL "rtl")
      target_compile_definitions(platform_common_interface
                                 INTERFACE TFM_PLATFORM_VARIANT=1)

    if (NOT DEFINED TFM_RTL_VARIANT)
        message(FATAL_ERROR "Please set TFM_RTL_VARIANT when TFM_PLATFORM_VARIANT is rtl\n")
    elseif (TFM_RTL_VARIANT STREQUAL "fpga")
        target_compile_definitions(platform_common_interface
                                    INTERFACE TFM_RTL_VARIANT=APOLLO_QVP_RTL_VARIANT_FPGA)
    elseif (TFM_RTL_VARIANT STREQUAL "emu")
        target_compile_definitions(platform_common_interface
                                    INTERFACE TFM_RTL_VARIANT=APOLLO_QVP_RTL_VARIANT_EMU)
    else()
        message(FATAL_ERROR "TFM_RTL_VARIANT must be set to either fpga or emu\n")
    endif()

else()
      message(FATAL_ERROR "Please set TFM_PLATFORM_VARIANT\n")
endif()

#========================= Platform Region Defs ===============================#

if(RSE_FPGA_CPU_HOST_COPY)
    if(NOT (TFM_PLATFORM_VARIANT STREQUAL "rtl" AND
            TFM_RTL_VARIANT STREQUAL "fpga"))
        message(FATAL_ERROR "RSE_FPGA_CPU_HOST_COPY is only supported on RTL FPGA")
    endif()
    target_compile_definitions(platform_s PRIVATE RSE_FPGA_CPU_HOST_COPY)
endif()

target_include_directories(platform_region_defs
    INTERFACE
        .
)

#========================= TF-M platform config ===============================#
# FIXME: Paths for various driver headers included by config_tfm_target.h
target_include_directories(tfm_config
    INTERFACE
        $<BUILD_INTERFACE:${RSE_COMMON_SOURCE_DIR}/native_drivers>
        $<BUILD_INTERFACE:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
        $<BUILD_INTERFACE:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
)
#========================= Platform BL1 =====================================#

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_sources(${bl1_main_target}
        PRIVATE
            $<IF:$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>,
                cmsis_drivers/Driver_Flash.c,
                cmsis_drivers/Driver_Simple_Memory_Flash.c>
            device/rse_expansion_device_definition.c
            device/host_device_definition.c
            $<$<AND:$<BOOL:${RSE_ROM_BL1_LOGGING}>,$<BOOL:${RSE_USE_HOST_UART}>>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011/uart_pl011_drv.c>
            $<$<AND:$<BOOL:${RSE_ROM_BL1_LOGGING}>,$<BOOL:${RSE_USE_HOST_UART}>>:${CMAKE_CURRENT_SOURCE_DIR}/cmsis_drivers/Driver_USART_pl011.c>
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi/cfi_drv.c>
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata/spi_strataflashj3_flash_lib.c>
            $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011/uart_pl011_drv.c>
            $<$<BOOL:${RSE_USE_HOST_UART}>:${CMAKE_CURRENT_SOURCE_DIR}/cmsis_drivers/Driver_USART_pl011.c>
    )

    target_compile_definitions(${bl1_main_target}
        PRIVATE
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:PLATFORM_HAS_STRATA_FLASH>
    )
endforeach()

target_include_directories(platform_bl1_main_interface
    INTERFACE
        cmsis_drivers
        device
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/common>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011>
)

#========================= Platform BL1_Main =====================================#

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_include_directories(${bl1_main_target}
        PRIVATE
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu>
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_SOURCE_DIR}/bl1/bl1_main/lib/interface>
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${PLATFORM_DIR}/ext/target/arm/rse/common/soft_crc>
        PUBLIC
            cmsis_drivers
            device
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/common>
            $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
            $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011>
    )

    target_sources(${bl1_main_target}
        PRIVATE
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_hal_bl1_main.c>
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_private_metadata.c>
            $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${PLATFORM_DIR}/ext/target/arm/rse/common/soft_crc/soft_crc.c>
    )
endforeach()

target_sources(bl1_loader
    PRIVATE
        $<$<AND:$<BOOL:${RSE_ROM_BL1_LOGGING}>,$<BOOL:${RSE_USE_HOST_UART}>>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011/uart_pl011_drv.c>
        $<$<AND:$<BOOL:${RSE_ROM_BL1_LOGGING}>,$<BOOL:${RSE_USE_HOST_UART}>>:${CMAKE_CURRENT_SOURCE_DIR}/cmsis_drivers/Driver_USART_pl011.c>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${CMAKE_CURRENT_SOURCE_DIR}/device/host_device_definition.c>
)

target_include_directories(bl1_loader
    PRIVATE
        cmsis_drivers
        device
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/common>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/common>
)

#========================= Platform BL2 =======================================#

target_sources(platform_bl2
    PRIVATE
        bl2/boot_hal_bl2.c
        bl2/flash_map_bl2.c
        bl2/security_cnt.c
        $<IF:$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>,
            cmsis_drivers/Driver_Flash.c,
            cmsis_drivers/Driver_Simple_Memory_Flash.c>
        device/host_device_definition.c
        device/rse_expansion_device_definition.c
        device/tfm_plat_boot_measurement.c
        $<$<BOOL:${PLATFORM_HOST_HAS_SI_CL}>:${CMAKE_CURRENT_SOURCE_DIR}/host_drivers/ppu_drv.c>
        $<$<BOOL:${PLATFORM_HOST_HAS_SI_CL}>:${CMAKE_CURRENT_SOURCE_DIR}/host_drivers/scr_drv.c>
        $<$<BOOL:${PLATFORM_HOST_HAS_SI_CL}>:${CMAKE_CURRENT_SOURCE_DIR}/mbist/src/mbist_hal_bl2.c>
        scmi/scmi_comms_plat.c
        ${PLATFORM_DIR}/ext/target/arm/drivers/timer/armv8m/systimer_armv8-m_drv.c
        scmi/scmi_hal.c
        scmi/scmi_power_domain_ext.c
        ${PLATFORM_DIR}/ext/common/scmi/scmi_common.c
        ${PLATFORM_DIR}/ext/common/scmi/protocols/scmi_power_domain.c
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi/cfi_drv.c>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata/spi_strataflashj3_flash_lib.c>
        ${PLATFORM_DIR}/ext/target/arm/rse/common/fip_parser/fip_parser.c
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011/uart_pl011_drv.c>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${CMAKE_CURRENT_SOURCE_DIR}/cmsis_drivers/Driver_USART_pl011.c>
        $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_hal_bl2.c>
        $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_metadata.c>
        $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_private_metadata.c>
        $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${PLATFORM_DIR}/ext/target/arm/rse/common/soft_crc/soft_crc.c>
        ni_710ae_lib.c
        ni_710ae_nci_apu_config.c
        ${PLATFORM_DIR}/ext/target/arm/rse/common/host_drivers/ni_710ae/apu/ni_710ae_apu_drv.c
        ${PLATFORM_DIR}/ext/target/arm/rse/common/host_drivers/ni_710ae/discovery/ni_710ae_discovery_drv.c
)

target_include_directories(platform_bl2
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/fwu
    PUBLIC
        bl2
        cmsis_drivers
        device
        host_drivers
        scmi
        ${PLATFORM_DIR}/ext/common/scmi
        ${PLATFORM_DIR}/ext/common/scmi/protocols
        ${TFM_EXTRAS_REPO_PATH}/partitions/scmi
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/common>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
        ${PLATFORM_DIR}/ext/target/arm/rse/common/fip_parser
        ${PLATFORM_DIR}/ext/target/arm/rse/common/soft_crc
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011>
)

target_compile_definitions(platform_bl2
    PRIVATE
        $<$<BOOL:${PLATFORM_HOST_HAS_SI_CL}>:PLATFORM_HOST_HAS_SI_CL>
        $<$<BOOL:${PLATFORM_RSE_HAS_ATU_OWNERSHIP}>:PLATFORM_RSE_HAS_ATU_OWNERSHIP>
        SCMI_COMMS_FOR_BL2_POLLING_MODE
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:PLATFORM_HAS_STRATA_FLASH>
)

target_sources(bootutil
    PRIVATE
        $<$<NOT:$<BOOL:${PLATFORM_DEFAULT_BL2_ENC_KEY_SELECT}>>:${CMAKE_CURRENT_LIST_DIR}/bl2/rse_bl2_rotkw.c>
)

if (RSE_MBIST_SOURCE)
    if (NOT EXISTS "${RSE_MBIST_SOURCE}")
        message(FATAL_ERROR
                "RSE_MBIST_SOURCE does not exist: ${RSE_MBIST_SOURCE}")
    endif()

    target_sources(bl2
        PRIVATE
            "${RSE_MBIST_SOURCE}"
    )
    target_include_directories(bl2
        PRIVATE
            $<TARGET_PROPERTY:platform_bl2,INCLUDE_DIRECTORIES>
            ${RSE_MBIST_CONFIG_INCLUDE_PATH}
            ${RSE_MBIST_API_INCLUDE_PATH}
    )
endif()

if (RSE_MBIST_LIB)
    if (NOT EXISTS "${RSE_MBIST_LIB}")
        message(FATAL_ERROR
                "RSE_MBIST_LIB does not exist: ${RSE_MBIST_LIB}")
    endif()

    target_link_libraries(bl2
        PRIVATE
            "${RSE_MBIST_LIB}"
    )
    target_link_libraries(platform_bl2
        PRIVATE
            "${RSE_MBIST_LIB}"
    )
    target_include_directories(platform_bl2
        PRIVATE
            ${RSE_MBIST_CONFIG_INCLUDE_PATH}
            ${RSE_MBIST_API_INCLUDE_PATH}
    )
endif()

#========================= Apollo QVP runtime image loader =========================#

add_library(runtime_image_loader STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/bootloader/rse_image_loader/src/rse_image_load_util.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bootloader/rse_image_loader/src/tlv.c
    ${CMAKE_SOURCE_DIR}/bl2/src/flash_map.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bl2/flash_map_bl2.c
    ${CMAKE_SOURCE_DIR}/platform/ext/common/boot_hal_bl2.c
    ${RSE_COMMON_SOURCE_DIR}/rse_rotpk_mapping.c
    $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_hal_bl2.c>
    $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:${CMAKE_CURRENT_SOURCE_DIR}/fwu/fwu_private_metadata.c>
)

target_include_directories(runtime_image_loader
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/fwu
        ${CMAKE_SOURCE_DIR}/platform/include
        $<TARGET_PROPERTY:platform_bl2,INCLUDE_DIRECTORIES>
        $<TARGET_PROPERTY:bootutil,INCLUDE_DIRECTORIES>
        ${CMAKE_SOURCE_DIR}/interface/include
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/bootloader/rse_image_loader/include
)

target_link_libraries(runtime_image_loader
    PRIVATE
        bootutil
        bl2_crypto_config
)

target_compile_definitions(runtime_image_loader
    PRIVATE
        $<$<BOOL:${PLATFORM_RSE_HAS_ATU_OWNERSHIP}>:PLATFORM_RSE_HAS_ATU_OWNERSHIP>
        $<$<BOOL:${TFM_RUNTIME_DECRYPTION}>:TFM_RUNTIME_DECRYPTION>
)

#========================= Platform Secure ====================================#

target_include_directories(platform_s
    PUBLIC
        cmsis_drivers
        device
        scmi
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/common>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011>
        ${PLATFORM_DIR}/ext/common/scmi
        ${PLATFORM_DIR}/ext/common/scmi/protocols
)

target_sources(platform_s
    PRIVATE
        $<IF:$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>,
            cmsis_drivers/Driver_Flash.c,
            cmsis_drivers/Driver_Simple_Memory_Flash.c>
        device/host_device_definition.c
        device/rse_expansion_device_definition.c
        $<$<BOOL:${TFM_MULTI_CORE_TOPOLOGY}>:${CMAKE_CURRENT_SOURCE_DIR}/sfcp/sfcp_platform.c>
        $<$<BOOL:${TFM_MULTI_CORE_TOPOLOGY}>:${CMAKE_CURRENT_SOURCE_DIR}/sfcp/sfcp_permissions_hal.c>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/cfi/cfi_drv.c>
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:${PLATFORM_DIR}/ext/target/arm/drivers/flash/strata/spi_strataflashj3_flash_lib.c>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${PLATFORM_DIR}/ext/target/arm/drivers/usart/pl011/uart_pl011_drv.c>
        $<$<BOOL:${RSE_USE_HOST_UART}>:${CMAKE_CURRENT_SOURCE_DIR}/cmsis_drivers/Driver_USART_pl011.c>
        ${PLATFORM_DIR}/ext/common/scmi/scmi_common.c
        ${PLATFORM_DIR}/ext/common/scmi/protocols/scmi_system_power.c
)

if (TFM_PLATFORM_VARIANT STREQUAL "rtl")
    function(apollo_qvp_replace_nv_counters_source target_name)
        get_target_property(target_sources_list ${target_name} SOURCES)
        list(FILTER target_sources_list EXCLUDE REGEX "/nv_counters\\.c$")
        set_property(TARGET ${target_name} PROPERTY SOURCES "${target_sources_list}")

        target_sources(${target_name}
            PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}/nv_counters_apollo_qvp_rtl.c
        )
    endfunction()

    apollo_qvp_replace_nv_counters_source(platform_s)
    apollo_qvp_replace_nv_counters_source(platform_bl2)

    foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
        apollo_qvp_replace_nv_counters_source(${bl1_main_target})
    endforeach()
endif()

target_compile_definitions(platform_s
    PUBLIC
        SFCP_ATU_REGION_SIZE=${SFCP_ATU_REGION_SIZE}
        SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
        $<$<BOOL:${PLATFORM_RSE_HAS_ATU_OWNERSHIP}>:PLATFORM_RSE_HAS_ATU_OWNERSHIP>
)

target_compile_definitions(platform_s
    PRIVATE
        $<$<BOOL:${PLATFORM_HAS_STRATA_FLASH}>:PLATFORM_HAS_STRATA_FLASH>
)

#========================= SCMI Hardware Abstraction Layer ====================#

if (TFM_PARTITION_SCMI_COMMS)
    # Overwrite interface lib include and source from the common cmake file
    # to use platform specific scmi_plat_defs.h and scmi_hal.c
    set_property(TARGET scmi_hal PROPERTY INTERFACE_INCLUDE_DIRECTORIES
        "${CMAKE_CURRENT_SOURCE_DIR}/scmi"
        "${TFM_EXTRAS_REPO_PATH}/partitions/scmi"
        "${PLATFORM_DIR}/ext/common/scmi"
        "${PLATFORM_DIR}/ext/common/scmi/protocols"
    )

    set_property(TARGET scmi_hal PROPERTY INTERFACE_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/scmi/scmi_hal.c"
    )

    target_link_libraries(scmi_hal
        INTERFACE
            runtime_image_loader
    )
endif()
