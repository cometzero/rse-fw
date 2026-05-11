/*
 * Copyright (c) 2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "Driver_Flash_Common.h"
#include "cmsis_driver_config.h"

#include "synopsys_dwc_ssi_drv.h"
#include "synopsys_dwc_ssi_cmd.h"
#include "RTE_Device.h"

#if (RTE_FLASH0)
static ARM_FLASH_INFO ARM_FLASH0_DEV_DATA = {
    .sector_info    = NULL,     /* Uniform sector layout */
    .sector_count   = BOOT_FLASH_SIZE / 0x1000,
    .sector_size    = 0x1000,
    .page_size      = 256U,
    .program_unit   = 1U,
    .erased_value   = ARM_FLASH_DRV_ERASE_VALUE
};

struct arm_stub_flash_dev_t {
    ARM_FLASH_INFO *data;                /*!< FLASH data */
};

static struct arm_stub_flash_dev_t ARM_FLASH0_DEV = {
    .data   = &ARM_FLASH0_DEV_DATA
};

// ARM_FLASH_STRATA(ARM_FLASH0_DEV, Driver_FLASH0);

/*
 * ARM FLASH device structure
 */

/* Driver Capabilities */
static const ARM_FLASH_CAPABILITIES StubDriverCapabilities = {
    0, /* event_ready */
    0, /* data_width = 0:8-bit, 1:16-bit, 2:32-bit */
    1  /* erase_chip */
};

static inline ARM_FLASH_CAPABILITIES ARM_Driver_GetCapabilities(void)
{
    return StubDriverCapabilities;
}

static int32_t ARM_Flash_Initialize(
                                            ARM_Flash_SignalEvent_t cb_event)
{
    enum dwc_ssi_error_t err;

    /* Attempt to initialize in quad mode first for performance */
    err = dwc_ssi_cmd_initialize(DWC_XIP_QUAD_MODE);
    if (err != DWC_SSI_FLASH_ERROR_NONE) {
        err = dwc_ssi_cmd_initialize(DWC_XIP_SINGLE_MODE);
        if (err != DWC_SSI_FLASH_ERROR_NONE) {
            return ARM_DRIVER_ERROR;
        }
    }

    return ARM_DRIVER_OK;
}

static int32_t STUB_FLASH_0_ReadData(uint32_t addr,
                                            void *data,
                                            uint32_t cnt)
{
    enum dwc_ssi_error_t err;

    err = dwc_ssi_cmd_read(addr, data, cnt);
    if (err != DWC_SSI_FLASH_ERROR_NONE) {
        return ARM_DRIVER_ERROR;
    }

    return cnt / data_width_byte[StubDriverCapabilities.data_width];
}

static int32_t STUB_FLASH_0_ProgramData(uint32_t addr,
                                               const void *data,
                                               uint32_t cnt)
{
    return ARM_DRIVER_ERROR;
}

static int32_t STUB_FLASH_0_EraseSector(uint32_t addr)
{
    return ARM_DRIVER_ERROR;
}

static int32_t STUB_FLASH_0_EraseChip(void)
{
    return ARM_DRIVER_ERROR;
}

static ARM_FLASH_INFO* STUB_FLASH_0_GetInfo(void)
{
    return ARM_FLASH0_DEV.data;
}

ARM_DRIVER_FLASH Driver_FLASH0 = {
    ARM_Flash_GetVersion,
    ARM_Driver_GetCapabilities,
    ARM_Flash_Initialize,
    ARM_Flash_Uninitialize,
    ARM_Flash_PowerControl,
    STUB_FLASH_0_ReadData,
    STUB_FLASH_0_ProgramData,
    STUB_FLASH_0_EraseSector,
    STUB_FLASH_0_EraseChip,
    ARM_Flash_GetStatus,
    STUB_FLASH_0_GetInfo
};

#endif /* RTE_FLASH0 */
