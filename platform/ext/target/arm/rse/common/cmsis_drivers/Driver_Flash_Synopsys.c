/*
 * Copyright (c) 2013-2025 Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the License); you may
 * not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an AS IS BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <string.h>
#include <stdint.h>
#include "platform_base_address.h"
#include "flash_layout.h"
#include "synopsys_dwc_ssi_drv.h"
#include "Driver_Flash_Common.h"
#include "spi_mt25q128a_flash_lib.h"
#include "synopsys_dwc_ssi_cfg.h"
#include "tfm_log.h"

struct dwc_ssi_dev_cfg_t dwc_ssi_cfg = {
    .base = IO_QSPI_BOOT_REG_BASE_S,
    .memory_base[0] = DWC_SSI_INVALID_XIP_ADDRESS,
    .memory_base[1] = DWC_SSI_INVALID_XIP_ADDRESS,
};
struct dwc_ssi_dev_t dwc_ssi_dev = {
    .cfg = &dwc_ssi_cfg,
    .is_initialized = false,
    .chip_select = DWC_SSI_FLASH_CS,
    .fifo_size = DWC_SSI_MAX_FIFO_SIZE,
    .rxd_sampling_edge = DWC_SSI_RXD_SAMPLING_EDGE,
    .rx_sample_delay = DWC_SSI_RXD_SAMPLE_DELAY,
    .scph = DWC_SSI_SCPH,
    .scpol = DWC_SSI_SCPOL,
};

/*
 * ARM FLASH device structure
 */
struct arm_mt25q128a_flash_dev_t {
    struct spi_mt25q128a_dev_t *dev;         /*!< FLASH memory device structure */
    ARM_FLASH_INFO *data;                   /*!< FLASH data */
};

/* Driver Capabilities */
static const ARM_FLASH_CAPABILITIES MT25Q128ADriverCapabilities = {
    0, /* event_ready */
    0, /* data_width = 0:8-bit, 1:16-bit, 2:32-bit */
    1  /* erase_chip */
};

/**
 * \var MT25Q128A_DEV_DATA
 * \brief Flash device information for MT25Q128A.
 *
 * \details
 * Holds sector layout, size, page size, program unit, and erased value
 * for the MT25Q128A flash device.
 *
 * Members:
 * - sector_info    : Pointer to sector info (NULL for uniform layout)
 * - sector_count   : Total number of sectors
 * - sector_size    : Size of each sector in bytes
 * - page_size      : Page size in bytes
 * - program_unit   : Minimum programmable unit size
 * - erased_value   : Value of erased flash memory
 */
static ARM_FLASH_INFO MT25Q128A_DEV_DATA = {
    .sector_info    = NULL,     /* Uniform sector layout */
    .sector_count   = MT25Q128A_FLASH_TOTAL_SIZE / MT25Q128A_FLASH_SECTOR_SIZE,
    .sector_size    = MT25Q128A_FLASH_SECTOR_SIZE,
    .page_size      = MT25Q128A_FLASH_SECTOR_SIZE,
    .program_unit   = MT25Q128A_FLASH_PROGRAM_UNIT,
    .erased_value   = ARM_FLASH_DRV_ERASE_VALUE
};

/**
 * \brief Get driver capabilities for MT25Q128A flash.
 *
 * \return ARM_FLASH_CAPABILITIES structure containing supported features.
 */
static inline ARM_FLASH_CAPABILITIES MT25Q128A_Driver_GetCapabilities(void)
{
    return MT25Q128ADriverCapabilities;
}

/**
 * \var MT25Q_DEV
 * \brief SPI device configuration for MT25Q128A flash.
 *
 * \details
 * Contains controller reference, sector count, page size, sector size,
 * program unit, and initialization status.
 */
struct spi_mt25q128a_dev_t MT25Q_DEV = {
    .controller = (void *)&dwc_ssi_dev,
    .total_sector_cnt = MT25Q128A_FLASH_TOTAL_SIZE / MT25Q128A_FLASH_SECTOR_SIZE,
    .page_size = MT25Q128A_FLASH_PAGE_SIZE,
    .sector_size = MT25Q128A_FLASH_SECTOR_SIZE,
    .program_unit = MT25Q128A_FLASH_PROGRAM_UNIT,
    .is_initialized = false
};

/**
 * \var ARM_FLASH0_DEV
 * \brief Flash device instance for MT25Q128A.
 *
 * \details
 * Combines SPI device configuration and flash information for driver use.
 */
static struct arm_mt25q128a_flash_dev_t ARM_FLASH0_DEV = {
    .dev    = &MT25Q_DEV,
    .data   = &MT25Q128A_DEV_DATA
};

/**
 * \brief Initialize MT25Q128A flash driver.
 *
 * \param[in] cb_event Callback function for signaling events (unused).
 *
 * \return ARM_DRIVER_OK on success, ARM_DRIVER_ERROR on failure.
 *
 * \note Configures device parameters and calls low-level initialization.
 */
static int32_t Driver_FLASH0_Initialize(
        ARM_Flash_SignalEvent_t cb_event)
{
    ARG_UNUSED(cb_event);
    enum mt25q128a_error_t ret;
    struct spi_mt25q128a_dev_t* dev = ARM_FLASH0_DEV.dev;
    ARM_FLASH_INFO* data = ARM_FLASH0_DEV.data;

    dev->total_sector_cnt = data->sector_count;
    dev->page_size = data->page_size;
    dev->sector_size = data->sector_size;
    dev->program_unit = data->program_unit;

    ret = spi_mt25q128a_initialize(ARM_FLASH0_DEV.dev);
    if (ret != MT25Q128A_ERR_NONE) {
        ERROR("%s: Initialization failed.\n\r", __func__);
        return ARM_DRIVER_ERROR;
    }

    return ARM_DRIVER_OK;
}

/**
 * \brief Uninitialize MT25Q128A flash driver.
 *
 * \return ARM_DRIVER_OK.
 *
 * \note Calls low-level uninitialization routine.
 */
static int32_t Driver_FLASH0_Uninitialize(void)
{
    spi_mt25q128a_uninitialize(ARM_FLASH0_DEV.dev);
    return ARM_DRIVER_OK;
}

/**
 * \brief Read data from MT25Q128A flash.
 *
 * \param[in]  addr  Start address in flash memory.
 * \param[out] data  Pointer to buffer for storing read data.
 * \param[in]  cnt   Number of items to read (in program units).
 *
 * \return Number of items read on success, ARM_DRIVER_ERROR on failure.
 *
 * \note Adjusts count based on data width and validates configuration.
 */
static int32_t Driver_FLASH0_ReadData(uint32_t addr,
        void *data,
        uint32_t cnt)
{
    enum mt25q128a_error_t ret;

    if (MT25Q128ADriverCapabilities.data_width > 2 ||
            MT25Q128ADriverCapabilities.data_width < 0)
    {
        ERROR("%s: Incorrect data width selected: addr=0x%x\n\r",
                __func__,
                addr);
        return ARM_DRIVER_ERROR;
    }

    cnt *= data_width_byte[MT25Q128ADriverCapabilities.data_width];

    ret = spi_mt25q128a_read(ARM_FLASH0_DEV.dev, addr, (uint8_t*) data, cnt);
    if (ret != MT25Q128A_ERR_NONE) {
        ERROR("%s: read failed: addr=0x%x, cnt=%u\n\r",
                __func__,
                addr,
                cnt);
        return ARM_DRIVER_ERROR;
    }

    cnt /= data_width_byte[MT25Q128ADriverCapabilities.data_width];

    return cnt;
}

/**
 * \brief Program data into MT25Q128A flash.
 *
 * \param[in] addr  Start address in flash memory.
 * \param[in] data  Pointer to buffer containing data to program.
 * \param[in] cnt   Number of items to program (in program units).
 *
 * \return Number of items programmed on success, ARM_DRIVER_ERROR on failure.
 *
 * \note Adjusts count based on data width and validates configuration.
 */

static int32_t Driver_FLASH0_ProgramData(uint32_t addr,
        const void *data,
        uint32_t cnt)
{
    enum mt25q128a_error_t ret;

    if (MT25Q128ADriverCapabilities.data_width > 2 ||
            MT25Q128ADriverCapabilities.data_width < 0)
    {
        ERROR("%s: Incorrect data width selected: addr=0x%x\n\r",
                __func__,
                addr);
        return ARM_DRIVER_ERROR;
    }

    cnt *= data_width_byte[MT25Q128ADriverCapabilities.data_width];

    ret = spi_mt25q128a_program(ARM_FLASH0_DEV.dev, addr, (uint8_t*) data, cnt);
    if (ret != MT25Q128A_ERR_NONE) {
        ERROR("%s: program failed: addr=0x%x, cnt=%u\n\r",
                __func__,
                addr,
                cnt);
        return ARM_DRIVER_ERROR;
    }

    cnt /= data_width_byte[MT25Q128ADriverCapabilities.data_width];

    return cnt;
}

/**
 * \brief Erase a sector in MT25Q128A flash.
 *
 * \param[in] addr Address within the sector to erase.
 *
 * \return ARM_DRIVER_OK on success, ARM_DRIVER_ERROR on failure.
 */
static int32_t Driver_FLASH0_EraseSector(uint32_t addr)
{
    enum mt25q128a_error_t ret;

    ret = spi_mt25q128a_erase(ARM_FLASH0_DEV.dev, addr);
    if (ret != MT25Q128A_ERR_NONE) {
        ERROR("%s: erase failed: addr=0x%x\n\r", __func__, addr);
        return ARM_DRIVER_ERROR;
    }

    return ARM_DRIVER_OK;
}

/**
 * \brief Erase entire MT25Q128A flash chip.
 *
 * \return ARM_DRIVER_OK on success, ARM_DRIVER_ERROR on failure.
 */
static int32_t Driver_FLASH0_EraseChip(void)
{
    enum mt25q128a_error_t ret;

    ret = spi_mt25q128a_erase_chip(ARM_FLASH0_DEV.dev);
    if (ret != MT25Q128A_ERR_NONE) {
        ERROR("%s: erase chip failed\n\r", __func__);
        return ARM_DRIVER_ERROR;
    }

    return ARM_DRIVER_OK;
}

/**
 * \brief Get flash device information.
 *
 * \return Pointer to ARM_FLASH_INFO structure.
 */
static ARM_FLASH_INFO * Driver_FLASH0_GetInfo(void)
{
    return ARM_FLASH0_DEV.data;
}

/**
 * \var Driver_FLASH0
 * \brief ARM Flash driver instance for MT25Q128A.
 *
 * \details
 * Provides function pointers for flash operations such as initialization,
 * read, program, erase, and status retrieval.
 */

ARM_DRIVER_FLASH Driver_FLASH0 = {
    ARM_Flash_GetVersion,
    MT25Q128A_Driver_GetCapabilities,
    Driver_FLASH0_Initialize,
    Driver_FLASH0_Uninitialize,
    ARM_Flash_PowerControl,
    Driver_FLASH0_ReadData,
    Driver_FLASH0_ProgramData,
    Driver_FLASH0_EraseSector,
    Driver_FLASH0_EraseChip,
    ARM_Flash_GetStatus,
    Driver_FLASH0_GetInfo
};
