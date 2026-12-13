/*
 *
 * Copyright (c) 2021-2022, Arm Limited and Contributors. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "spi_strataflashj3_flash_lib.h"
#include "cfi_drv.h"
#include <string.h>


#define MANUFACTURER_ID                 0x89
#define DEVICE_CODE                     0x18
#define FLASH_END_ADDRESS_8MB           0x00800000
#define FLASH_SECTOR_ERASE_SIZE         0x4000

enum strataflashj3_error_t cfi_strataflashj3_erase_chip(
                                        struct cfi_strataflashj3_dev_t* dev)
{
    enum cfi_error_t cfi_ret;
    const uint32_t base_addr = dev->controller->cfg->base;

    if (!dev->is_initialized) {
        CFI_FLASH_LOG_MSG("%s: not initialized\n\r", __func__);
        return STRATAFLASHJ3_ERR_NOT_INITIALIZED;
    }

    CFI_FLASH_LOG_MSG("%s\n\r", __func__);

    for (uint32_t counter = 0; counter < FLASH_END_ADDRESS_8MB;
         counter += FLASH_SECTOR_ERASE_SIZE) {

        cfi_ret = nor_erase(base_addr + counter);
        if (cfi_ret != CFI_ERR_NONE) {
            return (enum strataflashj3_error_t)cfi_ret;
        }
    }

    return STRATAFLASHJ3_ERR_NONE;
}

enum strataflashj3_error_t cfi_strataflashj3_erase(
                                        struct cfi_strataflashj3_dev_t* dev,
                                        uint32_t addr)
{
    if (!dev->is_initialized) {
        return STRATAFLASHJ3_ERR_NOT_INITIALIZED;
    }
    if (!dev->sector_size || addr % dev->sector_size ||
        addr / dev->sector_size >= dev->total_sector_cnt) {
        return STRATAFLASHJ3_ERR_WRONG_ARGUMENT;
    }

    return (enum strataflashj3_error_t)nor_erase(dev->controller->cfg->base + addr);
}

enum strataflashj3_error_t cfi_strataflashj3_program(
                                        struct cfi_strataflashj3_dev_t* dev,
                                        uint32_t addr,
                                        const uint8_t *data,
                                        uint32_t cnt)
{
    if (!dev->is_initialized) {
        return STRATAFLASHJ3_ERR_NOT_INITIALIZED;
    }
    const uintptr_t base = dev->controller->cfg->base;
    const uint32_t size = dev->total_sector_cnt * dev->sector_size;

    if (!dev->program_unit || addr % dev->program_unit ||
        addr > size || cnt > size - addr) {
        return STRATAFLASHJ3_ERR_WRONG_ARGUMENT;
    }

    while (cnt) {
        enum cfi_error_t ret;
        uint32_t word;
        uint32_t len;

        if ((base + addr) % sizeof(word) == 0 && cnt >= sizeof(word)) {
            /* Keep each buffered transfer within one 256-byte QVP page. */
            len = sizeof(word);
            if (dev->page_size == 256U) {
                len = dev->page_size - addr % dev->page_size;
            }
            if (len > cnt) {
                len = cnt;
            }
            len -= len % sizeof(word);
            if (len > sizeof(word)) {
                ret = nor_buffer_program(base + addr, data, len);
            } else {
                memcpy(&word, data, sizeof(word));
                ret = nor_word_program(base + addr, word);
            }
        } else {
            ret = nor_byte_program(base + addr, *data);
            len = 1;
        }
        if (ret != CFI_ERR_NONE) {
            return (enum strataflashj3_error_t)ret;
        }
        addr += len;
        data += len;
        cnt -= len;
    }

    return STRATAFLASHJ3_ERR_NONE;
}

enum strataflashj3_error_t cfi_strataflashj3_read(
                                        struct cfi_strataflashj3_dev_t* dev,
                                        uint32_t addr,
                                        uint8_t *data, uint32_t cnt)
{
    if (!dev->is_initialized) {
        return STRATAFLASHJ3_ERR_NOT_INITIALIZED;
    }
    const uintptr_t base = dev->controller->cfg->base;
    const uint32_t size = dev->total_sector_cnt * dev->sector_size;

    if (addr > size || cnt > size - addr) {
        return STRATAFLASHJ3_ERR_WRONG_ARGUMENT;
    }

    while (cnt) {
        uint32_t word;
        if ((base + addr) % sizeof(word) == 0 && cnt >= sizeof(word)) {
            word = *(const volatile uint32_t *)(base + addr);
            memcpy(data, &word, sizeof(word));
            addr += sizeof(word);
            data += sizeof(word);
            cnt -= sizeof(word);
        } else {
            *data++ = nor_cfi_reg_read(base + addr++);
            --cnt;
        }
    }

    return STRATAFLASHJ3_ERR_NONE;
}

enum strataflashj3_error_t cfi_strataflashj3_verify_id(struct cfi_strataflashj3_dev_t* dev)
{
    uint32_t base_addr;
    uint32_t vendor_id, device_code;

    base_addr = dev->controller->cfg->base;

    nor_send_cmd(base_addr, NOR_CMD_READ_ID_CODE);
    vendor_id = nor_cfi_reg_read(base_addr);
    device_code = nor_cfi_reg_read(base_addr+4);

    if(vendor_id != MANUFACTURER_ID || device_code != DEVICE_CODE){
      CFI_FLASH_LOG_MSG("ID miss-match %X-%X\n\r",
                              vendor_id, device_code);
      return STRATAFLASHJ3_ERR_WRONG_MEMORY;
    }

    dev->is_initialized = true;

    CFI_FLASH_LOG_MSG("VENDOR ID: %X \n\r",vendor_id);
    CFI_FLASH_LOG_MSG("STATUS ID: %X \n\r",device_code);

    cfi_strataflashj3_erase(dev,0);

    return STRATAFLASHJ3_ERR_NONE;
}

enum strataflashj3_error_t cfi_strataflashj3_initialize(
                                        struct cfi_strataflashj3_dev_t* dev)
{
    if (dev->is_initialized) {
        CFI_FLASH_LOG_MSG("%s: already initialized\n\r", __func__);
        return STRATAFLASHJ3_ERR_NONE;
    }

    dev->is_initialized = true;

    CFI_FLASH_LOG_MSG("%s: CFI Flash Lib is initialized.\n\r", __func__);

    return STRATAFLASHJ3_ERR_NONE;
}

void cfi_strataflashj3_uninitialize(struct cfi_strataflashj3_dev_t* dev)
{
    dev->is_initialized = false;
}
