/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "synopsys_dwc_ssi_cmd.h"
#include "rse_expansion_base_address.h"
#include "tfm_log.h"

#define ENABLE_FLASH_HEADER_CHECK
#define RXFLR_TIMEOUT 1000000

static struct quad_flash_params
{
    uint8_t dummy_cycles;
    uint8_t fast_mode_cmd;
} sfdp_quad_flash_params = {0, 0};

static volatile dwc_ssi_registers_t *g_dwc_ssi = (dwc_ssi_registers_t *)IO_QSPI_BOOT_REG_ACCESS_S;

static bool is_flash_sfdp_compliant = false;
static bool is_flash_header_check_success = false;

/**
 * This function helps in reading the basic flash parameter table(BFPT).
 * BFPT has info on fast read mode command, dummy cycle and much more.
 * For Our use case these are ony two info which are needed.
 * This function helps in reading and storing fast_mode_cmd and
 * dummy_cycles needed for same. Post reading it stores the value
 * in structure private the module.
 *
 **/
static bool read_sfdp(void)
{
    uint32_t read_cnt;
    uint8_t sfdp_header[SFDP_HEADER_LEN] = {0}, sfdp_bfpt[SFDP_BFPT_PAR_LEN] = {0};

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
    g_dwc_ssi->ctrlr0 = SFDP_CONFIG_PARAM_CTRL0;
    g_dwc_ssi->ctrlr1 = SFDP_HEADER_LEN - 1;

    g_dwc_ssi->spi_ctrlr0 = SFDP_CONFIG_PARAM_SPI_CTRL0;

    g_dwc_ssi->baudr = SCKDV_MAX;
    g_dwc_ssi->ser = REGISTER_ENABLE;
    g_dwc_ssi->ssienr = REGISTER_ENABLE;

    g_dwc_ssi->dr[0] = SFDP_CMD;
    g_dwc_ssi->dr[0] = 0x0;

    for(uint8_t i=0; i<SFDP_HEADER_LEN; i++) {
        read_cnt=0;
        while( 0 == read_cnt)
            read_cnt = g_dwc_ssi->rxflr;

        sfdp_header[i] = g_dwc_ssi->dr[0];
        is_flash_sfdp_compliant = true;
    }

    if((sfdp_header[0] == 'S') && (sfdp_header[1] == 'F') &&(sfdp_header[2] == 'D') &&(sfdp_header[3] == 'P') ) {
        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        g_dwc_ssi->ser = REGISTER_DISABLE;
        g_dwc_ssi->ctrlr1 = SFDP_BFPT_PAR_LEN - 1;

        g_dwc_ssi->ser = REGISTER_ENABLE;
        g_dwc_ssi->ssienr = REGISTER_ENABLE;

        g_dwc_ssi->dr[0] = SFDP_CMD;

        // As per jesd216 spec 12,13,14 bytes carry bfpt location addr
        g_dwc_ssi->dr[0] = (sfdp_header[14] << 16) | (sfdp_header[13] << 8) | sfdp_header[12];
        for(uint8_t i=0; i < SFDP_BFPT_PAR_LEN; i++) {
            read_cnt=0;
            while( 0 == read_cnt)
                read_cnt = g_dwc_ssi->rxflr;
            sfdp_bfpt[i] = g_dwc_ssi->dr[0];
        }
        INFO("fast read support: %d\r\n",(sfdp_bfpt[SFDP_BFPT_QOFR_BIT_POS] & (1<<7)));
        uint8_t cmd = sfdp_bfpt[SFDP_BFPT_CMD_POS];
        uint8_t wait_cycle = (sfdp_bfpt[SFDP_BFPT_DCYCLE_POS] & 0x1f);

        sfdp_quad_flash_params.dummy_cycles = wait_cycle;
        sfdp_quad_flash_params.fast_mode_cmd = cmd;
        INFO("1-4-4 Fast Read Mode is Supported\r\n");
        INFO("wait_cycle: %d cmd: %x\r\n", wait_cycle, cmd);
        INFO("Flash is  SFDP compliant\r\n");
        return true;

    }
    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
    is_flash_sfdp_compliant = false;
    INFO("Flash is not SFDP compliant\r\n");
    return false;
}

/**
 * This funtion uses the sfdp based fast read cmd code and corresponding dummy
 * cycle obtained via function read_sfdp.
 **/
static void dwc_ssi_quad_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{
    uint32_t read_size;
    uint32_t current_addr = offs;
    uint32_t j = 0;
    long remaining_bytes = cnt;

    INFO("\n%s:%d\n",__func__,__LINE__);
    INFO("\nsfdp_quad_flash_params.dummy_cycles:%d",sfdp_quad_flash_params.dummy_cycles);
    INFO("\nsfdp_quad_flash_params.fast_mode_cmd:%x ",sfdp_quad_flash_params.fast_mode_cmd);
    INFO("\nsizeof(long):%d\n",sizeof(long));

    while(remaining_bytes > 0) {
        INFO("\nremaining_bytes:%d\n",remaining_bytes);
        read_size = (remaining_bytes < 256) ? remaining_bytes : 256;
        uint32_t word_read_size = read_size / 4;

        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        g_dwc_ssi->ser = REGISTER_DISABLE;
        g_dwc_ssi->ctrlr0 = DWC_QUAD_CONFIG_CTRLR0_PARAMS;
        g_dwc_ssi->ctrlr1 = word_read_size -1;
        g_dwc_ssi->spi_ctrlr0 = DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS | (sfdp_quad_flash_params.dummy_cycles << SPI_CTRLR0_WAIT_CYCLES_BIT_POS);

        g_dwc_ssi->baudr = SCKDV_MAX;

        g_dwc_ssi->ser = REGISTER_ENABLE;
        g_dwc_ssi->ssienr = REGISTER_ENABLE;

        g_dwc_ssi->dr[0] = sfdp_quad_flash_params.fast_mode_cmd;
        g_dwc_ssi->dr[0] = current_addr;

        for (uint32_t i = 0; i < word_read_size; i++) {
            uint32_t timeout = RXFLR_TIMEOUT, read_cnt = 0;
            while ((read_cnt == 0) && (--timeout > 0)) {
                read_cnt = g_dwc_ssi->rxflr;
            }
            if (timeout == 0) {
                INFO("ERROR: Timeout waiting for RXFLR\n");
                return;
            }

            uint32_t data_wr = g_dwc_ssi->dr[0];
            data[j+0] = (data_wr & 0xff);
            data[j+1] = (data_wr & 0xff00)>>8;
            data[j+2] = (data_wr & 0xff0000)>>16;
            data[j+3] = (data_wr & 0xff000000)>>24;
            j += 4;
        }
        remaining_bytes -= read_size;
        current_addr += read_size;
    }
    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
}

static bool flash_header_check_success() {
    uint32_t flash_header[FLASH_HEADER_CHECK_SIZE] = {0}, data_wr;

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
    g_dwc_ssi->ctrlr0 = DWC_QUAD_CONFIG_CTRLR0_PARAMS;
    g_dwc_ssi->ctrlr1 = FLASH_HEADER_CHECK_SIZE - 1;
    g_dwc_ssi->spi_ctrlr0 = DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS | (sfdp_quad_flash_params.dummy_cycles << SPI_CTRLR0_WAIT_CYCLES_BIT_POS);

    g_dwc_ssi->baudr = SCKDV_MAX;

    g_dwc_ssi->ser = REGISTER_ENABLE;
    g_dwc_ssi->ssienr = REGISTER_ENABLE;

    g_dwc_ssi->dr[0] = sfdp_quad_flash_params.fast_mode_cmd;
    g_dwc_ssi->dr[0] = FLASH_HEADER_CHECK_ADDR;
    for(uint8_t i = 0;i < FLASH_HEADER_CHECK_SIZE; i++) {
        uint32_t timeout = RXFLR_TIMEOUT, read_cnt = 0;
        while ((read_cnt == 0) && (--timeout > 0)) {
            read_cnt = g_dwc_ssi->rxflr;
        }
        if (timeout == 0) {
            INFO("ERROR: Timeout waiting for RXFLR\n");
            return false;
        }

        data_wr = g_dwc_ssi->dr[0];
        // Swap the byte order
        flash_header[i] = data_wr;
        INFO("data_wr: %x\r\n", data_wr);
        INFO("flash_header[%d]: %x\r\n", i, flash_header[i]);
    }

    INFO("flash_header[0]: %x\r\n", flash_header[0]);
    INFO("flash_header[1]: %x\r\n", flash_header[1]);
    INFO("flash_header[2]: %x\r\n", flash_header[2]);
    INFO("flash_header[3]: %x\r\n", flash_header[3]);

    if ( (flash_header[0] == FLASH_GPT_MBR_SIGNATURE) && (flash_header[1] == FLASH_GPT_HEADER0) &&
            (flash_header[2] == FLASH_GPT_HEADER1) && (flash_header[3] == FLASH_GPT_VERSION) ) {
            is_flash_header_check_success = true;
            INFO("Flash header check success\r\n");
            return true;
    }
    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
    is_flash_header_check_success = false;
    INFO("Flash header check failed\r\n");
    return false;
}

static void dwc_ssi_single_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{
    uint32_t read_cnt, read_size, current_addr = offs, global_index = 0;
    long remaining_bytes = cnt;

    while(remaining_bytes > 0) {
        read_size = (remaining_bytes < 256) ? remaining_bytes : 256;
        INFO("SPI read: Remaining Bytes: %d\r\n", remaining_bytes);

        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        g_dwc_ssi->ser = REGISTER_DISABLE;
        g_dwc_ssi->ctrlr0 = DWC_SINGLE_CONFIG_CTRL0_PARAMS;
        g_dwc_ssi->spi_ctrlr0 = DWC_SINGLE_CONFIG_SPI_CTRL0_PARAMS;
        g_dwc_ssi->baudr = SCKDV_MAX;
        g_dwc_ssi->ctrlr1 = read_size-1;
        g_dwc_ssi->ser = REGISTER_ENABLE;
        g_dwc_ssi->ssienr = REGISTER_ENABLE;

        g_dwc_ssi->dr[0] = SINGLE_SPI_READ_CMD;
        g_dwc_ssi->dr[0] = current_addr;

        for (uint32_t i = 0; i < read_size; i++) {
            read_cnt = 0;
            while (read_cnt == 0) {
                read_cnt = g_dwc_ssi->rxflr;
            }
            data[global_index] = g_dwc_ssi->dr[0];
            global_index++;
        }

        remaining_bytes -= read_size;
        current_addr += read_size;
    }
    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
}

void dwc_ssi_cmd_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{

    configure_gpio_pad_on();
    read_sfdp();
    flash_header_check_success();

    INFO("SFDP Quad dummy_cycles   : %d\r\n", sfdp_quad_flash_params.dummy_cycles);
    INFO("SFDP Quad fast_mode_cmd  : %x\r\n", sfdp_quad_flash_params.fast_mode_cmd);

    if ((sfdp_quad_flash_params.dummy_cycles != 0) && (sfdp_quad_flash_params.fast_mode_cmd != 0) && (is_flash_sfdp_compliant && is_flash_header_check_success)) {
        dwc_ssi_quad_read(offs, data, cnt);
    } else {
        dwc_ssi_single_read(offs, data, cnt);
    }
    configure_gpio_pad_off();
}


bool dwc_ssi_cmd_initialize(void)
{
    configure_gpio_pad_on();
    bool result = false;

    if (read_sfdp() || (is_flash_sfdp_compliant && flash_header_check_success())) {
        INFO("Flash is SFDP compliant and header check success\r\n");
        result = true;
    } else {
        INFO("Flash is not SFDP compliant or header check failed\r\n");
    }

    configure_gpio_pad_off();
    return result;
}
