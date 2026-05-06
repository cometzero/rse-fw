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
#include "synopsys_dwc_ssi_common.h"
#include "tfm_log.h"
#include "platform_error_codes.h"
#include "fatal_error.h"

static volatile dwc_ssi_registers_t * const g_dwc_ssi = (dwc_ssi_registers_t *)IO_QSPI_BOOT_REG_ACCESS_S;

static bool is_flash_sfdp_compliant = false;
static bool is_flash_header_check_success = false;

static struct quad_flash_params {
    uint8_t dummy_cycles;
    uint8_t fast_mode_cmd;
    uint8_t reset_cmd;
    uint8_t legacy_sts_poll;
} sfdp_quad_flash_params = {0};

static bool read_sfdp_bytes(uint32_t addr, uint8_t *buf, uint32_t len)
{
    if (len == 0) {
        return true;
    }

    configure_ssi_for_transfer(SFDP_CONFIG_PARAM_CTRL0, len - 1,
                               SFDP_CONFIG_PARAM_SPI_CTRL0, 1);
    g_dwc_ssi->dr[0] = SFDP_CMD;
    g_dwc_ssi->dr[0] = addr;

    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_READ_BYTES_TIMEOUT);
        return false;
    }

    for (uint32_t i = 0; i < len; i++) {
        if (!wait_for_rxflr(__func__)) {
            FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_READ_BYTES_RX_FIFO_TIMEOUT);
            return false;
        }
        buf[i] = g_dwc_ssi->dr[0];
    }

    disable_dwc_ssi();
    return true;
}

static bool read_sfdp_signature(void)
{
    uint8_t sfdp_header[SFDP_SIGNATURE_LEN] = {0};

    if (!read_sfdp_bytes(SFDP_ADDR, sfdp_header, SFDP_SIGNATURE_LEN)) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_READ_SIGNATURE_FAILED);
        return false;
    }

    if (memcmp(sfdp_header, SFDP_SIGNATURE, SFDP_SIGNATURE_LEN) != 0) {
        ERROR("Flash is not SFDP compliant\r\n");
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_SIGNATURE_MISMATCH);
        return false;
    }

    is_flash_sfdp_compliant = true;

    return true;
}

static bool sfdp_probe(void)
{
    uint8_t sfdp_header[SFDP_HEADER_LEN] = {0};
    uint8_t sfdp_bfpt[SFDP_BFPT_PAR_LEN] = {0};
    uint8_t sfdp_bfpt_status_dword[SFDP_DWORD_SIZE] = {0};
    uint8_t sfdp_bfpt_reset_dword[SFDP_DWORD_SIZE] = {0};
    uint8_t cmd = 0, wait = 0, mode = 0;
    uint32_t addr = 0;

    if (!read_sfdp_bytes(SFDP_ADDR, sfdp_header, SFDP_HEADER_LEN)) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_READ_HEADER_FAILED);
        return false;
    }

    if (memcmp(sfdp_header, SFDP_SIGNATURE, SFDP_SIGNATURE_LEN) != 0) {
        ERROR("Flash is not SFDP compliant\r\n");
        is_flash_sfdp_compliant = false;
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_PROBE_SIGNATURE_MISMATCH);
        return false;
    }

    is_flash_sfdp_compliant = true;

    /* Address of the Basic Flash Parameter Table (BFPT) */
    addr = (sfdp_header[14] << 16) | (sfdp_header[13] << 8) | sfdp_header[12];

    if (!read_sfdp_bytes(addr, sfdp_bfpt, sizeof(sfdp_bfpt))) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_PROBE_BFPT_READ_FAILED);
        return false;
    }

    if (sfdp_bfpt[SFDP_BFPT_QOFR_POS] & SFDP_BFPT_QOFR_MASK) {
        INFO("Fast Read 1-1-4 support: %s\r\n", "Yes");
        cmd = sfdp_bfpt[SFDP_BFPT_CMD_POS];
        wait = sfdp_bfpt[SFDP_BFPT_DCYCLE_POS] & SFDP_BFPT_DCYCLE_MASK;
        mode = (sfdp_bfpt[SFDP_BFPT_DCYCLE_POS] & SFDP_BFPT_MODE_BITS_MASK) >>
                SFDP_BFPT_MODE_BITS_POS;
        VERBOSE("dummy_cycles: %d, fast_mode_cmd: 0x%x\r\n", wait + mode, cmd);
    } else {
        INFO("Fast Read 1-1-4 support: %s\r\n", "No");
    }

    /* Read BFPT status DWORD */
    if (!read_sfdp_bytes(addr + SFDP_BFPT_DWORD_OFFSET(SFDP_BFPT_STATUS_DWORD),
                         sfdp_bfpt_status_dword, sizeof(sfdp_bfpt_status_dword))) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_PROBE_BFPT_STATUS_READ_FAILED);
        return false;
    }

    /* Read BFPT reset DWORD */
    if (!read_sfdp_bytes(addr + SFDP_BFPT_DWORD_OFFSET(SFDP_BFPT_RESET_DWORD),
                         sfdp_bfpt_reset_dword, sizeof(sfdp_bfpt_reset_dword))) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SFDP_PROBE_BFPT_RESET_READ_FAILED);
        return false;
    }

    sfdp_quad_flash_params.legacy_sts_poll =
        (sfdp_bfpt_status_dword[0] & SFDP_BFPT_STATUS_LEGACY_POLL_MASK) != 0;
    sfdp_quad_flash_params.reset_cmd = sfdp_bfpt_reset_dword[SFDP_BFPT_RESET_SEQ_BYTE_POS] &
                 SFDP_BFPT_RESET_SEQ_MASK;

    sfdp_quad_flash_params.dummy_cycles = wait + mode;
    sfdp_quad_flash_params.fast_mode_cmd = cmd;

    return true;
}

static bool flash_header_check_gpt_version(uint32_t flash_header_gpt_version)
{
    return (flash_header_gpt_version == FLASH_GPT_VERSION);
}

/*
 * Function to check if the read in quad 1-1-4 mode is returning the correct GPT
 * header.
 */
static bool flash_header_check_success(void)
{
    uint32_t flash_header[FLASH_HEADER_CHECK_SIZE];
    bool is_flash_header_gpt;

    configure_ssi_for_transfer(
        DWC_QUAD_CONFIG_CTRLR0_PARAMS,
        FLASH_HEADER_CHECK_SIZE - 1,
        DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS | (sfdp_quad_flash_params.dummy_cycles << SPI_CTRLR0_WAIT_CYCLES_BIT_POS),
        1
    );

    g_dwc_ssi->dr[0] = sfdp_quad_flash_params.fast_mode_cmd;
    g_dwc_ssi->dr[0] = FLASH_HEADER_CHECK_ADDR;

    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(DWC_SSI_FLASH_HEADER_CHECK_CMD_TIMEOUT);
        return false;
    }

    for (uint8_t i = 0; i < FLASH_HEADER_CHECK_SIZE; i++) {
        if (!wait_for_rxflr(__func__)) {
            FATAL_ERR(DWC_SSI_FLASH_HEADER_CHECK_DATA_READ_TIMEOUT);
            return false;
        }
        flash_header[i] = __builtin_bswap32(g_dwc_ssi->dr[0]);
    }

    VERBOSE("Flash header: %x %x %x %x\r\n", flash_header[0], flash_header[1], flash_header[2], flash_header[3]);

    is_flash_header_gpt = (flash_header[0] == FLASH_GPT_MBR_SIGNATURE &&
                  flash_header[1] == FLASH_GPT_HEADER0 &&
                  flash_header[2] == FLASH_GPT_HEADER1 &&
                  flash_header_check_gpt_version(flash_header[3]));

    is_flash_header_check_success = is_flash_header_gpt;
    VERBOSE("Flash header check %s\r\n", is_flash_header_gpt ? "success" : "failed");
    return is_flash_header_gpt;
}

void dwc_ssi_quad_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{
    uint32_t current_addr = offs, data_off = 0;
    uint32_t remaining_words = (cnt + sizeof(uint32_t) - 1U) /
                               sizeof(uint32_t);

    while (remaining_words > 0) {
        uint32_t read_size = (remaining_words < 256U) ? remaining_words : 256U;
        configure_ssi_for_transfer(
            DWC_QUAD_CONFIG_CTRLR0_PARAMS,
            read_size - 1,
            DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS |
                (sfdp_quad_flash_params.dummy_cycles << SPI_CTRLR0_WAIT_CYCLES_BIT_POS),
            1
        );

        g_dwc_ssi->dr[0] = sfdp_quad_flash_params.fast_mode_cmd;
        g_dwc_ssi->dr[0] = current_addr;

        if (!wait_for_tfe_and_busy(__func__)) {
            NONFATAL_ERR(TFM_PLAT_ERR_FLASH_QUAD_READ_CMD_TIMEOUT);
            return;
        }

        for (uint32_t i = 0; i < read_size; i++) {
            if (!wait_for_rxflr(__func__)) {
                NONFATAL_ERR(TFM_PLAT_ERR_FLASH_QUAD_READ_DATA_TIMEOUT);
                return;
            }
            uint32_t word = g_dwc_ssi->dr[0];
            data[data_off + 0] = (word >> 24) & 0xFF;
            data[data_off + 1] = (word >> 16) & 0xFF;
            data[data_off + 2] = (word >> 8) & 0xFF;
            data[data_off + 3] = word & 0xFF;
            data_off += 4;
        }

        remaining_words -= read_size;
        current_addr += read_size * sizeof(uint32_t);
    }

    disable_dwc_ssi();
}

void dwc_ssi_single_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{
    uint32_t current_addr = offs, data_off = 0;
    long remaining_bytes = cnt;

    while (remaining_bytes > 0) {
        uint32_t read_size = (remaining_bytes < 256) ? remaining_bytes : 256;

        configure_ssi_for_transfer(
            DWC_SINGLE_RX_CONFIG_CTRL0_PARAMS,
            read_size - 1,
            DWC_SINGLE_CONFIG_SPI_CTRL0_PARAMS,
            1
        );

        g_dwc_ssi->dr[0] = SINGLE_SPI_READ_CMD;
        g_dwc_ssi->dr[0] = current_addr;

        if (!wait_for_tfe_and_busy(__func__)) {
            NONFATAL_ERR(TFM_PLAT_ERR_FLASH_SINGLE_READ_CMD_TIMEOUT);
            return;
        }

        for (uint32_t i = 0; i < read_size; i++) {
            if (!wait_for_rxflr(__func__)) {
                NONFATAL_ERR(TFM_PLAT_ERR_FLASH_SINGLE_READ_DATA_TIMEOUT);
                return;
            }
            data[data_off++] = g_dwc_ssi->dr[0];
        }

        remaining_bytes -= read_size;
        current_addr += read_size;
    }

    disable_dwc_ssi();
}

void dwc_ssi_cmd_read(uint32_t offs, uint8_t *data, uint32_t cnt)
{
    VERBOSE("SFDP Quad dummy_cycles   : %d\r\n", sfdp_quad_flash_params.dummy_cycles);
    VERBOSE("SFDP Quad fast_mode_cmd  : %x\r\n", sfdp_quad_flash_params.fast_mode_cmd);

    if (is_flash_sfdp_compliant && is_flash_header_check_success) {
        dwc_ssi_quad_read(offs, data, cnt);
    } else {
        dwc_ssi_single_read(offs, data, cnt);
    }
}

__attribute__((unused))
static bool set_enhv_confreg(uint8_t arg0)
{
    configure_ssi_for_transfer(DWC_SINGLE_TX_CONFIG_CTRL0_PARAMS, 0, DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 1);
    g_dwc_ssi->dr[0] = 0x61;
    g_dwc_ssi->dr[0] = arg0;
    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(DWC_SSI_FLASH_SET_ENHV_CONFREG_TIMEOUT);
        return false;
    }

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    return true;
}

__attribute__((unused))
static bool send_we(void)
{
    configure_ssi_for_transfer(DWC_SINGLE_TX_CONFIG_CTRL0_PARAMS, 0, DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 0);
    g_dwc_ssi->dr[0] = 0x6;
    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(TFM_PLAT_ERR_FLASH_SEND_WE_TIMEOUT);
        return false;
    }

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    return true;
}

uint32_t get_enhv_confreg(void)
{
    uint32_t rdata = 0;
    configure_ssi_for_transfer(DWC_SINGLE_RX_CONFIG_CTRL0_PARAMS, 0, DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 0);
    g_dwc_ssi->ssienr = REGISTER_ENABLE;

    g_dwc_ssi->dr[0] = 0x65;
    if (!wait_for_tfe_and_busy(__func__)) {
        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        FATAL_ERR(DWC_SSI_FLASH_GET_ENHV_CONFREG_BUSY_WAIT_TIMEOUT);
        return DWC_SSI_FLASH_GET_ENHV_CONFREG_BUSY_WAIT_TIMEOUT;
    }

    if (!wait_for_rxflr(__func__)) {
        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        FATAL_ERR(DWC_SSI_FLASH_GET_ENHV_CONFREG_RXFLR_TIMEOUT);
        return DWC_SSI_FLASH_GET_ENHV_CONFREG_RXFLR_TIMEOUT;
    }
    rdata = g_dwc_ssi->dr[0];

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    return rdata;
}

uint32_t read_jedecid(void)
{
    uint8_t rdata[3] = {0};

    // Configure SSI: receive 3 bytes, send 1 command byte
    configure_ssi_for_transfer(DWC_SINGLE_RX_CONFIG_CTRL0_PARAMS, 2,
                               DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 0);
    g_dwc_ssi->ssienr = REGISTER_ENABLE;

    // Send JEDEC ID command
    g_dwc_ssi->dr[0] = 0x9F;

    if (!wait_for_tfe_and_busy(__func__)) {
        g_dwc_ssi->ssienr = REGISTER_DISABLE;
        FATAL_ERR(DWC_SSI_FLASH_JEDEC_ID_BUSY_WAIT_TIMEOUT);
        return 0xFFFFFFFF;
    }

    for (uint8_t i = 0; i < 3; i++) {
        if (!wait_for_rxflr(__func__)) {
            g_dwc_ssi->ssienr = REGISTER_DISABLE;
            FATAL_ERR(DWC_SSI_FLASH_JEDEC_ID_RXFLR_TIMEOUT);
            return 0xFFFFFFFF;
        }
        rdata[i] = g_dwc_ssi->dr[0];
    }

    g_dwc_ssi->ssienr = REGISTER_DISABLE;

    uint32_t jedec_id = rdata[0] | ((uint32_t)rdata[1] << 8) | ((uint32_t)rdata[2] << 16);

    // Log JEDEC ID with field labels
    INFO("JEDEC ID: Manufacturer 0x%02x, Memory Type 0x%02x, Capacity 0x%02x (Raw: 0x%06x)\r\n",
         rdata[0], rdata[1], rdata[2], jedec_id);

    return jedec_id;
}

bool dwc_ssi_single_spi_cmd(uint8_t cmd)
{
    configure_ssi_for_transfer(DWC_SINGLE_TX_CONFIG_CTRL0_PARAMS, 0,
                               DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 0);
    g_dwc_ssi->dr[0] = cmd;

    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(DWC_SSI_FLASH_SINGLE_SPI_CMD_BUSY_WAIT_TIMEOUT);
        return false;
    }

    disable_dwc_ssi();
    return true;
}

bool dwc_ssi_read_flash_status(uint8_t *status)
{
    configure_ssi_for_transfer(DWC_SINGLE_RX_CONFIG_CTRL0_PARAMS, 0,
                               DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS, 0);
    g_dwc_ssi->dr[0] = FLASH_READ_STATUS_CMD;

    if (!wait_for_tfe_and_busy(__func__)) {
        FATAL_ERR(DWC_SSI_FLASH_READ_STATUS_BUSY_WAIT_TIMEOUT);
        return false;
    }

    if (!wait_for_rxflr(__func__)) {
        FATAL_ERR(DWC_SSI_FLASH_READ_STATUS_RXFLR_TIMEOUT);
        return false;
    }

    *status = g_dwc_ssi->dr[0];
    disable_dwc_ssi();
    return true;
}

bool dwc_ssi_cmd_initialize(enum xip_modes single_or_quad_mode)
{
    bool ret = false;
    uint32_t rx_sample_delay_out, baudr_out;

    if (!setup_rx_sample_delay_and_baudr(&rx_sample_delay_out, &baudr_out)) {
        FATAL_ERR(DWC_SSI_FLASH_INITALIZE_SETUP_RX_SAMPLE_DELAY_AND_BAUDR_FAILED);
        return false;
    }

    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->rx_sample_delay = rx_sample_delay_out;
    g_dwc_ssi->baudr = baudr_out;
    g_dwc_ssi->ser = CS0_ENABLE;  /* Enable slave select cs */

    const bool sfdp_ok = sfdp_probe();
    INFO("Flash SFDP compliance: %s\r\n", sfdp_ok ? "True" : "False");

    if (sfdp_ok) {
        const bool reset_ok = dwc_ssi_reset_flash_from_sfdp(
            sfdp_quad_flash_params.reset_cmd,
            sfdp_quad_flash_params.legacy_sts_poll);

        if (!reset_ok) {
            ERROR("Flash reset from SFDP failed\r\n");
            FATAL_ERR(TFM_PLAT_ERR_FLASH_INITALIZE_RESET_FROM_SFDP_FAILED);
            return false;
        }

        const bool sig_ok = read_sfdp_signature();
        if (!sig_ok) {
            ERROR("SFDP signature not ok\r\n");
            FATAL_ERR(TFM_PLAT_ERR_FLASH_INITALIZE_READ_SFDP_SIGNATURE_FAILED);
            return false;
        }

        if (single_or_quad_mode == DWC_XIP_SINGLE_MODE) {
            ret = true;
        } else if (single_or_quad_mode == DWC_XIP_QUAD_MODE) {
            const bool quad_supported = (sfdp_quad_flash_params.fast_mode_cmd != 0);

            if (!quad_supported) {
                ERROR("Flash doesn't support QUAD mode\r\n");
                NONFATAL_ERR(TFM_PLAT_ERR_FLASH_INITALIZE_QUAD_MODE_NOT_SUPPORTED);
            } else {
                const bool header_ok = flash_header_check_success();
                if (!header_ok) {
                    NONFATAL_ERR(TFM_PLAT_ERR_FLASH_INITALIZE_FLASH_HEADER_CHECK_FAILED);
                    WARN("Header Check failed. Single mode will be used\r\n");
                }

                ret = true;
            }
        } else {
            ERROR("Invalid mode requested\r\n");
            FATAL_ERR(TFM_PLAT_ERR_FLASH_INITALIZE_INVALID_MODE_REQUESTED);
        }
    }

    return ret;
}
