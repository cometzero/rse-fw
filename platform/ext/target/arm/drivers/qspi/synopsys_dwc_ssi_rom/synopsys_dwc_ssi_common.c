/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "synopsys_dwc_ssi_common.h"
#include "synopsys_dwc_ssi_cmd.h"

#include <string.h>
#include "tfm_log.h"
#include "platform_error_codes.h"
#include "fatal_error.h"

static volatile dwc_ssi_registers_t *g_dwc_ssi = (dwc_ssi_registers_t *)IO_QSPI_BOOT_REG_ACCESS_S;

// RX Sample Delay Caliberation Macros
volatile uint32_t timeout_max = UINT16_MAX;
static volatile uint32_t base_rx_sample_delay = 0x10000;
static volatile uint32_t default_rx_sample_delay = 0x10000 | 3;
static volatile uint32_t baudr_min = 8;
static volatile uint32_t baudr_max = 65534;

bool wait_for_tfe_and_busy(const char *fn_name)
{
    uint32_t timeout = timeout_max;
    while (--timeout > 0) {
        if ((g_dwc_ssi->sr & SR_TFE) && (!(g_dwc_ssi->sr & SR_BUSY))) {
            break;
        }
    }
    if (timeout == 0) {
        disable_dwc_ssi();
        return false;
    }
    return true;
}

bool wait_for_rxflr(const char *fn_name)
{
    uint32_t timeout = timeout_max, read_cnt = 0;
    while ((read_cnt == 0) && (--timeout > 0)) {
        read_cnt = g_dwc_ssi->rxflr;
    }
    if (timeout == 0) {
        ERROR("Timeout waiting for RxFLR, called from %s\r\n",fn_name);
        disable_dwc_ssi();
        return false;
    }
    return true;
}

void disable_dwc_ssi(void)
{
    g_dwc_ssi->ssienr = REGISTER_DISABLE;
    g_dwc_ssi->ser = REGISTER_DISABLE;
}

void configure_ssi_for_transfer(uint32_t ctrlr0, uint32_t ctrlr1, uint32_t spi_ctrlr0, uint8_t txfthr)
{
    disable_dwc_ssi();
    g_dwc_ssi->ctrlr0 = ctrlr0;
    g_dwc_ssi->ctrlr1 = ctrlr1;
    g_dwc_ssi->txftlr = txfthr << TXFTLR_TXFTHR_BIT_POS;
    g_dwc_ssi->spi_ctrlr0 = spi_ctrlr0;
    g_dwc_ssi->ser = CS0_ENABLE;
    g_dwc_ssi->ssienr = REGISTER_ENABLE;
}

enum dwc_ssi_error_t read_sfdp_with_rxd(uint32_t rx_sample_delay, uint32_t baudr)
{
    uint32_t timeout;
    uint8_t sfdp_header[SFDP_SIGNATURE_LEN] = {0};

    disable_dwc_ssi();
    g_dwc_ssi->ctrlr0 = SFDP_CONFIG_PARAM_CTRL0;
    g_dwc_ssi->ctrlr1 = SFDP_SIGNATURE_LEN - 1;
    g_dwc_ssi->txftlr = 1 << TXFTLR_TXFTHR_BIT_POS;
    g_dwc_ssi->spi_ctrlr0 = SFDP_CONFIG_PARAM_SPI_CTRL0;
    g_dwc_ssi->rx_sample_delay = rx_sample_delay;
    g_dwc_ssi->baudr = baudr;
    g_dwc_ssi->ser = CS0_ENABLE;
    g_dwc_ssi->ssienr = REGISTER_ENABLE;

    g_dwc_ssi->dr[0] = SFDP_CMD;
    g_dwc_ssi->dr[0] = SFDP_ADDR;
    if (!wait_for_tfe_and_busy(__func__)) {
        ERROR("Timeout: SFDP sig cmd send\r\n");
        NONFATAL_ERR(DWC_SSI_FLASH_SFDP_READ_WITH_RXD_BUSY_WAIT_TIMEOUT);
        return DWC_SSI_FLASH_SFDP_READ_WITH_RXD_BUSY_WAIT_TIMEOUT;
    }

    for (uint8_t i = 0; i < SFDP_SIGNATURE_LEN; i++) {
        timeout = timeout_max;

        while (g_dwc_ssi->rxflr == 0 && --timeout) {};

        if (timeout == 0) {
            ERROR("Timeout: SFDP sig cmd read\r\n");
            disable_dwc_ssi();
            NONFATAL_ERR(DWC_SSI_FLASH_SFDP_READ_WITH_RXD_RXFLR_TIMEOUT);
            return DWC_SSI_FLASH_SFDP_READ_WITH_RXD_RXFLR_TIMEOUT;
        }
        sfdp_header[i] = g_dwc_ssi->dr[0];
    }

    disable_dwc_ssi();
    if (memcmp(sfdp_header, SFDP_SIGNATURE, 4) == 0) {
        return DWC_SSI_FLASH_ERROR_NONE;
    } else {
        ERROR("SFDP signature mismatch\r\n");
        NONFATAL_ERR(DWC_SSI_FLASH_SFDP_READ_WITH_RXD_SIGNATURE_MISMATCH);
        return DWC_SSI_FLASH_SFDP_READ_WITH_RXD_SIGNATURE_MISMATCH;
    }
}

static enum dwc_ssi_error_t read_sfdp_with_rx_sample_delay(uint32_t rx_sample_delay_in,
                                                           uint32_t baudr_in,
                                                           uint32_t *rx_sample_delay_out,
                                                           uint32_t *baudr_out)
{
    // Fine-tune RXD increment by trial

    uint32_t rx_sample_delay_iter = rx_sample_delay_in - base_rx_sample_delay;
    enum dwc_ssi_error_t err;

    while (rx_sample_delay_iter <= RX_SAMPLE_DELAY_MAX) {
        err = read_sfdp_with_rxd(rx_sample_delay_iter + base_rx_sample_delay,
                                 baudr_in);
        if (err != DWC_SSI_FLASH_ERROR_NONE) {
            break;
        }
        rx_sample_delay_iter++;
    }

    *rx_sample_delay_out = rx_sample_delay_in +
                            ((rx_sample_delay_iter -
                              (rx_sample_delay_in - base_rx_sample_delay)) / 2);
    *baudr_out = baudr_in;

    return DWC_SSI_FLASH_ERROR_NONE;
}


enum dwc_ssi_error_t calibrate_rx_sample_delay(uint32_t *rx_sample_delay_out, uint32_t *baudr_out)
{
    enum dwc_ssi_error_t err = DWC_SSI_FLASH_CALIBRATE_RX_SAMPLE_DELAY_FAILED;

    for (uint32_t baudr = baudr_min; baudr <= baudr_max; baudr *= 2) {
        for (uint32_t delay = 0; delay <= RX_SAMPLE_DELAY_MAX; delay++) {

            uint32_t rx_sample_delay = base_rx_sample_delay + delay;

            err = read_sfdp_with_rxd(rx_sample_delay, baudr);
            if (err != DWC_SSI_FLASH_ERROR_NONE) {
                continue;
            }

            err = read_sfdp_with_rx_sample_delay(rx_sample_delay, baudr,
                                                 rx_sample_delay_out, baudr_out);
            if (err == DWC_SSI_FLASH_ERROR_NONE) {
                INFO("Calibrated rx_sample_delay: 0x%x, baudr: 0x%x\r\n",
                        *rx_sample_delay_out, *baudr_out);
                return DWC_SSI_FLASH_ERROR_NONE;
            }
        }
    }

    ERROR("QSPI Calibration failed\r\n");
    FATAL_ERR(err);
    return err;
}

enum dwc_ssi_error_t setup_rx_sample_delay_and_baudr(uint32_t *rx_sample_delay_out,
                                                     uint32_t *baudr_out)
{
    uint32_t baudr = 0, rx_delay = 0;
    enum dwc_ssi_error_t err;

    // 1. Try default values
    baudr = baudr_min;
    rx_delay = default_rx_sample_delay;

    err = read_sfdp_with_rxd(rx_delay, baudr);
    if (err == DWC_SSI_FLASH_ERROR_NONE) {
        INFO("Using default baudr: 0x%x, rx_sample_delay: 0x%x\r\n", baudr, rx_delay);
        *rx_sample_delay_out = rx_delay;
        *baudr_out = baudr;
        disable_dwc_ssi();
        return DWC_SSI_FLASH_ERROR_NONE;
    }

    rx_delay = 0;
    baudr = 0;

    INFO("SFDP rd with default config fail goto calibration\r\n");

    // 3. Try calibration
    err = calibrate_rx_sample_delay(&rx_delay, &baudr);
    if (err == DWC_SSI_FLASH_ERROR_NONE) {
        *rx_sample_delay_out = rx_delay;
        *baudr_out = baudr;
        disable_dwc_ssi();
        return DWC_SSI_FLASH_ERROR_NONE;
    }

    ERROR("SPI rx sample delay calibration failed\r\n");
    return err;
}

static void flash_reset_delay(void)
{
    volatile uint32_t timeout = FLASH_RESET_WAIT_CYCLES;

    while (timeout-- > 0) {
        ;
    }
}

static enum dwc_ssi_error_t wait_for_flash_reset_done(bool legacy_status_poll_supported)
{
    uint8_t status;
    uint32_t timeout = UINT16_MAX;
    enum dwc_ssi_error_t err;

    flash_reset_delay();

    if (!legacy_status_poll_supported) {
        return DWC_SSI_FLASH_ERROR_NONE;
    }

    while (timeout-- > 0) {
        err = dwc_ssi_read_flash_status(&status);
        if (err != DWC_SSI_FLASH_ERROR_NONE) {
            return err;
        }

        if ((status & FLASH_STATUS_WIP_MASK) == 0) {
            return DWC_SSI_FLASH_ERROR_NONE;
        }
    }

    ERROR("Timeout waiting for flash reset\r\n");
    FATAL_ERR(DWC_SSI_FLASH_STATUS_READ_TIMEOUT);
    return (enum dwc_ssi_error_t)DWC_SSI_FLASH_STATUS_READ_TIMEOUT;
}

enum dwc_ssi_error_t dwc_ssi_reset_flash_from_sfdp(uint8_t reset_seq,
                                                   bool legacy_status_poll_supported)
{
    enum dwc_ssi_error_t err;

    if (reset_seq & SFDP_BFPT_RESET_SEQ_EXIT_044_FIRST) {
        VERBOSE("SFDP reset may require 0-4-4 mode exit first\r\n");
    }

    if (reset_seq & SFDP_BFPT_RESET_SEQ_66_99) {
        INFO("Resetting flash using SFDP 66h/99h sequence\r\n");
        err = dwc_ssi_single_spi_cmd(FLASH_RESET_ENABLE_CMD);
        if (err == DWC_SSI_FLASH_ERROR_NONE) {
            err = dwc_ssi_single_spi_cmd(FLASH_RESET_CMD);
        }
        if (err != DWC_SSI_FLASH_ERROR_NONE) {
            return err;
        }
    } else if (reset_seq & SFDP_BFPT_RESET_SEQ_F0) {
        INFO("Resetting flash using SFDP F0h sequence\r\n");
        err = dwc_ssi_single_spi_cmd(FLASH_ALT_RESET_CMD);
        if (err != DWC_SSI_FLASH_ERROR_NONE) {
            return err;
        }
    } else if (reset_seq & (SFDP_BFPT_RESET_SEQ_4W_8_CLK |
                            SFDP_BFPT_RESET_SEQ_4W_10_CLK |
                            SFDP_BFPT_RESET_SEQ_4W_16_CLK)) {
        ERROR("SFDP reset requires unsupported 4-wire rescue clocks\r\n");
        FATAL_ERR(DWC_SSI_FLASH_RESET_SEQ_4W_CLK_UNSUPPORTED);
        return DWC_SSI_FLASH_RESET_SEQ_4W_CLK_UNSUPPORTED;
    } else {
        ERROR("SFDP reset sequence is unsupported\r\n");
        FATAL_ERR(DWC_SSI_FLASH_RESET_SEQ_UNSUPPORTED);
        return DWC_SSI_FLASH_RESET_SEQ_UNSUPPORTED;
    }

    return wait_for_flash_reset_done(legacy_status_poll_supported);
}
