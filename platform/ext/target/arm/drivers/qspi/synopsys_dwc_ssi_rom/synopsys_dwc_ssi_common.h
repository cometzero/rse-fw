/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef SYNOPSYS_DWC_SSI_COMMON_H
#define SYNOPSYS_DWC_SSI_COMMON_H
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
#include "rse_expansion_base_address.h"
#include "rse_subplatform_expansion_regs.h"

#if TFM_UNIQUE_ERROR_CODES == 1
#include "error_codes_mapping.h"
#else
#define DWC_SSI_ROM_ERROR_BASE 0x1u
#endif /* TFM_UNIQUE_ERROR_CODES */

#ifdef __cplusplus
extern "C" {
#endif

enum dwc_ssi_error_t {
    DWC_SSI_FLASH_ERROR_NONE = 0x0,
    DWC_SSI_FLASH_CALIBRATE_RX_SAMPLE_DELAY_FAILED = DWC_SSI_ROM_ERROR_BASE,
    DWC_SSI_FLASH_GET_ENHV_CONFREG_BUSY_WAIT_TIMEOUT,
    DWC_SSI_FLASH_GET_ENHV_CONFREG_RXFLR_TIMEOUT,
    DWC_SSI_FLASH_HEADER_CHECK_CMD_TIMEOUT,
    DWC_SSI_FLASH_HEADER_CHECK_DATA_READ_TIMEOUT,
    DWC_SSI_FLASH_HEADER_CHECK_FAILED,
    DWC_SSI_FLASH_INITALIZE_FLASH_HEADER_CHECK_FAILED,
    DWC_SSI_FLASH_INITALIZE_INVALID_MODE_REQUESTED,
    DWC_SSI_FLASH_INITALIZE_QUAD_MODE_NOT_SUPPORTED,
    DWC_SSI_FLASH_JEDEC_ID_BUSY_WAIT_TIMEOUT,
    DWC_SSI_FLASH_JEDEC_ID_RXFLR_TIMEOUT,
    DWC_SSI_FLASH_QUAD_READ_CMD_TIMEOUT,
    DWC_SSI_FLASH_QUAD_READ_DATA_TIMEOUT,
    DWC_SSI_FLASH_READ_STATUS_BUSY_WAIT_TIMEOUT,
    DWC_SSI_FLASH_READ_STATUS_RXFLR_TIMEOUT,
    DWC_SSI_FLASH_RESET_SEQ_4W_CLK_UNSUPPORTED,
    DWC_SSI_FLASH_RESET_SEQ_UNSUPPORTED,
    DWC_SSI_FLASH_SFDP_PROBE_SIGNATURE_MISMATCH,
    DWC_SSI_FLASH_SFDP_READ_BYTES_RX_FIFO_TIMEOUT,
    DWC_SSI_FLASH_SFDP_READ_BYTES_TIMEOUT,
    DWC_SSI_FLASH_SFDP_READ_WITH_RXD_BUSY_WAIT_TIMEOUT,
    DWC_SSI_FLASH_SFDP_READ_WITH_RXD_RXFLR_TIMEOUT,
    DWC_SSI_FLASH_SFDP_READ_WITH_RXD_SIGNATURE_MISMATCH,
    DWC_SSI_FLASH_SFDP_SIGNATURE_MISMATCH,
    DWC_SSI_FLASH_SEND_WE_TIMEOUT,
    DWC_SSI_FLASH_SET_ENHV_CONFREG_TIMEOUT,
    DWC_SSI_FLASH_SINGLE_READ_CMD_TIMEOUT,
    DWC_SSI_FLASH_SINGLE_READ_DATA_TIMEOUT,
    DWC_SSI_FLASH_SINGLE_SPI_CMD_BUSY_WAIT_TIMEOUT,
    DWC_SSI_FLASH_STATUS_READ_TIMEOUT,
    DWC_SSI_FLASH_ERROR_FORCE_UINT_SIZE = UINT_MAX
};

typedef struct dwc_ssi_registers {
    uint32_t volatile ctrlr0;
    uint32_t volatile ctrlr1;
    uint32_t volatile ssienr;
    uint32_t volatile mwcr;
    uint32_t volatile ser;
    uint32_t volatile baudr;
    uint32_t volatile txftlr;
    uint32_t volatile rxftlr;
    uint32_t volatile txflr;
    uint32_t volatile rxflr;
    uint32_t volatile sr;
    uint32_t volatile imr;
    uint32_t volatile isr;
    uint32_t volatile risr;
    uint32_t volatile txeicr;
    uint32_t volatile rxoicr;
    uint32_t volatile rxuicr;
    uint32_t volatile msticr;
    uint32_t volatile icr;
    uint32_t volatile dmacr;
    uint32_t volatile dmatdlr;
    uint32_t volatile axiawlen;
    uint32_t volatile idr;
    uint32_t volatile ssic_version_id;
    uint32_t volatile dr[36];
    uint32_t volatile rx_sample_delay;
    uint32_t volatile spi_ctrlr0;
    uint32_t volatile ddr_drive_edge;
    uint32_t volatile xip_mode_bits;
    uint32_t volatile xip_incr_inst;
    uint32_t volatile xip_wrap_inst;
    uint32_t volatile xip_ctrl;
    uint32_t volatile xip_ser;
    uint32_t volatile xrxoicr;
    uint32_t volatile xip_cnt_time_out;
    uint32_t volatile spi_ctrlr1;
    uint32_t volatile spitecr;
    uint32_t volatile spidr;
    uint32_t volatile spiar;
    uint32_t volatile axiar0;
    uint32_t volatile axiar1;
    uint32_t volatile axiecr;
    uint32_t volatile donecr;
    uint32_t volatile reserved[2];
    uint32_t volatile xip_write_incr_inst;
    uint32_t volatile xip_write_wrap_inst;
    uint32_t volatile xip_write_ctrl;
} dwc_ssi_registers_t;

//CTRL0 Reg Bit Positions
#define CTRLR0_SSI_IS_MST_BIT_POS           (31)
#define CTRLR0_CLK_LOOP_EN_BIT_POS          (26)
#define CTRLR0_SPI_S_EN_BIT_POS             (25)
#define CTRLR0_SPI_HYPERBUS_EN_BIT_POS      (24)
#define CTRLR0_SPI_FRF_BIT_POS              (22)
#define CTRLR0_CFS_BIT_POS                  (16)
#define CTRLR0_SSTE_BIT_POS                 (14)
#define CTRLR0_SRL_BIT_POS                  (13)
#define CTRLR0_SLV_OE_BIT_POS               (12)
#define CTRLR0_TMOD_BIT_POS                 (10)
#define CTRLR0_SCPOL_BIT_POS                (9)
#define CTRLR0_SCPH_BIT_POS                 (8)
#define CTRLR0_FRF_BIT_POS                  (6)
#define CTRLR0_DFS_BIT_POS                  (0)

//SPI_CTRL0 Reg Bit Positions
#define SPI_CTRLR0_RXDS_VL_EN_BIT_POS       (23)
#define SPI_CTRLR0_WAIT_CYCLES_BIT_POS      (11)
#define SPI_CTRLR0_INST_L_BIT_POS           (8)
#define SPI_CTRLR0_ADDR_L_BIT_POS           (2)
#define SPI_CTRLR0_TRANS_TYPE_BIT_POS       (0)

//XIP_CTRL Reg Bit Positions
#define XIP_CTRL_CONT_XFER_EN_BIT_POS       (23)
#define XIP_CTRL_INST_EN_BIT_POS            (22)
#define XIP_CTRL_WAIT_CYCLES_BIT_POS        (13)
#define XIP_CTRL_INST_L_BIT_POS             (9)
#define XIP_CTRL_ADDR_L_BIT_POS             (4)
#define XIP_CTRL_TRANS_TYPE_BIT_POS         (2)
#define XIP_CTRL_FRF_BIT_POS                (0)
#define XIP_CTRL_DFS_HC_BIT_POS             (18)

//SR Reg Bit Positions
#define DWC_SSI_SR_BUSY_BIT_POS         (0x0)
#define DWC_SSI_SR_TFE_BIT_POS          (0x2)
#define DWC_SSI_SR_RFNE_BIT_POS         (0x3)

/* SR Reg MASK*/
#define SR_RFNE (0x08)
#define SR_TFE  (0x04)
#define SR_BUSY (0x01)

//TXFTLR Reg Bit Positions
#define TXFTLR_TXFTHR_BIT_POS           (16)

#define BAUDR_MIN                   (8)
#define RX_SAMPLE_DELAY_MAX         (32)
#define REGISTER_ENABLE             (0x1)
#define CS0_ENABLE             (0x1)
#define CS1_ENABLE             (0x2)
#define REGISTER_DISABLE            (0x0)

// Flash Meta Header
#define FLASH_HEADER_CHECK_SIZE       (4)
#define FLASH_HEADER_CHECK_ADDR      (508)


#define FLASH_GPT_MBR_SIGNATURE (0xAA550000)
#define FLASH_GPT_HEADER0       (0x20494645)
#define FLASH_GPT_HEADER1       (0x54524150)
#define FLASH_GPT_VERSION       (0x00010000)

#define DWC_SSI_TIMEOUT         UINT16_MAX

// SFDP Command Macros
#define SFDP_HEADER_LEN             (16)
#define SFDP_BFPT_PAR_LEN           (16)
#define SFDP_SIGNATURE_LEN          (4)
#define SFDP_BFPT_CMD_POS           (11)

#define SFDP_BFPT_DCYCLE_POS        (10)
#define SFDP_BFPT_DCYCLE_MASK       (0x1f)

#define SFDP_BFPT_QOFR_POS          (2)
#define SFDP_BFPT_QOFR_MASK         (0x40)

#define SFDP_BFPT_MODE_BITS_POS     (5)
#define SFDP_BFPT_MODE_BITS_MASK    (0xe0)

#define SFDP_BFPT_STATUS_DWORD      (14)
#define SFDP_BFPT_RESET_DWORD       (16)
#define SFDP_DWORD_SIZE             (4)
#define SFDP_BFPT_DWORD_OFFSET(dword) (((dword) - 1) * SFDP_DWORD_SIZE)

#define SFDP_BFPT_STATUS_LEGACY_POLL_MASK (1u << 2)

#define SFDP_BFPT_RESET_SEQ_BYTE_POS       (1)
#define SFDP_BFPT_RESET_SEQ_MASK           (0x3f)
#define SFDP_BFPT_RESET_SEQ_4W_8_CLK       (1u << 0)
#define SFDP_BFPT_RESET_SEQ_4W_10_CLK      (1u << 1)
#define SFDP_BFPT_RESET_SEQ_4W_16_CLK      (1u << 2)
#define SFDP_BFPT_RESET_SEQ_F0             (1u << 3)
#define SFDP_BFPT_RESET_SEQ_66_99          (1u << 4)
#define SFDP_BFPT_RESET_SEQ_EXIT_044_FIRST (1u << 5)

#define FLASH_STATUS_WIP_MASK      (0x01)
#define FLASH_RESET_WAIT_CYCLES    (10000)

#define SFDP_CONFIG_PARAM_CTRL0 ((1 << CTRLR0_SSI_IS_MST_BIT_POS) | (0 << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (0 << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_FRF_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS))

#define SFDP_CONFIG_PARAM_SPI_CTRL0 ((0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS) | (8 << SPI_CTRLR0_WAIT_CYCLES_BIT_POS) | \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS))

// Single Spi Cmd Macro
#define DWC_SINGLE_TX_CONFIG_CTRL0_PARAMS  ( (1 << CTRLR0_SSI_IS_MST_BIT_POS) | (0 << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (0 << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_FRF_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (1 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS) )

#define DWC_SINGLE_RX_CONFIG_CTRL0_PARAMS  ( (1 << CTRLR0_SSI_IS_MST_BIT_POS) | (0 << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (0 << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_FRF_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS) )

#define DWC_QUAD_RX_CONFIG_CTRL0_PARAMS  ( (1 << CTRLR0_SSI_IS_MST_BIT_POS) | (0 << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (0 << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (2 << CTRLR0_SPI_FRF_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS) )

#define DWC_SINGLE_TX_CONFIG_SPI_CTRL0_PARAMS ( (0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS) | (0 << SPI_CTRLR0_WAIT_CYCLES_BIT_POS) | \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (0 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS) )

#define DWC_SINGLE_CONFIG_SPI_CTRL0_PARAMS ( (0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS) | (0 << SPI_CTRLR0_WAIT_CYCLES_BIT_POS) | \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS) )
#define SFDP_CMD                0x5A
#define SFDP_SIGNATURE "SFDP"
#define SFDP_ADDR 0x00

#define FLASH_RESET_ENABLE_CMD     (0x66)
#define FLASH_RESET_CMD            (0x99)
#define FLASH_ALT_RESET_CMD        (0xF0)

#define DWC_SSI_CS0 1
#define DWC_SSI_CS1 2

#define QSPI0_XIP_MEMMAP_ADDR_OFFSET (0x08000000)

enum xip_modes {
    DWC_XIP_SINGLE_MODE,
    DWC_XIP_QUAD_MODE,
};

bool wait_for_tfe_and_busy(const char *fn_name);
bool wait_for_rxflr(const char *fn_name);
void disable_dwc_ssi(void);
void configure_ssi_for_transfer(uint32_t ctrlr0, uint32_t ctrlr1, uint32_t spi_ctrlr0, uint8_t txfthr);

// Function Prototypes for RX Sample Delay Caliberation
enum dwc_ssi_error_t read_sfdp_with_rxd(uint32_t rx_sample_delay_in, uint32_t baudr_in);
enum dwc_ssi_error_t calibrate_rx_sample_delay(uint32_t *rx_sample_delay_out, uint32_t *baudr_out);
enum dwc_ssi_error_t setup_rx_sample_delay_and_baudr(uint32_t *rx_sample_delay_out,
                                                     uint32_t *baudr_out);
enum dwc_ssi_error_t dwc_ssi_reset_flash_from_sfdp(uint8_t reset_seq,
                                                   bool legacy_status_poll_supported);

#endif //SYNOPSYS_DWC_SSI_COMMON_H
