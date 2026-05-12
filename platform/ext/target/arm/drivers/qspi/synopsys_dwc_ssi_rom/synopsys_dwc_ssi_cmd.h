/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef SYNOPSYS_DWC_SSI_CMD_H
#define SYNOPSYS_DWC_SSI_CMD_H

#include "synopsys_dwc_ssi_common.h"

// Fast Read Quad Output Command Macro
#define DWC_QUAD_CONFIG_CTRLR0_PARAMS ( (1 << CTRLR0_SSI_IS_MST_BIT_POS) | (0 << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (0 << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (2 << CTRLR0_SPI_FRF_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x1f << CTRLR0_DFS_BIT_POS) )

#define DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS ((0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS)  |  \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS))



#define SINGLE_SPI_READ_CMD        (0x03)
#define FLASH_READ_STATUS_CMD      (0x05)

/**
 * \brief Initialize DWC SSI controller for specified XIP mode
 *
 * \param[in] single_or_quad_mode XIP mode (single or quad)
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_cmd_initialize(enum xip_modes single_or_quad_mode);

/**
 * \brief Read data from flash using quad SPI mode
 *
 * \param[in] offs Offset address in flash
 * \param[out] data Pointer to buffer for read data
 * \param[in] cnt Number of bytes to read
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_quad_read(uint32_t offs, uint8_t *data, uint32_t cnt);

/**
 * \brief Read data from flash using single SPI mode
 *
 * \param[in] offs Offset address in flash
 * \param[out] data Pointer to buffer for read data
 * \param[in] cnt Number of bytes to read
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_single_read(uint32_t offs, uint8_t *data, uint32_t cnt);

/**
 * \brief Read data from flash using the SFDP-discovered SPI mode (quad/single)
 *
 * \param[in] offs Offset address in flash
 * \param[out] data Pointer to buffer for read data
 * \param[in] cnt Number of bytes to read
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_cmd_read(uint32_t offs, uint8_t *data, uint32_t cnt);

/**
 * \brief Send single SPI command to flash device
 *
 * \param[in] cmd Command byte to send
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_single_spi_cmd(uint8_t cmd);

/**
 * \brief Read flash device status register
 *
 * \param[out] status Pointer to buffer for status value
 *
 * \return DWC SSI error status
 */
enum dwc_ssi_error_t dwc_ssi_read_flash_status(uint8_t *status);

#endif // SYNOPSYS_DWC_SSI_CMD_H
