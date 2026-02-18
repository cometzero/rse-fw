#ifndef SYNOPSYS_DWC_SSI_CMD_H
#define SYNOPSYS_DWC_SSI_CMD_H

#include "synopsys_dwc_ssi_common.h"

// SFDP Command Macros
#define SFDP_HEADER_LEN             16
#define SFDP_BFPT_PAR_LEN           16
#define SFDP_BFPT_CMD_POS           11
#define SFDP_BFPT_DCYCLE_POS            10
#define SFDP_BFPT_QOFR_BIT_POS          2

#define SFDP_CONFIG_PARAM_CTRL0 ((1u << CTRLR0_SSI_IS_MST_BIT_POS) | (1u << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (1u << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_FRF_BIT_POS) | (0 << CTRLR0_CFS_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS))

#define SFDP_CONFIG_PARAM_SPI_CTRL0 ((0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS) | (8 << SPI_CTRLR0_WAIT_CYCLES_BIT_POS) | \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS))
#define SFDP_CMD                0x5A

// Fast Read Quad Output Command Macro
#define DWC_QUAD_CONFIG_CTRLR0_PARAMS ( (1u << CTRLR0_SSI_IS_MST_BIT_POS) | (1u << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (1u << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (2 << CTRLR0_SPI_FRF_BIT_POS) | (0 << CTRLR0_CFS_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x1f << CTRLR0_DFS_BIT_POS) )

#define DWC_QUAD_CONFIG_SPI_CTRLR0_PARAMS ((0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS)  |  \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS))


// Single Spi Cmd Macro
#define DWC_SINGLE_CONFIG_CTRL0_PARAMS  ( (1u << CTRLR0_SSI_IS_MST_BIT_POS) | (1u << CTRLR0_CLK_LOOP_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_S_EN_BIT_POS) | (1u << CTRLR0_SPI_HYPERBUS_EN_BIT_POS) | \
                (0 << CTRLR0_SPI_FRF_BIT_POS) | (0 << CTRLR0_CFS_BIT_POS) | \
                (0 << CTRLR0_SSTE_BIT_POS) | (0 << CTRLR0_SRL_BIT_POS) | (0 << CTRLR0_SLV_OE_BIT_POS) | \
                (2 << CTRLR0_TMOD_BIT_POS) | (0 << CTRLR0_SCPOL_BIT_POS) | (0 << CTRLR0_SCPH_BIT_POS) | \
                (0 << CTRLR0_FRF_BIT_POS) | (0x7 << CTRLR0_DFS_BIT_POS) )

#define DWC_SINGLE_CONFIG_SPI_CTRL0_PARAMS ( (0x0 << SPI_CTRLR0_RXDS_VL_EN_BIT_POS) | (0 << SPI_CTRLR0_WAIT_CYCLES_BIT_POS) | \
                (2 << SPI_CTRLR0_INST_L_BIT_POS) | (6 << SPI_CTRLR0_ADDR_L_BIT_POS) | \
                (0 << SPI_CTRLR0_TRANS_TYPE_BIT_POS) )

#define SINGLE_SPI_READ_CMD 0x3

// Function Prototype Declaration
static bool read_sfdp(void);
static bool flash_header_check_success(void);
static void dwc_ssi_single_read(uint32_t offs, uint8_t *data, uint32_t cnt);
static void dwc_ssi_quad_read(uint32_t offs, uint8_t *data, uint32_t cnt);
bool dwc_ssi_cmd_initialize(void);
void dwc_ssi_cmd_read(uint32_t offs, uint8_t *data, uint32_t cnt);

#endif // SYNOPSYS_DWC_SSI_CMD_H
