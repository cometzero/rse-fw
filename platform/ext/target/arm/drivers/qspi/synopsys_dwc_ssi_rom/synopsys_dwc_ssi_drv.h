#include <stdbool.h>
/** SSIENR DWC_ssi enable/disable register description (offset 0x08) */
#define DW_SSIENR_SSIC_EN                   0x00000001
#define DW_SPI_REG_S_BASE                   (0xAE000000 + 0x150B0000) /* Secure SnPS QSPI registers Base Address */

#define FLASH_REG_S_BASE                    (0xAE000000 + 0x150B0000)

#define REG_MAP_SSIENR *(uint32_t *)(reg_map + 0x8)
#define REG_MAP_CTRLR0 *(uint32_t *)(reg_map + 0x0)
#define REG_MAP_BAUDR  *(uint32_t *)(reg_map + 0x14)
#define REG_MAP_RX_SAMPLE_DELAY *(uint32_t *)(reg_map + 0xf0)
#define REG_MAP_SPI_CTRLR0 *(uint32_t *)(reg_map + 0xf4)
#define REG_MAP_IMR *(uint32_t *)(reg_map + 0x2c)
#define REG_MAP_SER *(uint32_t *)(reg_map + 0x10)
#define REG_MAP_DR *(uint32_t *)(reg_map + 0x60)
#define REG_MAP_SR *(uint32_t *)(reg_map + 0x28)
#define REG_MAP_XIP_CTRL *(uint32_t *)(reg_map + 0x108)
#define REG_MAP_INCE_INST *(uint32_t *)(reg_map + 0x100)

/** CTRLR0 DWC_ssi Configuration register description (offset 0x00) */
#define DW_CTRLR0_DFS_POS                   0U
#define DW_CTRLR0_DFS_MASK                  0x0000001F
#define DW_CTRLR0_FRF_POS                   6U
#define DW_CTRLR0_FRF_MASK                  0x000000C0
#define DW_CTRLR0_SCPH_POS                  8U
#define DW_CTRLR0_SCPH_MASK                 0x00000100
#define DW_CTRLR0_SCPOL_POS                 9U
#define DW_CTRLR0_SCPOL_MASK                0x00000200
#define DW_CTRLR0_TMOD_POS                  10U
#define DW_CTRLR0_TMOD_MASK                 0x00000C00
#define DW_CTRLR0_SPI_FRF_POS               22U
#define DW_CTRLR0_SPI_FRF_MASK              0x00C00000
#define DW_CRTLR0_INIT_REG_MASK             (DW_CTRLR0_DFS_MASK | DW_CTRLR0_FRF_MASK | \
                                            DW_CTRLR0_SCPOL_MASK | DW_CTRLR0_SCPH_MASK)
#define DATA_PREP(val, mask, pos) (((val) << pos) & (mask))

/** 4 BYTE address read/write commands */
#define READ_CMD_4_BYTE                         0x13U
#define FAST_READ_CMD_4_BYTE                    0x0CU
#define PAGE_PROGRAM_CMD_4_BYTE                 0x12U
#define QUAD_OUT_FAST_READ_CMD_4_BYTE           0x6CU
#define QUAD_IN_FAST_PROGRAM_CMD_4_BYTE         0x34U
#define QUAD_IO_FAST_READ_CMD_4_BYTE            0xECU
#define SUBSEC_ERASE_32KB_CMD_4_BYTE            0x5CU
#define SUBSEC_ERASE_4KB_CMD_4_BYTE             0x21U
#define SEC_ERASE_CMD_4_BYTE                    0xDCU

/** SPI_CTRLR0 DWC_ssi for enhanced spi register description (offset 0xf4) */
#define DW_SPI_CTRLR0_TT_POS                0U
#define DW_SPI_CTRLR0_TT_MASK               0x00000003
#define DW_SPI_CTRLR0_ADDR_L_POS            2U
#define DW_SPI_CTRLR0_ADDR_L_MASK           0x0000003C
#define DW_SPI_CTRLR0_INST_L_POS            8U
#define DW_SPI_CTRLR0_INST_L_MASK           0x00000300
#define DW_SPI_CTRLR0_WAIT_CYCLES_POS       11U
#define DW_SPI_CTRLR0_WAIT_CYCLES_MASK      0x0000F800
#define DW_SPI_CTRLR0_CLK_STRETCH_EN        0x40000000
#define DW_SPI_CTRLR0_XIP_MBL_POS           26U
#define DW_SPI_CTRLR0_XIP_MBL_MASK          0x0C000000
#define DW_SPI_CTRLR0_XIP_DFS_HC_POS        19U
#define DW_SPI_CTRLR0_XIP_DFS_HC_EN         0x00080000
#define DW_SPI_CTRLR0_XIP_MID_BIT_EN        0x00000080
#define DW_SPI_CTRLR0_XIP_CONT_XFER_EN      0x00200000
#define DW_SPI_CTRLR0_XIP_PREFETCH_EN       0x20000000
#define DW_SPI_CTRLR0_XIP_INST_EN           0x00100000

/** DWC_SSI configuration related macros */
#define DW_SSI_OPCODE_LENGTH                8U

#define ENTER_4_BYTE_ADDR_MODE_CMD              0xB7U

/** RX_SAMPLE_DELAY register description (offset 0xf0) */
#define DW_RX_SAMPLE_DLY_POS                0U
#define DW_RX_SAMPLE_DLY_MASK               0x000000FF
#define DW_RX_SAMPLE_DLY_NEG_EDGE_EN        0x00010000

/** DWC_SSI spi modes of operation specific macros */
#define DW_SSI_TRANS_TYPE_TT0               0U
#define DW_SSI_TRANS_TYPE_TT1               1U
#define DW_SSI_TRANS_TYPE_TT2               2U
#define DW_SSI_TRANS_TYPE_TT3               3U

#define DW_STANDARD_SPI_MODE                0U
#define DW_SPI_DUAL_MODE                    1U
#define DW_SPI_QUAD_MODE                    2U
#define DW_SPI_OCTAL_MODE                   3U
#define DW_SPI_DUAL_OCTAL_MODE              4U

/*
 * \brief MT25QU Flash Memory documentation defined values.
 */
#define FLASH_PAGE_SIZE     (256U)          /* 256B */
#define SUBSECTOR_4KB       (0x00001000U)   /* 4KB */
#define SUBSECTOR_32KB      (0x00008000U)   /* 32KB */
#define SECTOR_64KB         (0x00010000U)   /* 64KB */
#define ADDR_LEN            (4U)

#define QUAD_IO_FAST_READ_DUMMY_CYCLES          10U
/** SR DWC_ssi status register description (offset 0x28) */
#define DW_SR_BUSY_MASK                     0x00000001
#define DW_SR_TFE_MASK                      0x00000004
#define DW_SR_TFNF_MASK                     0x00000002

/** SSI Controller register helpers */
#define SSI_IS_ENABLED(word) (bool)((word) & DW_SSIENR_SSIC_EN)
#define SSI_IS_BUSY(word) (bool)((word) & DW_SR_BUSY_MASK)
#define SSI_CHECK_SPI_MODE(word) (((word) & DW_CTRLR0_SPI_FRF_MASK) >>  DW_CTRLR0_SPI_FRF_POS)
#define SSI_GET_DFS_VALUE(word) ((word) & DW_CTRLR0_DFS_MASK)
#define DATA_PREP(val, mask, pos) (((val) << pos) & (mask))
#define SSI_CHECK_XIP_DFS_EN(word) (((word) & DW_SPI_CTRLR0_XIP_DFS_HC_EN) >> DW_SPI_CTRLR0_XIP_DFS_HC_POS)

/** DWC_SSI transfer modes of operation */
#define CTRLR0_TMOD_TR                      0U  /* transmit and receive */
#define CTRLR0_TMOD_TO                      1U  /* transmit only */
#define CTRLR0_TMOD_RO                      2U  /* receive only */

void dwc_spi_initialize();

/** BAUDR DWC_ssi baud rate select register description (offset 0x14) */
#define DW_BAUDR_SCKDV_DIV_POS              1U
#define DW_BAUDR_SCKDV_DIV_MASK             0x0000FFFE
#define DW_SSI_BAUD_DIV_MIN                 2U
#define DW_SSI_BAUD_DIV_MAX                 65534U
