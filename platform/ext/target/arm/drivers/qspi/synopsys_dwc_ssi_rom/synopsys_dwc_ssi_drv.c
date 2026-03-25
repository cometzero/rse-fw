#include "synopsys_dwc_ssi_drv.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NUM_CPU_CYCLES_1_MS                 750000

/*
 * TODO: Use Systick instead of manually
 * creating the delay. To be added after
 * testing
 */
/* mdelay() -> create delay in ms */
static void mdelay (uint32_t ms)
{
    volatile uint32_t i;
    while (ms) {
        for (i = 0; i < NUM_CPU_CYCLES_1_MS ; i++) {
            ;
        }
        ms--;
    }
}

void dwc_spi_initialize(void)
{
    uint32_t reg_map = DW_SPI_REG_S_BASE;
    uint32_t spicr0_mask = 0, spicr0_data = 0;
    uint32_t data_width = 8;

    /*
     * Initialize the DWC_SSI controller with the following configurations
     * bits_per_word     - Frame size of the packet
     * cpol_mode         - Clock polarity configuration parameter determining the
     inactive state of the serial clock(high/low)
     * cpha_mode         - Clock phase configuration parameter determining the
     clock edge for sampling and transmission of data
     * baud_rate_div     - The baud rate divisor for the SCLK based on the flash capability.
     * chip_sel          - Chip select of the MT25QU Flash memory connected
     * bit_clk_freq      - Bit rate clock frequency of the flash
     * rx_sample_dly     - Receiver sample delay to be added to controller sampling
     *                     to compensate for the flash transmission delay
     * smpl_edge         - The receive data sampling edge
     */

    /* Disable the controller before initializing
     * reg_map->ssienr
     */

    REG_MAP_SSIENR &= ~DW_SSIENR_SSIC_EN;

    /* reg_map->ctrlr0 */
    REG_MAP_CTRLR0 = (REG_MAP_CTRLR0 & ~DW_CRTLR0_INIT_REG_MASK) |
        DATA_PREP((data_width - 1), DW_CTRLR0_DFS_MASK, DW_CTRLR0_DFS_POS) |
        DATA_PREP(0, DW_CTRLR0_FRF_MASK, DW_CTRLR0_FRF_POS) |
        DATA_PREP(0, DW_CTRLR0_SCPOL_MASK, DW_CTRLR0_SCPOL_POS) |
        DATA_PREP(0, DW_CTRLR0_SCPH_MASK, DW_CTRLR0_SCPH_POS);

    /* Configure the SPI mode in the CTRLR0 register in the SPI_FRF field
     *    reg_map->ctrlr0
     */
    REG_MAP_CTRLR0 |= (REG_MAP_CTRLR0 & ~DW_CTRLR0_SPI_FRF_MASK) |
        DATA_PREP(DW_SPI_QUAD_MODE, DW_CTRLR0_SPI_FRF_MASK, DW_CTRLR0_SPI_FRF_POS);

    /* Update the TMOD bits in ctrl0 configuration register
     * reg_map->ctrlr0
     */
    REG_MAP_CTRLR0 |= (REG_MAP_CTRLR0 & ~DW_CTRLR0_TMOD_MASK) |
        DATA_PREP(CTRLR0_TMOD_RO, DW_CTRLR0_TMOD_MASK, DW_CTRLR0_TMOD_POS);

    /* Disable all interrupts for poll mode
     * reg_map->imr
     */
    REG_MAP_IMR = 0;

    /*
     * The frequency of the serial clock is given by
     * Fsclk_out = Fssi_clk/BAUDR,
     * where (BAUDR = {SCKDV*2})
     * Based on the BAUDR value the SCKDV bit fields is configured.
     * reg_map->baudr
     */
    REG_MAP_BAUDR = (REG_MAP_BAUDR & ~DW_BAUDR_SCKDV_DIV_MASK) |
        DATA_PREP((4/2), DW_BAUDR_SCKDV_DIV_MASK, DW_BAUDR_SCKDV_DIV_POS);

    /* Set the sample edge and the rx delay sample
     * reg_map->rx_sample_delay
     */
    REG_MAP_RX_SAMPLE_DELAY |= DW_RX_SAMPLE_DLY_NEG_EDGE_EN;
    REG_MAP_RX_SAMPLE_DELAY = (REG_MAP_RX_SAMPLE_DELAY & ~DW_RX_SAMPLE_DLY_MASK) |
        DATA_PREP(4, DW_RX_SAMPLE_DLY_MASK, DW_RX_SAMPLE_DLY_POS);

    /*
     * Address and Instruction transaction type in case of Enhanced mode only
     * The instruction and address can be sent in either Standard or Enhanced mode
     * The type of TT depends on the opcode to be sent
     *      TT0 - Instruction and address sent in Standard mode
     *      TT1 - Instruction in standard and address in Enhanced mode
     *      TT2 - Both instruction and address in Enhanced mode
     *      TT3 - Dual Octal mode, where instruction and address in octal mode
     *            data in dual octal mode
     *
     * reg_map->spi_ctrlr0
     */

    REG_MAP_SPI_CTRLR0 = (REG_MAP_SPI_CTRLR0 & ~DW_SPI_CTRLR0_TT_MASK) |
        DATA_PREP(DW_SSI_TRANS_TYPE_TT2, DW_SPI_CTRLR0_TT_MASK, DW_SPI_CTRLR0_TT_POS);

    /*
     * For enhanced mode the opcode, address and wait cycles can be
     * updated in the corresponding registers.
     */

    /* Update the instruction length */
    spicr0_mask |= DW_SPI_CTRLR0_INST_L_MASK;
    spicr0_data |= DATA_PREP((DW_SSI_OPCODE_LENGTH/4), DW_SPI_CTRLR0_INST_L_MASK, DW_SPI_CTRLR0_INST_L_POS);

    /* Update the address length
     * The address length mapping in SSI:
     *      0x0 (ADDR_L0): No Address
     *      0x1 (ADDR_L4): 4 bit Address length
     *      0x2 (ADDR_L8): 8 bit Address length
     *      :
     *      :
     *      0xf (ADDR_L60): 60 bit Address length
     */
    if (ADDR_LEN) {
        spicr0_mask |= DW_SPI_CTRLR0_ADDR_L_MASK;
        spicr0_data |= DATA_PREP(((ADDR_LEN * 8)/4), DW_SPI_CTRLR0_ADDR_L_MASK, DW_SPI_CTRLR0_ADDR_L_POS);
    }

    /* Update the wait cycles */
    if (QUAD_IO_FAST_READ_DUMMY_CYCLES) {
        spicr0_mask |= DW_SPI_CTRLR0_WAIT_CYCLES_MASK;
        spicr0_data |= DATA_PREP(QUAD_IO_FAST_READ_DUMMY_CYCLES, DW_SPI_CTRLR0_WAIT_CYCLES_MASK, DW_SPI_CTRLR0_WAIT_CYCLES_POS);
    }

    /*
     * Write all the configuration data into the register.
     * Also enabling clock stretch
     * reg_map->spi_ctrlr0
     */
    REG_MAP_SPI_CTRLR0 = (REG_MAP_SPI_CTRLR0 & ~spicr0_mask) |
        (spicr0_data | DW_SPI_CTRLR0_CLK_STRETCH_EN);

    while ((SSI_IS_BUSY(REG_MAP_SR)) && (!((REG_MAP_SR) & DW_SR_TFE_MASK))) {
        mdelay(1000);
    }

    /* Initialize the XIP mode of the controller */
    /*
     * Enable the support for Continuous XIP, Prefetch XIP
     * and XIP Instruction support in the controller
     * reg_map->spi_ctrlr0
     */

    REG_MAP_SPI_CTRLR0 |= DW_SPI_CTRLR0_XIP_PREFETCH_EN | DW_SPI_CTRLR0_XIP_CONT_XFER_EN |
        DW_SPI_CTRLR0_XIP_INST_EN;

    REG_MAP_INCE_INST = 0xc;
    REG_MAP_XIP_CTRL = 0xe;

    /* Configure the chip select
     * reg_map->ser
     */
    REG_MAP_SER = (1 << 0); //chip_select);

    /* Enable the DWC_SSI controller
     * reg_map->ssienr
     */
    REG_MAP_SSIENR |= DW_SSIENR_SSIC_EN;
}
