#ifndef SYNOPSYS_DWC_SSI_COMMON_H
#define SYNOPSYS_DWC_SSI_COMMON_H

#define RSE_LSIO_BASE_ADD               0xAE000000

#define LSIO_QBASE_ADD              0x150B0000
#define RSE_LSIO_QBASE_ADD          (RSE_LSIO_BASE_ADD + LSIO_QBASE_ADD)

#define LSIO_QPAD_ADD               (0x15040000 + 0x94)
#define RSE_LSIO_QPAD_ADD           (RSE_LSIO_BASE_ADD + LSIO_QPAD_ADD)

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

typedef struct qspi_pad_registers {
    uint32_t volatile qspi_flash_clk;
    uint32_t volatile qspi_flash_cs0;
    uint32_t volatile qspi_flash_cs1;
    uint32_t volatile qspi_flash_data0;
    uint32_t volatile qspi_flash_data1;
    uint32_t volatile qspi_flash_data2;
    uint32_t volatile qspi_flash_data3;
} boot_qspi_pad_registers_t;

//QspiPad Reg Bit Positions
#define QSPI_FLASH_RXEN_BIT_POS     0
#define QSPI_FLASH_TXEN_BIT_POS     1
#define QSPI_FLASH_DRV_BIT_POS      8
#define QSPI_FLASH_PUEN_BIT_POS     16
#define QSPI_FLASH_PDEN_BIT_POS     20
#define QSPI_FLASH_SMTN_BIT_POS     24

#define QSPI_FLASH_RXEN_SHIFT       0x1 << QSPI_FLASH_RXEN_BIT_POS
#define QSPI_FLASH_TXEN_SHIFT       0x1 << QSPI_FLASH_TXEN_BIT_POS
#define QSPI_FLASH_DRV_SHIFT        0x7 << QSPI_FLASH_DRV_BIT_POS
#define QSPI_FLASH_PUEN_SHIFT       0x1 << QSPI_FLASH_PUEN_BIT_POS
#define QSPI_FLASH_PDEN_SHIFT       0x1 << QSPI_FLASH_PDEN_BIT_POS
#define QSPI_FLASH_SMTN_SHIFT       0x1 << QSPI_FLASH_SMTN_BIT_POS

#define QSPI_FLASH_DATA_PAD_CONFIG  (QSPI_FLASH_PUEN_SHIFT | QSPI_FLASH_DRV_SHIFT | QSPI_FLASH_TXEN_SHIFT | QSPI_FLASH_RXEN_SHIFT)
#define QSPI_FLASH_CS_PAD_CONFIG    (QSPI_FLASH_PUEN_SHIFT | QSPI_FLASH_DRV_SHIFT | QSPI_FLASH_TXEN_SHIFT)
#define QSPI_FLASH_CLK_PAD_CONFIG   (QSPI_FLASH_PUEN_SHIFT | QSPI_FLASH_DRV_SHIFT | QSPI_FLASH_TXEN_SHIFT)

#define QSPI_FLASH_DEFAULT_PAD_CONFIG   0x700
//CTRL0 Reg Bit Positions
#define CTRLR0_SSI_IS_MST_BIT_POS           31
#define CTRLR0_CLK_LOOP_EN_BIT_POS          26
#define CTRLR0_SPI_S_EN_BIT_POS             25
#define CTRLR0_SPI_HYPERBUS_EN_BIT_POS      24
#define CTRLR0_SPI_FRF_BIT_POS              22
#define CTRLR0_CFS_BIT_POS                  16
#define CTRLR0_SSTE_BIT_POS                 14
#define CTRLR0_SRL_BIT_POS                  13
#define CTRLR0_SLV_OE_BIT_POS               12
#define CTRLR0_TMOD_BIT_POS                 10
#define CTRLR0_SCPOL_BIT_POS                9
#define CTRLR0_SCPH_BIT_POS                 8
#define CTRLR0_FRF_BIT_POS                  6
#define CTRLR0_DFS_BIT_POS                  0

//SPI_CTRL0 Reg Bit Positions
#define SPI_CTRLR0_RXDS_VL_EN_BIT_POS       23
#define SPI_CTRLR0_WAIT_CYCLES_BIT_POS      11
#define SPI_CTRLR0_INST_L_BIT_POS           8
#define SPI_CTRLR0_ADDR_L_BIT_POS           2
#define SPI_CTRLR0_TRANS_TYPE_BIT_POS       0

//XIP_CTRL Reg Bit Positions
#define XIP_CTRL_CONT_XFER_EN_BIT_POS       23
#define XIP_CTRL_INST_EN_BIT_POS            22
#define XIP_CTRL_WAIT_CYCLES_BIT_POS        13
#define XIP_CTRL_INST_L_BIT_POS             9
#define XIP_CTRL_ADDR_L_BIT_POS             4
#define XIP_CTRL_TRANS_TYPE_BIT_POS         2
#define XIP_CTRL_FRF_BIT_POS                0
#define XIP_CTRL_DFS_HC_BIT_POS             18

//SR Reg Bit Positions
#define DWC_SSI_SR_BUSY_BIT_POS         0x0
#define DWC_SSI_SR_TFE_BIT_POS          0x2

//TXFTLR Reg Bit Positions
#define TXFTLR_TXFTHR_BIT_POS           16

#define SCKDV_MAX                   0x2
#define REGISTER_ENABLE             0x1
#define REGISTER_DISABLE            0x0

// Flash Meta Header
#define FLASH_HEADER_CHECK_SIZE       4
#define FLASH_HEADER_CHECK_ADDR      508


#define FLASH_GPT_MBR_SIGNATURE 0xAA550000
#define FLASH_GPT_HEADER0       0x20494645
#define FLASH_GPT_HEADER1       0x54524150
#define FLASH_GPT_VERSION       0x00010000

static bool is_flash_sfdp_compliant = false;
static bool is_flash_header_check_success = false;

static inline void configure_gpio_pad_off(void)
{
    volatile boot_qspi_pad_registers_t* qspi_pad = (boot_qspi_pad_registers_t *)RSE_LSIO_QPAD_ADD;
    qspi_pad->qspi_flash_clk = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_cs0 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_cs1 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_data0 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_data1 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_data2 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
    qspi_pad->qspi_flash_data3 = QSPI_FLASH_DEFAULT_PAD_CONFIG;
}

static inline void configure_gpio_pad_on(void)
{
    volatile boot_qspi_pad_registers_t* qspi_pad = (boot_qspi_pad_registers_t *)RSE_LSIO_QPAD_ADD;
    if(qspi_pad->qspi_flash_clk != QSPI_FLASH_CLK_PAD_CONFIG)
        qspi_pad->qspi_flash_clk = QSPI_FLASH_CLK_PAD_CONFIG;

    if(qspi_pad->qspi_flash_cs0 != QSPI_FLASH_CS_PAD_CONFIG)
        qspi_pad->qspi_flash_cs0 = QSPI_FLASH_CS_PAD_CONFIG;

    if(qspi_pad->qspi_flash_cs1 != QSPI_FLASH_CS_PAD_CONFIG)
        qspi_pad->qspi_flash_cs1 = QSPI_FLASH_CS_PAD_CONFIG;

    if(qspi_pad->qspi_flash_data0 != QSPI_FLASH_DATA_PAD_CONFIG)
        qspi_pad->qspi_flash_data0 = QSPI_FLASH_DATA_PAD_CONFIG;

    if(qspi_pad->qspi_flash_data1 != QSPI_FLASH_DATA_PAD_CONFIG)
        qspi_pad->qspi_flash_data1 = QSPI_FLASH_DATA_PAD_CONFIG;

    if(qspi_pad->qspi_flash_data2 != QSPI_FLASH_DATA_PAD_CONFIG)
        qspi_pad->qspi_flash_data2 = QSPI_FLASH_DATA_PAD_CONFIG;

    if(qspi_pad->qspi_flash_data3 != QSPI_FLASH_DATA_PAD_CONFIG)
        qspi_pad->qspi_flash_data3 = QSPI_FLASH_DATA_PAD_CONFIG;
}
#endif //SYNOPSYS_DWC_SSI_COMMON_H
