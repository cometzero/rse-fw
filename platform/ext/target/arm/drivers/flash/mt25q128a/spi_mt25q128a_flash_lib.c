/*
 *
 * Copyright (c) 2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "spi_mt25q128a_flash_lib.h"
#include "spi_flash_commands.h"
#include "tfm_log.h"

#define DUMMY_VAL                       0xFF
#define MAX_PROGRAM_SIZE                256U
#define MAX_READ_SIZE                   256U
#define SR_IS_READY_MASK                0x01
#define FSR_IS_READY_MASK               0x80
#define FSR_IS_ERASE_ERR_MASK           0x20
#define FSR_IS_PROGRAM_ERR_MASK         0x10

#define MANUFACTURER_ID                 0x20
#define MEMORY_TYPE                     0xBB
#define MEMORY_CAPACITY                 0x21
#define DATA_WIDTH                      0x10

#define CONFIG_REG_VALUE                0xFB

#define BUFFER_SIZE                     (256U)

#define MIN(a, b) (((a) < (b)) ? (a) : (b))

static uint8_t send_buf[BUFFER_SIZE];
static uint8_t rcv_buf[BUFFER_SIZE];

/**
 * \brief Read a register from the SPI flash device.
 *
 * \details
 * Sends a command to the flash device and reads the corresponding register
 * value. Typically used for status or configuration registers.
 *
 * \param[in]  dev  Pointer to the SPI flash device structure.
 * \param[out] reg  Pointer to store the register value.
 * \param[in]  cmd  Command opcode to read the register.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 *
 * \note The function performs a blocking transfer and expects a valid buffer.
 */
static enum mt25q128a_error_t spi_flash_read_reg(struct spi_mt25q128a_dev_t* dev,
        uint32_t *reg, uint32_t cmd)
{
    enum axi_qspi_error_t ret;

    if (!reg) {
        return MT25Q128A_ERR_WRONG_ARGUMENT;
    }

    spi_set_std_mode(dev->controller);

    /* Read Flash Status Register */
    send_buf[0] = cmd;
    send_buf[1] = DUMMY_VAL;
    ret = spi_transfer_and_receive(dev->controller, send_buf, rcv_buf, 1, 1);
    if (ret != AXI_QSPI_ERR_NONE) {
        return ret;
    }

    *reg = rcv_buf[0] & 0xFF;

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Wait until the SPI flash device is ready for the next operation.
 *
 * \details
 * Polls the status register until the device indicates readiness. Logs
 * periodic status updates during long waits.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
static enum mt25q128a_error_t spi_flash_wait_for_ready(
        struct spi_mt25q128a_dev_t* dev)
{
    uint32_t flag_status_reg;
    enum mt25q128a_error_t ret;
    uint32_t counter = 0;
    spi_set_std_mode(dev->controller);

    while (1) {
        /* Get the status register */
        ret = spi_flash_read_reg(dev, &flag_status_reg, CMD_READ_FLAG_STATUS);
        if (ret != MT25Q128A_ERR_NONE) {
            return ret;
        }

        if ((flag_status_reg & FSR_IS_READY_MASK) == FSR_IS_READY_MASK) {
            break;
        }

        if ((counter % 1000) == 0) {
            INFO("%s: WAITING status reg 0x%x\n\r",
                    __func__, flag_status_reg);
            counter++;
        }
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Enter 4-byte addressing mode on the SPI flash device.
 *
 * \details
 * Sends the command to enable 4-byte address mode after ensuring the device
 * is ready.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
__attribute__((unused))
static enum mt25q128a_error_t spi_flash_enter_4byte(
        struct spi_mt25q128a_dev_t* dev)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;
    uint32_t flag_reg;


    spi_set_std_mode(dev->controller);

    ret = spi_flash_wait_for_ready(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    send_buf[0] = CMD_ENTER_4BYTE;
    qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, NULL, 1, 0);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    ret = spi_flash_wait_for_ready(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    ret = spi_flash_read_reg(dev, &flag_reg, CMD_READ_FLAG_STATUS);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    if ((flag_reg & 0x01) == 0) {
        ERROR("%s:4byte address mode not set, flag reg: 0x%x\n\r",
                          __func__,
                          flag_reg);
        return MT25Q128A_ERR_FLASH_CMD_FAILED;
    }
    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Enable write operations on the SPI flash device.
 *
 * \details
 * Sends the Write Enable command after waiting for the device to become ready.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
static enum mt25q128a_error_t spi_flash_write_enable(
        struct spi_mt25q128a_dev_t* dev)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;

    spi_set_std_mode(dev->controller);

    ret = spi_flash_wait_for_ready(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    send_buf[0] = CMD_WRITE_ENABLE;
    qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, NULL, 1, 0);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Identify and clear error flags in the SPI flash device.
 *
 * \details
 * Reads the flag status register and clears error flags if any match the
 * provided mask.
 *
 * \param[in] dev  Pointer to the SPI flash device structure.
 * \param[in] mask Bitmask representing error flags to check.
 *
 * \return MT25Q128A_ERR_NONE if no error, MT25Q128A_ERR_FLASH_CMD_FAILED if
 *         error was cleared, or other error codes on failure.
 */
static enum mt25q128a_error_t spi_flash_identify_and_clear_error(
                        struct spi_mt25q128a_dev_t* dev,
                        uint32_t mask)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;
    uint32_t flag_reg;

    spi_set_std_mode(dev->controller);

    ret = spi_flash_read_reg(dev, &flag_reg, CMD_READ_FLAG_STATUS);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    if ((flag_reg & mask) != 0) {
        ERROR("%s:error identified at mask %x\n\r",
                          __func__,
                          mask);
        send_buf[0] = CMD_CLEAR_FLAG_STATUS;
        send_buf[1] = 0xFF;
        qspi_ret = spi_transfer_and_receive(dev->controller,
                                            send_buf,
                                            NULL,
                                            2, 0);
        if (qspi_ret != AXI_QSPI_ERR_NONE) {
            return qspi_ret;
        }
        return MT25Q128A_ERR_FLASH_CMD_FAILED;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Erase the entire SPI flash chip.
 *
 * \details
 * Issues a bulk erase command and waits for completion. Verifies success by
 * checking error flags.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
enum mt25q128a_error_t spi_mt25q128a_erase_chip(struct spi_mt25q128a_dev_t* dev)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;

    if (!dev->is_initialized) {
        ERROR("%s: not initialized\n\r", __func__);
        return MT25Q128A_ERR_NOT_INITIALIZED;
    }

    spi_set_std_mode(dev->controller);
    ret = spi_flash_write_enable(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    send_buf[0] = CMD_BULK_ERASE;

    /* start erase */
    qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, NULL, 1, 0);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    /* wait for erase completion */
    ret = spi_flash_wait_for_ready(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    /* check for error */
    ret = spi_flash_identify_and_clear_error(dev, FSR_IS_ERASE_ERR_MASK);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Erase a sub-sector of the SPI flash device.
 *
 * \details
 * Sends the sub-sector erase command for the specified address and waits for
 * completion.
 *
 * \param[in] dev  Pointer to the SPI flash device structure.
 * \param[in] addr Address within the sector to erase.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
enum mt25q128a_error_t spi_mt25q128a_erase(struct spi_mt25q128a_dev_t* dev,
        uint32_t addr)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;

    if (!dev->is_initialized) {
        ERROR("%s: not initialized\n\r", __func__);
        return MT25Q128A_ERR_NOT_INITIALIZED;
    }
    spi_set_std_mode(dev->controller);

    ret = spi_flash_write_enable(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    send_buf[0] = CMD_SUB_SECTOR_ERASE_4BYTE;
    send_buf[1] = ((addr >>  24) & 0xFF);
    send_buf[2] = ((addr >>  16) & 0xFF);
    send_buf[3] = ((addr >>  8) & 0xFF);
    send_buf[4] = ((addr >>  0) & 0xFF);

    /* start erase */
    qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, NULL, 5, 0);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    /* wait for erase completion */
    ret = spi_flash_wait_for_ready(dev);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    /* check for error */
    ret = spi_flash_identify_and_clear_error(dev, FSR_IS_ERASE_ERR_MASK);
    if (ret != MT25Q128A_ERR_NONE) {
        return ret;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Program data into the SPI flash device.
 *
 * \details
 * Writes data in page-sized chunks, handling write enable and error checks
 * for each chunk.
 *
 * \param[in] dev   Pointer to the SPI flash device structure.
 * \param[in] addr  Start address for programming.
 * \param[in] data  Pointer to data buffer.
 * \param[in] cnt   Number of bytes to write.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
static enum mt25q128a_error_t spi_mt25q128a_program_data(
                                struct spi_mt25q128a_dev_t* dev, uint32_t addr,
                                const uint8_t *data, uint32_t cnt)
{
    enum mt25q128a_error_t ret;
    enum axi_qspi_error_t qspi_ret;
    uint32_t remaining_bytes = cnt;
    uint32_t current_data_index = 0;
    uint32_t current_addr = addr;
    uint32_t write_size;
    spi_set_std_mode(dev->controller);

    /*TODO: We need to correct and optimize the implementation so as to
    take care of sticky write */
    while (remaining_bytes) {

        /* write enable */
        ret = spi_flash_write_enable(dev);
        if (ret != MT25Q128A_ERR_NONE) {
            return ret;
        }

        /* prepare send buffer */
        send_buf[0] = CMD_PAGE_PROGRAM_4BYTE;
        send_buf[1] = ((current_addr >>  24) & 0xFF);
        send_buf[2] = ((current_addr >>  16) & 0xFF);
        send_buf[3] = ((current_addr >>  8) & 0xFF);
        send_buf[4] = ((current_addr >>  0) & 0xFF);

        if (remaining_bytes < (MAX_PROGRAM_SIZE - 5)) {
            write_size = remaining_bytes;
        } else {
            write_size = (MAX_PROGRAM_SIZE - 5);
        }
        for (int i = 0; i < write_size; i++) {
            send_buf[i+5] = data[current_data_index++];
        }

        /* start program */
        qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, NULL,
                write_size + 5, 0);
        if (qspi_ret != AXI_QSPI_ERR_NONE) {
            return qspi_ret;
        }
        /* wait for write completion */
        ret = spi_flash_wait_for_ready(dev);
        if (ret != MT25Q128A_ERR_NONE) {
            return ret;
        }
        /* check for error */
        ret = spi_flash_identify_and_clear_error(dev,
                FSR_IS_PROGRAM_ERR_MASK);
        if (ret != MT25Q128A_ERR_NONE) {
            return ret;
        }

        remaining_bytes -= write_size;
        current_addr += write_size;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Program data into the SPI flash device with alignment handling.
 *
 * \details
 * Ensures proper alignment for page programming and splits data into chunks
 * as needed.
 *
 * \param[in] dev   Pointer to the SPI flash device structure.
 * \param[in] addr  Start address for programming.
 * \param[in] data  Pointer to data buffer.
 * \param[in] cnt   Number of bytes to write.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
enum mt25q128a_error_t spi_mt25q128a_program(
                struct spi_mt25q128a_dev_t* dev, uint32_t addr,
                const uint8_t *data, uint32_t cnt)
{
    enum mt25q128a_error_t ret;
    uint32_t remaining_space;
    uint32_t current_addr = addr;
    uint8_t *current_data_ptr = (uint8_t*)data;
    uint32_t current_cnt = cnt;

    if (!dev->is_initialized) {
        ERROR("%s: not initialized\n\r", __func__);
        return MT25Q128A_ERR_NOT_INITIALIZED;
    }

    /* Is write alligned? */
    if ((addr % dev->program_unit) != 0) {
        return MT25Q128A_ERR_WRONG_ARGUMENT;
    }

    /* Check the limits */
    if ((addr + cnt) > (dev->total_sector_cnt * dev->sector_size)) {
        return MT25Q128A_ERR_WRONG_ARGUMENT;
    }

    if ((addr % MAX_PROGRAM_SIZE) != 0) {
        /* unaligned addr */
        remaining_space = MAX_PROGRAM_SIZE - (addr % MAX_PROGRAM_SIZE);
        if (cnt > remaining_space) {
            /* crossing the page boundary */
            /* first write the unaligned data to make addr aligned*/
            ret = spi_mt25q128a_program_data(dev,
                                            current_addr,
                                            current_data_ptr,
                                            remaining_space);
            if (ret != MT25Q128A_ERR_NONE) {
                return ret;
            }
            current_addr += remaining_space;
            current_data_ptr += remaining_space;
            current_cnt -= remaining_space;
        }
    }

    ret = spi_mt25q128a_program_data(dev, current_addr, current_data_ptr,
            current_cnt);

    return ret;
}

/**
 * \brief Read data from the SPI flash device.
 *
 * \details
 * Reads data in chunks using the Random Read command and copies it to the
 * provided buffer.
 *
 * \param[in]  dev   Pointer to the SPI flash device structure.
 * \param[in]  addr  Start address for reading.
 * \param[out] data  Pointer to buffer for storing read data.
 * \param[in]  cnt   Number of bytes to read.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
enum mt25q128a_error_t spi_mt25q128a_read(struct spi_mt25q128a_dev_t* dev,
                                        uint32_t addr,
                                        uint8_t *data, uint32_t cnt)
{
    enum axi_qspi_error_t qspi_ret;
    uint32_t remaining_bytes = cnt;
    uint32_t current_data_index = 0;
    uint32_t current_addr = addr;
    uint32_t read_size;

    if (!dev->is_initialized) {
        ERROR("%s: not initialized\n\r", __func__);
        return MT25Q128A_ERR_NOT_INITIALIZED;
    }

    /* Check the limits */
    if ((addr + cnt) > (dev->total_sector_cnt * dev->sector_size)) {
        INFO("addr=0x%x, cnt=%u, total_sector_cnt=%u, "
             "sector_size=%u\n\r", addr, cnt,
             dev->total_sector_cnt, dev->sector_size);
        return MT25Q128A_ERR_WRONG_ARGUMENT;
    }

    spi_set_std_mode(dev->controller);
    spi_set_quad_read_mode(dev->controller);
    while (remaining_bytes) {
        /* prepare send buffer */
        send_buf[0] = CMD_FAST_READ_144;
        send_buf[1] = ((current_addr >>  24) & 0xFF);
        send_buf[2] = ((current_addr >>  16) & 0xFF);
        send_buf[3] = ((current_addr >>  8) & 0xFF);
        send_buf[4] = ((current_addr >>  0) & 0xFF);

        read_size = MIN(MAX_READ_SIZE, remaining_bytes);

        /* start reading */
        qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, rcv_buf,
                5, read_size);
        if (qspi_ret != AXI_QSPI_ERR_NONE) {
            return qspi_ret;
        }
        /* copy data to user location */
        for (int i = 0; i < read_size; i += 4) {

            *((uint32_t *)&data[current_data_index]) =
                                                *((uint32_t *)&rcv_buf[i]);
            current_data_index += 4;
        }

        remaining_bytes -= read_size;
        current_addr += read_size;
    }

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Verify the manufacturer and device ID of the SPI flash.
 *
 * \details
 * Reads the ID register and compares it against expected values.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE if ID matches, error code otherwise.
 */
static enum mt25q128a_error_t spi_mt25q128a_verify_id(
                                struct spi_mt25q128a_dev_t* dev)
{
    enum axi_qspi_error_t qspi_ret;

    /* Read ID */
    send_buf[0] = CMD_READ_ID;
    for (int i = 1; i <= 4; i++) {
        send_buf[i] = DUMMY_VAL;
    }

    spi_set_std_mode(dev->controller);
    qspi_ret = spi_transfer_and_receive(dev->controller, send_buf, rcv_buf, 1, 4);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    if ((rcv_buf[0] != MANUFACTURER_ID) ||
        (rcv_buf[1] != MEMORY_TYPE)) {
            ERROR("ID miss-match %x-%x-%x-%x\n\r",
                         rcv_buf[0],
                         rcv_buf[1],
                         rcv_buf[2],
                         rcv_buf[3]);
            return MT25Q128A_ERR_WRONG_MEMORY;
    }
    INFO("ID register: %x-%x-%x-%x\n\r",
                 rcv_buf[0],
                 rcv_buf[1],
                 rcv_buf[2],
                 rcv_buf[3]);

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Initialize the SPI flash device.
 *
 * \details
 * Initializes the QSPI controller, verifies device ID, checks configuration
 * register, and enters 4-byte address mode.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 *
 * \return MT25Q128A_ERR_NONE on success, error code otherwise.
 */
enum mt25q128a_error_t spi_mt25q128a_initialize(struct spi_mt25q128a_dev_t* dev)
{
    enum axi_qspi_error_t qspi_ret;
    enum mt25q128a_error_t flash_ret;
    uint32_t reg;

    if (dev->is_initialized) {
        WARN("%s: already initialized\n\r", __func__);
        return MT25Q128A_ERR_NONE;
    }

    /* Initialize the QSPI controller */
    qspi_ret = axi_qspi_initialize(dev->controller);
    if (qspi_ret != AXI_QSPI_ERR_NONE) {
        return qspi_ret;
    }

    /* Verify device id */
    flash_ret = spi_mt25q128a_verify_id(dev);
    if (flash_ret != MT25Q128A_ERR_NONE) {
        return flash_ret;
    }

    /* Read Config Register */
    flash_ret = spi_flash_read_reg(dev, &reg, CMD_READ_VOLATILE_CONFIG);
    if (flash_ret != MT25Q128A_ERR_NONE) {
        return flash_ret;
    }

    if (reg != CONFIG_REG_VALUE) {
        ERROR("config register is not as expected: %x\n\r", reg);
        return MT25Q128A_ERR_WRONG_MEMORY;
    }
    INFO("Config register value : 0x%x\n\r", reg);

    dev->is_initialized = true;

    INFO("%s: SPI Flash Lib is initialized.\n\r", __func__);

    return MT25Q128A_ERR_NONE;
}

/**
 * \brief Uninitialize the SPI flash device.
 *
 * \details
 * Disables the QSPI controller and marks the device as uninitialized.
 *
 * \param[in] dev Pointer to the SPI flash device structure.
 */
void spi_mt25q128a_uninitialize(struct spi_mt25q128a_dev_t* dev)
{
    axi_qspi_uninitialize(dev->controller);
    dev->is_initialized = false;
}
