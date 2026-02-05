/*
 *
 * Copyright (c) 2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef SPI_MT25Q128A_FLASH_LIB_H
#define SPI_MT25Q128A_FLASH_LIB_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* MT25Q Flash Command Interface */
#define CMD_WRITE_ENABLE                0x06
#define CMD_RANDOM_READ                 0x13
#define CMD_FAST_READ                   0x0B
#define CMD_FAST_READ_144               0x6C
#define CMD_PAGE_PROGRAM                0x02
#define CMD_PAGE_PROGRAM_4BYTE          0x12
#define CMD_SECTOR_ERASE                0xD8
#define CMD_SUB_SECTOR_ERASE            0x20
#define CMD_SUB_SECTOR_ERASE_4BYTE      0x21
#define CMD_BULK_ERASE                  0xC7
#define CMD_READ_STATUSREG              0x05
#define CMD_READ_ID                     0x9E
#define CMD_WRITE_STATUSREG             0x01
#define CMD_READ_FLAG_STATUS            0x70
#define CMD_CLEAR_FLAG_STATUS           0x50
#define CMD_READ_VOLATILE_CONFIG        0x85
#define CMD_ENTER_4BYTE                 0xB7

/* MT25Q128A NOR FLASH SIZE */
#define MT25Q128A_FLASH_TOTAL_SIZE       (0x08000000)  /* 128 MB Nor Flash */
#define MT25Q128A_FLASH_SECTOR_SIZE      (0x00001000)  /* 4 KB Sub sector size*/
#define MT25Q128A_FLASH_PAGE_SIZE        (256U)        /* 256 B */
#define MT25Q128A_FLASH_PROGRAM_UNIT     (1U)          /* 1 B */

/**
 * \brief SPI Flash error enumeration types
 */
enum mt25q128a_error_t {
    MT25Q128A_ERR_NONE = 0,
    MT25Q128A_ERR_WRONG_ARGUMENT,
    MT25Q128A_ERR_NOT_INITIALIZED,
    MT25Q128A_ERR_WRONG_MEMORY,
    MT25Q128A_ERR_FLASH_CMD_FAILED,
    MT25Q128A_ERR_READ_IN_PROGRESS,
    MT25Q128A_ERR_WRITE_IN_PROGRESS
};

struct spi_mt25q128a_dev_t {
    void *controller; /* QSPI Flash Controller */
    uint32_t total_sector_cnt;
    uint32_t page_size;
    uint32_t sector_size;
    uint32_t program_unit;
    bool is_initialized;
};

static enum mt25q128a_error_t spi_flash_read_reg(struct spi_mt25q128a_dev_t* dev,
        uint32_t *reg, uint32_t cmd);
static enum mt25q128a_error_t spi_flash_wait_for_ready(
        struct spi_mt25q128a_dev_t* dev);
static enum mt25q128a_error_t spi_flash_enter_4byte(
        struct spi_mt25q128a_dev_t* dev);
static enum mt25q128a_error_t spi_flash_write_enable(
        struct spi_mt25q128a_dev_t* dev);
static enum mt25q128a_error_t spi_flash_identify_and_clear_error(
                        struct spi_mt25q128a_dev_t* dev,
                        uint32_t mask);
enum mt25q128a_error_t spi_mt25q128a_initialize(struct spi_mt25q128a_dev_t* dev);

void spi_mt25q128a_uninitialize(struct spi_mt25q128a_dev_t* dev);

enum mt25q128a_error_t spi_mt25q128a_erase(struct spi_mt25q128a_dev_t* dev,
                                         uint32_t addr);

enum mt25q128a_error_t spi_mt25q128a_erase_chip(struct spi_mt25q128a_dev_t* dev);

static enum mt25q128a_error_t spi_mt25q128a_program_data(
                                struct spi_mt25q128a_dev_t* dev, uint32_t addr,
                                const uint8_t *data, uint32_t cnt);
enum mt25q128a_error_t spi_mt25q128a_program(struct spi_mt25q128a_dev_t* dev,
                                           uint32_t addr,
                                           const uint8_t *data, uint32_t cnt);

enum mt25q128a_error_t spi_mt25q128a_read(struct spi_mt25q128a_dev_t* dev,
                                        uint32_t addr,
                                        uint8_t *data, uint32_t cnt);
static enum mt25q128a_error_t spi_mt25q128a_verify_id(
                                struct spi_mt25q128a_dev_t* dev);
enum mt25q128a_error_t spi_mt25q128a_initialize(struct spi_mt25q128a_dev_t* dev);
void spi_mt25q128a_uninitialize(struct spi_mt25q128a_dev_t* dev);
#ifdef __cplusplus
}
#endif

#endif /* SPI_MT25Q128A_FLASH_LIB_H */
