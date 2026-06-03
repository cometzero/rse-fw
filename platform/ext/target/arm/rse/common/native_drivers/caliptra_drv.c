/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>
#include <stddef.h>
#include <string.h>

#include "caliptra_drv.h"
#include "caliptra_fuse_map.h"
#include "device_definition.h"
#include "lcm_drv.h"
#include "platform_base_address.h"
#include "platform_regs.h"

#define SKU_ENABLED_VALUE (0xAAAAAAAA)
#define CALIPTRA_SS_INIT_KICKSTART (0b1)
#define MAX_TIMEOUT_ITER (1000)
#define SYSCONFIG1_HAS_CALIPTRA (1 << 13)

#define CALIPTRA_WORD_PADDING_BYTES(len) \
    ((sizeof(uint32_t) - ((len) & (sizeof(uint32_t) - 1u))) & (sizeof(uint32_t) - 1u))

/* CALIPTRA_SS_STATUS_0.INIT_STAT bitfield macros */
#define SS_INIT_STAT_SHIFT (3)
#define SS_INIT_STAT_VALUE (0x7FF)
#define SS_INIT_STAT_MASK (SS_INIT_STAT_VALUE << SS_INIT_STAT_SHIFT)

/* MBOX_STATUS.FSM_PS bitfield macros */
#define MBOX_FSM_PS_SHIFT (6)
#define MBOX_FSM_PS_VALUE (0x7)

/* MBOX_STATUS.STATUS bitfield macros */
#define MBOX_STATUS_SHIFT (0)
#define MBOX_STATUS_VALUE (0xF)

/**
 * \brief Caliptra subsystem register map structure
 */
struct _caliptra_ss_reg_map_t {
    /** Offset: 0x0000 (RW) CALIPTRA_SS_RESET_CONTROL - Caliptra reset control register */
    volatile uint32_t reset_control;
    /** Offset: 0x0004 (RW) CALIPTRA_SS_CONTROL_0 - Control #0 register, controls init start */
    volatile uint32_t control_0;
    /** Offset: 0x0008 (RW) CALIPTRA_SS_BRKPOINT_CONTROL - Break point control register */
    volatile uint32_t brkpoint_control;
    /** Offset: 0x000C (RW) CALIPTRA_SS_GENERIC_CONTROL_WIRES_0 - Caliptra core generic control wires #0 register */
    volatile uint32_t generic_control_wires_0;
    /** Offset: 0x0010 (RW) CALIPTRA_SS_GENERIC_CONTROL_WIRES_1 - Caliptra core generic control wires #1 register */
    volatile uint32_t generic_control_wires_1;
    /** Offset: 0x0014–0x00FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_0[59];
    /** Offset: 0x0100 (RO) CALIPTRA_SS_STATUS_0 - Caliptra subsystem status register #0 */
    volatile const uint32_t status_0;
    /** Offset: 0x0104 (RO) CALIPTRA_SS_ZC_ERR_ADDRESS - Zero count error address register */
    volatile const uint32_t zc_err_address;
    /** Offset: 0x0108 (RO) CALIPTRA_SS_GENERIC_STATUS_WIRES_0 - Caliptra core generic wires status #0 register */
    volatile const uint32_t generic_status_wires_0;
    /** Offset: 0x010C (RO) CALIPTRA_SS_GENERIC_STATUS_WIRES_1 - Caliptra core generic wires status #1 register */
    volatile const uint32_t generic_status_wires_1;
    /** Offset: 0x0110–0x01FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_1[60];
    /** Offset: 0x0200 (RW) CALIPTRA_SS_VERIFIER_DATA - Verifier expected data register */
    volatile uint32_t verifier_data;
    /** Offset: 0x0204 (RW) CALIPTRA_SS_VERIFIER_ADDRESS - Verifier address to compare register */
    volatile uint32_t verifier_address;
    /** Offset: 0x0208 (RW) CALIPTRA_SS_VERIFIER_CTRL - Verifier control register */
    volatile uint32_t verifier_ctrl;
    /** Offset: 0x020C (RO) CALIPTRA_SS_VERIFIER_STATUS - Verifier status register */
    volatile const uint32_t verifier_status;
    /** Offset: 0x0210–0x02FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_2[60];
    /** Offset: 0x0300 (RW1C) CALIPTRA_SS_NOTIFICATION_STATUS - Notifications unit status register */
    volatile uint32_t notification_status;
    /** Offset: 0x0304 (RW) CALIPTRA_SS_INT_MASK - Notifications unit interrupt mask control register */
    volatile uint32_t int_mask;
    /** Offset: 0x0308 (RW) CALIPTRA_SS_ALARM_MASK - Notifications unit alarm mask control register */
    volatile uint32_t alarm_mask;
    /** Offset: 0x030C–0x03FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_3[61];
    /** Offset: 0x0400 (RO) CALIPTRA_SS_PARAM_STATUS_0 - Design Parameters status register #0 */
    volatile const uint32_t param_status_0;
    /** Offset: 0x0404 (RO) CALIPTRA_SS_PARAM_STATUS_1 - Design Parameters status register #1 */
    volatile const uint32_t param_status_1;
    /** Offset: 0x0408 (RO) CALIPTRA_SS_PARAM_STATUS_2 - Design Parameters status register #2 */
    volatile const uint32_t param_status_2;
    /** Offset: 0x040C (RO) CALIPTRA_SS_PARAM_STATUS_3 - Design Parameters status register #3 */
    volatile const uint32_t param_status_3;
    /** Offset: 0x0410 (RO) CALIPTRA_SS_PARAM_STATUS_4 - Design Parameters status register #4 */
    volatile const uint32_t param_status_4;
    /** Offset: 0x0414–0x07FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_4[251];
    /** Offset: 0x0800 (RW) CALIPTRA_SS_OBF_KEY_SEL - Caliptra obfuscation key select register */
    volatile uint32_t obf_key_sel;
    /** Offset: 0x0804 (RW) CALIPTRA_SS_SKU_EN - Caliptra SKU enable register */
    volatile uint32_t sku_en;
    /** Offset: 0x0808 (RW) CALIPTRA_SS_ENTROPY_SRC_SEL - Entropy source select register */
    volatile uint32_t entropy_src_sel;
    /** Offset: 0x080C–0x0FEC (RAZ/WI) Reserved */
    volatile uint32_t reserved_5[497];
    /** Offset: 0x0FD0 (RO) PIDR4 - Peripheral ID 4 */
    volatile const uint32_t pidr4;
    /** Offset: 0x0FD4–0x0FDC (RAZ/WI) Reserved */
    volatile uint32_t reserved_6[3];
    /** Offset: 0x0FE0 (RO) PIDR0 - Peripheral ID 0 */
    volatile const uint32_t pidr0;
    /** Offset: 0x0FE4 (RO) PIDR1 - Peripheral ID 1 */
    volatile const uint32_t pidr1;
    /** Offset: 0x0FE8 (RO) PIDR2 - Peripheral ID 2 */
    volatile const uint32_t pidr2;
    /** Offset: 0x0FEC (RO) PIDR3 - Peripheral ID 3 */
    volatile const uint32_t pidr3;
    /** Offset: 0x0FF0 (RO) CIDR0 - Component ID 0 */
    volatile const uint32_t cidr0;
    /** Offset: 0x0FF4 (RO) CIDR1 - Component ID 1 */
    volatile const uint32_t cidr1;
    /** Offset: 0x0FF8 (RO) CIDR2 - Component ID 2 */
    volatile const uint32_t cidr2;
    /** Offset: 0x0FFC (RO) CIDR3 - Component ID 3 */
    volatile const uint32_t cidr3;
};

/**
 * \brief Caliptra mailbox register map structure
 */
struct _caliptra_mailbox_reg_map_t {
    /** Offset: 0x0000 (RO) mbox_lock - Mailbox lock register for mailbox access */
    volatile const uint32_t lock;
    /** Offset: 0x0004 (RO) mbox_user - Stores the AXI USER that locked the mailbox */
    volatile const uint32_t user;
    /** Offset: 0x0008 (RW) mbox_cmd - Command requested for data in mailbox */
    volatile uint32_t cmd;
    /** Offset: 0x000C (RW) mbox_dlen - Data length for mailbox access in bytes */
    volatile uint32_t dlen;
    /** Offset: 0x0010 (RW) mbox_datain - Data in register, write the next data to mailbox */
    volatile uint32_t datain;
    /** Offset: 0x0014 (RO) mbox_dataout - Data out register, read the next data from mailbox */
    volatile const uint32_t dataout;
    /** Offset: 0x0018 (RW) mbox_execute - Mailbox execute register indicates to receiver that the sender is done */
    volatile uint32_t execute;
    /** Offset: 0x001C (R/RW) mbox_status - Status of the mailbox command */
    volatile uint32_t status;
    /** Offset: 0x0020 (RW) mbox_unlock - Capability for uC only to force unlock the mailbox */
    volatile uint32_t unlock;
    /** Offset: 0x0024 (RO) tap_mode - Capability for uC to enable TAP logic to respond to mailbox commands */
    volatile const uint32_t tap_mode;
    /** Offset: 0x0028–0x0FFF (RAZ/WI) Reserved */
    volatile uint32_t reserved[1014];
};

/**
 * \brief Caliptra SoC IFC register map structure
 */
struct _caliptra_soc_ifc_reg_map_t {
    /** Offset: 0x0000–0x0FFF Not yet used by RSE */
    volatile uint32_t unmapped[1024];
};

/**
 * \brief Caliptra core register map structure
 */
struct _caliptra_core_reg_map_t {
    /** Offset: 0x0000 Caliptra mailbox registers */
    volatile struct _caliptra_mailbox_reg_map_t mailbox;
    /** Offset: 0x1000 Caliptra SoC IFC registers */
    volatile struct _caliptra_soc_ifc_reg_map_t soc_ifc;
};

/* fsm_ps bitfield values of mbox_status register */
enum mbox_fsm_state_t {
    MBOX_IDLE         = 0x0,  /* Mailbox is idle */
    MBOX_RDY_FOR_CMD  = 0x1,  /* Mailbox is waiting for command */
    MBOX_RDY_FOR_DLEN = 0x3,  /* Mailbox is waiting for data length */
    MBOX_RDY_FOR_DATA = 0x2,  /* Mailbox is ready for data */
    MBOX_EXECUTE_UC   = 0x6,  /* Mailbox has data for uC */
    MBOX_EXECUTE_SOC  = 0x4,  /* Mailbox has data for SoC */
    MBOX_ERROR        = 0x7,  /* Mailbox protocol error detected */

    MBOX_MAX = UINT32_MAX
};

/* status bitfield values of mbox_status register */
enum mbox_status_e {
    CMD_BUSY     = 0x0,     /* Still processing */
    DATA_READY   = 0x1,     /* Response bytes are available to read */
    CMD_COMPLETE = 0x2,     /* Finished successfully (response is read) */
    CMD_FAILURE  = 0x3,     /* Finished with failure */

    MBOX_STATUS_MAX = UINT32_MAX
};

/* Direction of the mmio data access */
enum caliptra_mmio_dir {
    CALIPTRA_MMIO_WRITE,  /* RSE -> Caliptra (datain) */
    CALIPTRA_MMIO_READ,   /* Caliptra -> RSE (dataout) */

    CALIPTRA_MMIO_MAX = UINT32_MAX
};

/*
 * \brief Perform word-wise MMIO transfer between CPU memory and mailbox register.
 *
 * \param[in]    reg            Pointer to 32-bit mailbox register (datain or dataout)
 * \param[inout] buf            Buffer used as source (WRITE) or destination (READ)
 * \param[in]    byte_count     Number of bytes to transfer
 * \param[in]    dir            Transfer direction (CALIPTRA_MMIO_WRITE or CALIPTRA_MMIO_READ)
 *
 * \return None
 *
 * \note The function performs only 32-bit MMIO accesses to ensure proper
 *       mailbox pointer advancement.
 *       For WRITE operations, remaining bytes (if any) are packed into a
 *       final 32-bit word and zero-filled.
 *       For READ operations, a full 32-bit word is read and only the
 *       required number of bytes are extracted.
 *       The function assumes reg is a valid MMIO address.
 */
static void caliptra_mmio_transfer(volatile uint32_t *reg,
                        uint8_t *buf,
                        size_t byte_count,
                        enum caliptra_mmio_dir dir)
{
    const size_t WORD = sizeof(uint32_t);

    if (byte_count == 0) {
        return;
    }

    switch (dir) {
    case CALIPTRA_MMIO_WRITE:
        for (size_t offset = 0; offset < byte_count; offset += WORD) {
            uint32_t w = 0;

            size_t chunk = byte_count - offset;
            if (chunk > WORD) {
                chunk = WORD;
            }

            memcpy(&w, &buf[offset], chunk);
            *reg = w;
        }
        break;

    case CALIPTRA_MMIO_READ:
        for (size_t offset = 0; offset < byte_count; offset += WORD) {
            uint32_t w = *reg;

            size_t chunk = byte_count - offset;
            if (chunk > WORD) {
                chunk = WORD;
            }

            memcpy(&buf[offset], &w, chunk);
        }
        break;

    default:
        /* Should not be reached */
        assert(0);
        return;
    }
}

/*
 * \brief Calculate mailbox checksum for a command or response payload.
 *
 * \param[in] cmd         Command identifier whose bytes are included in the checksum
 *                        (set to 0 when validating a response)
 * \param[in] data        Pointer to payload buffer
 * \param[in] data_len    Number of payload bytes
 *
 * \return 32-bit checksum value such that the 32-bit sum of:
 *         (command bytes + payload bytes + checksum) equals 0 (mod 2^32)
 *
 * \note The checksum is computed as the two's complement of the byte-wise
 *       sum of:
 *         - All 4 bytes of the command word
 *         - All payload bytes (0 .. data_len-1)
 *       The payload buffer must NOT include the checksum field itself.
 */
static uint32_t calculate_checksum(uint32_t cmd, uint8_t *data, size_t data_len)
{
    uint32_t sum = 0;

    /* Sum command code bytes */
    sum += (uint8_t)(cmd >> 0);
    sum += (uint8_t)(cmd >> 8);
    sum += (uint8_t)(cmd >> 16);
    sum += (uint8_t)(cmd >> 24);

    /* Sum all message bytes except checksum fields at the beginning */
    for (size_t i = 0; i < data_len; i++) {
        sum += data[i];
    }

    /* Overall sum wraps to 0 */
    return (uint32_t)(0u - sum);
}

enum caliptra_error_t caliptra_is_available(struct caliptra_dev_t *caliptra_dev, bool *is_enabled)
{
    enum lcm_error_t err = LCM_ERROR_NONE;
    const struct rse_sysinfo_t *rse_sysinfo = (const struct rse_sysinfo_t *)RSE_SYSINFO_BASE_S;
    uint32_t caliptra_sku_enable;

    if ((caliptra_dev == NULL) || (is_enabled == NULL)) {
        return CALIPTRA_ERROR_ISAVAILABLE_INVALID_ARGUMENT;
    }

    err = lcm_otp_read(&LCM_DEV_S, CALIPTRA_OTP_SKU_ENABLE_OFFSET,
                       sizeof(uint32_t),
                       (uint8_t *)(&caliptra_sku_enable));

    if (err != LCM_ERROR_NONE) {
        return (enum caliptra_error_t) err;
    }

    /* Check if Caliptra is available in the system */
    *is_enabled = (rse_sysinfo->sys_config1 & SYSCONFIG1_HAS_CALIPTRA) &&
        (caliptra_sku_enable == SKU_ENABLED_VALUE);


    return CALIPTRA_ERROR_NONE;
}

bool caliptra_is_initialized(struct caliptra_dev_t *caliptra_dev)
{
    if (caliptra_dev == NULL) {
        return false;
    }

    return caliptra_dev->is_initialized;
}

enum caliptra_error_t caliptra_init(struct caliptra_dev_t *caliptra_dev)
{
    struct _caliptra_ss_reg_map_t *p_caliptra = NULL;
    uint32_t timeout = MAX_TIMEOUT_ITER;

    if (caliptra_dev == NULL) {
        return CALIPTRA_ERROR_INIT_INVALID_ARGUMENT;
    }

    p_caliptra = (struct _caliptra_ss_reg_map_t *)caliptra_dev->cfg->ss_base;

    /* If everything went properly, let's kickstart Caliptra and wait for init_fsm */
    p_caliptra->control_0 = CALIPTRA_SS_INIT_KICKSTART;

    while ((p_caliptra->status_0 & SS_INIT_STAT_MASK) != SS_INIT_STAT_MASK) {
        if (--timeout == 0) {
                return CALIPTRA_ERROR_INIT_TIMEOUT;
        }
    }

    caliptra_dev->is_initialized = true;
    return CALIPTRA_ERROR_NONE;
}

enum caliptra_error_t caliptra_mailbox_send_cmd(struct caliptra_dev_t *dev,
                                                uint32_t cmd, uint8_t *datain, size_t datain_len,
                                                uint8_t *dataout, size_t *dataout_len)
{
    struct _caliptra_core_reg_map_t *p_caliptra = NULL;
    enum caliptra_error_t err;
    uint32_t checksum  = 0;
    uint32_t timeout = 0;
    uint32_t initial_mbox_fsm_ps = 0;

    if ((dev == NULL) || (datain == NULL) || (dataout == NULL) || (dataout_len == NULL)) {
        return CALIPTRA_ERROR_SEND_CMD_INVALID_ARGUMENT;
    }

    p_caliptra = (struct _caliptra_core_reg_map_t *)dev->cfg->core_base;

    if (dev->is_initialized == false) {
        return CALIPTRA_ERROR_SEND_CMD_NOT_INITIALIZED;
    }

    initial_mbox_fsm_ps = (p_caliptra->mailbox.status >> MBOX_FSM_PS_SHIFT) & MBOX_FSM_PS_VALUE;

    if ((initial_mbox_fsm_ps != MBOX_IDLE) &&
        (initial_mbox_fsm_ps != MBOX_RDY_FOR_CMD)) {
        return CALIPTRA_ERROR_MAILBOX_BUSY;
    }

    /* Read LOCK register */
    if (p_caliptra->mailbox.lock) {
        return CALIPTRA_ERROR_MAILBOX_LOCKED;
    }

    /* Write COMMAND register */
    p_caliptra->mailbox.cmd = cmd;

    timeout = MAX_TIMEOUT_ITER;
    while (((p_caliptra->mailbox.status >> MBOX_FSM_PS_SHIFT) & MBOX_FSM_PS_VALUE)
           != MBOX_RDY_FOR_DLEN) {
        if (--timeout == 0) {
                err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_COMMAND_TIMEOUT;
                goto exit;
        }
    }

    /* Write DLEN register */
    p_caliptra->mailbox.dlen = sizeof(uint32_t) + datain_len +
                               CALIPTRA_WORD_PADDING_BYTES(datain_len);

    timeout = MAX_TIMEOUT_ITER;
    while (((p_caliptra->mailbox.status >> MBOX_FSM_PS_SHIFT) & MBOX_FSM_PS_VALUE)
           != MBOX_RDY_FOR_DATA) {
        if (--timeout == 0) {
                err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_DLEN_TIMEOUT;
                goto exit;
        }
    }

    /* Write DATAIN register, including checksum */
    p_caliptra->mailbox.datain = calculate_checksum(cmd, datain, datain_len);
    caliptra_mmio_transfer(&p_caliptra->mailbox.datain, datain, datain_len, CALIPTRA_MMIO_WRITE);

    /* Write EXECUTE register */
    p_caliptra->mailbox.execute = 1;

    timeout = MAX_TIMEOUT_ITER;
    while (((p_caliptra->mailbox.status >> MBOX_STATUS_SHIFT) & MBOX_STATUS_VALUE) == CMD_BUSY) {
        if (--timeout == 0) {
                err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_EXECUTE_TIMEOUT;
                goto exit;
        }
    }

    switch ((p_caliptra->mailbox.status >> MBOX_STATUS_SHIFT) & MBOX_STATUS_VALUE) {
    case DATA_READY:
        /* Returned response must contain at least a checksum */
        if (p_caliptra->mailbox.dlen < sizeof(uint32_t)) {
            err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_MALFORMED_RESPONSE;
            goto exit;
        }

        /* The output buffer is too small */
        if ((p_caliptra->mailbox.dlen - sizeof(uint32_t)) > *dataout_len) {
            err = CALIPTRA_ERROR_MAILBOX_INSUFFICIENT_BUFFER;
            goto exit;
        }

        /* Remove checksum from the response */
        *dataout_len = p_caliptra->mailbox.dlen - sizeof(uint32_t);
        checksum = p_caliptra->mailbox.dataout;

        caliptra_mmio_transfer((uint32_t *)&p_caliptra->mailbox.dataout, dataout, *dataout_len,
                                CALIPTRA_MMIO_READ);

        /* Calculate checksum only for the response payload bytes */
        if (checksum != calculate_checksum(0, dataout, *dataout_len)) {
            /* Do not leak sensitive data */
            /* FIXME: overwrite secret data with random values using LFSR */
            memset(dataout, 0, *dataout_len);
            *dataout_len = 0;
            err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRONG_CHECKSUM;
            goto exit;
        }

        err = CALIPTRA_ERROR_NONE;
        break;
    case CMD_COMPLETE:
        err = CALIPTRA_ERROR_NONE;
        break;
    case CMD_FAILURE:
        *dataout_len = p_caliptra->mailbox.dlen;
        caliptra_mmio_transfer((uint32_t *)&p_caliptra->mailbox.dataout, dataout, *dataout_len,
                                CALIPTRA_MMIO_READ);
        err = CALIPTRA_ERROR_MAILBOX_FAILED_COMMAND;
        goto exit;
    default:
        /* Do not leak sensitive data */
        /* FIXME: overwrite secret data with random values using LFSR */
        memset(dataout, 0, *dataout_len);
        *dataout_len = 0;
        err = CALIPTRA_ERROR_MAILBOX_UNEXPECTED;
        goto exit;
    };

    /* Clear execute bit after reading dlen data */
    p_caliptra->mailbox.execute = 0;
    return err;

exit:
    p_caliptra->mailbox.execute = 0;

    /* Try graceful recovery, but unlock by force if needed */
    timeout = MAX_TIMEOUT_ITER;
    while (((p_caliptra->mailbox.status >> MBOX_FSM_PS_SHIFT) & MBOX_FSM_PS_VALUE) != MBOX_IDLE) {
        if (--timeout == 0) {
                p_caliptra->mailbox.unlock = 1;
                err = CALIPTRA_ERROR_MAILBOX_SEND_CMD_FORCED_UNLOCK_TIMEOUT;
                break;
        }
    }

    return err;
}
