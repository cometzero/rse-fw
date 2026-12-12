/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 */

/*
 * Extension header for platform-specific or optional SCMI HAL features
 * that are not part of the generic HAL interface declared in scmi_hal.h.
 *
 * Only declare APIs here that are not already present in scmi_hal.h to avoid
 * duplication. This header must always include scmi_hal.h first.
 */

#ifndef __SCMI_HAL_EXT_H__
#define __SCMI_HAL_EXT_H__

#include "scmi_hal.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
#define SCMI_HAL_RESPONSE_WAIT_TIME 1000000
#endif /* SCMI_COMMS_FOR_BL2_POLLING_MODE */

/**
 * \brief Read the SCMI transport receiver doorbell value.
 *
 * \param[out] value  Pointer to store the doorbell value
 *
 * \return SCMI_COMMS_SUCCESS on success, SCMI_COMMS_HARDWARE_ERROR on failure.
 */
scmi_comms_err_t scmi_hal_doorbell_read(uint32_t *value);

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
/**
 * \brief Busy-wait for a period (time depends on instruction cycle).
 *
 * \param[in] cycles Number of cycles to wait.
 */
void scmi_hal_wait(uint32_t cycles);
uint64_t scmi_hal_counter_ticks(void);
#endif /* SCMI_COMMS_FOR_BL2_POLLING_MODE */

#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
/**
 * \brief Read a message from SCMI transport shared memory.
 *
 * \param[in] db_flag_bit  Doorbell flag bit indicating which memory page to
 * read from
 * \param[out] msg         Pointer to store the received message
 *
 * \return SCMI_COMMS_SUCCESS on success, error otherwise.
 */
scmi_comms_err_t scmi_hal_shared_memory_read(uint32_t db_flag_bit,
                                             struct scmi_message_t *msg);

#endif /* SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS */

#ifdef __cplusplus
}
#endif

#endif /* __SCMI_HAL_EXT_H__ */
