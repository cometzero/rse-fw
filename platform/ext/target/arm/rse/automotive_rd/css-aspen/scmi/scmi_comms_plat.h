/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 */

#ifndef __SCMI_COMMS_PLAT_H__
#define __SCMI_COMMS_PLAT_H__

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "scmi_common.h"
#include "scmi_comms.h"
#include "scmi_plat_defs.h"
#include "scmi_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TRANSPORT_BUFFER_MAX_LENGTH \
  (SI_SHARED_MEMORY_SIZE - offsetof(struct transport_buffer_t, message_header))

#define SCMI_MESSAGE_PAYLOAD_MAX_WORDS \
    ((TRANSPORT_BUFFER_MAX_LENGTH - sizeof(uint32_t)) / sizeof(uint32_t))

/**
 * \brief Init SCMI comm context.
 * \return Error value as defined by scmi_comms_err_t.
 */
scmi_comms_err_t scmi_comm_init(void);

/**
 * \brief Abort the last scmi comm transaction. It clears the internal
 * status/flags of the transport layers.
 */
void scmi_comm_abort(void);

/**
 * \brief Write a message from the local buffer to the shared memory and wait
 *        for a peer end acknowledge to read the message.
 *
 * \param[in] msg  SCMI message
 *
 * \return Error value as defined by scmi_comms_err_t.
 */
scmi_comms_err_t transport_send(const struct scmi_message_t *msg);

/**
 * \brief Read a message from the shared memory to the local buffer.
 *
 * \param[out] msg  SCMI message
 *
 * \return Error value as defined by scmi_comms_err_t.
 */
scmi_comms_err_t transport_receive(struct scmi_message_t *msg);

/**
 * \brief Wait for the SCMI platform response by reading doorbell register
 *  expected flag is set.
 * \return Error value as defined by scmi_comms_err_t.
 */
scmi_comms_err_t transport_wait(void);
#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
scmi_comms_err_t transport_exchange(struct scmi_message_t *msg, uint32_t timeout_s,
                                   bool startup_probe);
#endif

#ifdef __cplusplus
}
#endif

#endif /* __SCMI_COMMS_PLAT_H__ */
