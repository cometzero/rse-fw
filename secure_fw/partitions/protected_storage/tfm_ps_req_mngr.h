/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TFM_PS_REQ_MNGR_H__
#define __TFM_PS_REQ_MNGR_H__

#include <stddef.h>

#include "psa/client.h"
#include "psa/protected_storage.h"
#include "psa/service.h"

#ifdef ALIASED_ITS_PARTITION_IS_BEING_BUILT
#include "alias_ps_partition_rename.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Handles a Protected Storage set (write/create) service request.
 *
 * \param[in] msg  PSA message for the request.
 *
 * \note Expected iovec layout:
 *       - invec[0]: psa_storage_uid_t uid (msg->in_size[0] == sizeof(uid))
 *       - invec[1]: asset data (msg->in_size[1] bytes)
 *       - invec[2]: psa_storage_create_flags_t create_flags
 *                  (msg->in_size[2] == sizeof(create_flags))
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t.
 *
 * \retval PSA_ERROR_PROGRAMMER_ERROR  The message iovec sizes are invalid or
 *                                    the input arguments could not be read.
 *
 * \see tfm_ps_set() for additional possible return values.
 */
psa_status_t tfm_ps_set_req(const psa_msg_t *msg);

/**
 * \brief Handles a Protected Storage get (read) service request.
 *
 * \param[in] msg  PSA message for the request.
 *
 * \note Expected iovec layout:
 *       - invec[0]: psa_storage_uid_t uid (msg->in_size[0] == sizeof(uid))
 *       - invec[1]: uint32_t data_offset (msg->in_size[1] == sizeof(uint32_t))
 *       - outvec[0]: output buffer for asset data (msg->out_size[0] bytes)
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t.
 *
 * \retval PSA_ERROR_PROGRAMMER_ERROR  The message iovec sizes are invalid or
 *                                    the input arguments could not be read.
 *
 * \see tfm_ps_get() for additional possible return values.
 */
psa_status_t tfm_ps_get_req(const psa_msg_t *msg);

/**
 * \brief Handles a Protected Storage get_info (metadata) service request.
 *
 * \param[in] msg  PSA message for the request.
 *
 * \note Expected iovec layout:
 *       - invec[0]: psa_storage_uid_t uid (msg->in_size[0] == sizeof(uid))
 *       - outvec[0]: struct psa_storage_info_t info
 *                    (msg->out_size[0] == sizeof(struct psa_storage_info_t))
 *
 * \note On success, the \c info structure is written to outvec[0].
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t.
 *
 * \retval PSA_ERROR_PROGRAMMER_ERROR  The message iovec sizes are invalid or
 *                                    the input arguments could not be read.
 *
 * \see tfm_ps_get_info() for additional possible return values.
 */
psa_status_t tfm_ps_get_info_req(const psa_msg_t *msg);

/**
 * \brief Handles a Protected Storage remove (delete) service request.
 *
 * \param[in] msg  PSA message for the request.
 *
 * \note Expected iovec layout:
 *       - invec[0]: psa_storage_uid_t uid (msg->in_size[0] == sizeof(uid))
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t.
 *
 * \retval PSA_ERROR_PROGRAMMER_ERROR  The message iovec sizes are invalid or
 *                                    the input arguments could not be read.
 *
 * \see tfm_ps_remove() for additional possible return values.
 */
psa_status_t tfm_ps_remove_req(const psa_msg_t *msg);

/**
 * \brief Takes an input buffer containing asset data and writes
 *        its contents to the client iovec
 *
 * \param[in]  in_data Pointer to the buffer data will read from.
 * \param[in]  size    The amount of data to read.
 *
 *
 */
void ps_req_mngr_write_asset_data(const uint8_t *in_data,
                                  uint32_t size);

/**
 * \brief Writes the asset data of a client iovec onto an output buffer
 *
 * \param[out] out_data  Pointer to the buffer data will be written to.
 * \param[in]  size      The amount of data to write.
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t
 *
 */
psa_status_t ps_req_mngr_read_asset_data(uint8_t *out_data, uint32_t size);

#ifdef __cplusplus
}
#endif

#endif /* __TFM_PS_REQ_MNGR_H__ */
