/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "scmi_common.h"
#include "scmi_comms_plat.h"
#include "scmi_hal_ext.h"
#include "scmi_power_domain_ext.h"

/**
 * \brief Handle a SCMI power domain protocol version response message.
 *
 * \param[in] msg  SCMI message
 * \param[out] version protocol verion
 * \return Error value as defined by scmi_comms_err_t.
 */
static scmi_comms_err_t scmi_handle_power_domain_protocol_version(
    struct scmi_message_t *msg, uint32_t *version)
{
    if (msg->payload_len != sizeof(struct scmi_pd_protocol_version_response_t)) {
        msg->payload_len = 0;
        return SCMI_COMMS_GENERIC_ERROR;
    }

    const struct scmi_pd_protocol_version_response_t *response =
        (const struct scmi_pd_protocol_version_response_t *)msg->payload;

    if (response->status != SCMI_STATUS_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }
    *version = response->version;

    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_comm_get_power_domain_version(uint32_t *version)
{
    if (version == NULL) {
        return SCMI_COMMS_INVALID_ARGUMENT;
    }
    scmi_comms_err_t err;
    scmi_protocol_err_t protocol_err;
    struct scmi_message_t msg;

    /* Ensure message is zero-initialized to avoid garbage values */
    memset(&msg, 0, sizeof(msg));

    protocol_err = scmi_message_power_domain_protocol_version(&msg);
    if (protocol_err != SCMI_PROTOCOL_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /* QVP CMN discovery and peripheral SRAM clearing take over 10 seconds. */
    err = transport_exchange(&msg, 30);
#else
    err = transport_send(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = transport_wait();
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = transport_receive(&msg);
#endif
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    return scmi_handle_power_domain_protocol_version(&msg, version);
}

/**
 * \brief Handle a SCMI system power set response message.
 *
 * \param[in,out] msg  SCMI message
 * \return Error value as defined by scmi_comms_err_t.
 */
static scmi_comms_err_t scmi_handle_power_domain_state_set(
    struct scmi_message_t *msg)
{
    if (msg->payload_len != sizeof(struct scmi_pd_power_state_set_response_t)) {
        msg->payload_len = 0;
        return SCMI_COMMS_GENERIC_ERROR;
    }

    const struct scmi_pd_power_state_set_response_t *response =
        (const struct scmi_pd_power_state_set_response_t *)msg->payload;

    if (response->status != SCMI_STATUS_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }

    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_comm_power_domain_state_set(uint32_t domain_id,
    uint32_t power_domain_state)
{
    scmi_comms_err_t err;
    scmi_protocol_err_t protocol_err;
    struct scmi_message_t msg;

    /* Ensure message is zero-initialized to avoid garbage values */
    memset(&msg, 0, sizeof(msg));

    protocol_err = scmi_message_power_domain_state_set(&msg, 0, domain_id, power_domain_state);
    if (protocol_err != SCMI_PROTOCOL_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }

    err = transport_send(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /* Wait a while then check the mhu mbx flag */
    scmi_hal_wait(SCMI_HAL_RESPONSE_WAIT_TIME);
#endif
    err = transport_wait();
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = transport_receive(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    return scmi_handle_power_domain_state_set(&msg);
}

/**
 * \brief Handle a SCMI power domain attributes response message.
 *
 * \param[in,out] msg  SCMI message
 * \return Error value as defined by scmi_comms_err_t.
 */
static scmi_comms_err_t scmi_handle_power_domain_attributes(
    struct scmi_message_t *msg, uint32_t *domain_attributes,
    uint8_t *domain_name)
{
    scmi_comms_err_t err;

    if (msg->payload_len != sizeof(struct scmi_pd_power_domain_attributes_response_t)) {
        msg->payload_len = 0;
        err = SCMI_COMMS_GENERIC_ERROR;
        return err;
    }

    const struct scmi_pd_power_domain_attributes_response_t *response =
        (const struct scmi_pd_power_domain_attributes_response_t *)msg->payload;

    if (response->status != SCMI_STATUS_SUCCESS) {
        err = SCMI_COMMS_GENERIC_ERROR;
        return err;
    }
    *domain_attributes = response->attributes;
    memcpy((char *)domain_name, (char *)response->name, SCMI_POWER_DOMAIN_NAME_LEN);
    domain_name[SCMI_POWER_DOMAIN_NAME_LEN-1] = 0;

    return SCMI_COMMS_SUCCESS;
}

/**
 * \brief Handle a power domain state get response message
 *
 * \param[in,out] msg SCMI message
 * \param[in,out] power_domain_state return the power domain state
 * \return scmi_comms_err_t
 */
static scmi_comms_err_t scmi_handle_power_domain_state_get(
    struct scmi_message_t *msg, uint32_t *power_domain_state)
{
    scmi_comms_err_t err;

    if (msg->payload_len != sizeof(struct scmi_pd_power_state_get_response_t)) {
        msg->payload_len = 0;
        err = SCMI_COMMS_GENERIC_ERROR;
        return err;
    }

    const struct scmi_pd_power_state_get_response_t *response =
        (const struct scmi_pd_power_state_get_response_t *)msg->payload;

    if (response->status != SCMI_STATUS_SUCCESS) {
        err = SCMI_COMMS_GENERIC_ERROR;
        return err;
    }
    *power_domain_state = response->power_state;
    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_comm_power_domain_attributes(uint32_t domain_id,
    uint32_t *domain_attributes, uint8_t *domain_name)
{
    if ((domain_attributes == NULL) || (domain_name == NULL)) {
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    scmi_comms_err_t err;
    scmi_protocol_err_t protocol_err;
    struct scmi_message_t msg;

    /* Ensure message is zero-initialized to avoid garbage values */
    memset(&msg, 0, sizeof(msg));

    protocol_err = scmi_message_power_domain_attributes(&msg, domain_id);
    if (protocol_err != SCMI_PROTOCOL_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }

    err = transport_send(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /* Wait a while then check the mhu mbx flag */
    scmi_hal_wait(SCMI_HAL_RESPONSE_WAIT_TIME);
#endif
    err = transport_wait();
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = transport_receive(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = scmi_handle_power_domain_attributes(&msg,
            domain_attributes,
            domain_name);

    return err;
}

scmi_comms_err_t scmi_comm_power_domain_state_get(uint32_t domain_id,
    uint32_t *power_domain_state)
{
    if (power_domain_state == NULL) {
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    scmi_comms_err_t err;
    scmi_protocol_err_t protocol_err;
    struct scmi_message_t msg;

    /* Ensure message is zero-initialized to avoid garbage values */
    memset(&msg, 0, sizeof(msg));

    protocol_err = scmi_message_power_domain_state_get(&msg, domain_id);
    if (protocol_err != SCMI_PROTOCOL_SUCCESS) {
        return SCMI_COMMS_GENERIC_ERROR;
    }

    err = transport_send(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /* Wait a while then check the mhu mbx flag */
    scmi_hal_wait(SCMI_HAL_RESPONSE_WAIT_TIME);
#endif
    err = transport_wait();
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    err = transport_receive(&msg);
    if (err != SCMI_COMMS_SUCCESS) {
        return err;
    }

    return scmi_handle_power_domain_state_get(&msg, power_domain_state);
}
