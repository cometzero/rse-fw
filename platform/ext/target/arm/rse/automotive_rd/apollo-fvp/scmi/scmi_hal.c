/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 */

#include "device_definition.h"
#include "host_atu_base_address.h"
#include "scmi_common.h"
#include "scmi_comms.h"
#include "scmi_plat_defs.h"
#include "scmi_hal_ext.h"
#include "scmi_plat_log.h"
#include "scmi_protocol.h"
#include "protocols/scmi_system_power.h"

#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
#include "config_tfm_target.h"
#include "device_definition.h"
#include "mhu_v3_x.h"
#include "rse_image_load_util.h"
#include "tfm_hal_device_header.h"
#include "tfm_hal_platform.h"
#include "tfm_hal_spm_logdev.h"

#include <stdbool.h>
#include <string.h>
#endif

/* This file implements the SCMI HAL functions from both scmi_hal.h and scmi_hal_ext.h */

/* This section provides the implementation of common scmi_hal.h */
scmi_comms_err_t scmi_hal_shared_memory_init(void)
{
#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /*
     * ATU initalizes the shared memory region during boot-time. This
     * is only necessary for BL2.
     */
    enum atu_error_t err;

    err = atu_rse_map_addr_to_log_addr(&ATU_LIB_S,
                                       HOST_RSE_SI_SSRAM_ATU_PHYS_BASE,
                                       HOST_RSE_SI_SSRAM_ATU_BASE_S,
                                       HOST_RSE_SI_SSRAM_ATU_SIZE,
                                       ATU_ENCODE_ATTRIBUTES_SECURE_PAS);
    if (err != ATU_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    SCMI_PLAT_LOG_DBG("Shared memory initialized");
#endif /* SCMI_COMMS_FOR_BL2_POLLING_MODE */

    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_hal_doorbell_init(void)
{
    enum mhu_v3_x_error_t mhuv3_err;
    uint8_t ch;
    uint8_t num_ch;

    /* Init sender */
    mhuv3_err = mhu_v3_x_driver_init(&MHU_RSE_TO_SI_CL0_DEV);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        SCMI_PLAT_LOG_ERR("RSE to SI CL0 MHU driver init failed: %d", (int)mhuv3_err);
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    /* Read the number of doorbell channels implemented in the MHU Sender */
    mhuv3_err = mhu_v3_x_get_num_channel_implemented(
        &MHU_RSE_TO_SI_CL0_DEV, MHU_V3_X_CHANNEL_TYPE_DBCH, &num_ch);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        SCMI_PLAT_LOG_ERR("RSE to SI CL0 MHU get channels failed: %d", (int)mhuv3_err);
        return SCMI_COMMS_HARDWARE_ERROR;
    }
    if (num_ch == 0) {
        SCMI_PLAT_LOG_ERR("RSE to SI CL0 MHU has no doorbell channels");
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    /* Init receiver */
    mhuv3_err = mhu_v3_x_driver_init(&MHU_SI_CL0_TO_RSE_DEV);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        SCMI_PLAT_LOG_ERR("SI CL0 to RSE MHU driver init failed: %d", (int)mhuv3_err);
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    /* Read the number of doorbell channels implemented in the MHU Receiver */
    mhuv3_err = mhu_v3_x_get_num_channel_implemented(
        &MHU_SI_CL0_TO_RSE_DEV, MHU_V3_X_CHANNEL_TYPE_DBCH, &num_ch);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        SCMI_PLAT_LOG_ERR("SI CL0 to RSE MHU get channels failed: %d", (int)mhuv3_err);
        return SCMI_COMMS_HARDWARE_ERROR;
    }
    if (num_ch == 0) {
        SCMI_PLAT_LOG_ERR("SI CL0 to RSE MHU has no doorbell channels");
        return SCMI_COMMS_HARDWARE_ERROR;
    }

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
    /* Mask all channels of receiver because we are working in polling mode */
    for (ch = 0; ch < num_ch; ch++) {
        mhuv3_err = mhu_v3_x_doorbell_mask_set(&MHU_SI_CL0_TO_RSE_DEV, ch, UINT32_MAX);
        if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
            return SCMI_COMMS_HARDWARE_ERROR;
        }
    }
#endif /* SCMI_COMMS_FOR_BL2_POLLING_MODE */

#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
    /* Clear the mask for notifying doorbell channel */
    mhuv3_err = mhu_v3_x_doorbell_mask_clear(
        &MHU_SI_CL0_TO_RSE_DEV, SI_MHU_DOORBELL_CHANNEL, UINT32_MAX);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    /* Set masks for other doorbell channels */
    for (ch = 0; ch < num_ch; ch++) {
        if (ch == SI_MHU_DOORBELL_CHANNEL) {
            continue;
        }
        mhuv3_err = mhu_v3_x_doorbell_mask_set(&MHU_SI_CL0_TO_RSE_DEV, ch, UINT32_MAX);
        if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
            return SCMI_COMMS_HARDWARE_ERROR;
        }
    }

    /* Enable channel interrupt for doorbell */
    mhuv3_err = mhu_v3_x_channel_interrupt_enable(&MHU_SI_CL0_TO_RSE_DEV,
                                                  SI_MHU_DOORBELL_CHANNEL,
                                                  MHU_V3_X_CHANNEL_TYPE_DBCH);
    if (mhuv3_err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    SCMI_PLAT_LOG_DBG("SI CL0 MHU doorbell channel interrupt enabled");
#endif /* SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS */

    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_hal_doorbell_ring(void)
{
    enum mhu_v3_x_error_t err;

    err = mhu_v3_x_doorbell_write(&MHU_RSE_TO_SI_CL0_DEV, SI_MHU_DOORBELL_CHANNEL,
                                SI_MHU_COMMAND_PBX_FLAG);
    if (err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_hal_doorbell_clear(void)
{
    enum mhu_v3_x_error_t err;
    uint32_t ch_val = 0;
#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
    uint32_t valid_signals = (SI_MHU_COMMAND_MBX_FLAG |
                              SI_MHU_NOTIFIER_MBX_FLAG |
                              SI_MHU_WARM_ACK_MBX_FLAG);
#else
    uint32_t valid_signals = (SI_MHU_COMMAND_MBX_FLAG);
#endif

    err = mhu_v3_x_doorbell_read(&MHU_SI_CL0_TO_RSE_DEV, SI_MHU_DOORBELL_CHANNEL, &ch_val);
    if (err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    err = mhu_v3_x_doorbell_clear(&MHU_SI_CL0_TO_RSE_DEV, SI_MHU_DOORBELL_CHANNEL, ch_val);
    if (err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    if ((ch_val & ~valid_signals) != 0) {
        SCMI_PLAT_LOG_ERR("Unknown doorbell flag detected");
        return SCMI_COMMS_HARDWARE_ERROR;
    }
    return SCMI_COMMS_SUCCESS;
}

#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS

/*
 * Notify SCP (SI_CL0) that AP BL2 image reloading has completed.
 * This writes a small token into the NOTIFIER SRAM page and rings the
 * corresponding MHU doorbell bit so SCP transport can see it.
 */
static scmi_comms_err_t scmi_hal_notify_warm_reset_ready(void)
{
    enum mhu_v3_x_error_t err;

    SCMI_PLAT_LOG_INF("Warm reset notify: signalling doorbell to SCP");

    err = mhu_v3_x_doorbell_write(&MHU_RSE_TO_SI_CL0_DEV,
                                  SI_MHU_DOORBELL_CHANNEL,
                                  SI_MHU_WARM_ACK_PBX_FLAG);
    if (err != MHU_V_3_X_ERR_NONE) {
        SCMI_PLAT_LOG_ERR("Warm reset notify: doorbell write failed: %d",
                          (int)err);
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    return SCMI_COMMS_SUCCESS;
}

int32_t scmi_hal_sys_power_state(uint32_t agent_id, uint32_t flags, uint32_t system_state)
{
    SCMI_PLAT_LOG_DBG("Power state notification received");

    /* Check if flags parameter is a valid value. */
    if (flags > SCMI_SYS_POWER_STATE_FLAGS_GRACEFUL_MASK) {
        SCMI_PLAT_LOG_ERR("Incorrect flag value");
        return SCMI_STATUS_INVALID_PARAMETERS;
    }

    /* Check if a graceful power state transition is requested */
    if ((flags & SCMI_SYS_POWER_STATE_FLAGS_GRACEFUL_MASK)) {
        SCMI_PLAT_LOG_DBG("Graceful system power state transition requested");
    } else {
        SCMI_PLAT_LOG_DBG("Forceful system power state transition requested");
    }

    /* Check system state change has occurred. */
    /* Note: Power up state is included for coverage but is treated */
    /* as an unsupported command in RSE runtime. */
    switch (system_state) {
    case SCMI_SYS_POWER_STATE_SHUTDOWN:
        SCMI_PLAT_LOG_NOT("System shutdown complete");
        while (1) {
            __WFI();
        }
        break;
    case SCMI_SYS_POWER_STATE_COLD_RESET:
        SCMI_PLAT_LOG_NOT("Resetting system");
        tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);
        break;
    case SCMI_SYS_POWER_STATE_WARM_RESET:
        rse_load_ap_bl2_image();
        scmi_hal_shared_memory_init();
        if (scmi_hal_notify_warm_reset_ready() != SCMI_COMMS_SUCCESS) {
            SCMI_PLAT_LOG_ERR("Warm reset notify: failed to signal SCP");
        } else {
            SCMI_PLAT_LOG_NOT("Resetting system (warm) finished");
        }
        break;
    case SCMI_SYS_POWER_STATE_SUSPEND:
        /*
         * AP suspend does not suspend the always-on RSE. This is an
         * advisory notification, not a request to reload AP firmware or
         * reinitialise the retained SCMI transport. SCP owns the power
         * transition and wake sequencing; receiving this notification
         * does not establish that AP power-off has completed.
         */
        SCMI_PLAT_LOG_INF("AP suspend notification received; RSE remains active");
        break;
    case SCMI_SYS_POWER_STATE_POWER_UP:
    default:
        SCMI_PLAT_LOG_ERR("Unsupported command");
        return SCMI_STATUS_NOT_SUPPORTED;
    }

    return SCMI_STATUS_SUCCESS;
}

scmi_comms_err_t
scmi_hal_init_sequence_flags(scmi_init_sequence_flags_t *init_flags)
{
    *init_flags = SCMI_INIT_SEQ_FLAG_IRQ_EN;
    return SCMI_COMMS_SUCCESS;
}

scmi_comms_err_t scmi_hal_init_sequence_hook(bool *hook_done)
{
    /** do nothing in the hook */
    *hook_done = true;
    return SCMI_COMMS_SUCCESS;
}

#endif /* SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS */

/* This section provides the implementation of platform specific scmi_hal_ext.h */

scmi_comms_err_t scmi_hal_doorbell_read(uint32_t *value)
{
    enum mhu_v3_x_error_t err;

    if (value == NULL) {
        SCMI_PLAT_LOG_ERR("Doorbell read: NULL pointer");
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    err = mhu_v3_x_doorbell_read(&MHU_SI_CL0_TO_RSE_DEV, SI_MHU_DOORBELL_CHANNEL, value);
    if (err != MHU_V_3_X_ERR_NONE) {
        return SCMI_COMMS_HARDWARE_ERROR;
    }

    return SCMI_COMMS_SUCCESS;
}

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE
void scmi_hal_wait(uint32_t cycles)
{
    volatile uint32_t n = cycles;

    while (n) {
        n--;
    }
}
#endif /* SCMI_COMMS_FOR_BL2_POLLING_MODE */

#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS
scmi_comms_err_t scmi_hal_shared_memory_read(uint32_t db_flag_bit, struct scmi_message_t *msg)
{
    if (msg == NULL) {
        SCMI_PLAT_LOG_ERR("Message buffer error");
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    struct transport_buffer_t *page_buffer = NULL;

    /* Select page based on mailbox doorbell flag bits */
    if ((db_flag_bit & SI_MHU_COMMAND_MBX_FLAG) == SI_MHU_COMMAND_MBX_FLAG) {
        page_buffer = (struct transport_buffer_t *)SI_COMMAND_MEMORY_BASE;
    } else if ((db_flag_bit & SI_MHU_NOTIFIER_MBX_FLAG) == SI_MHU_NOTIFIER_MBX_FLAG) {
        page_buffer = (struct transport_buffer_t *)SI_NOTIFIER_MEMORY_BASE;
    } else {
        SCMI_PLAT_LOG_ERR("Unknown mailbox doorbell flag bit: 0x%08x", db_flag_bit);
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    uint32_t length = page_buffer->length;

    if ((length < sizeof(page_buffer->message_header)) || (length > TRANSPORT_MESSAGE_MAX_LENGTH)) {
        SCMI_PLAT_LOG_ERR("Shared memory read failed. Incorrect length.");
        return SCMI_COMMS_INVALID_ARGUMENT;
    }

    memcpy(msg, &page_buffer->message_header, length);
    msg->payload_len = length - sizeof(msg->header);

    SCMI_PLAT_LOG_DBG("Shared memory read complete.");
    return SCMI_COMMS_SUCCESS;
}
#endif /* SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS */
