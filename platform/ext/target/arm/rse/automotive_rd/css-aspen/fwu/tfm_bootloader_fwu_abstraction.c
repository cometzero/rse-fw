/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>
#include <fip_parser.h>
#include <platform_error_codes.h>
#include <string.h>
#include "bl2_image_id.h"
#include "fih.h"
#include "flash_layout.h"
#include "fwu_esrt.h"
#include "fwu_flash.h"
#include "fwu_image_id.h"
#include "fwu_image_utils.h"
#include "fwu_metadata_v2.h"
#include "fwu_private_metadata.h"
#include "psa/error.h"
#include "psa/update.h"
#include "tfm_boot_status.h"
#include "tfm_bootloader_fwu_abstraction.h"
#include "tfm_log.h"
#include "tfm_plat_nv_counters.h"

#define LOG_TAG "FWU_SHIM: "

#define FWU_NON_UPDATED_IMAGE_COPY_MAX_BUF_SIZE 512U

#if (PSA_FWU_MAX_WRITE_SIZE < FWU_NON_UPDATED_IMAGE_COPY_MAX_BUF_SIZE)
#define FWU_NON_UPDATED_IMAGE_COPY_BUF_SIZE     PSA_FWU_MAX_WRITE_SIZE
#else
#define FWU_NON_UPDATED_IMAGE_COPY_BUF_SIZE     FWU_NON_UPDATED_IMAGE_COPY_MAX_BUF_SIZE
#endif

static struct fwu_private_metadata private_mdata = { 0 };
static struct fwu_metadata_v2 fwu_mdata = {0};

static psa_status_t copy_non_updated_component(psa_fwu_component_t component,
                                               uint8_t active_bank,
                                               uint8_t update_bank)
{
    const struct fwu_image_location *image_bank;
    uint8_t copy_buffer[FWU_NON_UPDATED_IMAGE_COPY_BUF_SIZE];
    uint32_t active_offset;
    uint32_t update_offset;
    uint32_t offset = 0;
    uint32_t remaining;
    uint32_t copy_size;
    psa_status_t status;

    image_bank = fwu_get_image_location(component);
    if (image_bank == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    active_offset = image_bank->partition_offset[active_bank];
    update_offset = image_bank->partition_offset[update_bank];
    remaining = image_bank->partition_size;

    status = fwu_flash_erase(image_bank->flash, update_offset,
                             image_bank->partition_size);
    if (status != PSA_SUCCESS) {
        return status;
    }

    while (remaining > 0) {
        copy_size = (remaining < sizeof(copy_buffer)) ?
                    remaining : sizeof(copy_buffer);

        status = fwu_flash_read(image_bank->flash, active_offset + offset,
                                copy_buffer, copy_size);
        if (status != PSA_SUCCESS) {
            return status;
        }

        status = fwu_flash_write(image_bank->flash, update_offset + offset,
                                 copy_buffer, copy_size);
        if (status != PSA_SUCCESS) {
            return status;
        }

        offset += copy_size;
        remaining -= copy_size;
    }

    private_mdata.fwu_image_state[component] = PSA_FWU_STAGED;
    private_mdata.esrt_entries[component].lowest_supported_fw_version[update_bank] =
        private_mdata.esrt_entries[component].lowest_supported_fw_version[active_bank];

    return PSA_SUCCESS;
}

/* Read and update the component state */
static psa_status_t fwu_update_component_state(psa_fwu_component_t component,
                                               uint8_t next_state,
                                               bool write_to_flash)
{
    private_mdata.fwu_image_state[component] = next_state;

    if (!write_to_flash) {
        return PSA_SUCCESS;
    }

    return fwu_private_metadata_write(&private_mdata);
}

/* Updates components state */
static psa_status_t fwu_update_components_state(const psa_fwu_component_t *components,
                                                int number,
                                                uint8_t next_state)
{
    assert(components != NULL);

    for (int idx = 0; idx < number; idx++) {
        private_mdata.fwu_image_state[components[idx]] = next_state;
    }

    return PSA_SUCCESS;
}

psa_status_t fwu_bootloader_init(void)
{
    psa_status_t status;

    status = fwu_private_metadata_init();
    if (status != PSA_SUCCESS) {
        ERROR(LOG_TAG "RSE flash initialization failed\n");
        return status;
    }

    status = fwu_private_metadata_read(&private_mdata);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = fwu_metadata_init();
    if (status != PSA_SUCCESS) {
        ERROR(LOG_TAG "AP flash initialization failed\n");
        return status;
    }

    status = fwu_metadata_read(&fwu_mdata);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = esrt_init_boot_data(&private_mdata);

    return status;
}

psa_status_t fwu_bootloader_staging_area_init(psa_fwu_component_t component,
                                              const void *manifest,
                                              size_t manifest_size)
{
    const struct fwu_image_location *image_bank;
    uint32_t update_offset;
    psa_status_t status;
    uint8_t update_bank;

    (void)manifest;
    (void)manifest_size;

    image_bank = fwu_get_image_location(component);
    if (image_bank == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    update_bank = fwu_mdata.active_index ^ 1;
    update_offset = image_bank->partition_offset[update_bank];

    /* Erase contents from the update bank to prepare for firmware update. */
    status = fwu_flash_erase(image_bank->flash, update_offset,
                             image_bank->partition_size);
    if (status != PSA_SUCCESS) {
        return status;
    }

    return fwu_update_component_state(component, PSA_FWU_WRITING, false);
}

psa_status_t fwu_bootloader_load_image(psa_fwu_component_t component,
                                       size_t block_offset,
                                       const void *block, size_t block_size)
{
    const struct fwu_image_location *image_bank;
    uint32_t update_offset;
    psa_status_t status;
    uint8_t update_bank;

    if (block == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    image_bank = fwu_get_image_location(component);
    if (image_bank == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* validate block_size and block_offset */
    if (block_offset > (UINT32_MAX - block_size)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if ((block_size + block_offset) > image_bank->partition_size) {
        ERROR(LOG_TAG "received image size : 0x%x, maximum allowed size : 0x%x\n",
              (block_offset + block_size), image_bank->partition_size);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    update_bank = (fwu_mdata.active_index == FWU_BANK_0) ? FWU_BANK_1 : FWU_BANK_0;
    update_offset = image_bank->partition_offset[update_bank] + block_offset;

    status = fwu_flash_write(image_bank->flash, update_offset, block, block_size);
    return status;
}

psa_status_t fwu_bootloader_install_image(const psa_fwu_component_t *candidates,
                                          uint8_t number)
{
    uint8_t active_bank, update_bank, idx;
    bool candidate_mask[FWU_COMPONENT_NUMBER] = { false };
    psa_status_t status;

    /* To backup private_mdata entries before modifying for rollback */
    struct fwu_private_metadata bkp_private_mdata;

    if (candidates == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Backup private_mdata and fwu_mdata for restore in case of failure */
    bkp_private_mdata = private_mdata;

    for (idx = 0; idx < number; idx++) {
        if (candidates[idx] >= FWU_COMPONENT_NUMBER) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        status = esrt_update_last_attempt(&private_mdata, candidates[idx]);
        if (status != PSA_SUCCESS) {
            return status;
        }

        candidate_mask[candidates[idx]] = true;
    }

    active_bank = private_mdata.boot_index;
    update_bank = active_bank ^ 1;

    status = fwu_update_components_state(candidates, number, PSA_FWU_STAGED);
    if (status != PSA_SUCCESS) {
        return status;
    }

    for (idx = 0; idx < FWU_COMPONENT_NUMBER; idx++) {
        if (candidate_mask[idx]) {
            continue;
        }

        status = copy_non_updated_component(idx, active_bank, update_bank);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    /* Update active index, previous index and bank state in Metadata v2 */
    fwu_mdata.previous_active_index = active_bank;
    fwu_mdata.active_index = update_bank;
    fwu_mdata.bank_state[update_bank] = FWU_BANK_STATE_VALID;

    status = fwu_metadata_write(&fwu_mdata);
    if (status != PSA_SUCCESS) {
        goto revert_fwu_mdata;
    }

    /* switch boot_index in private metadata */
    private_mdata.boot_index ^= 1;
    private_mdata.last_trial_index = private_mdata.boot_index;

    status = fwu_private_metadata_write(&private_mdata);
    if (status == PSA_SUCCESS) {
        return PSA_SUCCESS_REBOOT;
    }

    /* Restore private_mdata */
    private_mdata = bkp_private_mdata;

revert_fwu_mdata:
    /* Restore fwu_mdata */
    fwu_mdata.previous_active_index = update_bank;
    fwu_mdata.active_index = active_bank;
    fwu_mdata.bank_state[update_bank] = FWU_BANK_STATE_INVALID;
    return status;
}

psa_status_t fwu_bootloader_mark_image_accepted(const psa_fwu_component_t *trials,
                                                uint8_t number)
{
    psa_status_t status;
    uint8_t active_index;

    if (trials == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = fwu_update_components_state(trials, number, PSA_FWU_UPDATED);
    if (status != PSA_SUCCESS) {
        return status;
    }

    active_index = fwu_mdata.active_index;
    for (int idx = 0; idx < number; idx++) {
        fwu_mdata.fw_desc.img_entry[trials[idx]].img_props[active_index].accepted =
                FWU_IMAGE_ACCEPTED;
    }
    fwu_mdata.bank_state[active_index] = FWU_BANK_STATE_ACCEPTED;

    status = fwu_metadata_write(&fwu_mdata);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = fwu_private_metadata_write(&private_mdata);
    if (status != PSA_SUCCESS) {
        return status;
    }

    for (int idx = 0; idx < number; idx++) {
        uint32_t security_cnt = 0;
        uint32_t existing_cnt = 0;

        status = fwu_get_image_security_cnt(trials[idx], active_index,
                                            &security_cnt);
        if (status != PSA_SUCCESS) {
            return status;
        }

        status = fwu_get_otp_security_cnt(trials[idx], &existing_cnt);
        if (status != PSA_SUCCESS) {
            return status;
        }

        if (FIH_COND_CHECK_SAFE_SKIP(security_cnt > existing_cnt)) {
            status = fwu_set_otp_security_cnt(trials[idx], security_cnt);
        }
    }

    return status;
}

/* Reject the staged image. */
psa_status_t fwu_bootloader_reject_staged_image(psa_fwu_component_t component)
{
    private_mdata.esrt_entries[component].last_attempt_status =
                                        LAST_ATTEMPT_STATUS_ERROR_UNSUCCESSFUL;

    return fwu_update_component_state(component, PSA_FWU_FAILED, false);
}

/* Reject the running image in trial state.
 * The image will be reverted if it is not accepted explicitly.
 */
psa_status_t fwu_bootloader_reject_trial_image(psa_fwu_component_t component)
{
    psa_status_t status;

    private_mdata.esrt_entries[component].last_attempt_status =
                                        LAST_ATTEMPT_STATUS_ERROR_UNSUCCESSFUL;

    status = fwu_update_component_state(component, PSA_FWU_REJECTED, false);
    if (status != PSA_SUCCESS)
        return status;

    return PSA_SUCCESS_REBOOT;
}

psa_status_t fwu_bootloader_abort(psa_fwu_component_t component)
{
    /* Functionality unsupported */
    return PSA_ERROR_NOT_SUPPORTED;
}

static psa_status_t construct_impl_info(psa_fwu_component_t component,
                                        psa_fwu_component_info_t *info)
{
    struct esrt_info_entry *entry = &private_mdata.esrt_entries[component];
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
    uint8_t boot_index = private_mdata.boot_index;

    if (entry->lowest_supported_fw_version[boot_index] == 0) {
        /* Set LowestSupportedFwVersion if it is not provisioned. */
        entry->lowest_supported_fw_version[boot_index] =
            CONVERT_FWU_VERSION(info->version.major,
                                info->version.minor,
                                info->version.patch);
        entry->lowest_supported_fw_version[boot_index ^ 1] =
            entry->lowest_supported_fw_version[boot_index];

        status = fwu_private_metadata_write(&private_mdata);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    info->impl.lowest_supported_fw_version =
        entry->lowest_supported_fw_version[boot_index];
    info->impl.last_attempt_version = entry->last_attempt_version;
    info->impl.last_attempt_status = entry->last_attempt_status;
    info->impl.fw_type = ESRT_FW_TYPE_SYSTEMFIRMWARE;

    return PSA_SUCCESS;
}

psa_status_t fwu_bootloader_get_image_info(psa_fwu_component_t component, bool query_state,
                                           bool query_impl_info, psa_fwu_component_info_t *info)
{
    const struct fwu_image_location *image_bank;
    psa_status_t status;
    struct psa_fwu_image_version_t fwu_version;

    if (info == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (query_state) {
        info->state = private_mdata.fwu_image_state[component];
    }

    image_bank = fwu_get_image_location(component);
    if (image_bank == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    info->max_size = image_bank->partition_size;
    info->location = image_bank->partition_offset[fwu_mdata.active_index];

    status = esrt_get_active_image_version(&private_mdata, component, &fwu_version);
    if (status != PSA_SUCCESS) {
        return status;
    }
    info->version = fwu_version;

    if (query_impl_info) {
        status = construct_impl_info(component, info);
    }

    return status;
}

psa_status_t fwu_bootloader_clean_component(psa_fwu_component_t component)
{
    psa_status_t status;

    status = fwu_update_component_state(component, PSA_FWU_READY, true);

    return status;
}

psa_status_t fwu_bootloader_mark_reject_complete(void)
{
    psa_status_t status;

    fwu_mdata.bank_state[fwu_mdata.active_index] = FWU_BANK_STATE_INVALID;
    for (psa_fwu_component_t component = 0;
         component < FWU_COMPONENT_NUMBER; component++) {
        fwu_mdata.fw_desc.img_entry[component]
            .img_props[fwu_mdata.active_index].accepted = FWU_IMAGE_NOT_ACCEPTED;
    }

    /* Swap the active and previous active image indices */
    fwu_mdata.previous_active_index ^= 1;
    fwu_mdata.active_index ^= 1;

    status = fwu_metadata_write(&fwu_mdata);
    if (status != PSA_SUCCESS) {
        return status;
    }

    private_mdata.boot_index ^= 1;

    return fwu_private_metadata_write(&private_mdata);
}
