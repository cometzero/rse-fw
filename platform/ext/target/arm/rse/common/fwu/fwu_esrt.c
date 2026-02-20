/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>
#include "bootutil/image.h"
#include "psa/error.h"
#include "psa/update.h"
#include "fwu_esrt.h"
#include "fwu_flash.h"
#include "platform_error_codes.h"
#include "service_api.h"
#include "tfm_boot_status.h"
#include "bl2/bl2_image_id.h"
#include "image_layout_bl1_2.h"
#include "plat_def_fip_uuid.h"
#include "atu_rse_lib.h"
#include "device_definition.h"
#include "platform_base_address.h"
#include "host_flash_atu.h"
#include "fwu_metadata.h"

#define MAX_IMAGE_INFO_LENGTH   (MCUBOOT_IMAGE_NUMBER * \
                                (sizeof(struct image_version) + \
                                 SHARED_DATA_ENTRY_HEADER_SIZE))

/* Contains the received boot status information from bootloader */
typedef struct fwu_image_info_data_s {
    struct shared_data_tlv_header header;
    uint8_t data[MAX_IMAGE_INFO_LENGTH];
} fwu_image_info_data_t;

static fwu_image_info_data_t __aligned(4) boot_shared_data;


psa_status_t get_bl2_image_version(uint8_t bank_index,
                                                uint8_t *major, uint8_t *minor,
                                                uint16_t *revision)
{
    struct tfm_bl1_image_version_t image_ver;
    psa_status_t status = PSA_ERROR_PROGRAMMER_ERROR;
    size_t ver_offset = offsetof(struct bl1_2_image_t, protected_values.version);
    const struct fwu_image_location *image_bank = NULL;

    image_bank = fwu_flash_get_image_location(FWU_COMPONENT_INDEX_BL2);

    if (!image_bank) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    status = fwu_flash_read(image_bank->flash, image_bank->partition_offset[bank_index] +
                            ver_offset, (void *)&image_ver,
                            sizeof(struct tfm_bl1_image_version_t));

    if (status == PSA_SUCCESS) {
        *major = image_ver.major;
        *minor = image_ver.minor;
        *revision = image_ver.revision;
    }

    return PSA_SUCCESS;
}

psa_status_t get_version_from_image_header(uint8_t bank_index, uint8_t component,
                                                uint32_t *version)
{
    struct image_header header;
    psa_status_t status = PSA_ERROR_PROGRAMMER_ERROR;
    const struct fwu_image_location *image_bank = NULL;

    image_bank = fwu_flash_get_image_location(component);

    if (!image_bank) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    status = fwu_flash_read(image_bank->flash, image_bank->partition_offset[bank_index],
                                (void *)&header, sizeof(struct image_header));

    if (status != PSA_SUCCESS) {
        return status;
    }

    if (header.ih_magic != IMAGE_MAGIC) {
        return PSA_ERROR_DATA_CORRUPT;
    }

    *version = CONVERT_FWU_VERSION(header.ih_ver.iv_major,
                                   header.ih_ver.iv_minor,
                                   header.ih_ver.iv_revision);

    return PSA_SUCCESS;
}

static psa_status_t get_bl2_update_image_version(
                                    const struct fwu_private_metadata *mdata,
                                    uint32_t *version)
{
    psa_status_t status;
    uint8_t major, minor;
    uint16_t revision;

    status = get_bl2_image_version(mdata->boot_index ^ 1, &major,
                                       &minor, &revision);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *version = CONVERT_FWU_VERSION(major, minor, revision);

    return PSA_SUCCESS;
}

psa_status_t esrt_get_active_image_version(struct fwu_private_metadata *mdata,
                                           psa_fwu_component_t component,
                                           psa_fwu_image_version_t *fwu_version)
{
    struct image_version image_ver;
    struct shared_data_tlv_entry tlv_entry;
    uint8_t *tlv_end;
    uint8_t *tlv_curr;
    uint8_t image_id;
    psa_status_t status;

    if (component == FWU_COMPONENT_INDEX_BL2) {
        fwu_version->build = 0;
        return get_bl2_image_version(mdata->boot_index, &fwu_version->major,
                                         &fwu_version->minor,
                                         &fwu_version->patch);
    } else {
        status = fwu_flash_component_to_image_id(component, &image_id);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    /* The bootloader writes the image version information into the memory which
     * is shared between MCUboot and TF-M. Read the shared memory.
     */
    if (boot_shared_data.header.tlv_magic != SHARED_DATA_TLV_INFO_MAGIC) {
        return PSA_ERROR_DATA_CORRUPT;
    }

    tlv_end = (uint8_t *)&boot_shared_data +
                boot_shared_data.header.tlv_tot_len;
    tlv_curr = boot_shared_data.data;

    while (tlv_curr < tlv_end) {
        (void)memcpy(&tlv_entry, tlv_curr, SHARED_DATA_ENTRY_HEADER_SIZE);

        if ((GET_FWU_CLAIM(tlv_entry.tlv_type) == SW_VERSION) &&
            (GET_FWU_MODULE(tlv_entry.tlv_type) == image_id)) {

            if (tlv_entry.tlv_len != sizeof(struct image_version)) {
                return PSA_ERROR_DATA_CORRUPT;
            }

            memcpy(&image_ver, tlv_curr + SHARED_DATA_ENTRY_HEADER_SIZE,
                   tlv_entry.tlv_len);
            fwu_version->major = image_ver.iv_major;
            fwu_version->minor = image_ver.iv_minor;
            fwu_version->patch = image_ver.iv_revision;
            fwu_version->build = 0;

            return PSA_SUCCESS;
        }

        tlv_curr += SHARED_DATA_ENTRY_HEADER_SIZE + tlv_entry.tlv_len;
    }

    return PSA_ERROR_DATA_CORRUPT;
}

static psa_status_t get_update_image_version(const struct fwu_private_metadata *mdata,
                                             psa_fwu_component_t component,
                                             uint32_t *version)
{
    psa_status_t status;

    if (component == FWU_COMPONENT_INDEX_BL2) {
        return get_bl2_update_image_version(mdata, version);
    } else {
        status = get_version_from_image_header(mdata->boot_index ^ 1, component, version);

        return status;
    }

    return PSA_ERROR_INVALID_ARGUMENT;
}

psa_status_t esrt_update_last_attempt(struct fwu_private_metadata *mdata,
                                      psa_fwu_component_t component)

{
    psa_status_t status = PSA_SUCCESS;
    uint32_t version;

    status = get_update_image_version(mdata, component, &version);

    if (status != PSA_SUCCESS) {
        return status;
    }

    mdata->esrt_entries[component].last_attempt_version = version;

    if (version < mdata->esrt_entries[component].lowest_supported_fw_version[mdata->boot_index]) {
        mdata->esrt_entries[component].last_attempt_status =
                                    LAST_ATTEMPT_STATUS_ERROR_INCORRECT_VERSION;
        return PSA_ERROR_GENERIC_ERROR;
    }

    mdata->esrt_entries[component].last_attempt_status =
                                        LAST_ATTEMPT_STATUS_SUCCESS;

    return PSA_SUCCESS;
}

/* Get shared bootloader data */
psa_status_t esrt_init_boot_data(void)
{
    return tfm_core_get_boot_data(TLV_MAJOR_FWU,
                                  (struct tfm_boot_data *)&boot_shared_data,
                                  sizeof(boot_shared_data));
}
