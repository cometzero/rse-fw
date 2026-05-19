/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "fwu_image_utils.h"

#include "bootutil/image.h"
#include "fwu_flash.h"
#include "fwu_image_id.h"
#include "fwu_private_metadata.h"
#include "flash_layout.h"
#include "fip_parser.h"
#include "image_layout_bl1_main.h"
#include "platform_error_codes.h"
#include "tfm_plat_nv_counters.h"

#include <stddef.h>

static psa_status_t fwu_get_security_counter_id(psa_fwu_component_t component,
                                                enum tfm_nv_counter_t *counter_id)
{
    uint32_t image_id = 0;

    if (counter_id == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (component == FWU_COMPONENT_INDEX_BL2) {
        *counter_id = PLAT_NV_COUNTER_BL1_0;
        return PSA_SUCCESS;
    }

    if (!fwu_component_to_image_id(component, &image_id)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    *counter_id = (enum tfm_nv_counter_t)(PLAT_NV_COUNTER_BL2_0 + image_id);
    return PSA_SUCCESS;
}

static psa_status_t fwu_get_security_cnt_from_bl2_image(ARM_DRIVER_FLASH *flash,
                                                        uint32_t image_offset,
                                                        uint32_t *security_cnt)
{
    psa_status_t status;
    uint32_t sec_cnt = 0;
    uint32_t sec_cnt_off =
        image_offset + (uint32_t)offsetof(struct bl1_main_image_t,
                                          protected_values.security_counter);

    if (security_cnt == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = fwu_flash_read(flash, sec_cnt_off, &sec_cnt, sizeof(sec_cnt));
    if (status != PSA_SUCCESS) {
        return status;
    }

    *security_cnt = sec_cnt;
    return PSA_SUCCESS;
}

psa_status_t fwu_get_security_cnt_from_image(ARM_DRIVER_FLASH *flash,
                                             uint32_t image_offset,
                                             uint32_t *security_cnt)
{
    struct image_header hdr;
    struct image_tlv_info tlv_info;
    struct image_tlv tlv;
    psa_status_t status;
    uint32_t tlv_off;
    uint32_t tlv_end;

    if (security_cnt == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = fwu_flash_read(flash, image_offset, &hdr, sizeof(hdr));
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (hdr.ih_magic != IMAGE_MAGIC) {
        return PSA_ERROR_DATA_CORRUPT;
    }

    tlv_off = image_offset + hdr.ih_hdr_size + hdr.ih_img_size;

    status = fwu_flash_read(flash, tlv_off, &tlv_info, sizeof(tlv_info));
    if (status != PSA_SUCCESS) {
        return status;
    }

    if ((tlv_info.it_magic != IMAGE_TLV_PROT_INFO_MAGIC) &&
        (tlv_info.it_magic != IMAGE_TLV_INFO_MAGIC)) {
        return PSA_ERROR_DATA_CORRUPT;
    }

    if (tlv_info.it_tlv_tot < sizeof(tlv_info)) {
        return PSA_ERROR_DATA_CORRUPT;
    }

    tlv_end = tlv_off + tlv_info.it_tlv_tot;
    tlv_off += sizeof(tlv_info);

    while (tlv_off + sizeof(tlv) <= tlv_end) {
        status = fwu_flash_read(flash, tlv_off, &tlv, sizeof(tlv));
        if (status != PSA_SUCCESS) {
            return status;
        }

        if (tlv.it_type == IMAGE_TLV_SEC_CNT) {
            if (tlv.it_len != sizeof(*security_cnt)) {
                return PSA_ERROR_DATA_CORRUPT;
            }

            return fwu_flash_read(flash, tlv_off + sizeof(tlv),
                                  security_cnt, tlv.it_len);
        }

        if ((tlv_off + sizeof(tlv) + tlv.it_len) > tlv_end) {
            return PSA_ERROR_DATA_CORRUPT;
        }
        tlv_off += sizeof(tlv) + tlv.it_len;
    }

    return PSA_ERROR_DATA_CORRUPT;
}

psa_status_t fwu_get_image_security_cnt(psa_fwu_component_t component,
                                        uint8_t bank_index,
                                        uint32_t *security_cnt)
{
    const struct fwu_image_location *image_bank;
    uint32_t offset;

    if (security_cnt == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    image_bank = fwu_get_image_location(component);

    if (component == FWU_COMPONENT_INDEX_BL2) {
        offset = image_bank->partition_offset[bank_index];
        return fwu_get_security_cnt_from_bl2_image(image_bank->flash, offset,
                                                   security_cnt);
    } else if (component == FWU_COMPONENT_INDEX_AP_FIP_IMAGE) {
        enum tfm_plat_err_t result;
        uint32_t fip_offset = 0;
        uint64_t tfa_bl2_offset;
        size_t tfa_bl2_size = 0;

        if (bank_index == FWU_BANK_0) {
            fip_offset = AP_FLASH_AREA_0_OFFSET;
        } else {
            fip_offset = AP_FLASH_AREA_1_OFFSET;
        }

        INIT_ATU_REGION_FOR_AP_FLASH();

        result = fip_get_entry_by_uuid(image_bank->flash,
                                       fip_offset, AP_FLASH_FIP_SIZE,
                                       UUID_TRUSTED_BOOT_FIRMWARE_BL2,
                                       &tfa_bl2_offset, &tfa_bl2_size);

        DEINIT_ATU_REGION_FOR_AP_FLASH();

        if (result != TFM_PLAT_ERR_SUCCESS) {
            return PSA_ERROR_DOES_NOT_EXIST;
        }

        return fwu_get_security_cnt_from_image(image_bank->flash,
                                               fip_offset + tfa_bl2_offset,
                                               security_cnt);
    }

    offset = image_bank->partition_offset[bank_index];

    return fwu_get_security_cnt_from_image(image_bank->flash, offset,
                                           security_cnt);
}

psa_status_t fwu_get_otp_security_cnt(psa_fwu_component_t component,
                                      uint32_t *security_cnt)
{
    enum tfm_nv_counter_t counter_id;
    enum tfm_plat_err_t err;
    psa_status_t status;

    if (security_cnt == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = fwu_get_security_counter_id(component, &counter_id);
    if (status != PSA_SUCCESS) {
        return status;
    }

    err = tfm_plat_read_nv_counter(counter_id,
                                   sizeof(*security_cnt),
                                   (uint8_t *)security_cnt);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return PSA_ERROR_STORAGE_FAILURE;
    }

    return PSA_SUCCESS;
}

psa_status_t fwu_set_otp_security_cnt(psa_fwu_component_t component,
                                      uint32_t security_cnt)
{
    enum tfm_nv_counter_t counter_id;
    enum tfm_plat_err_t err;
    psa_status_t status;

    status = fwu_get_security_counter_id(component, &counter_id);
    if (status != PSA_SUCCESS) {
        return status;
    }

    err = tfm_plat_set_nv_counter(counter_id, security_cnt);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return PSA_ERROR_STORAGE_FAILURE;
    }

    return PSA_SUCCESS;
}
