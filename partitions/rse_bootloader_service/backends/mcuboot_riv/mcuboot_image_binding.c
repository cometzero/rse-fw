/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "mcuboot_image_binding.h"
#include "rse_bootloader_service_backend.h"
#include "mcuboot_defs.h"
#include "uuid.h"
#include "rse_binding.h"
#include "tfm_log_unpriv.h"

#ifndef RBS_MCUBOOT_IMAGE_BINDING_NUMBER_IMAGES
#define RBS_MCUBOOT_IMAGE_BINDING_NUMBER_IMAGES (4)
#endif /* RBS_MCUBOOT_IMAGE_BINDING_NUMBER_IMAGES */

static inline struct rse_bind_flash_area_t
get_bind_flash_area(ARM_DRIVER_FLASH *driver, uint32_t flash_offset, size_t flash_size)
{
    struct rse_bind_flash_area_t flash_area = {
        .fa_driver = driver,
        .fa_off = flash_offset,
        .fa_size = flash_size,
    };

    return flash_area;
}

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_pre_load(uuid_t uuid, ARM_DRIVER_FLASH *driver, uint32_t flash_offset,
                                   size_t flash_size, const struct image_header *image_header)
{
    int rc;
    const struct rse_bind_flash_area_t flash_area = get_bind_flash_area(driver, flash_offset,
                                                                        flash_size);

    rc = rse_read_binding_data(uuid, &flash_area, image_header);
    if (rc != 0) {
        VERBOSE_UNPRIV("Unable to read binding data for image\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

enum rse_bootloader_backend_error_t mcuboot_riv_image_binding_post_ramload_verify(
    uuid_t uuid, uint32_t nv_counter_idx, const struct image_header *image_header, bool *verified)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    *verified = false;

    rse_bind_set_ram_window(uuid, (uint8_t *)image_header->ih_load_addr + image_header->ih_hdr_size,
                            image_header->ih_img_size);

    /* Check if image had tag attached */
    FIH_CALL(rse_bind_has_tag, fih_rc, uuid);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
    }

    FIH_CALL(rse_verify_binding, fih_rc, uuid, image_header);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        VERBOSE_UNPRIV("Binding verification failed for image\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    FIH_CALL(rse_enforce_rollback, fih_rc, uuid, nv_counter_idx);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        VERBOSE_UNPRIV("Binding rollback enforcement failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    FIH_CALL(rse_bind_is_authenticated, fih_rc, uuid);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        *verified = true;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_post_ramload_decrypt(uuid_t uuid, uint32_t nv_counter_idx,
                                               const struct image_header *image_header,
                                               bool *authenticated)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    *authenticated = false;

    rse_bind_set_ram_window(uuid, (uint8_t *)image_header->ih_load_addr + image_header->ih_hdr_size,
                            image_header->ih_img_size);

    /* Check if image had tag attached */
    FIH_CALL(rse_bind_has_tag, fih_rc, uuid);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
    }

    FIH_CALL(boot_enc_decrypt_and_auth_in_sram, fih_rc, uuid, image_header);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        VERBOSE_UNPRIV("Binding decrypt and auth failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    FIH_CALL(rse_enforce_rollback, fih_rc, uuid, nv_counter_idx);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        VERBOSE_UNPRIV("Binding rollback enforcement failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    /* Check if image binding is authenticated */
    FIH_CALL(rse_bind_is_authenticated, fih_rc, uuid);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        *authenticated = true;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_post_validation(uuid_t uuid, ARM_DRIVER_FLASH *driver,
                                          uint32_t flash_offset, size_t flash_size,
                                          const struct image_header *image_header)
{
    int ret;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    const struct rse_bind_flash_area_t flash_area = get_bind_flash_area(driver, flash_offset,
                                                                        flash_size);

    FIH_CALL(rse_bind_has_tag, fih_rc, uuid);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        /* Tag already present */
        return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
    }

    /* No tag present - bind the image */
    ret = rse_do_binding(uuid, &flash_area, image_header);
    if (ret != 0) {
        VERBOSE_UNPRIV("Binding image failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}
