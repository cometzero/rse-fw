/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __FWU_FLASH_H_
#define __FWU_FLASH_H_

#ifdef __cplusplus
extern "C" {
#endif

#include "device_definition.h"
#include "Driver_Flash.h"
#include "lib/tfm_helper_lib/uuid.h"
#include "psa/update.h"

#include <stdint.h>

#define FWU_STORE_INITIALIZED       (1U)
#define FWU_STORE_UNINITIALIZED     (0U)

/**
 * Describes the location and identity of a firmware image in flash.
 *
 * This structure is used to define per-image metadata for firmware
 * update operations, typically per-bank in A/B schemes.
 */
struct fwu_image_location {
    /* Size of the firmware image partition in bytes. */
    uint32_t partition_size;

    /* Offset (from bank base) where the image is stored in flash. */
    uint64_t partition_offset[FWU_NUM_BANKS];

    /* Globally unique identifier (UUID) for the image payload. */
    struct efi_guid image_guid;

    /* PSA FWU component index corresponding to this image. */
    psa_fwu_component_t component;

    /* The flash memory driver instance for RSE flash, AP flash */
    ARM_DRIVER_FLASH *flash;
};

const struct fwu_image_location *fwu_flash_get_image_location(psa_fwu_component_t component);

psa_status_t fwu_flash_read(ARM_DRIVER_FLASH *flash, uint32_t address,
                            void *data, uint32_t size);
psa_status_t fwu_flash_write(ARM_DRIVER_FLASH *flash, uint32_t address,
                             const void *data, uint32_t size);
psa_status_t fwu_flash_erase(ARM_DRIVER_FLASH *flash, uint32_t address,
                             uint32_t size);
psa_status_t fwu_flash_init(void);

psa_status_t fwu_flash_component_to_image_id(psa_fwu_component_t component,
                                             uint8_t *image_id);

#ifdef __cplusplus
}
#endif

#endif /* __FWU_FLASH_H_ */
