/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_MAIN_IMAGE_H
#define BL1_MAIN_IMAGE_H

#include <stddef.h>
#include <stdint.h>
#include "cmsis_compiler.h"
#include "mbedtls/lms.h"
#include "image_layout_bl1_main.h"
#include "Driver_Flash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BL1_MAIN_HEADER_SIZE (offsetof(struct bl1_main_image_t, protected_values.encrypted_data.data))

#if defined(TFM_BL1_MAIN_IMAGE_BINDING) && defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)

#define FLASH_PAGE_SIZE      1024U
#define FLASH_SECTOR_SIZE    (4U * 1024U)
#define FLASH_ERASE_BLOCK    (64U * 1024U)

typedef struct {
    uintptr_t region_base;   /* flash start of protected_values */
    size_t    region_len;    /* total bytes to rewrite */
    uintptr_t erased_to;     /* [region_base, erased_to) already erased (block aligned) */
} flash_bind_ctx_t;
#endif

/**
 *
 * @param image_id
 * @return uint32_t
 */
uint32_t bl1_image_get_flash_offset(uint32_t image_id);

/**
 * @brief
 *
 * @param image_id
 * @param out
 * @return 0 on success, non-zero on error.
 */
int bl1_image_copy_to_sram(uint32_t image_id, uint8_t *out);

/**
 * @brief Reads the image load address recorded in the image metadata.
 *
 * @param[in]  image_id         Identifier of the image whose image load address is requested.
 * @param[out] image_load_addr  Output pointer for the image load address.
 *
 * @return 0 on success, non-zero on error.
 */
int bl1_main_get_image_load_addr(uint32_t image_id, uint32_t *image_load_addr);

/**
 * @brief Reads the SoC unique ID recorded in the image metadata.
 *
 * @param[in]  image_id        Identifier of the image whose SoC unique ID is requested.
 * @param[out] soc_unique_id   Output buffer for the SoC unique ID.
 *
 * @return 0 on success, non-zero on error.
 */
int bl1_main_get_image_soc_unique_id(uint32_t image_id,
                                     uint8_t *soc_unique_id);

/**
 * @brief Reads the authenticated image flags recorded in the image metadata.
 *
 * @param[in]  image_id  Identifier of the image whose flags are requested.
 * @param[out] flags     Output pointer for the image flags.
 *
 * @return 0 on success, non-zero on error.
 */
int bl1_main_get_image_flags(uint32_t image_id, uint32_t *flags);

/**
 * @brief Selects the active BL2 image
 *
 * @note This function must not return an invalid image index. If no active
 *       image is available, it must halt.
 *
 * @return The active image index
 */
uint32_t bl1_main_select_image(void);

/**
 * @brief Rolls back to the previous BL2 image
 *
 * @note This function must not return an invalid image index. If rollback
 *       fails, it must halt.
 *
 * @return The image index
 */
uint32_t bl1_main_rollback_image(void);

#if defined(TFM_BL1_MAIN_IMAGE_BINDING)

/**
 * @brief Store the image binding metadata for a BL2 image.
 *
 * This function persists the binding tag and verified signer bitmap for the
 * BL2 image identified by image_id. The metadata is used to bind BL1 main to a
 * particular BL2 image and signing key set, and must be stored in non-volatile
 * storage (for example, flash) so it survives resets and firmware updates.
 *
 * @param image_id  Image index identifying the BL2 image
 * @param image     Pointer to the BL2 image structure associated with image_id
 * @param tag       16-byte image binding tag to store
 * @return 0 on success, non-zero on error
 */
int bl1_main_store_image_binding_tag(uint32_t image_id,
                                     bl1_main_image_t *image,
                                     const uint8_t tag[16]);

#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
typedef struct {
    ARM_DRIVER_FLASH *flash;
    uintptr_t region_base;    /* start of flash region to overwrite */
    size_t    region_len;     /* total bytes to overwrite */
    uintptr_t cur;            /* current write cursor */
    uintptr_t region_end;     /* region_base + region_len */
    uint32_t  sector_size;    /* flash sector_size */
    uint32_t  prog_unit;      /* flash program_unit */
    uint8_t  *sector_buf;     /* RAM buffer of size sector_size */
} bl1_main_image_flash_bind_ctx_t;

/**
 * @brief Begins the binding process for a flash image region.
 *
 * Initializes the context for binding a flash image region, preparing it for subsequent operations.
 * The function sets up the working context with the specified region base address, region length,
 * and a buffer for sector operations.
 *
 * @param w                Pointer to the flash bind context structure to initialize.
 * @param region_base      Base address of the flash region to bind.
 * @param region_len       Length of the flash region to bind.
 * @param sector_buf       Pointer to the buffer used for sector operations.
 * @param sector_buf_len   Length of the sector buffer.
 *
 * @return 0 on success, or a negative error code on failure.
 */
int bl1_main_image_flash_bind_begin(bl1_main_image_flash_bind_ctx_t *w,
                                    uintptr_t region_base,
                                    size_t    region_len,
                                    uint8_t  *sector_buf,
                                    size_t    sector_buf_len);

/**
 * @brief Writes data to the flash image using the provided context.
 *
 * This function writes a buffer of data to the flash image associated with the
 * given write context. The context maintains the state required for the write
 * operation. The function attempts to write 'len' bytes from 'buf' to the flash.
 *
 * @param w   Pointer to the flash bind write context.
 * @param buf Pointer to the buffer containing data to be written.
 * @param len Number of bytes to write from the buffer.
 *
 * @return 0 on success, or a negative error code on failure.
 */
int bl1_main_image_flash_bind_write(bl1_main_image_flash_bind_ctx_t *w,
                                    const uint8_t *buf,
                                    size_t len);

/**
 * @brief Copies the header of the specified image into the provided image structure.
 *
 * This function retrieves the header information for the image identified by
 * `image_id` and copies it into the memory pointed to by `image`. The function
 * returns a status code indicating the success or failure of the operation.
 *
 * @param[in]  image_id  Identifier of the image whose header is to be copied.
 * @param[out] image     Pointer to a bl1_main_image_t structure where the image header will be stored.
 *
 * @return 0 on success, non-zero on error.
 */
int bl1_main_copy_image_header(uint32_t image_id, bl1_main_image_t *image);

#endif /* TFM_BL1_MAIN_IMAGE_ENCRYPTION */
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

#ifdef __cplusplus
}
#endif

#endif /* BL1_MAIN_IMAGE_H */
