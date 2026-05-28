/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "image.h"

#include <string.h>

#include "Driver_Flash.h"
#include "fatal_error.h"
#include "flash_layout.h"
#include "platform_error_codes.h"
#include "region_defs.h"
#ifdef TFM_BL1_MAIN_IMAGE_BINDING
#include "tfm_log.h"
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

#ifndef TFM_BL1_MEMORY_MAPPED_FLASH
extern ARM_DRIVER_FLASH FLASH_DEV_NAME_BL1;
#endif /* !TFM_BL1_MEMORY_MAPPED_FLASH */

uint32_t __WEAK bl1_image_get_flash_offset(uint32_t image_id)
{
    switch (image_id) {
    case 0:
        return FLASH_AREA_0_OFFSET;
#if defined(MCUBOOT_IMAGE_NUMBER) && (MCUBOOT_IMAGE_NUMBER >= 2)
    case 1:
        return FLASH_AREA_1_OFFSET;
#endif
    default:
        while (1) {
        }
    }
}

static int bl1_main_read_image_protected_value(uint32_t image_id,
                                               size_t field_offset,
                                               void *buf,
                                               size_t buf_len)
{
    uint32_t flash_offset;

    flash_offset = bl1_image_get_flash_offset(image_id);

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    const struct bl1_main_image_t
        *image = (const struct bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS + flash_offset);

    memcpy(buf, (const uint8_t *)&image->protected_values + field_offset, buf_len);
#else
    int rc;
    const uint32_t field_flash_offset = flash_offset +
                                        offsetof(struct bl1_main_image_t, protected_values) +
                                        field_offset;

    rc = FLASH_DEV_NAME_BL1.ReadData(field_flash_offset, buf, buf_len);
    if (rc < 0 || (size_t)rc != buf_len) {
        return rc;
    }
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    return 0;
}

int bl1_main_get_image_load_addr(uint32_t image_id, uint32_t *image_load_addr)
{
    return bl1_main_read_image_protected_value(
        image_id,
        offsetof(struct bl1_main_image_t, protected_values.image_load_addr) -
            offsetof(struct bl1_main_image_t, protected_values),
        image_load_addr, sizeof(*image_load_addr));
}

int bl1_main_get_image_soc_unique_id(uint32_t image_id,
                                     uint8_t *soc_unique_id)
{
    const size_t expected_soc_unique_id_len = sizeof(
        ((struct bl1_main_image_t *)0)->protected_values.soc_unique_id);

    return bl1_main_read_image_protected_value(
        image_id,
        offsetof(struct bl1_main_image_t, protected_values.soc_unique_id) -
            offsetof(struct bl1_main_image_t, protected_values),
        soc_unique_id, expected_soc_unique_id_len);
}

int bl1_main_get_image_flags(uint32_t image_id, uint32_t *flags)
{
    return bl1_main_read_image_protected_value(
        image_id,
        offsetof(struct bl1_main_image_t, protected_values.flags) -
            offsetof(struct bl1_main_image_t, protected_values),
        flags, sizeof(*flags));
}

#ifndef TFM_BL1_MEMORY_MAPPED_FLASH
int bl1_main_copy_image_header(uint32_t image_id, struct bl1_main_image_t *image)
{
    uint32_t flash_offset, header_base;
    int rc;

    flash_offset = bl1_image_get_flash_offset(image_id);

    header_base = (uintptr_t)flash_offset + offsetof(struct bl1_main_image_t, header);

    rc = FLASH_DEV_NAME_BL1.ReadData(header_base,
                                        &image->header,
                                        BL1_MAIN_HEADER_SIZE);
    if (rc < 0 || (uint32_t)rc != BL1_MAIN_HEADER_SIZE) {
        return rc;
    }

    return 0;
}

int bl1_image_copy_to_sram(uint32_t image_id, uint8_t *out)
{
    uint32_t flash_offset;
    int rc;

    flash_offset = bl1_image_get_flash_offset(image_id);

    rc = FLASH_DEV_NAME_BL1.ReadData(flash_offset, out,
                          BL1_MAIN_LOAD_CODE_SIZE + BL1_MAIN_HEADER_SIZE);
    if (rc < 0) {
        return rc;
    }
    if ((uint32_t)rc != BL1_MAIN_LOAD_CODE_SIZE + BL1_MAIN_HEADER_SIZE) {
        return ARM_DRIVER_ERROR;
    }

    return 0;
}
#endif /* !TFM_BL1_MEMORY_MAPPED_FLASH */

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
extern ARM_DRIVER_FLASH FLASH_DEV_NAME_BL1;

#define BL1_FLASH_MAX_SECTOR_SIZE 0x1000
static uint8_t sector_buf[BL1_FLASH_MAX_SECTOR_SIZE];

static int program_buffer_aligned(ARM_DRIVER_FLASH *drv,
                                  uint32_t dst_addr,
                                  const uint8_t *buf,
                                  uint32_t len,
                                  uint32_t prog_unit)
{
    /* Enforce program_unit alignment for start and length */
    if ((dst_addr % prog_unit) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_UNALIGNED_DST);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_UNALIGNED_DST;
    }
    if ((len % prog_unit) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_UNALIGNED_LEN);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_UNALIGNED_LEN;
    }

    uint32_t written = 0;
    while (written < len) {
        int32_t rc = drv->ProgramData(dst_addr + written,
                                      (void *)(buf + written),
                                      prog_unit);
        if (rc < 0 || (uint32_t)rc != prog_unit) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_FAILED);
            return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_FAILED;
        }
        written += prog_unit;
    }
    return 0;
}

int bl1_main_store_image_binding_tag(uint32_t image_id, struct bl1_main_image_t *image,
                                     const uint8_t tag[16])
{
    int rc;
    uint8_t flash_bytes[sizeof(image->header.binding_tag) +
                        sizeof(image->header.verified_signer_bitmap)];
    uint8_t metadata[sizeof(flash_bytes)];
    uint8_t confirm_bytes[sizeof(flash_bytes)];
    uint32_t sector_start, sector_size, offset_in_sector;
    ARM_DRIVER_FLASH *flash = &FLASH_DEV_NAME_BL1;
    const ARM_FLASH_INFO *flash_info = flash->GetInfo();

    if (!image || !tag) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_INVALID_INPUT);
        return TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_INVALID_INPUT;
    }

    if (flash_info->sector_size > BL1_FLASH_MAX_SECTOR_SIZE) {
        /* Increase BL1_FLASH_MAX_SECTOR_SIZE to platform's max sector size */
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_SECTOR_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_SECTOR_TOO_LARGE;
    }

    memcpy(metadata, tag, sizeof(image->header.binding_tag));
    memcpy(metadata + sizeof(image->header.binding_tag),
           &image->header.verified_signer_bitmap,
           sizeof(image->header.verified_signer_bitmap));

    /* Compute absolute flash address of the binding metadata field */
    const uint32_t field_flash_off = bl1_image_get_flash_offset(image_id) +
                                     (uint32_t)offsetof(struct bl1_main_image_t,
                                                        header.binding_tag);

    const uint32_t metadata_len = sizeof(metadata);

    /* Read current on-flash bytes of the binding metadata field */
    rc = flash->ReadData(field_flash_off, flash_bytes, metadata_len);
    if (rc < 0) {
        return rc;
    }
    if ((uint32_t)rc != metadata_len) {
        return ARM_DRIVER_ERROR;
    }

    /* If already the same metadata, nothing to do. */
    rc = memcmp(flash_bytes, metadata, metadata_len);
    if (rc == 0) {
        INFO("Image binding metadata already up to date; no action taken\n");
        return 0;
    }

    /* Sector erase and rewrite */
    sector_size = flash_info->sector_size;
    sector_start = field_flash_off - (field_flash_off % sector_size);
    offset_in_sector = field_flash_off - sector_start;
    /* Read entire sector into RAM buffer */
    rc = flash->ReadData(sector_start, sector_buf, sector_size);
    if (rc < 0) {
        return rc;
    }
    if ((uint32_t)rc != sector_size) {
        return ARM_DRIVER_ERROR;
    }
    /* Update binding metadata field in RAM buffer */
    memcpy(&sector_buf[offset_in_sector], metadata, metadata_len);

    /* Erase sector on flash */
    rc = flash->EraseSector(sector_start);
    if (rc != ARM_DRIVER_OK) {
        return rc;
    }
    /* Program entire sector from RAM buffer */
    rc = program_buffer_aligned(flash,
                                sector_start,
                                sector_buf,
                                sector_size,
                                flash_info->program_unit);
    if (rc != 0) {
        return rc;
    }

    memcpy(image->header.binding_tag, tag, sizeof(image->header.binding_tag));

    /* Read from flash again to confirm */
    rc = flash->ReadData(field_flash_off, confirm_bytes, metadata_len);
    if (rc < 0 || (uint32_t)rc != metadata_len) {
        return rc;
    }

    rc = memcmp(confirm_bytes, metadata, metadata_len);
    if (rc != 0) {
        ERROR("Failed to store image binding metadata\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_METADATA_MISMATCH);
        return TFM_PLAT_ERR_BL1_MAIN_STORE_BINDING_TAG_METADATA_MISMATCH;
    }

    return 0;
}

#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
static inline uintptr_t align_down(uintptr_t v, uintptr_t a)
{
    return v & ~(a - 1u);
}

/* Read+patch entire sector in RAM, erase original, write back from RAM. */
static int update_patch_sector_ram(ARM_DRIVER_FLASH *flash,
                                   uint32_t sector_size,
                                   uint32_t prog_unit,
                                   uintptr_t sector_base,
                                   uint32_t off_in_sector,
                                   const uint8_t *patch,
                                   size_t patch_len,
                                   uint8_t *sector_buf)
{
    size_t read;
    int rc;

    if ((sector_base % sector_size) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_SECTOR_UNALIGNED);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_SECTOR_UNALIGNED;
    }
    if (off_in_sector + patch_len > sector_size) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_OUT_OF_BOUNDS);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_OUT_OF_BOUNDS;
    }

    /* Read whole sector into RAM buffer (prog_unit steps) */
    read = 0;
    while (read < sector_size) {
        rc = flash->ReadData((uint32_t)(sector_base + read),
                             &sector_buf[read], prog_unit);
        if (rc != (int32_t)prog_unit) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_READ_FAILED);
            return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_READ_FAILED;
        }
        read += prog_unit;
    }

    /* Apply patch into RAM image */
    memcpy(&sector_buf[off_in_sector], patch, patch_len);

    /* Erase original sector */
    if (flash->EraseSector((uint32_t)sector_base) != ARM_DRIVER_OK) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_ERASE_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PATCH_ERASE_FAILED;
    }

    /* Program sector */
    if (program_buffer_aligned(flash,
                               (uint32_t)sector_base,
                               sector_buf,
                               sector_size,
                               prog_unit) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_PROGRAM_FAILED;
    }

    return 0;
}

int bl1_main_image_flash_bind_begin(bl1_main_image_flash_bind_ctx_t *ctx,
                                    uintptr_t region_base,
                                    size_t    region_len,
                                    uint8_t  *sector_buf,
                                    size_t    sector_buf_len)
{
    ARM_DRIVER_FLASH *flash = &FLASH_DEV_NAME_BL1;
    const ARM_FLASH_INFO *flash_info = flash->GetInfo();
    if (!flash_info || flash_info->sector_size == 0 || flash_info->program_unit == 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_BEGIN_INVALID_FLASH_INFO);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_BEGIN_INVALID_FLASH_INFO;
    }
    if (!sector_buf || sector_buf_len < flash_info->sector_size) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_BEGIN_INVALID_SECTOR_BUFFER);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_BEGIN_INVALID_SECTOR_BUFFER;
    }

    ctx->flash       = flash;
    ctx->region_base = region_base;
    ctx->region_len  = region_len;
    ctx->cur         = region_base;
    ctx->region_end  = region_base + region_len;
    ctx->sector_size = flash_info->sector_size;
    ctx->prog_unit   = flash_info->program_unit;
    ctx->sector_buf  = sector_buf;

    return 0;
}

int bl1_main_image_flash_bind_write(bl1_main_image_flash_bind_ctx_t *ctx,
                                    const uint8_t *buf,
                                    size_t len)
{
    size_t remaining, cap_in_sec, whole, s, block, written;
    uintptr_t sec_base;
    uint32_t  off_in_sec;
    int rc;

    ARM_DRIVER_FLASH *flash = ctx->flash;
    if (ctx->cur + len > ctx->region_end) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_WRITE_OUT_OF_BOUNDS);
        return TFM_PLAT_ERR_BL1_MAIN_FLASH_BIND_WRITE_OUT_OF_BOUNDS;
    }
    remaining = len;
    while (remaining) {
        sec_base   = align_down(ctx->cur, ctx->sector_size);
        off_in_sec = (uint32_t)(ctx->cur - sec_base);
        cap_in_sec = ctx->sector_size - off_in_sec;
        if (cap_in_sec > remaining) cap_in_sec = remaining;

        /* If not a whole sector starting at boundary → do RAM RMW for this slice */
        if (off_in_sec != 0 || cap_in_sec < ctx->sector_size) {

            rc = update_patch_sector_ram(flash, ctx->sector_size, ctx->prog_unit,
                                         sec_base, off_in_sec,
                                         buf, cap_in_sec,
                                         ctx->sector_buf);
            if (rc) {
                return rc;
            }
            ctx->cur += cap_in_sec;
            buf    += cap_in_sec;
            remaining -= cap_in_sec;
            continue;
        }

        /* Full sector(s) path */
        whole = remaining / ctx->sector_size;
        if (whole == 0) {
            /* defensive fallback */
            rc = update_patch_sector_ram(flash, ctx->sector_size, ctx->prog_unit,
                                         sec_base, 0, buf, remaining, ctx->sector_buf);
            if (rc) {
                return rc;
            }
            ctx->cur += remaining;
            buf    += remaining;
            remaining = 0;
            continue;
        }

        /* Erase each full sector and program it from buf */
        for (s = 0; s < whole; s++) {
            rc = flash->EraseSector((uint32_t)(ctx->cur + s * ctx->sector_size));
            if (rc != ARM_DRIVER_OK) {
                return rc;
            }
        }
        block = whole * ctx->sector_size;
        written = 0;
        while (written < block) {
            rc = flash->ProgramData((uint32_t)(ctx->cur + written),
                                   (void *)(buf + written),
                                   ctx->prog_unit);
            if (rc < 0) {
                return rc;
            }
            if ((uint32_t)rc != ctx->prog_unit) {
                return ARM_DRIVER_ERROR;
            }
            written += ctx->prog_unit;
        }
        ctx->cur += block;
        buf    += block;
        remaining -= block;
    }
    return 0;
}
#endif /* TFM_BL1_MAIN_IMAGE_ENCRYPTION */
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */
