/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdint.h>
#include <stdbool.h>
#include "rse_bl2_binding_util.h"
#include "tfm_plat_nv_counters.h"
#include "rse_bl2_binding_defs.h"

#define TFM_BOOT_NV_COUNTER_FIRST PLAT_NV_COUNTER_BL2_0
#define TFM_BOOT_NV_COUNTER_MAX   (TFM_BOOT_NV_COUNTER_FIRST + MCUBOOT_IMAGE_NUMBER)

struct __attribute__((packed)) tlv_info_le {
    uint16_t magic;
    uint16_t tlv_tot;
};

int32_t binding_write_flash(const struct rse_bind_flash_area_t *area, uint32_t off, const void *src,
                            uint32_t len)
{
    int32_t ret;

    ret = area->fa_driver->ProgramData(area->fa_off + off, src, len);
    if (ret < 0) {
        return ret;
    } else if (ret != len) {
        return -1;
    }

    return 0;
}

int32_t binding_read_flash(const struct rse_bind_flash_area_t *area, uint32_t off, void *dst,
                           uint32_t len)
{
    int32_t ret;

    ret = area->fa_driver->ReadData(area->fa_off + off, dst, len);
    if (ret < 0) {
        return ret;
    } else if (ret != len) {
        return -1;
    }

    return 0;
}

/* Compute UNPROTECTED TLV base using only the header’s protected size */
static int unprot_base(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                       uint32_t *off_out, struct tlv_info_le *info_out)
{
    uint32_t prot_off, unprot_off;
    struct tlv_info_le info;

    prot_off = hdr->ih_hdr_size + hdr->ih_img_size;
    unprot_off = prot_off + hdr->ih_protect_tlv_size;
    if (binding_read_flash(fa, unprot_off, &info, sizeof(info))) {
        return -1;
    }

    if (info.magic != IMAGE_TLV_INFO_MAGIC) {
        return -1; /* 0x6907 */
    }
    *off_out  = unprot_off;
    *info_out = info;

    return 0;
}

int find_unprot_tlv(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                    uint16_t type, uint32_t *val_off_out)
{
    uint32_t base, cur, end, val;
    struct tlv_info_le info;
    struct image_tlv tlv;

    if (unprot_base(fa, hdr, &base, &info)) {
        return -1;
    }

    end = base + info.tlv_tot;
    cur = base + sizeof(info);
    while (cur + sizeof(struct image_tlv) <= end) {
        if (binding_read_flash(fa, cur, &tlv, sizeof tlv)) {
            return -1;
        }
        val = cur + sizeof tlv;
        if (tlv.it_type == type) {
            *val_off_out = val;
            return 0;
        }
        cur = val + tlv.it_len;
    }
    return -1;
}

int read_unprot_tlv16(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                      uint16_t type, uint8_t *out, size_t out_len)
{
    uint32_t val_off;

    if (find_unprot_tlv(fa, hdr, type, &val_off)) {
        return -1;
    }

    return binding_read_flash(fa, val_off, out, out_len);
}

int read_sec_cnt(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                 uint32_t *sec_cnt_out)
{
    struct tlv_info_le info;
    struct image_tlv tlv;
    uint32_t end, cur, val, prot_off;
    prot_off = hdr->ih_hdr_size + hdr->ih_img_size;

    if (binding_read_flash(fa, prot_off, &info, sizeof info)) {
        return -1;
    }
    if (info.magic != IMAGE_TLV_PROT_INFO_MAGIC) {
        return -1;
    }
    end = prot_off + info.tlv_tot;
    cur = prot_off + sizeof info;
    while (cur + sizeof(struct image_tlv) <= end) {
        if (binding_read_flash(fa, cur, &tlv, sizeof tlv)) {
            return -1;
        }

        val = cur + sizeof tlv;
        if (tlv.it_type == IMAGE_TLV_SEC_CNT && tlv.it_len == 4) {
            return binding_read_flash(fa, val, sec_cnt_out, 4);
        }
        cur = val + tlv.it_len;
    }

    return -1;
}

int write_unprot_tlv(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                     uint16_t type, const uint8_t *val, size_t val_len)
{
    uint32_t val_off;

    if (find_unprot_tlv(fa, hdr, type, &val_off) == 0) {
        /* In-place update: existing TLV */
        return binding_write_flash(fa, val_off, val, val_len);
    }

    /* Fallback: append a new TLV (type,len,value) at end of UNPROTECTED area */
    struct image_tlv_info info;
    uint32_t tlv_off = hdr->ih_hdr_size + hdr->ih_img_size;
    if (binding_read_flash(fa, tlv_off, &info, sizeof(info)))
        return -3;
    if (info.it_magic != IMAGE_TLV_INFO_MAGIC) return -4;

    /* Append at end */
    uint32_t end = tlv_off + info.it_tlv_tot;
    struct image_tlv newtlv = { .it_type = type, .it_len = 16 };
    if (binding_write_flash(fa, end, &newtlv, sizeof(newtlv)))
        return -5;
    if (binding_write_flash(fa, end + sizeof(newtlv), val, val_len))
        return -6;

    /* Bump total size in the TLV-info header */
    uint16_t bump = sizeof(newtlv) + val_len;
    info.it_tlv_tot += bump;
    return binding_write_flash(fa, tlv_off, &info, sizeof(info));
}

static enum tfm_nv_counter_t get_nv_counter_from_image_id(uint32_t image_id)
{
    uint32_t nv_counter;

    /* Avoid integer overflow */
    /* Assumes BL2 NV counters are contiguous */
    if ((UINT32_MAX - TFM_BOOT_NV_COUNTER_FIRST) < image_id) {
        return TFM_BOOT_NV_COUNTER_MAX;
    }

    nv_counter = TFM_BOOT_NV_COUNTER_FIRST + image_id;

    /* Check the existence of the enumerated counter value */
    if (nv_counter >= TFM_BOOT_NV_COUNTER_MAX) {
        return TFM_BOOT_NV_COUNTER_MAX;
    }

    return (enum tfm_nv_counter_t)nv_counter;
}

fih_ret get_security_counter_value(uint8_t image_id, fih_int *security_cnt)
{
    enum tfm_nv_counter_t nv_counter;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    uint32_t security_cnt_soft;

    /* Check if it's a null-pointer. */
    if (!security_cnt) {
        FIH_RET(FIH_FAILURE);
    }

    nv_counter = get_nv_counter_from_image_id(image_id);
    if (nv_counter >= TFM_BOOT_NV_COUNTER_MAX) {
        FIH_RET(FIH_FAILURE);
    }

    fih_rc = fih_ret_encode_zero_equality(tfm_plat_read_nv_counter(
        nv_counter, sizeof(security_cnt_soft), (uint8_t *)&security_cnt_soft));
    *security_cnt = fih_int_encode(security_cnt_soft);

    FIH_RET(fih_rc);
}
