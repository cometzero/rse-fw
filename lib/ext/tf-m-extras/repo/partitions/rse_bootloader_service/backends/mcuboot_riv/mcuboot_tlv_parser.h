/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file mcuboot_tlv_parser.h
 * \brief MCUBoot TLV parsing helpers for the RSE bootloader service backend.
 */
#ifndef __MCUBOOT_TLV_PARSER_H__
#define __MCUBOOT_TLV_PARSER_H__

#include <stdbool.h>
#include "mcuboot_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief TLV iterator state for an image TLV area.
 */
struct image_tlv_iter {
    const struct image_header *hdr;
    uint16_t type;
    bool prot;
    uint32_t prot_end;
    uint32_t tlv_off;
    uint32_t tlv_end;
};

/**
 * \brief Initialize a TLV iterator for the given image header.
 *
 * \param[out] it Iterator state to initialize.
 * \param[in] hdr Image header.
 * \param[in] type TLV type to filter on, or \ref IMAGE_TLV_ANY.
 * \param[in] prot True to iterate protected TLVs, false for non-protected TLVs.
 *
 * \return 0 on success, negative error code on failure.
 */
int mcuboot_riv_backend_tlv_iter_begin(struct image_tlv_iter *it, const struct image_header *hdr,
                                       uint16_t type, bool prot);

/**
 * \brief Advance the iterator to the next TLV matching the filter.
 *
 * \param[in,out] it Iterator state.
 * \param[out] off Offset of the TLV within the image.
 * \param[out] len Length of the TLV data.
 * \param[out] type TLV type found.
 *
 * \return 0 on success, non-zero when no more TLVs are available or on error.
 */
int mcuboot_riv_backend_tlv_iter_next(struct image_tlv_iter *it, uint32_t *off, uint16_t *len,
                                      uint16_t *type);

/**
 * \brief Check whether a TLV offset is within the protected TLV area.
 *
 * \param[in] it Iterator state.
 * \param[in] off TLV offset to check.
 *
 * \return Non-zero if the TLV is protected, zero otherwise.
 */
int mcuboot_riv_backend_tlv_iter_is_prot(struct image_tlv_iter *it, uint32_t off);

#ifdef __cplusplus
}
#endif

#endif /* __MCUBOOT_TLV_PARSER_H__ */
