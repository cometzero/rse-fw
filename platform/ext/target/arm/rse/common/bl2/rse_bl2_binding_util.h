/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BL2_BINDING_UTIL_H__
#define __RSE_BL2_BINDING_UTIL_H__

#include <stdint.h>
#include <stdbool.h>
#include "rse_bl2_binding.h"
#include "fih.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Write bytes to a flash area at a given offset
 *
 * \param[in] area  Pointer to the flash area descriptor
 * \param[in] off   Offset from flash area base where the write begins
 * \param[in] src   Pointer to source buffer
 * \param[in] len   Number of bytes to write
 *
 * \return 0 on success, negative value on failure
 */
int32_t binding_write_flash(const struct rse_bind_flash_area_t *area, uint32_t off,
                            const void *src, uint32_t len);

/**
 * \brief Read bytes from a flash area at a given offset
 *
 * \param[in]  area  Pointer to the flash area descriptor
 * \param[in]  off   Offset from flash area base where the read begins
 * \param[out] dst   Pointer to destination buffer
 * \param[in]  len   Number of bytes to read
 *
 * \return 0 on success, negative value on failure
 */
int32_t binding_read_flash(const struct rse_bind_flash_area_t *area, uint32_t off, void *dst,
                           uint32_t len);

/**
 * \brief Get binding context for a given UUID
 *
 * \param[in] uuid  UUID associated with the binding context
 *
 * \return Pointer to the stored binding context
 */
struct rse_bind_ctx *get_binding_ctx(uuid_t uuid);

/* Find a TLV in UNPROTECTED block, return offset of its VALUE bytes */
/**
 * @brief Searches for an unprotected TLV (Type-Length-Value) entry of a specified type
 *        within a given flash area and image header.
 *
 * This function scans the unprotected TLV area associated with the provided flash area
 * and image header, looking for a TLV entry that matches the specified type. If found,
 * it outputs the offset to the value of the matching TLV entry.
 *
 * @param[in]  fa         Pointer to the flash area structure.
 * @param[in]  hdr        Pointer to the image header structure.
 * @param[in]  type       The TLV type to search for.
 * @param[out] val_off_out Pointer to a variable where the offset of the TLV value will be stored if found.
 *
 * @return 0 on success (TLV entry found), -1 on failure (not found or error).
 */
int find_unprot_tlv(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                    uint16_t type, uint32_t *val_off_out);

/**
 * @brief Reads a 16-byte unprotected TLV (Type-Length-Value) entry of a specified type.
 *
 * This function searches for an unprotected TLV entry of the given type within the
 * specified flash area and image header. If found, it reads the 16-byte value of the
 * TLV entry into the provided output buffer.
 *
 * @param[in]  fa    Pointer to the flash area structure.
 * @param[in]  hdr   Pointer to the image header structure.
 * @param[in]  type  The TLV type to search for.
 * @param[out] out   Buffer to store the 16-byte TLV value
 * @param[out] out_len Length of the output buffer.
 *
 * @return 0 on success (TLV entry found and read), -1 on failure.
 */
int read_unprot_tlv16(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                      uint16_t type, uint8_t *out, size_t out_len);
/**
 * @brief Reads the secure counter value from the image TLV area in flash.
 *
 * This function locates and reads the secure counter (SEC_CNT) value from the
 * protected TLV (Type-Length-Value) area of a firmware image stored in flash.
 * It verifies the TLV area magic, iterates through TLV entries, and extracts
 * the SEC_CNT value if present.
 *
 * @param[in]  fa         Pointer to the flash area descriptor.
 * @param[in]  hdr        Pointer to the image header structure.
 * @param[out] sec_cnt_out Pointer to a uint32_t where the secure counter value will be stored.
 *
 * @return 0 on success (SEC_CNT found and read), -1 on failure (e.g., read error, TLV not found).
 */
int read_sec_cnt(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                 uint32_t *sec_cnt_out);

/**
 * \brief Write a TLV entry into the unprotected TLV area
 *
 * \param[in] fa        Pointer to the flash area
 * \param[in] hdr       Pointer to the image header
 * \param[in] type      Type of the TLV entry
 * \param[in] val       Pointer to the value to write
 * \param[in] val_len   Length of the value
 *
 * \return 0 on success, non-zero error code on failure
 */
int write_unprot_tlv(const struct rse_bind_flash_area_t *fa, const struct image_header *hdr,
                     uint16_t type, const uint8_t *val, size_t val_len);

/**
 * \brief Get the stored security counter for an image
 *
 * \param[in]  nv_counter_idx   Non-volatile counter index
 * \param[out] security_cnt     Pointer to output FIH-encoded security counter
 *
 * \return FIH_SUCCESS if the counter is read successfully, otherwise FIH_FAILURE
 */
fih_ret get_security_counter_value(uint32_t nv_counter_idx, fih_int *security_cnt);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BL2_BINDING_UTIL_H__ */
