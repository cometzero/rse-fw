/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BOOT_SHARED_DATA_H
#define BOOT_SHARED_DATA_H

#include <stddef.h>
#include <stdint.h>

/**
 * \brief Add a TLV entry to the shared boot data area.
 *
 * The shared area is initialized when it does not contain a valid header.
 * An entry with the same major and minor type cannot be added more than once.
 *
 * \param[in] major_type TLV major type identifying the consumer.
 * \param[in] minor_type TLV minor type identifying the data item.
 * \param[in] size       Size of the data in bytes.
 * \param[in] data       Pointer to the data to add.
 *
 * \return 0 on success, or -1 if the input or shared area is invalid, the
 *         entry already exists, or the shared area has insufficient space.
 */
int boot_add_data_to_shared_area(uint8_t major_type, uint16_t minor_type, size_t size,
                                 const uint8_t *data);

#endif /* BOOT_SHARED_DATA_H */
