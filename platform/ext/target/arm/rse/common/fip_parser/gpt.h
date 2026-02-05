/*
 * Copyright (c) 2016-2025, ARM Limited and Contributors. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef GPT_H
#define GPT_H

#include <stdint.h>
#include <stddef.h>
#include "uuid.h"

#include "tfm_plat_defs.h"

#define PARTITION_TYPE_GPT     0xee
#define EFI_NAMELEN_MAX        36
#define GPT_HEADER_OFFSET      PLAT_PARTITION_BLOCK_SIZE
#define GPT_ENTRY_OFFSET       (GPT_HEADER_OFFSET + PLAT_PARTITION_BLOCK_SIZE)
#define GPT_SIGNATURE          "EFI PART"
#define PRIMARY_FIP_GPT_NAME   "FIP_A"
#define SECONDARY_FIP_GPT_NAME "FIP_B"
#define FWU_METADATA_GPT_NAME  "FWU-Metadata"
#define FWU_BK_METADATA_GPT_NAME "Bkup-FWU-Metadata"
#define FWU_PRIVATE_METADATA_1_GPT_NAME "private_metadata_1"

typedef struct gpt_entry {
    struct efi_guid type_uuid;
    struct efi_guid unique_uuid;
    uint64_t        first_lba;
    uint64_t        last_lba;
    uint64_t        attr;
    uint16_t        name[EFI_NAMELEN_MAX];
    uint8_t         reserved[]; /*!< If list_entry_size in gpt_header_t > 128, this is reserved as 0 */
} gpt_entry_t;

typedef struct gpt_header {
    uint8_t         signature[8];
    uint32_t        revision;
    uint32_t        size;
    uint32_t        header_crc;
    uint32_t        reserved;
    uint64_t        current_lba;
    uint64_t        backup_lba;
    uint64_t        first_lba;
    uint64_t        last_lba;
    struct efi_guid disk_uuid;
    uint64_t        list_lba;        /*!< starting LBA of array of partition entries */
    uint32_t        list_num;        /*!< number of partition entries in array */
    uint32_t        list_entry_size; /*!< size of a single partition entry (usually 128) */
    uint32_t        list_crc;
} gpt_header_t;

/*!< GPT Table populated after parsing the GPT header and list entries */
typedef struct gpt_table {
    gpt_header_t header;
    gpt_entry_t *entries; /*!< List entries */
    uint32_t entry_count; /*!< Number of list entries */
    size_t entry_size;    /*!< Size of list entry supported by the table */
} gpt_table_t;

/**
 * \brief                    Read a GPT header from flash into a struct.
 *
 * \param[in]  table_base    The RSE address mapped to the GPT table base in
 *                           host flash.
 * \param[in]  atu_slot_size The size of the ATU region that was mapped for
 *                           access to this FIP. This is used to prevent reads
 *                           outside the mapped region.
 * \param[out] header        Pointer to a gpt_header_t struct that will be
 *                           filled with the header data.
 * \return                   TFM_PLAT_ERR_SUCCESS if operation completed
 *                           successfully, another value on error.
 */
enum tfm_plat_err_t gpt_get_header(uint32_t table_base, size_t atu_slot_size,
                   gpt_header_t *header);

/**
 * \brief                       Read a GPT list entry from flash into a struct.
 *                              Which list entry should be read is determined
 *                              by matching the name of the partition.
 *
 * \param[in]  list_base        The RSE address mapped to the GPT entry list base
 *                              in host flash.
 * \param[in]  list_num_entries The number of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  list_entry_size  The size of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  name             The name of the partition whose list entry
 *                              should be read into the struct. Unlike the GPT
 *                              list entry spec, this must be an ascii-encoded
 *                              string.
 * \param[in]  name_size        The size in bytes of the name string (ANSI), with
 *                              the NULL terminator
 * \param[in]  atu_slot_size    The size of the ATU region that was mapped for
 *                              access to this FIP. This is used to prevent
 *                              reads outside the mapped region.
 * \param[out] entry            Pointer to a gpt_entry_t struct that will be
 *                              filled with the list entry data.
 * \return                      TFM_PLAT_ERR_SUCCESS if operation completed
 *                              successfully, another value on error.
 */
enum tfm_plat_err_t gpt_get_list_entry_by_name(uint32_t list_base, uint32_t list_num_entries,
                               size_t list_entry_size, const char *name,
                               size_t name_size, size_t atu_slot_size,
                               gpt_entry_t *entry);

/**
 * \brief                       Read a GPT list entry from flash into a struct.
 *                              Which list entry should be read is determined
 *                              by matching the image uuid of the partition.
 *
 * \param[in]  list_base        The RSE address mapped to the GPT entry list base
 *                              in host flash.
 * \param[in]  list_num_entries The number of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  list_entry_size  The size of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  image_uuid       The unique uuid of the image used during
 *                              parsing
 * \param[in]  atu_slot_size    The size of the ATU region that was mapped for
 *                              access to this FIP. This is used to prevent
 *                              reads outside the mapped region.
 * \param[out] entry            Pointer to a gpt_entry_t struct that will be
 *                              filled with the list entry data.
 * \return                      TFM_PLAT_ERR_SUCCESS if operation completed
 *                              successfully, another value on error.
 */
enum tfm_plat_err_t gpt_get_list_entry_by_image_uuid(uint32_t list_base,
                                                     uint32_t list_num_entries,
                                                     size_t list_entry_size,
                                                     uuid_t image_uuid,
                                                     size_t atu_slot_size,
                                                     gpt_entry_t *entry);

/**
 * \brief                       Read GPT list entries from flash into a struct.
 *                              Which list entry should be read is determined
 *                              by matching the type uuid of the partition.
 *
 * \param[in]  list_base        The RSE address mapped to the GPT entry list base
 *                              in host flash.
 * \param[in]  list_num_entries The number of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  list_entry_size  The size of entries in the GPT entry list, as
 *                              read from the header.
 * \param[in]  type_uuid        The type uuid of the image used during parsing
 * \param[in]  atu_slot_size    The size of the ATU region that was mapped for
 *                              access to this FIP. This is used to prevent
 *                              reads outside the mapped region.
 * \param[out] entries          gpt_entry_t struct that will be filled with the
 *                              list entry data.
 * \return                      TFM_PLAT_ERR_SUCCESS if operation completed
 *                              successfully, another value on error.
 */
enum tfm_plat_err_t gpt_get_list_entry_by_type_uuid(uint32_t list_base,
                                                    uint32_t list_num_entries,
                                                    size_t list_entry_size,
                                                    uuid_t type_uuid,
                                                    size_t atu_slot_size,
                                                    gpt_entry_t entries[2]);

/**
 * \brief                       Read the GPT header and entire entry list into a
 *                              caller provided buffer.
 *
 * \param[in]  table_base       The RSE address mapped to the GPT table base in
 *                              host flash.
 * \param[in]  region_size      Size of the mapped region.
 * \param[in]  table_buffer     Pointer to the buffer that will hold the
 *                              resulting gpt_table_t structure and entry list.
 * \param[in]  table_buffer_size Size of \p table_buffer in bytes.
 * \param[out] table            On success, updated to point at the table view
 *                              stored within \p table_buffer.
 *
 * \return                      TFM_PLAT_ERR_SUCCESS on success.
 */
enum tfm_plat_err_t gpt_populate_table(uint32_t table_base,
                                   size_t region_size,
                                   uint8_t *table_buffer,
                                   size_t table_buffer_size,
                                   gpt_table_t **table);

/**
 * \brief                       Find an entry in a previously read GPT table by
 *                              partition name.
 *
 * \param[in]  table            Pointer returned by gpt_read_table().
 * \param[in]  name             ASCII partition name.
 * \param[in]  name_size        Length of \p name excluding the NULL terminator.
 *                              The byte immediately following the name must be
 *                              the NULL terminator.
 * \param[out] entry            On success, updated to point at the matching
 *                              entry within \p table.
 *
 * \return                      TFM_PLAT_ERR_SUCCESS on success.
 */
enum tfm_plat_err_t gpt_table_get_entry_by_name(const gpt_table_t *table,
                                                const char *name,
                                                size_t name_size,
                                                const gpt_entry_t **entry);

/**
 * \brief                       Find an entry in a previously read GPT table by
 *                              unique UUID.
 *
 * \param[in]  table            Pointer returned by gpt_read_table().
 * \param[in]  image_uuid       UUID to match.
 * \param[out] entry            On success, updated to point at the matching
 *                              entry within \p table.
 *
 * \return                      TFM_PLAT_ERR_SUCCESS on success.
 */
enum tfm_plat_err_t gpt_table_get_entry_by_uuid(const gpt_table_t *table,
                                                const uuid_t image_uuid,
                                                const gpt_entry_t **entry);

#endif /* GPT_H */
