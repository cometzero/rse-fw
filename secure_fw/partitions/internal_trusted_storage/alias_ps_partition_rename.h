/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file alias_ps_partition_rename.h
 *
 * \brief Option to rename Protected Storage (PS) functions to avoid
 *        symbol name clashes between the aliased PS and ITS partitions.
 */

#ifndef __ALIAS_PS_PARTITION_RENAME_H__
#define __ALIAS_PS_PARTITION_RENAME_H__

#define ALIAS_FUNCTION_NAME(x) alias__ ## x

#define tfm_ps_set_req \
        ALIAS_FUNCTION_NAME(tfm_ps_set_req)
#define tfm_ps_get_req \
        ALIAS_FUNCTION_NAME(tfm_ps_get_req)
#define tfm_ps_get_info_req \
        ALIAS_FUNCTION_NAME(tfm_ps_get_info_req)
#define tfm_ps_remove_req \
        ALIAS_FUNCTION_NAME(tfm_ps_remove_req)
#define tfm_protected_storage_service_sfn \
        ALIAS_FUNCTION_NAME(tfm_protected_storage_service_sfn)
#define tfm_ps_entry \
        ALIAS_FUNCTION_NAME(tfm_ps_entry)
#define ps_req_mngr_read_asset_data \
        ALIAS_FUNCTION_NAME(ps_req_mngr_read_asset_data)
#define ps_req_mngr_write_asset_data \
        ALIAS_FUNCTION_NAME(ps_req_mngr_write_asset_data)


#define tfm_ps_init \
        ALIAS_FUNCTION_NAME(tfm_ps_init)
#define tfm_ps_set \
        ALIAS_FUNCTION_NAME(tfm_ps_set)
#define tfm_ps_get \
        ALIAS_FUNCTION_NAME(tfm_ps_get)
#define tfm_ps_get_info \
        ALIAS_FUNCTION_NAME(tfm_ps_get_info)
#define tfm_ps_remove \
        ALIAS_FUNCTION_NAME(tfm_ps_remove)
#define tfm_ps_get_support \
        ALIAS_FUNCTION_NAME(tfm_ps_get_support)

#define ps_system_prepare \
        ALIAS_FUNCTION_NAME(ps_system_prepare)
#define ps_object_create \
        ALIAS_FUNCTION_NAME(ps_object_create)
#define ps_object_read \
        ALIAS_FUNCTION_NAME(ps_object_read)
#define ps_object_write \
        ALIAS_FUNCTION_NAME(ps_object_write)
#define ps_object_delete \
        ALIAS_FUNCTION_NAME(ps_object_delete)
#define ps_object_get_info \
        ALIAS_FUNCTION_NAME(ps_object_get_info)
#define ps_system_wipe_all \
        ALIAS_FUNCTION_NAME(ps_system_wipe_all)

#define ps_object_table_create \
        ALIAS_FUNCTION_NAME(ps_object_table_create)
#define ps_object_table_init \
        ALIAS_FUNCTION_NAME(ps_object_table_init)
#define ps_object_table_obj_exist \
        ALIAS_FUNCTION_NAME(ps_object_table_obj_exist)
#define ps_object_table_get_free_fid \
        ALIAS_FUNCTION_NAME(ps_object_table_get_free_fid)
#if PS_AES_KEY_USAGE_LIMIT != 0
#define ps_object_table_current_gen \
        ALIAS_FUNCTION_NAME(ps_object_table_current_gen)
#define ps_object_table_set_gen \
        ALIAS_FUNCTION_NAME(ps_object_table_set_gen)
#endif
#define ps_object_table_set_obj_tbl_info \
        ALIAS_FUNCTION_NAME(ps_object_table_set_obj_tbl_info)
#define ps_object_table_get_obj_tbl_info \
        ALIAS_FUNCTION_NAME(ps_object_table_get_obj_tbl_info)
#define ps_object_table_delete_object \
        ALIAS_FUNCTION_NAME(ps_object_table_delete_object)
#define ps_object_table_delete_old_table \
        ALIAS_FUNCTION_NAME(ps_object_table_delete_old_table)

#define ps_utils_check_contained_in \
        ALIAS_FUNCTION_NAME(ps_utils_check_contained_in)

#endif /* __ALIAS_PS_PARTITION_RENAME_H__ */
