/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file alias_its_api_rename.h
 *
 * \brief In case of ITS aliasing, the aliased ITS partition uses the
 *        ps_filesystem_interface.c file which in turn also defines
 *        psa_its_xxx APIs. To avoid symbol name clashes between the
 *        client-facing API interface and these internal re-definitions,
 *        this file renames the psa_its_xxx APIs, which are used by the inner layer.
 */

#ifndef __ALIAS_ITS_API_RENAME_H__
#define __ALIAS_ITS_API_RENAME_H__

#define ALIAS_FUNCTION_NAME(x) alias__ ## x

#define psa_its_set \
        ALIAS_FUNCTION_NAME(psa_its_set)
#define psa_its_get \
        ALIAS_FUNCTION_NAME(psa_its_get)
#define psa_its_get_info \
        ALIAS_FUNCTION_NAME(psa_its_get_info)
#define psa_its_remove \
        ALIAS_FUNCTION_NAME(psa_its_remove)

#endif /* __ALIAS_ITS_API_RENAME_H__ */
