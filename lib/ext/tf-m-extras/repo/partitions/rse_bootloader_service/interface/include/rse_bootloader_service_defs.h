/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file rse_bootloader_service_defs.h
 * \brief Service ID definitions for the RSE bootloader service interface.
 */
#ifndef __RSE_BOOTLOADER_SERVICE_DEFS_H__
#define __RSE_BOOTLOADER_SERVICE_DEFS_H__

#ifdef __cplusplus
extern "C" {
#endif

/** \brief Service ID for loading an image from flash. */
#define RSE_BOOTLOADER_SERVICE_LOAD_IMAGE               1001U
/** \brief Service ID for loading an image from a provided buffer. */
#define RSE_BOOTLOADER_SERVICE_LOAD_IMAGE_FROM_BUFFER   1002U

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOTLOADER_SERVICE_DEFS_H__ */
