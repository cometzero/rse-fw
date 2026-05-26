/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __IMAGE_LAYOUT_H__
#define __IMAGE_LAYOUT_H__

#include "region_defs.h"
#include <stdint.h>
#include "bl1_main_config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bl1_main_image_t bl1_main_image_t;

#define TFM_BL1_MAIN_IMAGE_DECRYPT_MAGIC_EXPECTED 0xDEADBEEF
#define TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY (1UL << 0)

#ifndef __PACKED_STRUCT
#define __PACKED_STRUCT struct __attribute__((packed))
#endif /* __PACKED_STRUCT */

#ifndef __PACKED_UNION
#define __PACKED_UNION union __attribute__((packed))
#endif /* __PACKED_UNION */

#ifdef BL2
#define BL1_MAIN_LOAD_CODE_START      (BL2_CODE_START)
#define BL1_MAIN_LOAD_IMAGE_CODE_SIZE (IMAGE_BL2_CODE_SIZE)
#define BL1_MAIN_LOAD_CODE_SIZE       (BL2_CODE_SIZE)
#else
#define BL1_MAIN_LOAD_CODE_START      (S_CODE_START)
#define BL1_MAIN_LOAD_IMAGE_CODE_SIZE (IMAGE_S_CODE_SIZE)
#define BL1_MAIN_LOAD_CODE_SIZE       (S_CODE_SIZE)
#endif /* BL2 */

/** \brief Monotonic software version carried in the BL1 image metadata. */
__PACKED_STRUCT tfm_bl1_image_version_t {
    uint8_t  major;     /*!< Major software version. */
    uint8_t  minor;     /*!< Minor software version. */
    uint16_t revision;  /*!< Revision component of the software version. */
    uint32_t build_num; /*!< Build number associated with the image. */
};

/** \brief Signature record stored in the authenticated image header. */
__PACKED_STRUCT tfm_bl1_image_signature_t {
    uint8_t rotpk[TFM_BL1_MAIN_ROTPK_MAX_SIZE]; /*!< Embedded ROTPK material or
                                                  hash, depending on
                                                  configuration. */
    uint32_t rotpk_len; /*!< Length in bytes of the embedded ROTPK
                             material. */
    uint8_t sig[TFM_BL1_MAIN_SIG_MAX_SIZE]; /*!< Signature bytes covering the
                                              protected image values. */
    uint32_t sig_len; /*!< Length in bytes of the signature stored in
                           \c sig. */
};

/** \brief BL1 image container holding authenticated metadata and payload. */
__PACKED_STRUCT bl1_main_image_t {
    __PACKED_UNION {
        __PACKED_STRUCT {
            /** \brief Unencrypted header authenticated by the image signatures. */
            __PACKED_STRUCT {
#ifdef TFM_BL1_MAIN_IMAGE_BINDING
                uint8_t binding_tag[16]; /*!< Optional binding tag tying the
                                              image to a device state. */
                uint32_t verified_signer_bitmap; /*!< Bitmap of signer indices
                                                       that verified before
                                                       image binding. */
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */
                struct tfm_bl1_image_signature_t sigs[TFM_BL1_MAIN_SIGNER_AMOUNT]; /*!< Signature records
                                                                                      accepted for this
                                                                                      image. */
            } header;
            /** \brief Protected metadata and loadable image payload. */
            __PACKED_STRUCT {
                struct tfm_bl1_image_version_t version; /*!< Authenticated
                                                             software version
                                                             of the payload
                                                             image. */
                uint32_t security_counter; /*!< Authenticated anti-rollback
                                                 counter for the image. */
                uint32_t image_load_addr; /*!< SRAM base address where the
                                                full image container is
                                                copied. */
                uint8_t soc_unique_id[12]; /*!< Expected SoC unique ID for
                                                 image/device binding. */
                uint32_t flags; /*!< Authenticated image flags controlling
                                      boot behaviour, including insecure test
                                      modes such as forcing the BL2 image
                                      encryption key to all-zero. */
#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
                uint8_t ctr_iv[16]; /*!< CTR IV placed immediately before
                                          ciphertext for single-shot
                                          decryption. Must be last to use
                                          the single-shot API. */
#endif
                /** \brief Encrypted or plaintext payload region copied into SRAM. */
                __PACKED_STRUCT {
#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
                    uint32_t decrypt_magic; /*!< Magic value used to confirm
                                                  successful decryption. */
#endif
                    uint8_t data[BL1_MAIN_LOAD_IMAGE_CODE_SIZE]; /*!< Loadable
                                                                       image
                                                                       bytes,
                                                                       including
                                                                       the
                                                                       next-stage
                                                                       vector
                                                                       table. */
                } encrypted_data;
            } protected_values;
        };
        /** \brief Raw view sized for the maximum supported BL1 image header. */
        uint8_t raw[BL1_MAIN_LOAD_IMAGE_CODE_SIZE + TFM_BL1_MAIN_HEADER_MAX_SIZE]; /*!< Raw view sized for
                                                                                       the maximum
                                                                                       supported BL1
                                                                                       image header. */
    };
};

#ifdef __cplusplus
}
#endif

#endif /* __IMAGE_LAYOUT_H__ */
