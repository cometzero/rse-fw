/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __CALIPTRA_FUSE_MAP_H__
#define __CALIPTRA_FUSE_MAP_H__

#include <stdint.h>
#include "rse_otp_layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __PACKED_STRUCT
#define __PACKED_STRUCT struct __attribute__((packed))
#endif

/* Region 1: Secrets SoC Mfg Static */
__PACKED_STRUCT region1_t {
    uint32_t uds_seed[16];          /* 0x000, UDS Seed */
    uint32_t zero_count;            /* 0x040, [8:0] UDS Seed ZC */
};

/* Region 2: Secrets In-Field Static */
__PACKED_STRUCT region2_t {
    uint32_t field_entropy0[4];     /* 0x044, Field Entropy #0 */
    uint32_t field_entropy1[4];     /* 0x054, Field Entropy #1 */
    uint32_t zero_count;            /* 0x064, FE0 ZC [6:0], FE1 ZC [21:16] */
};

/* Region 3: Non-Secrets SoC Mfg Static */
__PACKED_STRUCT region3_t {
    uint32_t vendor_pk_hash[12];            /* 0x068, Vendor PK Hash */
    uint32_t idevid_cert_idevid_attr[11];   /* 0x098, IDevID cert attrs */
    uint32_t soc_stepping_id;               /* 0x0C4, Silicon setting differentiation [15:0] */
    uint32_t manuf_debug_unlock_token[16];  /* 0x0C8, Manuf debug unlock token */
    uint32_t zero_count;                    /* 0x108, ZC [10:0] */
};

/* Region 4: Non-Secrets In-Field Static */
__PACKED_STRUCT region4_t {
    uint32_t owner_pk_hash[12];     /* 0x10C, Owner PK Hash */

    uint32_t policy;                /* 0x13C:
                                     * [0]     ANTI_ROLLBACK_DISABLE
                                     * [9:8]   PQC_KEY_TYPE
                                     * [23:16] SOC_MANIFEST_MAX_SVN
                                     */

    uint32_t zero_count;            /* 0x140: [8:0] OWNER_PK_HASH ZC, [20:16] Policy ZC */
};

/* Region 5: Non-Secrets In-Field Dynamic */
__PACKED_STRUCT region5_t {
    uint32_t key_revocation;        /* 0x144:
                                     * [3:0]   ECC_REVOCATION
                                     * [19:16] MLDSA_REVOCATION
                                     */

    uint32_t lms_revocation;        /* 0x148, LMS_REVOCATION */
    uint32_t runtime_svn[4];        /* 0x14C, RUNTIME_SVN  */
    uint32_t soc_manifest_svn[4];   /* 0x15C, SOC_MANIFEST_SVN */
};

/* Region 6: Non-Secrets Misc SoC Mfg Static */
__PACKED_STRUCT region6_t {
    uint32_t noise_source_ring_select;   /* 0x16C, Noise source ring select [1:0] */
    uint32_t noise_source_r0_config;     /* 0x170, Noise source sample count 0 */
    uint32_t noise_source_r1_config;     /* 0x174, Noise source sample count 1 */
    uint32_t noise_source_r2_config;     /* 0x178, Noise source sample count 2 */
    uint32_t noise_source_r3_config;     /* 0x17C, Noise source sample count 3 */
    uint32_t noise_source_nist_data;     /* 0x180, NIST data */

    uint32_t zero_count;                 /* 0x184: Overall zero count [7:0] */
};

/* Region 7: Non-Secrets Misc In-Field Static */
__PACKED_STRUCT region7_t {
    uint32_t caliptra_sku_enable;    /* 0x188, Caliptra SKU Enable control */
    uint32_t obfuscation_key_select; /* 0x18C, Obfuscation Key select */
};

/* Region 8: Non-Secrets Misc In-Field Dynamic */
__PACKED_STRUCT region8_t {
    uint32_t entropy_one_hot;   /* 0x190, [1:0] Entropy source one hot settings */
};

/* Implements: Caliptra OTP v1.6 */
__PACKED_STRUCT rse_otp_caliptra_area_t {
    struct region1_t region1;
    struct region2_t region2;
    struct region3_t region3;
    struct region4_t region4;
    struct region5_t region5;
    struct region6_t region6;
    struct region7_t region7;
    struct region8_t region8;
};

#define CALIPTRA_OTP_SKU_ENABLE_OFFSET \
    (CALIPTRA_OTP_OFFSET_S + offsetof(struct rse_otp_caliptra_area_t, region7.caliptra_sku_enable))

enum tfm_plat_err_t rse_zc_caliptra_set_all_zero_counts(void);

#ifdef __cplusplus
}
#endif

#endif /* __CALIPTRA_FUSE_MAP_H__ */
