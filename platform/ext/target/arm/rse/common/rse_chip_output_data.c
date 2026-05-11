/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <assert.h>

#include "device_definition.h"
#include "platform_error_codes.h"
#include "region_defs.h"
#include "rse_chip_output_data.h"
#include "rse_kmu_keys.h"
#include "rse_otp_dev.h"
#include "rse_otp_layout.h"
#include "rse_provisioning_message.h"
#include "rse_persistent_data.h"
#include "tfm_log.h"
#include "tfm_plat_defs.h"
#include "tfm_plat_otp.h"
#include "fatal_error.h"
#include "psa/crypto.h"
#include "rse_soc_uid.h"
#include "bl1_crypto.h"
#include "rse_provisioning_values.h"
#include "cc3xx_drv.h"
#include "rse_bl1_random.h"
#include "mldsa_crypto_psa.h"

/**
 * @brief Checks whether an OTP memory area contains any non-zero word.
 *
 * @note  It directly accesses the OTP memory without going through the HAL
 *        to minimise the performance overhead
 *
 * @param[in] start         Pointer to the start of the OTP area to check.
 * @param[in] size          Length in bytes of the area to check. This must be
 *                          word-aligned.
 *
 * @return true if the area is non-zero, false otherwise
 *
 */
static bool check_non_zero_area(volatile const void *start, uint32_t size)
{
    volatile const uint32_t *words = start;

    assert(!(size % sizeof(uint32_t)));

    for (uint32_t idx = 0; idx < size / sizeof(uint32_t); idx += 1) {
        if (words[idx] != 0) {
            return true;
        }
    }

    return false;
}

static bool is_rse_chip_output_data_available_in_otp(void)
{
    if (!P_RSE_OTP_CM_IS_VALID) {
        return false;
    }

    const bool is_cmac_available =
        check_non_zero_area(P_RSE_OTP_CM->cod.cod_cmac,
                            sizeof(P_RSE_OTP_CM->cod.cod_cmac));
#if defined(RSE_OTP_HAS_COD_RAK_PUB) && !defined(RAK_IS_MLDSA_KEY)
    if (is_cmac_available) {
        return check_non_zero_area(
            P_RSE_OTP_CM->cod.rak_pub,
            sizeof(P_RSE_OTP_CM->cod.rak_pub));
    }
#endif /* RSE_OTP_HAS_COD_RAK_PUB */

    return is_cmac_available;
}

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
static bool ieee_ecid_is_generated(void)
{
    return check_non_zero_area(P_RSE_OTP_SOC_ID->ieee_ecid,
                               sizeof(P_RSE_OTP_SOC_ID->ieee_ecid));
}

static enum tfm_plat_err_t check_otp_soc_id_fields(void)
{
    enum tfm_plat_err_t err;
    bool soc_uid_is_generated = false;
#ifdef RSE_OTP_HAS_SOC_AREA
    if (!P_RSE_OTP_SOC_IS_VALID) {
        FATAL_ERR(TFM_PLAT_ERR_COD_SOC_AREA_NOT_VALID);
        return TFM_PLAT_ERR_COD_SOC_AREA_NOT_VALID;
    }
#endif /* RSE_OTP_HAS_SOC_AREA */

    err = rse_soc_uid_is_generated(&soc_uid_is_generated);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    if (!soc_uid_is_generated) {
        FATAL_ERR(TFM_PLAT_ERR_COD_SOC_UID_NOT_GENERATED);
        return TFM_PLAT_ERR_COD_SOC_UID_NOT_GENERATED;
    }

    if (!ieee_ecid_is_generated()) {
        FATAL_ERR(TFM_PLAT_ERR_IEEE_ECID_NOT_GENERATED);
        return TFM_PLAT_ERR_IEEE_ECID_NOT_GENERATED;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_soc_family_id_from_otp(uint32_t *soc_family_id)
{
#if defined(RSE_OTP_HAS_SOC_AREA)
    *soc_family_id =
        P_RSE_OTP_SOC_IS_VALID ? *((uint32_t *)P_RSE_OTP_SOC_ID->family_id) : 0;
#elif defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    *soc_family_id = *((uint32_t *)P_RSE_OTP_SOC_ID->family_id);
#endif /* RSE_OTP_HAS_SOC_AREA */

    if (*soc_family_id == 0) {
        ERROR("SoC Family ID is not valid\n");
        FATAL_ERR(TFM_PLAT_ERR_SOC_FAMILY_ID_NOT_GENERATED);
        return TFM_PLAT_ERR_SOC_FAMILY_ID_NOT_GENERATED;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */

enum tfm_plat_err_t rse_fetch_cod_data_fields_from_otp(
    struct rse_chip_output_data_fields_t *cod_fields,
    bool fetch_fields_from_cm_area)
{
    enum tfm_plat_err_t err = TFM_PLAT_ERR_SUCCESS;
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t plat_err;
    size_t hash_size;
    __ALIGNED(4) uint8_t otp_dma_ics[RSE_OTP_DMA_ICS_SIZE];
    const struct rse_otp_area_info_t bl1_patch_area_info = P_RSE_OTP_HEADER->bl1_patch_area_info;
    const size_t bl1_main_hash_offset = bl1_patch_area_info.offset +
                                        offsetof(struct rse_otp_bl1_patch_area_t, bl1_main_hash);
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
#if !defined(RSE_OTP_HAS_COD_RAK_PUB) || defined(RAK_IS_MLDSA_KEY)
    static uint8_t rak[RSE_COD_RAK_PRIV_SIZE];
#ifndef RAK_IS_MLDSA_KEY
    cc3xx_err_t cc_err;
#endif
#endif

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    plat_err = check_otp_soc_id_fields();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("COD: SOC ID fields check returned 0x%08x\n", plat_err);
        return plat_err;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->unique_id),
                           sizeof(P_RSE_OTP_SOC_ID->unique_id),
                           (uint8_t *)cod_fields->soc_uid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->ieee_ecid),
                           sizeof(P_RSE_OTP_SOC_ID->ieee_ecid),
                           (uint8_t *)cod_fields->soc_ieee_ecid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    uint32_t *ptr = __builtin_assume_aligned(&cod_fields->soc_family_id, sizeof(uint32_t));
    plat_err = get_soc_family_id_from_otp(ptr);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif /* RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */

    lcm_err = lcm_otp_read(&LCM_DEV_S, bl1_main_hash_offset,
                           RSE_OTP_BL1_MAIN_HASH_SIZE,
                           (uint8_t *)cod_fields->bl1_main_hash);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    plat_err = tfm_plat_otp_read(PLAT_OTP_ID_DMA_ICS, sizeof(otp_dma_ics),
                                 otp_dma_ics);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* Hash the DMA ICS just read from the OTP using SHA-384 */
    status = psa_hash_compute(PSA_ALG_SHA_384, otp_dma_ics, sizeof(otp_dma_ics),
                              cod_fields->dma_ics_hash,
                              sizeof(cod_fields->dma_ics_hash), &hash_size);

    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_COD_DMA_ICS_HASH_COMPUTE_FAILED);
        return TFM_PLAT_ERR_COD_DMA_ICS_HASH_COMPUTE_FAILED;
    }

    assert(hash_size == 48);

    if (!fetch_fields_from_cm_area) {
        return TFM_PLAT_ERR_SUCCESS;
    } else if (!P_RSE_OTP_CM_IS_VALID) {
        FATAL_ERR(TFM_PLAT_ERR_COD_FIELDS_NOT_PROVISIONED);
        return TFM_PLAT_ERR_COD_FIELDS_NOT_PROVISIONED;
    }

#if defined(RSE_OTP_HAS_COD_RAK_PUB) && !defined(RAK_IS_MLDSA_KEY)
    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_CM->cod.rak_pub),
                           sizeof(P_RSE_OTP_CM->cod.rak_pub),
                           (uint8_t *)cod_fields->rak_pub);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#else
    err = rse_setup_iak_seed(NULL, 0);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#if defined(RAK_IS_MLDSA_KEY)
    err = bl1_mldsa_derive_key(TFM_BL1_KEY_IAK_SEED,
                               (const uint8_t *)"RAPK_PRIV", sizeof("RAPK_PRIV"),
                               NULL, 0, (uint8_t *)cod_fields->rak_pub, MLDSA_PUBLIC_KEY_SIZE,
                               rak, MLDSA_PRIVATE_KEY_SIZE);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#else
    err = bl1_ecc_derive_key(TFM_BL1_CURVE_P384, TFM_BL1_KEY_IAK_SEED,
                                (const uint8_t *)"RAPK_PRIV", sizeof("RAPK_PRIV"),
                                NULL, 0, (uint32_t *)rak, sizeof(rak));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    cc_err = cc3xx_lowlevel_ecdsa_getpub(CC3XX_EC_CURVE_SECP_384_R1, (uint32_t *)rak, sizeof(rak),
                                         (uint32_t *)&cod_fields->rak_pub[0], 48, NULL,
                                         (uint32_t *)(&cod_fields->rak_pub[48]), 48, NULL);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        err = (enum tfm_plat_err_t)cc_err;
        goto out;
    }
#endif /* RAK_IS_MLDSA_KEY */
#endif /* RSE_OTP_HASH_COD_RAK_PUB */

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_CM->
                                                    provisioning_blob_version),
                           sizeof(P_RSE_OTP_CM->provisioning_blob_version),
                           (uint8_t *)&(cod_fields->cm_prov_blob_version));
    if (lcm_err != LCM_ERROR_NONE) {
        err = (enum tfm_plat_err_t)lcm_err;
    }

#if !defined(RSE_OTP_HAS_COD_RAK_PUB) || defined(RAK_IS_MLDSA_KEY)
out:
    (void)rse_bl1_random_generate_fast(rak, sizeof(rak));
#endif
    return err;
}

enum tfm_plat_err_t
rse_generate_chip_output_data_mac(struct rse_chip_output_data_fields_t *cod_fields,
                                  uint8_t *cod_cmac, size_t cod_cmac_size)

{
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
    size_t mac_length = 0;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;

    status = cc3xx_get_opaque_key(RSE_KMU_SLOT_EXPORT_KEY, &key_id);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    status = psa_mac_compute(key_id, PSA_ALG_CMAC,
                             (const uint8_t *)cod_fields, sizeof(*cod_fields),
                             cod_cmac, cod_cmac_size, &mac_length);

    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_COD_MAC_COMPUTE_FAILED);
        return TFM_PLAT_ERR_COD_MAC_COMPUTE_FAILED;
    }

    assert(mac_length == 16);

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t
rse_get_chip_output_data(struct rse_chip_output_data_structure_t *cod_data)
{
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t plat_err;

    /* Check if we have COD data (rse_otp_cod_cm_area_t) in OTP */
    if (!is_rse_chip_output_data_available_in_otp()) {
        FATAL_ERR(TFM_PLAT_ERR_COD_DATA_NOT_PROVISIONED);
        return TFM_PLAT_ERR_COD_DATA_NOT_PROVISIONED;
    }

    /* Read the CM Area as well */
    plat_err = rse_fetch_cod_data_fields_from_otp(&(cod_data->cod_fields), true);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_CM->cod.cod_cmac),
                           sizeof(P_RSE_OTP_CM->cod.cod_cmac),
                           (uint8_t *)cod_data->cod_cmac);

    return (enum tfm_plat_err_t)lcm_err;
}

enum tfm_plat_err_t rse_chip_output_data_setup_key(void)
{
    enum tfm_plat_err_t err;
    uint32_t soc_family_id;

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    err = get_soc_family_id_from_otp(&soc_family_id);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#else
    assert(0);
    soc_family_id = 0;
#endif

    /* This key is used for the CMAC operation and is derived from KMASTER */
    err = rse_setup_export_key((const uint8_t *)"KEXPORT_CM", sizeof("KEXPORT_CM"),
                               (const uint8_t *)&soc_family_id, sizeof(uint32_t));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("CM Export key setup failed\n");
        return err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
