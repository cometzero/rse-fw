/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "bl1_main_integration_tests.h"

#include <stdint.h>
#include <string.h>

#include "bl1_main_image.h"
#include "flash_layout.h"
#include "fih.h"
#include "region_defs.h"
#include "rse_bl1_main_helpers.h"
#include "test_framework_helpers.h"

extern fih_ret bl1_main_validate_image_at_addr(bl1_main_image_t *image);

static bl1_main_image_t test_image;

static int setup_test_image(bl1_main_image_t **image)
{
    *image = &test_image;

#ifdef RSE_USE_HOST_FLASH
    if (rse_bl1_main_pre_load(0) != 0) {
        return 1;
    }
#endif

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    memcpy(*image,
           (const uint8_t *)(FLASH_BL1_BASE_ADDRESS + bl1_image_get_flash_offset(0)),
           BL2_CODE_SIZE + BL1_MAIN_HEADER_SIZE);
    return 0;
#else
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(bl1_image_copy_to_sram, fih_rc, 0, (uint8_t *)*image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        return 0;
    }

    FIH_CALL(bl1_image_copy_to_sram, fih_rc, 1, (uint8_t *)*image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        return 0;
    }
#endif

    return 1;
}

static void tfm_bl1_integration_test_5001(struct test_result_t *ret)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    bl1_main_image_t *image;

    if(setup_test_image(&image)) {
        TEST_FAIL("Test image setup failed");
        return;
    }

    memset(image, 0, sizeof(bl1_main_image_t));

    FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        TEST_FAIL("Bad image was successfully validated");
        return;
    }

    ret->val = TEST_PASSED;
}

static void tfm_bl1_integration_test_5002(struct test_result_t *ret)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    bl1_main_image_t *image;

    if(setup_test_image(&image)) {
        TEST_FAIL("Test image setup failed");
        return;
    }

    image->protected_values.encrypted_data.data[0] ^= 0xFF;

    FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        TEST_FAIL("Bad image was successfully validated");
        return;
    }

    ret->val = TEST_PASSED;
}

static void tfm_bl1_integration_test_5003(struct test_result_t *ret)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    bl1_main_image_t *image;

    if(setup_test_image(&image)) {
        TEST_FAIL("Test image setup failed");
        return;
    }

    image->protected_values.encrypted_data.data[IMAGE_BL2_CODE_SIZE - 1] ^= 0xFF;

    FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        TEST_FAIL("Bad image was successfully validated");
        return;
    }

    ret->val = TEST_PASSED;
}

static struct test_t integration_tests[] = {
    {&tfm_bl1_integration_test_5001, "TFM_BL1_MAIN_INTEGRATION_TEST_5001",
     "INTEGRATION zeroed image test" },
    {&tfm_bl1_integration_test_5002, "TFM_BL1_MAIN_INTEGRATION_TEST_5002",
     "INTEGRATION bit-flipped first byte test" },
    {&tfm_bl1_integration_test_5003, "TFM_BL1_MAIN_INTEGRATION_TEST_5003",
     "INTEGRATION bit-flipped last byte test" },
};

void register_testsuite_bl1_main_integration(struct test_suite_t *p_test_suite)
{
    uint32_t list_size = (sizeof(integration_tests) / sizeof(integration_tests[0]));

    set_testsuite("INTEGRATION test (TFM_BL1_MAIN_INTEGRATION_TEST_5XXX)",
                  integration_tests, list_size, p_test_suite);
}
