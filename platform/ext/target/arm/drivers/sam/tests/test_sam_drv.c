/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdbool.h>
#include <string.h>
#include <assert.h>

#include "test_framework.h"
#include "tfm_utils.h"

#include "sam_drv.h"
#include "sam_reg_map.h"
#include "test_sam_drv.h"
#include "device_definition.h"

#include "rse_sam_config.h"

/* Local test helpers */
static bool test_assert(struct test_result_t *ret, bool cond, const char *msg)
{
    if (!cond) {
        TEST_FAIL(msg);
        return false;
    }

    return true;
}

#define SAM_REGISTERS(dev) ((struct sam_reg_map_t *)((dev)->cfg->base))

#define SAMRRLS_IDX(event_id) ((uint32_t)(event_id) >> 3)
#define SAMRRLS_OFF(event_id) (((uint32_t)(event_id) & 0x7UL) << 2)
#define SAMRRLS_MASK(event_id) (0xFUL << SAMRRLS_OFF(event_id))

/* Local test values */
#define SAM_TEST_RRLS_RESPONSE_NONE_FIELD 0b0000U
#define SAM_TEST_RRLS_COLD_RESET_FIELD 0b1000U
#define SAM_TEST_RRLS_WARM_RESET_FIELD 0b1001U

#define SAM_TEST_WATCHDOG_CLEAR_COUNT 0x0U
#define SAM_TEST_WATCHDOG_SIMPLE_COUNT 0x7U
#define SAM_TEST_WATCHDOG_OVERSIZED_COUNT 0x04000007U
#define SAM_TEST_WATCHDOG_OVERSIZED_COUNT_MASKED 0x7U
#define SAM_TEST_WATCHDOG_NMI_RESPONSE_FIELD (1UL << 26)
#define SAM_TEST_WATCHDOG_COUNT_SAMICV_DELTA (-3)
#define SAM_TEST_WATCHDOG_NMI_SAMICV_DELTA (-4)

/* Test log string tables */
/* Array of names for each event, useful for printing errors */
#define STRING_ENTRY(EVENT) \
    [EVENT] = #EVENT
static const char * const event_strings[] = {
    STRING_ENTRY(RSE_SAM_EVENT_LCM_FATAL_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_CPU_LOCKUP),
    STRING_ENTRY(RSE_SAM_EVENT_ATU_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_KMU_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_CRYPTO_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_SIC_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_AES_DFA_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_AES_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_DMA_DCLS_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_PSI_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_BUS_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_PROCESSOR_DCLS_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_PROCESSOR_RAS_SET_0),
    STRING_ENTRY(RSE_SAM_EVENT_PROCESSOR_RAS_SET_1),
    STRING_ENTRY(RSE_SAM_EVENT_PROCESSOR_RAS_SET_2),
    STRING_ENTRY(RSE_SAM_EVENT_SRAM_PARTIAL_WRITE),
    STRING_ENTRY(RSE_SAM_EVENT_VM0_SINGLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM1_SINGLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM2_SINGLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM3_SINGLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM0_DOUBLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM1_DOUBLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM2_DOUBLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_VM3_DOUBLE_ECC_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_SRAM_MPC_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_SIC_MPC_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_ATU_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_PPR_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_SYSCTRL_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_CPU_PPB_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_SACFG_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_NSACFG_PARITY_ERROR),
    STRING_ENTRY(RSE_SAM_EVENT_INTEGRITY_CHECKER_ALARM),
    STRING_ENTRY(RSE_SAM_EVENT_TRAM_PARITY_ERROR),
    /* Reserved 37-47 */
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_0),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_1),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_2),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_3),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_4),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_5),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_6),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_7),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_8),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_9),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_10),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_11),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_12),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_13),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_14),
    STRING_ENTRY(RSE_SAM_EVENT_EXTERNAL_SENSOR_15),

    [RSE_SAM_EVENT_COUNT] = "INVALID",
};

static const char * const event_id_strings[] = {
    STRING_ENTRY(SAM_EVENT_CONFIG_INTEGRITY_ERROR),
    STRING_ENTRY(SAM_EVENT_WATCHDOG_TIMER),
    STRING_ENTRY(SAM_EVENT_DUPLICATION_ERROR),
    STRING_ENTRY(SAM_EVENT_USECASE_SPECIFIC_START),
    STRING_ENTRY(SAM_EVENT_ID_MAX),
};

static const char * const response_strings[] = {
    STRING_ENTRY(SAM_RESPONSE_NONE),
    STRING_ENTRY(SAM_RESPONSE_COLD_RESET),
    STRING_ENTRY(SAM_RESPONSE_WARM_RESET),
    STRING_ENTRY(SAM_RESPONSE_NMI),
    STRING_ENTRY(SAM_RESPONSE_CRITICAL_SEVERITY_FAULT_INTERRUPT),
    STRING_ENTRY(SAM_RESPONSE_SEVERE_FAULT_INTERRUPT),
    STRING_ENTRY(SAM_RESPONSE_ACTION_5),
    STRING_ENTRY(SAM_RESPONSE_ACTION_6),
    STRING_ENTRY(SAM_RESPONSE_ACTION_7),
};

/* Register access helpers */
/* Read the SAMICV register */
static uint32_t get_samicv(void)
{
    return SAM_REGISTERS(&SAM_DEV_S)->samicv;
}

/* Read the SAMWDCIV register */
static uint32_t get_samwdciv(void)
{
    return SAM_REGISTERS(&SAM_DEV_S)->samwdciv;
}

/* Read the response field for a SAM event */
static uint32_t get_samrrls_field(enum sam_event_id_t event)
{
    const uint32_t reg = SAM_REGISTERS(&SAM_DEV_S)->samrrls[SAMRRLS_IDX(event)];
    return (reg & SAMRRLS_MASK(event)) >> SAMRRLS_OFF(event);
}

/* Register expectation helpers */
/* Check SAMICV changed by the expected delta */
static void expect_samicv_delta(struct test_result_t *ret, uint32_t samicv_before, int32_t delta)
{
    const uint32_t samicv_after = get_samicv();
    const uint32_t samicv_expected = samicv_before + delta;

    TEST_LOG("   SAMICV: expected %u, got %u\r\n", samicv_expected, samicv_after);
    if (!test_assert(ret, samicv_expected == samicv_after, "Corruption detected of SAMICV")) {
        return;
    }
}

/* Check the SAMWDCIV register value */
static void expect_samwdciv(struct test_result_t *ret, uint32_t samwdciv_expected)
{
    const uint32_t samwdciv_after = get_samwdciv();

    TEST_LOG("   SAMWDCIV: expected 0x%x, got 0x%x\r\n", samwdciv_expected, samwdciv_after);
    if (!test_assert(ret, samwdciv_expected == samwdciv_after,
                     "Corruption detected of SAMWDCIV")) {
        return;
    }
}

/* Check the SAMIM register value */
static void expect_samim(struct test_result_t *ret, enum sam_event_id_t event, bool samim_expected)
{
    const uint32_t samim_value =
        SAM_REGISTERS(&SAM_DEV_S)->samim[event >> 5] & (1UL << (event & 0x1F));
    const bool samim_enabled = samim_value != 0U;

    TEST_LOG("   SAMIM: expected %s, got %s\r\n",
             samim_expected ? "enabled" : "disabled",
             samim_enabled ? "enabled" : "disabled");
    if (!test_assert(ret, samim_expected == samim_enabled, "SAMIM not set correctly")) {
        return;
    }
}

/* Check the SAMRRLS response field for a SAM event */
static void expect_samrrls(struct test_result_t *ret, enum sam_event_id_t event_id,
                           uint32_t samrrls_expected)
{
    const uint32_t samrrls_actual = get_samrrls_field(event_id);

    TEST_LOG("   SAMRRLS: expected 0x%x, got 0x%x\r\n", samrrls_expected, samrrls_actual);
    if (!test_assert(ret, samrrls_expected == samrrls_actual, "SAMRRLS not set correctly")) {
        return;
    }
}

/* Tests */

/* Test setup */
/* Initialize the SAM driver */
static void sam_drv_test_init(struct test_result_t *ret)
{
    if (!test_assert(ret, sam_init(&SAM_DEV_S) == SAM_ERROR_NONE, "SAM initialisation failed!")) {
        return;
    }
}

/* SAMIM tests */
/* Enable a valid event. SAMICV should decrement */
static void sam_drv_test_enable_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    if (!test_assert(ret, sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to disable event")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to enable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, -1);
    expect_samim(ret, event, true);
}

/* Enable an already enabled event. SAMICV should not change */
static void sam_drv_test_enable_event_idempotent(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to enable event")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event again: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to enable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, 0);
    expect_samim(ret, event, true);
}

/* Enable an invalid event. SAMICV should not change */
static void sam_drv_test_enable_invalid_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_COUNT;

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret,
                     sam_enable_event(&SAM_DEV_S, event) ==
                         SAM_ERROR_ENABLE_EVENT_INVALID_EVENT_ID,
                     "Unable to enable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Disable a valid event. SAMICV should increment */
static void sam_drv_test_disable_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    if (!test_assert(ret, sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to enable event")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to disable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, 1);
    expect_samim(ret, event, false);
}

/* Disable an already disabled event. SAMICV should not change */
static void sam_drv_test_disable_event_idempotent(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    if (!test_assert(ret, sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to enable event")) {
        return;
    }

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to disable event")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event again: %s\r\n", event_strings[event]);
    if (!test_assert(ret, sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                     "Unable to disable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, 0);
    expect_samim(ret, event, false);
}

/* Disable an invalid event. SAMICV should not change */
static void sam_drv_test_disable_invalid_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_COUNT;

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    if (!test_assert(ret,
                     sam_disable_event(&SAM_DEV_S, event) ==
                         SAM_ERROR_DISABLE_EVENT_INVALID_EVENT_ID,
                     "Unable to disable event")) {
        return;
    }

    expect_samicv_delta(ret, samicv_before, 0);
}

/* SAMRRLS tests */
/* Set an event response, SAMICV should decrement.
 * The default response field is SAM_RESPONSE_NONE, encoded as 0b0000.
 * Setting SAM_RESPONSE_COLD_RESET encodes the field as 0b1000, which
 * changes one zero bit to one, decreasing SAMICV by one.
 */
static void sam_drv_test_set_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t clear_response = SAM_RESPONSE_NONE;

    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, clear_response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, -1);
}

/* Clear an event response, SAMICV should increment. */
static void sam_drv_test_clear_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t clear_response = SAM_RESPONSE_NONE;

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }
    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[clear_response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, clear_response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_RESPONSE_NONE_FIELD);
    expect_samicv_delta(ret, samicv_before, 1);
}

/* Set an event response when already set, SAMICV should not change. */
static void sam_drv_test_set_response_idempotent(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }
    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set an invalid event response, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t invalid_response = SAM_RESPONSE_ACTION_MAX + 1;

    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: INVALID\r\n",
             event_id_strings[event_id]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, invalid_response) ==
                         SAM_ERROR_SET_EVENT_RESPONSE_INVALID_RESPONSE,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set a response for an invalid event, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_event(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_event_id_t invalid_event_id = SAM_EVENT_ID_MAX + 1;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;

    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: INVALID -> response: %s\r\n",
             response_strings[response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, invalid_event_id, response) ==
                         SAM_ERROR_SET_EVENT_RESPONSE_INVALID_EVENT_ID,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set an invalid response for an invalid event, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_event_and_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_event_id_t invalid_event_id = SAM_EVENT_ID_MAX + 1;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t invalid_response = SAM_RESPONSE_ACTION_MAX + 1;

    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: INVALID -> response: INVALID\r\n");
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, invalid_event_id, invalid_response) ==
                         /* EVENT ID error is checked returned first */
                         SAM_ERROR_SET_EVENT_RESPONSE_INVALID_EVENT_ID,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, 0);
}

/* Change an event response, SAMICV should decrement. */
static void sam_drv_test_set_response_to_another_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t first_response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t second_response = SAM_RESPONSE_WARM_RESET;

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[first_response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, first_response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }
    expect_samrrls(ret, event_id, SAM_TEST_RRLS_COLD_RESET_FIELD);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[second_response]);
    if (!test_assert(ret,
                     sam_set_event_response(&SAM_DEV_S, event_id, second_response) ==
                         SAM_ERROR_NONE,
                     "Unable to set event response")) {
        return;
    }

    expect_samrrls(ret, event_id, SAM_TEST_RRLS_WARM_RESET_FIELD);
    expect_samicv_delta(ret, samicv_before, -1);
}

/* SAMWDCIV tests */
/* Set a watchdog counter initial value and response */
static void sam_drv_test_set_watchdog_count(struct test_result_t *ret)
{
    const enum sam_response_t responses = SAM_RESPONSE_NMI;
    const uint32_t count_value = SAM_TEST_WATCHDOG_SIMPLE_COUNT;
    const uint32_t nmi_response_field = SAM_TEST_WATCHDOG_NMI_RESPONSE_FIELD;
    const uint32_t expected_value = count_value | nmi_response_field;

    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, SAM_TEST_WATCHDOG_CLEAR_COUNT,
                                           SAM_RESPONSE_NONE);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set watchdog initial counter value: %d -> response: %s\r\n",
             count_value, response_strings[responses]);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

    expect_samwdciv(ret, expected_value);

    /* The expected SAMWDCIV value contains 4 additional 1's. */
    expect_samicv_delta(ret, samicv_before, SAM_TEST_WATCHDOG_NMI_SAMICV_DELTA);
}

/* Set a watchdog counter and verify cold/warm responses are ignored */
static void sam_drv_test_set_watchdog_ignored_responses(struct test_result_t *ret)
{
    const enum sam_response_t responses = SAM_RESPONSE_COLD_RESET | SAM_RESPONSE_WARM_RESET;
    const uint32_t count_value = SAM_TEST_WATCHDOG_SIMPLE_COUNT;

    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, SAM_TEST_WATCHDOG_CLEAR_COUNT,
                                           SAM_RESPONSE_NONE);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set watchdog initial count_value: %d -> response: COLD_RESET | WARM_RESET\r\n",
             count_value);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

    expect_samwdciv(ret, count_value);
    expect_samicv_delta(ret, samicv_before, SAM_TEST_WATCHDOG_COUNT_SAMICV_DELTA);
}

/* Set an oversized watchdog counter value */
static void sam_drv_test_set_watchdog_oversized_count(struct test_result_t *ret)
{
    const enum sam_response_t responses = SAM_RESPONSE_NONE;
    const uint32_t count_value = SAM_TEST_WATCHDOG_OVERSIZED_COUNT;
    const uint32_t expected_value = SAM_TEST_WATCHDOG_OVERSIZED_COUNT_MASKED;

    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, SAM_TEST_WATCHDOG_CLEAR_COUNT,
                                           SAM_RESPONSE_NONE);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set watchdog initial counter value: %d -> response: %s\r\n",
             count_value, response_strings[responses]);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

    expect_samwdciv(ret, expected_value);
    expect_samicv_delta(ret, samicv_before, SAM_TEST_WATCHDOG_COUNT_SAMICV_DELTA);
}

/* Test registration */
#define DEFINE_TEST(func, desc) \
    { &func, #func, desc }
static const struct test_t sam_drv_tests[] = {
    DEFINE_TEST(sam_drv_test_init, "Initial SAM driver setup"),
    DEFINE_TEST(sam_drv_test_enable_event, "Enable an event and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_enable_event_idempotent,
                "Enable an already enabled event and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_enable_invalid_event,
                "Reject an invalid event enable and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_disable_event, "Disable an event and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_disable_event_idempotent,
                "Disable an already disabled event and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_disable_invalid_event,
                "Reject an invalid event disable and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_set_response, "Set an event response and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_clear_response, "Clear an event response and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_set_response_idempotent,
                "Set an existing event response and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_set_response_invalid_response,
                "Reject an invalid event response and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_set_response_invalid_event,
                "Reject a response for an invalid event and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_set_response_invalid_event_and_response,
                "Reject an invalid event and response and ensure SAMICV is unchanged"),
    DEFINE_TEST(sam_drv_test_set_response_to_another_response,
                "Change an event response and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_set_watchdog_count,
                "Set watchdog count and response and ensure SAMICV and SAMWDCIV are valid"),
    DEFINE_TEST(sam_drv_test_set_watchdog_ignored_responses,
                "Ignore cold/warm watchdog responses and ensure SAMICV and SAMWDCIV are valid"),
    DEFINE_TEST(sam_drv_test_set_watchdog_oversized_count,
                "Mask oversized watchdog count and ensure SAMICV and SAMWDCIV are valid"),
};

void add_sam_drv_tests_to_testsuite(struct test_suite_t *p_ts, uint32_t ts_size)
{
    const size_t num_tests = ARRAY_SIZE(sam_drv_tests);

    assert(p_ts->list_size + num_tests <= ts_size);

    memcpy(&(p_ts->test_list[p_ts->list_size]), sam_drv_tests, num_tests * sizeof(struct test_t));
    p_ts->list_size += num_tests;
}
