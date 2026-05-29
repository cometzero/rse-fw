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

/* Local test macros */
#define TEST_ASSERT(cond, msg) \
    do {                       \
        if (!(cond)) {         \
            TEST_FAIL(msg);    \
            return;            \
        }                      \
    } while (0)

#define SAM_REGISTERS(dev) ((struct sam_reg_map_t *)((dev)->cfg->base))

/* Local test values */
#define SAM_TEST_WATCHDOG_CLEAR_COUNT 0x0U
#define SAM_TEST_WATCHDOG_SIMPLE_COUNT 0x7U
#define SAM_TEST_WATCHDOG_OVERSIZED_COUNT 0x04000007U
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

/* Register expectation helpers */
/* Check SAMICV changed by the expected delta */
static void expect_samicv_delta(struct test_result_t *ret, uint32_t samicv_before, int32_t delta)
{
    const uint32_t samicv_after = get_samicv();
    const uint32_t samicv_expected = samicv_before + delta;

    TEST_LOG("   SAMICV: expected %u, got %u\r\n", samicv_expected, samicv_after);
    TEST_ASSERT(samicv_expected == samicv_after, "Corruption detected of SAMICV");
}

/* Tests */

/* Test setup */
/* Initialize the SAM driver */
static void sam_drv_test_init(struct test_result_t *ret)
{
    TEST_ASSERT(sam_init(&SAM_DEV_S) == SAM_ERROR_NONE, "SAM initialisation failed!");
}

/* SAMIM tests */
/* Enable a valid event. SAMICV should decrement */
static void sam_drv_test_enable_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    TEST_ASSERT(sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to disable event");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to enable event");

    expect_samicv_delta(ret, samicv_before, -1);
}

/* Enable an already enabled event. SAMICV should not change */
static void sam_drv_test_enable_event_idempotent(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to enable event");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event again: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to enable event");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Enable an invalid event. SAMICV should not change */
static void sam_drv_test_enable_invalid_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_COUNT;

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to enable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_ENABLE_EVENT_INVALID_EVENT_ID,
                "Unable to enable event");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Disable a valid event. SAMICV should increment */
static void sam_drv_test_disable_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to enable event");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to disable event");

    expect_samicv_delta(ret, samicv_before, 1);
}

/* Disable an already disabled event. SAMICV should not change */
static void sam_drv_test_disable_event_idempotent(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_EXTERNAL_SENSOR_15;

    TEST_ASSERT(sam_enable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to enable event");

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to disable event");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event again: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_NONE,
                "Unable to disable event");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Disable an invalid event. SAMICV should not change */
static void sam_drv_test_disable_invalid_event(struct test_result_t *ret)
{
    const enum rse_sam_event_id_t event = RSE_SAM_EVENT_COUNT;

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to disable event: %s\r\n", event_strings[event]);
    TEST_ASSERT(sam_disable_event(&SAM_DEV_S, event) == SAM_ERROR_DISABLE_EVENT_INVALID_EVENT_ID,
                "Unable to disable event");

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
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, clear_response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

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
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[clear_response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, clear_response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    expect_samicv_delta(ret, samicv_before, 1);
}

/* Set an event response when already set, SAMICV should not change. */
static void sam_drv_test_set_response_idempotent(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set an invalid event response, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t invalid_response = SAM_RESPONSE_ACTION_MAX + 1;
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: INVALID\r\n",
             event_id_strings[event_id]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, invalid_response) ==
                    SAM_ERROR_SET_EVENT_RESPONSE_INVALID_RESPONSE,
                "Unable to set event response");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set a response for an invalid event, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_event(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_event_id_t invalid_event_id = SAM_EVENT_ID_MAX + 1;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: INVALID -> response: %s\r\n",
             response_strings[response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, invalid_event_id, response) ==
                    SAM_ERROR_SET_EVENT_RESPONSE_INVALID_EVENT_ID,
                "Unable to set event response");

    expect_samicv_delta(ret, samicv_before, 0);
}

/* Set an invalid response for an invalid event, SAMICV should not change. */
static void sam_drv_test_set_response_invalid_event_and_response(struct test_result_t *ret)
{
    const enum sam_event_id_t event_id = SAM_EVENT_WATCHDOG_TIMER;
    const enum sam_event_id_t invalid_event_id = SAM_EVENT_ID_MAX + 1;
    const enum sam_response_t response = SAM_RESPONSE_COLD_RESET;
    const enum sam_response_t invalid_response = SAM_RESPONSE_ACTION_MAX + 1;
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: INVALID -> response: INVALID\r\n");
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, invalid_event_id, invalid_response) ==
                /* EVENT ID error is checked returned first */
                SAM_ERROR_SET_EVENT_RESPONSE_INVALID_EVENT_ID,
                "Unable to set event response");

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
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, first_response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set event: %s -> response: %s\r\n",
             event_id_strings[event_id], response_strings[second_response]);
    TEST_ASSERT(sam_set_event_response(&SAM_DEV_S, event_id, second_response) ==
                    SAM_ERROR_NONE,
                "Unable to set event response");

    expect_samicv_delta(ret, samicv_before, -1);
}

/* SAMWDCIV tests */
/* Set a watchdog counter initial value and response */
static void sam_drv_test_set_watchdog_count(struct test_result_t *ret)
{
    const enum sam_response_t responses = SAM_RESPONSE_NMI;
    const uint32_t count_value = SAM_TEST_WATCHDOG_SIMPLE_COUNT;

    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, SAM_TEST_WATCHDOG_CLEAR_COUNT,
                                           SAM_RESPONSE_NONE);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set watchdog initial counter value: %d -> response: %s\r\n",
             count_value, response_strings[responses]);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

    /* The watchdog count and NMI response contain 4 additional 1's. */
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

    TEST_LOG(" > attempting to set watchdog initial counter value: %d -> response: "
             "COLD_RESET | WARM_RESET\r\n",
             count_value);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

    expect_samicv_delta(ret, samicv_before, SAM_TEST_WATCHDOG_COUNT_SAMICV_DELTA);
}

/* Set an oversized watchdog counter value */
static void sam_drv_test_set_watchdog_oversized_count(struct test_result_t *ret)
{
    const enum sam_response_t responses = SAM_RESPONSE_NONE;
    const uint32_t count_value = SAM_TEST_WATCHDOG_OVERSIZED_COUNT;

    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, SAM_TEST_WATCHDOG_CLEAR_COUNT,
                                           SAM_RESPONSE_NONE);

    const uint32_t samicv_before = get_samicv();

    TEST_LOG(" > attempting to set watchdog initial counter value: %d -> response: %s\r\n",
             count_value, response_strings[responses]);
    sam_set_watchdog_counter_initial_value(&SAM_DEV_S, count_value, responses);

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
                "Set watchdog count and response and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_set_watchdog_ignored_responses,
                "Ignore cold/warm watchdog responses and ensure SAMICV is valid"),
    DEFINE_TEST(sam_drv_test_set_watchdog_oversized_count,
                "Mask oversized watchdog count and ensure SAMICV is valid"),
};

void add_sam_drv_tests_to_testsuite(struct test_suite_t *p_ts, uint32_t ts_size)
{
    const size_t num_tests = ARRAY_SIZE(sam_drv_tests);

    assert(p_ts->list_size + num_tests <= ts_size);

    memcpy(&(p_ts->test_list[p_ts->list_size]), sam_drv_tests, num_tests * sizeof(struct test_t));
    p_ts->list_size += num_tests;
}
