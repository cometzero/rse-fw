#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import sys

from dataclasses import replace
from datetime import timedelta

import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
import test_framework.helpers.error_codes as error_code_helpers
import test_framework.helpers.otp as otp_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed


def _setup_cm_zero_count_negative(state: framework.BeforeState) -> framework.BeforeState:

    zero_count = state.otp_state.cm.zero_count.get_value()
    state.otp_state.cm.zero_count.set_value(zero_count + 1)

    return state


def _companion_cm_zero_count_negative(test_state: framework.TestState):
    execution_helpers.run_until_error_state()
    return error_code_helpers.validate_boot_fails([
        "TFM_PLAT_ERR_OTP_INIT_CM_ZERO_COUNT_ERR",
    ])


def _negative_validate_otp_state(
    test_state: framework.TestState,
    after_state: framework.AfterState,
) -> framework.TestResult:
    test_assert(not otp_helpers.is_otp_valid_for_state(after_state.otp_state,
                                                       test_state.after_state_lcs,
                                                       test_state.after_state_tp_mode,
                                                       test_state.config),
                "Negative OTP tests should not output a valid OTP")
    return test_passed()


OTP_TESTS = [
    framework.Test(
        id="RSE_TEST_OTP_0011",
        name="CM area zero count negative test",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs != framework.LCS.LCM_LCS_CM,
        state_setup=_setup_cm_zero_count_negative,
        companion_function=_companion_cm_zero_count_negative,
        validate_final_state=_negative_validate_otp_state,
        timeout=timedelta(seconds=30),
    ),
]

OTP_SUITES = [
    framework.TestSuite(
        name="OTP",
        tests=OTP_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in OTP_TESTS}

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in OTP_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown OTP tests: {
                         ', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in OTP_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
