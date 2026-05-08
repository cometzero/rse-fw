#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import types

from dataclasses import replace

TESTS_DIR = os.path.realpath(os.path.dirname(__file__))
PROVISIONING_DIR = os.path.join(TESTS_DIR, "provisioning")
BOOT_DIR = os.path.join(TESTS_DIR, "boot")
DCSU_DIR = os.path.join(TESTS_DIR, "dcsu")
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")
for path in (TESTS_DIR, PROVISIONING_DIR, BOOT_DIR, DCSU_DIR):
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import test_boot
import test_dcsu
import test_provisioning
import test_framework.framework as framework


MR_TEST_STATES = {
    "RSE_TEST_PROVISIONING_0003": framework.LCSState(
        framework.LCS.LCM_LCS_CM,
        framework.TP_MODE.LCM_TP_MODE_TCI,
    ),
    "RSE_TEST_PROVISIONING_0005": framework.LCSState(
        framework.LCS.LCM_LCS_DM,
        framework.TP_MODE.LCM_TP_MODE_TCI,
    ),
    "RSE_TEST_BOOT_0001": framework.LCSState(
        framework.LCS.LCM_LCS_SE,
        framework.TP_MODE.LCM_TP_MODE_TCI,
    ),
    "RSE_TEST_DCSU_0001": framework.LCSState(
        framework.LCS.LCM_LCS_CM,
        framework.TP_MODE.LCM_TP_MODE_TCI,
    ),
    "RSE_TEST_DCSU_0009": framework.LCSState(
        framework.LCS.LCM_LCS_CM,
        framework.TP_MODE.LCM_TP_MODE_VIRGIN,
    ),
}


def _limit_test_to_single_state(
    test: framework.Test,
    target_state: framework.LCSState,
) -> framework.Test:
    return replace(
        test,
        is_lcs_state_valid=lambda lcs_state: (
            lcs_state == target_state and test.is_lcs_state_valid(lcs_state)
        ),
    )


def _limit_suite_tests_to_single_state(test_suite: framework.TestSuite) -> framework.TestSuite:
    return replace(
        test_suite,
        tests=[
            _limit_test_to_single_state(test, MR_TEST_STATES[test.id])
            for test in test_suite.tests
        ],
    )


def add_tests_to_suite():
    for test_suite in test_provisioning.get_provisioning_suites(
        [
            "RSE_TEST_PROVISIONING_0003",
            "RSE_TEST_PROVISIONING_0005",
        ],
    ):
        framework.add_test_suite(_limit_suite_tests_to_single_state(test_suite))
    for test_suite in test_boot.get_boot_suites(["RSE_TEST_BOOT_0001"]):
        framework.add_test_suite(_limit_suite_tests_to_single_state(test_suite))
    for test_suite in test_dcsu.get_dcsu_suites(
        [
            "RSE_TEST_DCSU_0001",
            "RSE_TEST_DCSU_0009",
        ],
    ):
        framework.add_test_suite(_limit_suite_tests_to_single_state(test_suite))


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
