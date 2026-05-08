#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import types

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


def add_tests_to_suite():
    for test_suite in test_provisioning.get_provisioning_suites():
        framework.add_test_suite(test_suite)
    for test_suite in test_boot.get_boot_suites():
        framework.add_test_suite(test_suite)
    for test_suite in test_dcsu.get_dcsu_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
