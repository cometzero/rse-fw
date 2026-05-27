#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import importlib
import logging
import os
import pkgutil
import sys
import types

import tests
import test_framework.framework as framework

logger = logging.getLogger(__name__)


def _get_test_modules():
    module_names = sorted(
        module_info.name
        for module_info in pkgutil.walk_packages(tests.__path__, prefix="tests.")
        if module_info.name.rsplit(".", 1)[-1].startswith("test_")
    )

    test_modules = []
    for module_name in module_names:
        test_module = importlib.import_module(module_name)
        if not hasattr(test_module, "get_suites"):
            logger.warning("Skipping %s because it does not define get_suites()",
                           module_name)
            continue
        test_modules.append(test_module)

    return test_modules


def add_tests_to_suite():
    for test_module in _get_test_modules():
        for test_suite in test_module.get_suites():
            framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
