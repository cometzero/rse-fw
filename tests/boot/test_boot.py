#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import time
import types

from dataclasses import dataclass, replace
from datetime import timedelta

TEST_DIR = os.path.realpath(os.path.dirname(__file__))
SOURCE_DIR = os.path.realpath(os.environ.get("SOURCE_DIR", os.path.join(TEST_DIR, "..", "..")))
TESTS_DIR = os.path.join(SOURCE_DIR, "tests")
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")

for path in (TESTS_DIR,):
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import test_framework.axf as axf_helpers
import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed, test_skipped

KNOWN_RMA_SKIP_REASON = "RMA mode boot is currently broken"
KNOWN_DM_SKIP_REASON = "DM mode boot is currently broken"


@dataclass
class BootTestState:
    lcs: framework.LCS


def _is_boot_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        lcs_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI
        and lcs_state.lcs in (
            framework.LCS.LCM_LCS_SE,
            framework.LCS.LCM_LCS_DM,
            framework.LCS.LCM_LCS_RMA,
        )
    )


def setup_boot_test(state: framework.BeforeState):
    return state, BootTestState(lcs=state.lcs)


def test_boot_reaches_end_of_bl1_main(test_state: BootTestState):
    if test_state.lcs == framework.LCS.LCM_LCS_RMA:
        return test_skipped(KNOWN_RMA_SKIP_REASON)

    if test_state.lcs == framework.LCS.LCM_LCS_DM:
        return test_skipped(KNOWN_DM_SKIP_REASON)

    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")

    breakpoint_addr = axf_helpers.resolve_symbol("bl1_main", "rse_bl1_main_start_next_image")
    probe.breakpoint(breakpoint_addr)
    framework.release_target_execution()

    deadline = time.monotonic() + 30
    while probe.is_executing() and time.monotonic() < deadline:
        time.sleep(0.1)

    if probe.is_executing():
        probe.halt_execution()
        current_pc = execution_helpers.read_program_counter(probe)
        pc_message = "" if current_pc is None else f" Last PC was 0x{current_pc:08X}."
        test_assert(False, f"Execution did not halt at the end of BL1 main.{pc_message}")

    current_pc = execution_helpers.read_program_counter(probe)
    if current_pc is not None:
        test_assert(
            current_pc in (breakpoint_addr, breakpoint_addr | 1),
            f"Execution halted at unexpected PC 0x{current_pc:08X}, expected 0x{breakpoint_addr:08X}",
        )

    return test_passed()


BOOT_TESTS = [
    framework.Test(
        id="RSE_TEST_BOOT_0001",
        name="Boot reaches end of BL1 main",
        is_lcs_state_valid=_is_boot_lcs,
        setup_test=setup_boot_test,
        companion_function=test_boot_reaches_end_of_bl1_main,
        timeout=timedelta(seconds=30),
    ),
]


BOOT_SUITES = [
    framework.TestSuite(
        name="Boot",
        tests=BOOT_TESTS,
    ),
]


def get_boot_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in BOOT_TESTS}

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in BOOT_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown boot tests: {', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in BOOT_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_boot_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
