#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import time
import types

from dataclasses import dataclass
from datetime import timedelta

TESTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
DCSU_DIR = os.path.join(TESTS_DIR, "dcsu")
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")

for path in (TESTS_DIR, DCSU_DIR):
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import dcsu_protocol
import dcsu_test_helpers
from provisioning import provisioning_test_helpers
import test_framework.axf as axf_helpers
import test_framework.framework as framework
from test_framework.helpers import keys as key_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed


@dataclass
class DCSUDMBootTestState:
    target_tp_mode: framework.TP_MODE


def _source_tp_mode() -> framework.TP_MODE:
    source_tp_mode_name = key_helpers.get_source_tp_mode_name(
        framework.get_args().provisioning_cmake_cache,
    )
    return getattr(framework.TP_MODE, source_tp_mode_name)


def _read_program_counter(probe) -> int | None:
    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None


def setup_dcsu_dm_boot_suite():
    framework.release_target_execution()
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "Initial IMPORT_READY failed")
    return test_passed()


def setup_dcsu_dm_boot_test(state: framework.BeforeState):
    return state, DCSUDMBootTestState(target_tp_mode=_source_tp_mode())


def test_dcsu_cm_provisioning_boots_to_dm(test_state: DCSUDMBootTestState):
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")

    breakpoint_addr = axf_helpers.resolve_symbol("bl1_main", "rse_bl1_main_start_next_image")
    breakpoint = probe.breakpoint(breakpoint_addr)

    try:
        blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.target_tp_mode)
        status = dcsu_test_helpers.submit_blob(blob, "CM provisioning")
        test_assert(
            status == dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            f"CM provisioning blob submit failed with {status}",
        )

        deadline = time.monotonic() + 60
        while probe.is_executing() and time.monotonic() < deadline:
            time.sleep(0.1)

        if probe.is_executing():
            probe.halt_execution()
            current_pc = _read_program_counter(probe)
            pc_message = "" if current_pc is None else f" Last PC was 0x{current_pc:08X}."
            test_assert(False, f"Execution did not halt at the end of BL1 main.{pc_message}")

        current_pc = _read_program_counter(probe)
        if current_pc is not None:
            test_assert(
                current_pc in (breakpoint_addr, breakpoint_addr | 1),
                f"Execution halted at unexpected PC 0x{current_pc:08X}, expected 0x{breakpoint_addr:08X}",
            )

        current_lcs = probe.read_register("lcm", "LCS_VALUE")
        current_tp_mode = probe.read_register("lcm", "TP_MODE")
        test_assert(
            current_lcs == framework.LCS.LCM_LCS_DM,
            f"Expected DM after CM provisioning, got LCS 0x{current_lcs:08X}",
        )
        test_assert(
            current_tp_mode == test_state.target_tp_mode,
            "TP mode after CM provisioning did not match the provisioning blob target:"
            f" expected {test_state.target_tp_mode.name}, got 0x{current_tp_mode:08X}",
        )
    finally:
        probe.remove_breakpoint(breakpoint)

    return test_passed()


def add_tests_to_suite():
    framework.add_test_suite(
        framework.TestSuite(
            name="DCSU DM Boot",
            setup_function=setup_dcsu_dm_boot_suite,
            setup_timeout=timedelta(seconds=30),
            tests=[
                framework.Test(
                    id="RSE_TEST_DCSU_DM_BOOT_0001",
                    name="CM provisioning over DCSU boots to DM",
                    is_lcs_state_valid=lambda lcs_state: (
                        lcs_state.lcs == framework.LCS.LCM_LCS_CM
                        and lcs_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN
                    ),
                    setup_test=setup_dcsu_dm_boot_test,
                    companion_function=test_dcsu_cm_provisioning_boots_to_dm,
                    timeout=timedelta(minutes=2),
                ),
            ],
        )
    )


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
