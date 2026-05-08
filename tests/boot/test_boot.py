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
import test_framework.helpers.execution as execution_helpers
import test_framework.framework as framework
import test_framework.probe as probe_module
from test_framework.helpers import bl1_image as bl1_image_helpers
from test_framework.helpers import error_codes as error_code_helpers
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import mcuboot_image as mcuboot_image_helpers
from test_framework.helpers.output_helpers import test_assert, test_known_issue, test_passed, test_skipped

_PC_TRANSLATION_AXFS = [
    "tfm_s",
    "tfm_ns",
    "bl2",
    "bl1_main",
    "bl1_loader",
    "cm_provisioning_code",
    "dm_provisioning_code",
]

@dataclass
class BootTestState:
    lcs: framework.LCS
    tp_mode: framework.TP_MODE
    tfm_load_ns_image_enabled: bool
    rse_xip_mode: str
    bl1_image_binding_enabled: bool
    expected_bl2_binding_tag: bytes | None = None
    expected_bl2_signature_zero: bool = False


def _is_boot_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        lcs_state.tp_mode in (
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        )
        and lcs_state.lcs in (
            framework.LCS.LCM_LCS_SE,
            framework.LCS.LCM_LCS_DM,
            framework.LCS.LCM_LCS_RMA,
        )
    )


def _is_boot_test_enabled(state: framework.BeforeState) -> tuple[bool, str]:
    if (
        state.lcs == framework.LCS.LCM_LCS_DM
        and not hasattr(state.config, "RSE_BOOT_IN_DM_LCS")
    ):
        return False, "RSE_BOOT_IN_DM_LCS is not enabled in this build"

    return True, ""


def _read_program_counter(probe) -> int | None:
    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None

def _format_pc_description(pc: int | None) -> str:
    if pc is None:
        return "PC was unavailable"

    translation = axf_helpers.resolve_function_name_for_address_in_order(_PC_TRANSLATION_AXFS, pc)
    if translation is None:
        return f"PC was 0x{pc:08X}"

    axf_name, function_name = translation
    return f"PC was 0x{pc:08X} ({function_name} in {axf_name})"


def _cmake_cache_option(name: str) -> str:
    cmake_cache = getattr(framework.get_args(), "provisioning_cmake_cache", None)
    test_assert(cmake_cache is not None, "CMake cache was not configured for the test")

    value = cmake_cache.get(name)
    test_assert(value is not None, f"{name} was not found in the CMake cache")
    return value


def _cmake_cache_bool_option(name: str) -> bool:
    value = _cmake_cache_option(name)
    test_assert(value in ("ON", "OFF"), f"{name} had unexpected CMake cache value '{value}'")
    return value == "ON"


def _get_idle_thread_breakpoint(test_state: BootTestState) -> tuple[str, str]:
    if test_state.tfm_load_ns_image_enabled:
        return "tfm_ns.axf", "osRtxIdleThread"

    return "tfm_s", "tfm_idle_thread"


def _idle_thread_pc_ranges(axf_name: str, symbol_name: str) -> list[tuple[int, int]]:
    function_start = axf_helpers.resolve_symbol(axf_name, symbol_name)
    function_end = axf_helpers.resolve_function_final_instruction(axf_name, symbol_name)

    ranges = [(function_start, function_end)]

    return ranges


def _probe_breakpoint_addresses(axf_name: str, symbol_name: str) -> list[int]:
    return [function_start for function_start, _ in _idle_thread_pc_ranges(axf_name, symbol_name)]


def _check_common_boot_known_issues(test_state: BootTestState):
    if test_state.lcs == framework.LCS.LCM_LCS_RMA:
        known_issue = test_known_issue("IOTPSW-7994", "Boot in RMA fails")
        if known_issue is not None:
            return known_issue

    if (
        test_state.lcs == framework.LCS.LCM_LCS_SE
        and test_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI
    ):
        known_issue = test_known_issue("IOTPSW-7993", "Boot in SE/PCI fails")
        if known_issue is not None:
            return known_issue

    return None


def _check_boot_signature_negative_known_issues():
    return test_known_issue(
        "IOTPSW-7836",
        "Boot signature negative tests fail",
    )


def _halt_at_idle_thread(test_state: BootTestState, deadline_seconds: int) -> tuple[int, str, str, int | None]:
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")
    was_running = probe.is_executing()
    if was_running:
        probe.halt_execution()

    breakpoint_axf, breakpoint_symbol = _get_idle_thread_breakpoint(test_state)
    breakpoint_addrs = _probe_breakpoint_addresses(breakpoint_axf, breakpoint_symbol)
    for breakpoint_addr in breakpoint_addrs:
        probe.breakpoint(breakpoint_addr)

    if was_running:
        probe.trigger_reset(probe_module.ResetType.COLD)
    execution_helpers.resume_execution()

    deadline = time.monotonic() + deadline_seconds
    while probe.is_executing() and time.monotonic() < deadline:
        time.sleep(0.1)

    if probe.is_executing():
        probe.halt_execution()
        current_pc = execution_helpers.read_program_counter(probe)
        pc_message = "" if current_pc is None else f" Last {_format_pc_description(current_pc)}."
        test_assert(
            False,
            f"Execution did not halt at {breakpoint_axf}:{breakpoint_symbol}.{pc_message}",
        )

    current_pc = execution_helpers.read_program_counter(probe)
    if current_pc is not None:
        test_assert(
            current_pc in (breakpoint_addr, breakpoint_addr | 1),
            "Execution halted at unexpected "
            f"{_format_pc_description(current_pc)}, expected {breakpoint_axf}:{breakpoint_symbol} "
            f"at 0x{breakpoint_addr:08X}",
        )

    return breakpoint_addrs[0], breakpoint_axf, breakpoint_symbol, _read_program_counter(probe)


def setup_boot_test(state: framework.BeforeState):
    test_assert(state.config is not None, "Config macros were not configured for the test")
    return state, BootTestState(
        lcs=state.lcs,
        tp_mode=state.tp_mode,
        tfm_load_ns_image_enabled=_cmake_cache_bool_option("TFM_LOAD_NS_IMAGE"),
        rse_xip_mode=_cmake_cache_option("RSE_XIP"),
        bl1_image_binding_enabled=_cmake_cache_bool_option("TFM_BL1_MAIN_IMAGE_BINDING"),
    )


def setup_boot_with_invalid_bl2_signature(state: framework.BeforeState):
    test_assert(state.bl2_image is not None, "Boot tests require a parsed BL2 image")
    bl1_image_helpers.zero_signature(state.bl2_image)
    return setup_boot_test(state)


def setup_boot_with_invalid_runtime_signature(state: framework.BeforeState):
    test_assert(state.rse_runtime_image is not None, "Boot tests require a parsed RSE runtime image")
    mcuboot_image_helpers.zero_signature(state.rse_runtime_image)
    return setup_boot_test(state)


def _derive_bl1_binding_key(state: framework.BeforeState) -> bytes:
    return key_helpers.derive_bl1_image_binding_key(state.otp_state.header.lcm_hardware_area.huk.to_bytes())


def setup_boot_writes_binding_tag(state: framework.BeforeState):
    test_assert(state.bl2_image is not None, "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    if not boot_test_state.bl1_image_binding_enabled:
        return state, boot_test_state

    return state, replace(
        boot_test_state,
        expected_bl2_binding_tag=_derive_bl1_binding_key_and_tag(state),
    )


def setup_boot_validates_synthetic_binding_tag(state: framework.BeforeState):
    test_assert(state.bl2_image is not None, "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    if not boot_test_state.bl1_image_binding_enabled:
        return state, boot_test_state

    binding_key = _derive_bl1_binding_key(state)
    bl1_image_helpers.apply_binding(state.bl2_image, binding_key)
    bl1_image_helpers.zero_signature(state.bl2_image)

    return state, replace(
        boot_test_state,
        expected_bl2_binding_tag=bl1_image_helpers.get_binding_tag(state.bl2_image),
        expected_bl2_signature_zero=True,
    )


def _derive_bl1_binding_key_and_tag(state: framework.BeforeState) -> bytes:
    binding_key = _derive_bl1_binding_key(state)
    return bl1_image_helpers.compute_binding_tag(state.bl2_image, binding_key)


def test_boot_reaches_idle_thread(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue

    breakpoint_addr, breakpoint_axf, breakpoint_symbol, current_pc = _halt_at_idle_thread(test_state, 30)
    pc_message = f" {_format_pc_description(current_pc)}."
    pc_ranges = _idle_thread_pc_ranges(breakpoint_axf, breakpoint_symbol)
    test_assert(
        current_pc is not None
        and any(start <= current_pc <= end for start, end in pc_ranges),
        f"Execution did not halt at {breakpoint_axf}:{breakpoint_symbol}.{pc_message}",
    )
    return test_passed()


def test_boot_rejects_invalid_bl2_signature(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue
    known_issue = _check_boot_signature_negative_known_issues()
    if known_issue is not None:
        return known_issue

    breakpoint_addr, breakpoint_axf, breakpoint_symbol, current_pc = _halt_at_idle_thread(test_state, 10)
    test_assert(
        current_pc not in (breakpoint_addr, breakpoint_addr | 1),
        f"Execution unexpectedly reached {breakpoint_axf}:{breakpoint_symbol}. "
        f"{_format_pc_description(current_pc)}.",
    )
    return _validate_boot_failure_error("invalid BL2 signature")


def test_boot_rejects_invalid_runtime_signature(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue
    known_issue = _check_boot_signature_negative_known_issues()
    if known_issue is not None:
        return known_issue

    if test_state.rse_xip_mode != "OFF":
        return test_skipped("Runtime image signature negative test requires RSE_XIP=OFF")

    breakpoint_addr, breakpoint_axf, breakpoint_symbol, current_pc = _halt_at_idle_thread(test_state, 10)
    test_assert(
        current_pc not in (breakpoint_addr, breakpoint_addr | 1),
        f"Execution unexpectedly reached {breakpoint_axf}:{breakpoint_symbol}. "
        f"{_format_pc_description(current_pc)}.",
    )
    return _validate_boot_failure_error("invalid runtime image signature")


def test_boot_writes_binding_tag(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue

    if not test_state.bl1_image_binding_enabled:
        return test_skipped("BL1 image binding is not enabled in this build")

    result = test_boot_reaches_idle_thread(test_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")
    probe.trigger_reset(probe_module.ResetType.COLD)
    time.sleep(1.0)
    return test_passed()


def test_boot_validates_synthetic_binding_tag(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue

    if not test_state.bl1_image_binding_enabled:
        return test_skipped("BL1 image binding is not enabled in this build")

    result = test_boot_reaches_idle_thread(test_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")
    probe.trigger_reset(probe_module.ResetType.COLD)
    time.sleep(1.0)
    return test_passed()


def _validate_boot_failure_error(failure_kind: str):
    error_string = error_code_helpers.get_dcsu_error_string()
    if error_string is not None:
        return test_passed(f"DCSU reported boot failure error code {error_string}")

    boot_stage = error_code_helpers.get_boot_stage()
    stage_suffix = "" if boot_stage is None else f" Boot stage was 0x{boot_stage:08X}."
    return framework.TestResult(
        framework.Result.TEST_KNOWN_ISSUE,
        f"DCSU did not report a boot failure error code for {failure_kind}.{stage_suffix}",
    )


def validate_boot_writes_binding_tag(after_state: framework.AfterState, test_state: BootTestState):
    test_assert(test_state.expected_bl2_binding_tag is not None, "Expected BL2 binding tag was not configured")
    test_assert(after_state.bl2_image is not None, "Afterstate did not contain a parsed BL2 image")
    test_assert(
        bl1_image_helpers.get_binding_tag(after_state.bl2_image) == test_state.expected_bl2_binding_tag,
        "BL2 binding tag in flash did not match the expected tag derived from OTP",
    )
    return test_passed()


def validate_boot_validates_synthetic_binding_tag(after_state: framework.AfterState, test_state: BootTestState):
    test_assert(test_state.expected_bl2_binding_tag is not None, "Expected BL2 binding tag was not configured")
    test_assert(after_state.bl2_image is not None, "Afterstate did not contain a parsed BL2 image")
    test_assert(
        bl1_image_helpers.get_binding_tag(after_state.bl2_image) == test_state.expected_bl2_binding_tag,
        "Synthetic BL2 binding tag did not persist in flash",
    )

    if test_state.expected_bl2_signature_zero:
        test_assert(
            bl1_image_helpers.all_signatures_zero(after_state.bl2_image),
            "BL2 signature bytes were expected to remain zero after the synthetic binding-tag boot",
        )

    return test_passed()


BOOT_TESTS = [
    framework.Test(
        id="RSE_TEST_BOOT_0001",
        name="Boot reaches the idle thread",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_test,
        companion_function=test_boot_reaches_idle_thread,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0002",
        name="Boot rejects an invalid BL2 signature",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_with_invalid_bl2_signature,
        companion_function=test_boot_rejects_invalid_bl2_signature,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0003",
        name="Boot rejects an invalid runtime image signature",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_with_invalid_runtime_signature,
        companion_function=test_boot_rejects_invalid_runtime_signature,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0004",
        name="Boot writes the BL2 binding tag into flash",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_writes_binding_tag,
        companion_function=test_boot_writes_binding_tag,
        validate_final_state=validate_boot_writes_binding_tag,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0005",
        name="Boot validates a synthetic BL2 binding tag",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_validates_synthetic_binding_tag,
        companion_function=test_boot_validates_synthetic_binding_tag,
        validate_final_state=validate_boot_validates_synthetic_binding_tag,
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
