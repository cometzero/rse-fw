#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import sys

from dataclasses import dataclass, replace
from datetime import timedelta

import test_framework.helpers.execution as execution_helpers
import test_framework.framework as framework
from test_framework.helpers import bl1_image as bl1_image_helpers
from test_framework.helpers import error_codes as error_code_helpers
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import mcuboot_image as mcuboot_image_helpers
from test_framework.helpers.output_helpers import test_assert, test_known_issue, test_passed, test_skipped

@dataclass
class BootTestState(framework.TestState):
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


def _is_boot_soc_uid_test_enabled(state: framework.BeforeState) -> tuple[bool, str]:
    enabled, reason = _is_boot_test_enabled(state)
    if not enabled:
        return enabled, reason

    if (
        hasattr(state.config, "RSE_OTP_HAS_SOC_AREA")
        or hasattr(state.config, "RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER")
    ):
        return True, ""

    return False, (
        "BL2 SoC UID tests require RSE_OTP_HAS_SOC_AREA "
        "or RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER"
    )


def _is_boot_binding_tag_test_enabled(state: framework.BeforeState) -> tuple[bool, str]:
    enabled, reason = _is_boot_test_enabled(state)
    if not enabled:
        return enabled, reason

    if hasattr(state.config, "TFM_BL1_MAIN_IMAGE_BINDING"):
        return True, ""

    return False, "BL1 image binding tags require TFM_BL1_MAIN_IMAGE_BINDING"


def _check_common_boot_known_issues(test_state: BootTestState):
    if test_state.after_state_lcs == framework.LCS.LCM_LCS_RMA:
        known_issue = test_known_issue("IOTPSW-7994", "Boot in RMA fails")
        if known_issue is not None:
            return known_issue

    if (
        test_state.after_state_lcs == framework.LCS.LCM_LCS_SE
        and test_state.after_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI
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

def setup_boot_test(state: framework.BeforeState):
    test_assert(state.config is not None, "Config macros were not configured for the test")
    return state, BootTestState.from_before_state(
        state,
        tfm_load_ns_image_enabled=hasattr(state.config, "TFM_LOAD_NS_IMAGE"),
        rse_xip_mode="ON" if hasattr(state.config, "RSE_XIP") else "OFF",
        bl1_image_binding_enabled=hasattr(state.config, "TFM_BL1_MAIN_IMAGE_BINDING"),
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


def _set_bl2_soc_uid(image, soc_uid: bytes):
    layout = image._tfm_bl1_layout
    soc_uid_offset, soc_uid_size = bl1_image_helpers._field_offset_and_size_in_struct(
        layout.image_struct,
        "soc_unique_id",
    )
    relative_offset = soc_uid_offset - layout.protected_values_offset
    test_assert(relative_offset >= 0, "BL2 image SoC UID field was not inside protected values")
    test_assert(len(soc_uid) == soc_uid_size, "BL2 image SoC UID size did not match the image layout")

    soc_uid_end = relative_offset + soc_uid_size
    image.payload[relative_offset:soc_uid_end] = soc_uid
    return bytes(image.payload[relative_offset:soc_uid_end])


def setup_boot_with_matching_bl2_soc_uid(state: framework.BeforeState):
    test_assert(state.bl2_image is not None, "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    default_soc_uid = state.otp_state.soc.soc_id_area.unique_id.to_bytes()

    configured_soc_uid = _set_bl2_soc_uid(state.bl2_image, default_soc_uid)
    bl1_image_helpers.resign(state.bl2_image)
    test_assert(
        configured_soc_uid == default_soc_uid,
        "BL2 image SoC UID did not match the synthetic-state SoC UID after setup",
    )
    return state, boot_test_state


def setup_boot_with_mismatching_bl2_soc_uid(state: framework.BeforeState):
    test_assert(state.bl2_image is not None, "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    default_soc_uid = state.otp_state.soc.soc_id_area.unique_id.to_bytes()
    test_assert(len(default_soc_uid) > 0, "Expected a non-empty SoC UID")

    mismatching_soc_uid = bytes([default_soc_uid[0] ^ 0xFF]) + default_soc_uid[1:]
    configured_soc_uid = _set_bl2_soc_uid(state.bl2_image, mismatching_soc_uid)
    bl1_image_helpers.resign(state.bl2_image)
    test_assert(
        configured_soc_uid == mismatching_soc_uid,
        "BL2 image SoC UID did not match the mismatching test value after setup",
    )
    return state, boot_test_state


def _derive_bl1_binding_key_and_tag(state: framework.BeforeState) -> bytes:
    binding_key = _derive_bl1_binding_key(state)
    return bl1_image_helpers.compute_binding_tag(state.bl2_image, binding_key)


def test_boot_reaches_idle_thread(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue

    execution_helpers.run_until_idle_state()

    return test_passed()


def test_boot_rejects_invalid_bl2_signature(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue
    known_issue = _check_boot_signature_negative_known_issues()
    if known_issue is not None:
        return known_issue

    execution_helpers.run_until_error_state()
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

    execution_helpers.run_until_error_state()

    return _validate_boot_failure_error("invalid runtime image signature")


def test_boot_rejects_mismatching_bl2_soc_uid(test_state: BootTestState):
    known_issue = _check_common_boot_known_issues(test_state)
    if known_issue is not None:
        return known_issue

    execution_helpers.run_until_error_state()
    return _validate_boot_failure_error("mismatching BL2 SoC UID")


def _validate_boot_failure_error(failure_kind: str, success_prefix: str | None = None):
    error_string = error_code_helpers.get_dcsu_error_string()
    if error_string is not None:
        prefix = "" if success_prefix is None else f"{success_prefix} "
        return test_passed(f"{prefix}DCSU reported boot failure error code {error_string}")

    boot_stage = error_code_helpers.get_boot_stage()
    stage_suffix = "" if boot_stage is None else f" Boot stage was 0x{boot_stage:08X}."
    if success_prefix is not None:
        return test_passed(f"{success_prefix} DCSU did not report a boot failure error code for {failure_kind}.{stage_suffix}")

    return framework.TestResult(
        framework.Result.TEST_KNOWN_ISSUE,
        f"DCSU did not report a boot failure error code for {failure_kind}.{stage_suffix}",
    )


def validate_boot_writes_binding_tag(test_state: BootTestState, after_state: framework.AfterState):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    test_assert(test_state.expected_bl2_binding_tag is not None, "Expected BL2 binding tag was not configured")
    test_assert(after_state.bl2_image is not None, "Afterstate did not contain a parsed BL2 image")
    test_assert(
        bl1_image_helpers.get_binding_tag(after_state.bl2_image) == test_state.expected_bl2_binding_tag,
        "BL2 binding tag in flash did not match the expected tag derived from OTP",
    )
    return test_passed()


def validate_boot_validates_synthetic_binding_tag(test_state: BootTestState, after_state: framework.AfterState):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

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
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0002",
        name="Boot rejects an invalid BL2 signature",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_with_invalid_bl2_signature,
        companion_function=test_boot_rejects_invalid_bl2_signature,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0003",
        name="Boot rejects an invalid runtime image signature",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_test_enabled,
        state_setup=setup_boot_with_invalid_runtime_signature,
        companion_function=test_boot_rejects_invalid_runtime_signature,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0004",
        name="Boot writes the BL2 binding tag into flash",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_binding_tag_test_enabled,
        state_setup=setup_boot_writes_binding_tag,
        companion_function=test_boot_reaches_idle_thread,
        validate_final_state=validate_boot_writes_binding_tag,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0005",
        name="Boot validates a synthetic BL2 binding tag",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_binding_tag_test_enabled,
        state_setup=setup_boot_validates_synthetic_binding_tag,
        companion_function=test_boot_reaches_idle_thread,
        validate_final_state=validate_boot_validates_synthetic_binding_tag,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0006",
        name="Boot accepts a BL2 image with a matching SoC UID",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_soc_uid_test_enabled,
        state_setup=setup_boot_with_matching_bl2_soc_uid,
        companion_function=test_boot_reaches_idle_thread,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0007",
        name="Boot rejects a BL2 image with a non-matching SoC UID",
        is_lcs_state_valid=_is_boot_lcs,
        is_enabled=_is_boot_soc_uid_test_enabled,
        state_setup=setup_boot_with_mismatching_bl2_soc_uid,
        companion_function=test_boot_rejects_mismatching_bl2_soc_uid,
        timeout=timedelta(seconds=40),
    ),
]


BOOT_SUITES = [
    framework.TestSuite(
        name="Boot",
        tests=BOOT_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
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
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
