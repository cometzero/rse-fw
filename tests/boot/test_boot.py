#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import sys
import hashlib

from dataclasses import dataclass, replace
from datetime import timedelta

import test_framework.helpers.execution as execution_helpers
import test_framework.framework as framework
from test_framework.helpers import bl1_image as bl1_image_helpers
from test_framework.helpers import error_codes as error_code_helpers
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import mcuboot_image as mcuboot_image_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed


@dataclass
class BootTestState(framework.TestState):
    tfm_load_ns_image_enabled: bool
    bl1_image_binding_enabled: bool
    expected_bl2_binding_tag: bytes | None = None
    expected_bl2_signature_zero: bool = False


def _valid_signature_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        lcs_state.tp_mode in (
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        )
        and lcs_state.lcs in (
            framework.LCS.LCM_LCS_SE,
            framework.LCS.LCM_LCS_DM,
        )
    )


def _valid_non_dm_signature_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        _valid_signature_lcs(lcs_state)
        and lcs_state.lcs != framework.LCS.LCM_LCS_DM
    )


def _valid_dm_signature_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        _valid_signature_lcs(lcs_state)
        and lcs_state.lcs == framework.LCS.LCM_LCS_DM
    )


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


def _is_non_dm_boot_lcs(lcs_state: framework.LCSState) -> bool:
    return _is_boot_lcs(lcs_state) and lcs_state.lcs != framework.LCS.LCM_LCS_DM


def _is_dm_boot_lcs(lcs_state: framework.LCSState) -> bool:
    return _is_boot_lcs(lcs_state) and lcs_state.lcs == framework.LCS.LCM_LCS_DM


def setup_boot_test(state: framework.BeforeState):
    test_assert(state.config is not None,
                "Config macros were not configured for the test")
    return state, BootTestState.from_before_state(
        state,
        tfm_load_ns_image_enabled=hasattr(state.config, "TFM_LOAD_NS_IMAGE"),
        bl1_image_binding_enabled=hasattr(
            state.config, "TFM_BL1_MAIN_IMAGE_BINDING"),
    )


def setup_boot_suite(_execution_state):
    if framework.get_args().stop_at_fmc:
        # The boot companion installs the BL2 breakpoint before resuming.
        return test_passed()

    execution_helpers.resume_execution()
    return test_passed()


def setup_boot_with_invalid_bl2_signature(state: framework.BeforeState):
    test_assert(state.bl2_image is not None,
                "Boot tests require a parsed BL2 image")
    bl1_image_helpers.zero_signature(state.bl2_image)
    return setup_boot_test(state)


def setup_boot_with_invalid_runtime_signature(state: framework.BeforeState):
    test_assert(state.rse_runtime_image is not None,
                "Boot tests require a parsed RSE runtime image")
    mcuboot_image_helpers.zero_signature(state.rse_runtime_image)
    return setup_boot_test(state)


def _binding_context_hash(state: framework.BeforeState):
    hash_alg = str(getattr(
        state.config,
        "TFM_BL1_MAIN_MEASUREMENT_HASH_ALG",
        "SHA256",
    ))
    return hashlib.sha384 if "384" in hash_alg else hashlib.sha256


def _bl1_rotpk_hash_for_signer(
    state: framework.BeforeState,
    signer_index: int,
) -> bytes:
    rotpk_area = (
        state.otp_state.cm.rotpk_areas[0]
        if signer_index == 0
        else state.otp_state.dm.rotpk_areas[0]
    )
    return getattr(rotpk_area, "rotpk_0").to_bytes()


def _expected_verified_signer_bitmap_and_context(
    state: framework.BeforeState,
) -> tuple[int, bytes]:
    digest = b""
    bitmap = 0
    hash_constructor = _binding_context_hash(state)

    for signer_index in range(state.bl2_image._tfm_bl1_layout.signer_count):
        bitmap |= 1 << signer_index
        h = hash_constructor()
        if digest:
            h.update(digest)
        h.update(signer_index.to_bytes(4, "little"))
        h.update(_bl1_rotpk_hash_for_signer(state, signer_index))
        digest = h.digest()

    return bitmap, digest


def _derive_bl1_binding_key(state: framework.BeforeState) -> bytes:
    _, binding_context = _expected_verified_signer_bitmap_and_context(state)
    return key_helpers.derive_bl1_image_binding_key(
        state.otp_state.header.lcm_hardware_area.huk.to_bytes(),
        binding_context,
    )


def setup_boot_writes_binding_tag(state: framework.BeforeState):
    test_assert(state.bl2_image is not None,
                "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    if not boot_test_state.bl1_image_binding_enabled:
        return state, boot_test_state

    return state, replace(
        boot_test_state,
        expected_bl2_binding_tag=_derive_bl1_binding_key_and_tag(state),
    )


def setup_boot_validates_synthetic_binding_tag(state: framework.BeforeState):
    test_assert(state.bl2_image is not None,
                "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    if not boot_test_state.bl1_image_binding_enabled:
        return state, boot_test_state

    verified_signer_bitmap, _ = _expected_verified_signer_bitmap_and_context(state)
    binding_key = _derive_bl1_binding_key(state)
    bl1_image_helpers.apply_binding(
        state.bl2_image,
        binding_key,
        verified_signer_bitmap,
    )
    bl1_image_helpers.zero_signature(state.bl2_image)

    return state, replace(
        boot_test_state,
        expected_bl2_binding_tag=bl1_image_helpers.get_binding_tag(
            state.bl2_image),
        expected_bl2_signature_zero=True,
    )


def _set_bl2_soc_uid(image, soc_uid: bytes):
    layout = image._tfm_bl1_layout
    soc_uid_offset, soc_uid_size = bl1_image_helpers._field_offset_and_size_in_struct(
        layout.image_struct,
        "soc_unique_id",
    )
    relative_offset = soc_uid_offset - layout.protected_values_offset
    test_assert(relative_offset >= 0,
                "BL2 image SoC UID field was not inside protected values")
    test_assert(len(soc_uid) == soc_uid_size,
                "BL2 image SoC UID size did not match the image layout")

    soc_uid_end = relative_offset + soc_uid_size
    image.payload[relative_offset:soc_uid_end] = soc_uid
    return bytes(image.payload[relative_offset:soc_uid_end])


def setup_boot_with_matching_bl2_soc_uid(state: framework.BeforeState):
    test_assert(state.bl2_image is not None,
                "Boot tests require a parsed BL2 image")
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
    test_assert(state.bl2_image is not None,
                "Boot tests require a parsed BL2 image")
    _, boot_test_state = setup_boot_test(state)
    default_soc_uid = state.otp_state.soc.soc_id_area.unique_id.to_bytes()
    test_assert(len(default_soc_uid) > 0, "Expected a non-empty SoC UID")

    mismatching_soc_uid = bytes(
        [default_soc_uid[0] ^ 0xFF]) + default_soc_uid[1:]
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
    execution_helpers.run_until_idle_state()

    return test_passed()


invalid_signature_errors = ["CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                            "PSA_ERROR_INVALID_SIGNATURE",
                            "MBEDTLS_ERR_LMS_VERIFY_FAILED"]


def test_boot_rejects_invalid_bl2_signature(test_state: BootTestState):
    execution_helpers.run_until_error_state()
    return error_code_helpers.validate_boot_fails(invalid_signature_errors)


def test_boot_rejects_invalid_runtime_signature(test_state: BootTestState):
    execution_helpers.run_until_error_state()

    return error_code_helpers.validate_boot_fails(invalid_signature_errors)


def test_boot_rejects_mismatching_bl2_soc_uid(test_state: BootTestState):
    execution_helpers.run_until_error_state()
    return error_code_helpers.validate_boot_fails(["TFM_PLAT_ERR_BL1_MAIN_INVALID_SOC_UID"])


def validate_boot_writes_binding_tag(test_state: BootTestState, after_state: framework.AfterState):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    test_assert(test_state.expected_bl2_binding_tag is not None,
                "Expected BL2 binding tag was not configured")
    test_assert(after_state.bl2_image is not None,
                "Afterstate did not contain a parsed BL2 image")
    test_assert(
        bl1_image_helpers.get_binding_tag(
            after_state.bl2_image) == test_state.expected_bl2_binding_tag,
        "BL2 binding tag in flash did not match the expected tag derived from OTP",
    )
    return test_passed()


def validate_boot_validates_synthetic_binding_tag(
    test_state: BootTestState,
    after_state: framework.AfterState,
):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    test_assert(test_state.expected_bl2_binding_tag is not None,
                "Expected BL2 binding tag was not configured")
    test_assert(after_state.bl2_image is not None,
                "Afterstate did not contain a parsed BL2 image")
    test_assert(
        bl1_image_helpers.get_binding_tag(
            after_state.bl2_image) == test_state.expected_bl2_binding_tag,
        "Synthetic BL2 binding tag did not persist in flash",
    )

    if test_state.expected_bl2_signature_zero:
        test_assert(
            bl1_image_helpers.all_signatures_zero(after_state.bl2_image),
            "BL2 signature bytes were expected to remain zero after the "
            "synthetic binding-tag boot",
        )

    return test_passed()


BOOT_TESTS = [
    framework.Test(
        id="RSE_TEST_BOOT_0001",
        name="RSE boots correctly to first mutable code outside DM LCS",
        is_lcs_state_valid=_is_non_dm_boot_lcs,
        state_setup=setup_boot_test,
        companion_function=test_boot_reaches_idle_thread,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0007",
        name="BL1 main rejects a BL2 image with an altered signature outside DM LCS",
        is_lcs_state_valid=_valid_non_dm_signature_lcs,
        state_setup=setup_boot_with_invalid_bl2_signature,
        companion_function=test_boot_rejects_invalid_bl2_signature,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0018",
        name="Image binding produces a valid tag",
        is_lcs_state_valid=_is_boot_lcs,
        enablement_flags=["TFM_BL1_MAIN_IMAGE_BINDING"],
        state_setup=setup_boot_writes_binding_tag,
        companion_function=test_boot_reaches_idle_thread,
        validate_final_state=validate_boot_writes_binding_tag,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0019",
        name="Image binding verifies a synthetic tag",
        is_lcs_state_valid=_is_boot_lcs,
        enablement_flags=["TFM_BL1_MAIN_IMAGE_BINDING"],
        state_setup=setup_boot_validates_synthetic_binding_tag,
        companion_function=test_boot_reaches_idle_thread,
        validate_final_state=validate_boot_validates_synthetic_binding_tag,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0025",
        name="Boot rejects an invalid runtime image signature",
        is_lcs_state_valid=_valid_signature_lcs,
        enablement_flags=["TFM_LOAD_NS_IMAGE"],
        state_setup=setup_boot_with_invalid_runtime_signature,
        companion_function=test_boot_rejects_invalid_runtime_signature,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0026",
        name="Boot accepts a BL2 image with a matching SoC UID",
        is_lcs_state_valid=_is_boot_lcs,
        enablement_flags=["RSE_OTP_HAS_SOC_AREA or RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER"],
        state_setup=setup_boot_with_matching_bl2_soc_uid,
        companion_function=test_boot_reaches_idle_thread,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0027",
        name="Boot rejects a BL2 image with a non-matching SoC UID",
        is_lcs_state_valid=_is_boot_lcs,
        enablement_flags=["RSE_OTP_HAS_SOC_AREA or RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER"],
        state_setup=setup_boot_with_mismatching_bl2_soc_uid,
        companion_function=test_boot_rejects_mismatching_bl2_soc_uid,
        has_known_issue=lambda _: (False, ""),
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0028",
        name="RSE boots correctly in DM LCS",
        is_lcs_state_valid=_is_dm_boot_lcs,
        enablement_flags=["RSE_BOOT_IN_DM_LCS"],
        state_setup=setup_boot_test,
        companion_function=test_boot_reaches_idle_thread,
        timeout=timedelta(seconds=40),
    ),
    framework.Test(
        id="RSE_TEST_BOOT_0029",
        name="BL1 main rejects a BL2 image with an altered signature in DM LCS",
        is_lcs_state_valid=_valid_dm_signature_lcs,
        enablement_flags=["RSE_BOOT_IN_DM_LCS"],
        state_setup=setup_boot_with_invalid_bl2_signature,
        companion_function=test_boot_rejects_invalid_bl2_signature,
        timeout=timedelta(seconds=40),
    ),
]


BOOT_SUITES = [
    framework.TestSuite(
        name="Boot",
        suite_execution_setup=setup_boot_suite,
        tests=BOOT_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in BOOT_TESTS}

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in BOOT_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown boot tests: {
                         ', '.join(sorted(unknown_tests))}")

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
