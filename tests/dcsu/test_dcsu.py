#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import math
import os
import sys
import tempfile
import types

from dataclasses import dataclass, replace
from datetime import timedelta
from enum import Enum

import test_framework.framework as framework
import test_framework.execution as execution
import test_framework.helpers.execution as execution_helpers
import test_framework.probe as probe_module
from tests.dcsu import dcsu_protocol, dcsu_test_helpers
from rse.otp_config import OTP_config
from test_framework.helpers import error_codes, known_issues as known_issue_helpers, otp as otp_helpers, provisioning as provisioning_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed

WORD_SIZE = 4

TEST_DATA_BYTES = b"\xAB\xCD\xEF\x10\x01\x23\x45\x67" * 128

SOC_FAMILY_ID = b"\xDE\xAD\xBE\xEF"
IEEE_ECID = b"\xFE\xED\xC0\xDE\xFE\xED\xC0\xDE\xFE\xED\xC0\xDE\xFE\xED\xC0\xDE"
SOC_CONFIG_PAYLOAD = os.urandom(0x100 - WORD_SIZE)
SOC_CONFIG_DATA = len(SOC_CONFIG_PAYLOAD).to_bytes(
    WORD_SIZE, "little") + SOC_CONFIG_PAYLOAD

VALID_LCS_STATE = framework.LCSState(
    framework.LCS.LCM_LCS_CM,
    framework.TP_MODE.LCM_TP_MODE_VIRGIN,
)
VALID_SOC_ID_LCS_STATES = [
    framework.LCSState(framework.LCS.LCM_LCS_CM,
                       framework.TP_MODE.LCM_TP_MODE_TCI),
    framework.LCSState(framework.LCS.LCM_LCS_CM,
                       framework.TP_MODE.LCM_TP_MODE_PCI),
]


@dataclass
class TestState(framework.TestState):
    cm_provisioning_blob: object | None = None
    otp_state: OTP_config | None = None


def get_random_bytes(num_bytes):
    return os.urandom(num_bytes)


def _format_status(status):
    error_code_name = error_codes.get_error_code_name(status)

    if hasattr(status, "name"):
        if error_code_name and error_code_name != status.name:
            return f"{status.name} ({error_code_name})"

        return status.name

    if isinstance(status, int):
        if error_code_name:
            return f"{error_code_name} ({hex(status)})"

        return hex(status)

    return str(status)


def _expect_status(status, expected, context: str):
    test_assert(
        status == expected,
        f"{context}: expected {_format_status(expected)}, got {
            _format_status(status)}",
    )


def test_initial_import_ready():
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, f"IMPORT_READY: expected {
                _format_status(0)}, got {_format_status(status)}")
    return test_passed()


def setup_dcsu_suite(_execution_context):
    execution_helpers.resume_execution()
    return test_initial_import_ready()


def _soc_config_programming_known_issue(state: framework.BeforeState) -> tuple[bool, str]:
    has_default_issue, default_issue_message = known_issue_helpers.has_known_issue(
        state)
    if has_default_issue:
        return has_default_issue, default_issue_message

    return True, known_issue_helpers.format_known_issue(
        "CEOSSFVP-11911",
        "FVP/IRIS race on soc_cfg_data_zc readback verify",
    )


def _soc_id_area(otp_state):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def test_generate_soc_uid(test_state: TestState):
    status, soc_uid = dcsu_test_helpers.generate_soc_uid()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Initial generate SoC UID",
    )
    test_assert(soc_uid is not None and any(soc_uid),
                "Generated SoC UID remained zero in OTP")
    status = dcsu_protocol.generate_soc_unique_id()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_OTP_ALREADY_WRITTEN,
        "Second generate SoC UID",
    )

    # The invalid command above crashes the system, so we need a reset
    execution_helpers.trigger_reset(probe_module.ResetType.COLD)
    test_initial_import_ready()

    return test_passed()


def test_write_soc_identity_fields(test_state: TestState):
    status = dcsu_test_helpers.write_soc_identity_fields(
        SOC_FAMILY_ID, IEEE_ECID)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Write SoC identity fields",
    )

    status, data = dcsu_protocol.read_family_id()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Read SoC family ID",
    )
    test_assert(
        data == SOC_FAMILY_ID,
        f"SoC family ID mismatch: expected {SOC_FAMILY_ID.hex()}, got {
            (data or b'').hex()}",
    )

    status, data = dcsu_protocol.read_ieee_ecid()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Read IEEE ECID",
    )
    test_assert(
        data == IEEE_ECID,
        f"IEEE ECID mismatch: expected {IEEE_ECID.hex()}, got {
            (data or b'').hex()}",
    )

    return test_passed()


def test_soc_config_area_with_too_large_offset(test_state: TestState):
    test_assert(test_state.config is not None,
                "Config macros were not configured for the test")
    invalid_offset = int(test_state.config.PROVISIONING_BUNDLE_CODE_SIZE) + 4
    status = dcsu_protocol.write_soc_cfg_data(
        get_random_bytes(4), invalid_offset)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_TOO_LARGE_OFFSET_PARAM,
        "Write SoC config data with too large offset",
    )
    return test_passed()


def write_soc_config_data(data):
    status = dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS
    for i in range(0, len(data), 16):
        status = dcsu_protocol.write_soc_cfg_data(data[i: i + 16], i)
        if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return status
    return status


def test_write_valid_soc_config_area(test_state: TestState):
    status = write_soc_config_data(SOC_CONFIG_DATA)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Write valid SoC config area",
    )
    return test_passed()


def test_second_write_soc_config_area(test_state: TestState):
    status = write_soc_config_data(get_random_bytes(0x100))
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_OTP_ALREADY_WRITTEN,
        "Second write SoC config area",
    )
    return test_passed()


def test_write_soc_config_area_zc(test_state: TestState):
    status = dcsu_protocol.compute_zc_soc_cfg()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Compute ZC SoC config area",
    )
    return test_passed()


def test_read_soc_config_area_values(test_state: TestState):
    data = bytes(0)
    for i in range(0, len(SOC_CONFIG_DATA), 16):
        status, tmp_data = dcsu_protocol.read_soc_cfg_data(i, 4)
        _expect_status(
            status,
            dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            f"Read SoC config area at offset 0x{i:x}",
        )
        data += tmp_data
    test_assert(data == SOC_CONFIG_DATA,
                "SoC config area data did not match expected contents")
    return test_passed()


def test_data_with_checksum(test_state: TestState):
    status = dcsu_protocol.import_data(
        data=get_random_bytes(28), offset=0x0, checksum=True)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Import data with checksum",
    )
    status = dcsu_protocol.cancel_import()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Cancel checksum import",
    )
    return test_passed()


def test_data_without_checksum(test_state: TestState):
    status = dcsu_protocol.import_data(
        data=get_random_bytes(28), offset=0x0, checksum=False)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Import data without checksum",
    )
    return test_passed()


def test_data_without_checksum_outside_buffer(test_state: TestState):
    test_assert(test_state.config is not None,
                "Config macros were not configured for the test")
    invalid_offset = int(
        test_state.config.RSE_PROVISIONING_MESSAGE_MAX_SIZE) + 4
    status = dcsu_protocol.import_data(data=get_random_bytes(
        28), offset=invalid_offset, checksum=False)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_TOO_LARGE_OFFSET_PARAM,
        "Import data without checksum outside buffer",
    )
    return test_passed()


def test_data_without_checksum_offset_max_size(test_state: TestState):
    status = dcsu_protocol.import_data(
        data=get_random_bytes(28), offset=2**32 - 1, checksum=False)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_TOO_LARGE_OFFSET_PARAM,
        "Import data without checksum with UINT32_MAX offset",
    )
    return test_passed()


def test_data_without_checksum_too_large(test_state: TestState):
    test_assert(test_state.config is not None,
                "Config macros were not configured for the test")
    invalid_size = int(test_state.config.RSE_PROVISIONING_MESSAGE_MAX_SIZE) + 4
    status = dcsu_protocol.import_data(data=get_random_bytes(
        invalid_size), offset=0x0, checksum=False)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_TOO_LARGE_OFFSET_PARAM,
        "Import oversized data without checksum",
    )
    return test_passed()


class invalid_dcsu_rx_command(Enum):
    DCSU_RX_INVALID_COMMAND = 0xDE


def test_invalid_command(test_state: TestState):
    probe = framework.get_probe()
    dummy_data = bytes([0xEF])
    probe.write_register(
        component="dcsu", register="DIAG_RX_LARGE_PARAM", value=0x0)
    status = dcsu_protocol.tx_command_send(
        invalid_dcsu_rx_command.DCSU_RX_INVALID_COMMAND,
        data=dummy_data,
        size=math.ceil(len(dummy_data) / WORD_SIZE),
        byte_order="little",
        checksum=False,
    )
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_INVALID_COMMAND,
        "Send invalid command",
    )
    return test_passed()


def test_invalid_checksum(test_state: TestState):
    probe = framework.get_probe()
    data = get_random_bytes(16)
    probe.write_register(
        component="dcsu", register="DIAG_RX_LARGE_PARAM", value=0x0)
    status = dcsu_protocol.tx_command_send(
        dcsu_protocol.dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM,
        sw_def=0x3EED,
        data=data,
        size=math.ceil(len(data) / WORD_SIZE),
        byte_order="little",
        checksum=False,
    )
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_BAD_INTEGRITY_VALUE,
        "Import data with invalid checksum",
    )

    status = dcsu_protocol.tx_command_send(
        dcsu_protocol.dcsu_tx_command.DCSU_TX_COMMAND_CANCEL_IMPORT_DATA_WITH_CHECKSUM,
    )
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Cancel invalid checksum import",
    )
    return test_passed()


def test_specific_data_with_checksum(test_state: TestState):
    status = dcsu_protocol.import_data(
        data=TEST_DATA_BYTES, offset=0x0, checksum=True)
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Import specific data with checksum",
    )
    return test_passed()


def test_cm_provisioning_blob_with_checksum(test_state: TestState):
    test_assert(
        test_state.cm_provisioning_blob is not None,
        "CM provisioning blob was not configured for the test",
    )
    status = dcsu_protocol.import_data(
        data=provisioning_helpers.provisioning_blob_to_bytes(
            test_state.cm_provisioning_blob),
        offset=0x0,
        checksum=True,
    )
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Import CM provisioning blob with checksum",
    )
    return test_passed()


def test_send_completion(test_state: TestState):
    status = dcsu_protocol.complete_import()
    _expect_status(
        status,
        dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Complete import",
    )
    return test_passed()


def test_soc_id_programming_flow(test_state: TestState):
    test_generate_soc_uid(test_state)
    test_write_soc_identity_fields(test_state)
    return test_passed()


def test_soc_config_programming_flow(test_state: TestState):
    test_assert(test_state.otp_state is not None,
                "OTP state was not configured for the test")
    test_soc_config_area_with_too_large_offset(test_state)
    test_write_valid_soc_config_area(test_state)
    test_second_write_soc_config_area(test_state)
    test_write_soc_config_area_zc(test_state)
    test_read_soc_config_area_values(test_state)
    return test_passed()


def test_import_and_complete_flow(test_state: TestState):
    test_cm_provisioning_blob_with_checksum(test_state)
    test_send_completion(test_state)
    return test_passed()


def setup_import_and_complete_flow(
    state: framework.BeforeState,
) -> tuple[framework.BeforeState, TestState]:
    test_assert(
        state.provisioning_message is not None,
        "CM provisioning blob was not present in the before state",
    )
    return (
        state,
        TestState.from_before_state(
            state,
            otp_state=state.otp_state,
            cm_provisioning_blob=state.provisioning_message,
            after_state_lcs=framework.LCS.LCM_LCS_DM,
            after_state_tp_mode=state.tp_mode,
        ),
    )


def setup_soc_uid_generated(
    state: framework.BeforeState,
) -> tuple[framework.BeforeState, TestState]:
    soc_id_area = _soc_id_area(state.otp_state)
    otp_helpers.populate_soc_id(
        state.otp_state,
        get_random_bytes(len(soc_id_area.unique_id.to_bytes())),
    )
    return state, TestState.from_before_state(
        state,
        otp_state=state.otp_state,
    )


def setup_soc_uid_import_and_complete_flow(
    state: framework.BeforeState,
) -> tuple[framework.BeforeState, TestState]:
    state, _ = setup_soc_uid_generated(state)
    return setup_import_and_complete_flow(state)


def _is_valid_dcsu_state(lcs_state: framework.LCSState) -> bool:
    return lcs_state == VALID_LCS_STATE


def _is_valid_soc_id_dcsu_state(lcs_state: framework.LCSState) -> bool:
    return lcs_state in VALID_SOC_ID_LCS_STATES


def _is_valid_invalid_command_state(lcs_state: framework.LCSState) -> bool:
    # RMA is already excluded from the migrated DCSU tests because the current
    # boot path is known broken there, so the target never reaches the command
    # handling point needed for this test.
    if lcs_state.lcs == framework.LCS.LCM_LCS_RMA:
        return False

    # FIXME: The current RDV3R1 FVP/IRIS model mishandles cold boot from a
    # preloaded SE/PCI OTP image. Replay of a model-generated SE/PCI snapshot
    # reports KEY_ERR=0xf (HUK/GUK/KP_CM/KCE_CM), then asserts FATAL_ERR before
    # BL1 reaches a usable DCSU session, so IMPORT_READY never appears. The
    # equivalent SE/TCI replay does not hit the same KEY_ERR path. This looks
    # like a model-side PCI lifecycle/OTP-mask reconstruction issue rather than
    # a TF-M DCSU test or firmware bug, so exclude SE/PCI here until the model
    # behavior is fixed.
    if (
        lcs_state.lcs == framework.LCS.LCM_LCS_SE
        and lcs_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI
    ):
        return False

    return True


def _is_dcsu_test_enabled(_: framework.BeforeState) -> tuple[bool, str]:
    return True, ""


def _is_soc_config_programming_enabled(state: framework.BeforeState) -> tuple[bool, str]:
    if hasattr(state.otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return True, ""

    return False, "SoC config area is not present in this OTP layout"


def _setup_dcsu_test(
    setup_fn,
) -> callable:
    def _setup(state: framework.BeforeState):
        if setup_fn is not None:
            state, test_state = setup_fn(state)
        else:
            test_state = TestState.from_before_state(
                state,
                otp_state=state.otp_state,
            )

        # Remove the flash image and provisioning message so we can trigger the DCSU.
        state.flash_state = bytes(0)
        state.bl2_image = None
        state.rse_runtime_image = None
        state.persistent_data_state = None
        state.provisioning_message = None
        return state, test_state

    return _setup


def _make_dcsu_test(
    test_id,
    name,
    test_fn,
    setup_fn=None,
    validate_final_state_fn=None,
    is_lcs_state_valid_fn=None,
    is_enabled_fn=None,
    has_known_issue_fn=None,
    *,
    reset_on_success=False,
    reset_on_failure=False,
    timeout=timedelta(seconds=30),
):
    test_kwargs = {}
    if validate_final_state_fn is not None:
        test_kwargs["validate_final_state"] = validate_final_state_fn
    if has_known_issue_fn is not None:
        test_kwargs["has_known_issue"] = has_known_issue_fn

    return framework.Test(
        id=test_id,
        name=name,
        is_lcs_state_valid=is_lcs_state_valid_fn or _is_valid_dcsu_state,
        is_enabled=is_enabled_fn or _is_dcsu_test_enabled,
        state_setup=_setup_dcsu_test(setup_fn),
        companion_function=test_fn,
        reset_on_success=reset_on_success,
        reset_on_failure=reset_on_failure,
        timeout=timeout,
        **test_kwargs,
    )


DCSU_TESTS = [
    _make_dcsu_test("RSE_TEST_DCSU_0001", "SoC ID programming flow", test_soc_id_programming_flow,
                    is_lcs_state_valid_fn=_is_valid_soc_id_dcsu_state),
    _make_dcsu_test("RSE_TEST_DCSU_0002", "SoC config programming flow", test_soc_config_programming_flow,
                    is_enabled_fn=_is_soc_config_programming_enabled,
                    setup_fn=setup_soc_uid_generated,
                    has_known_issue_fn=_soc_config_programming_known_issue),
    _make_dcsu_test("RSE_TEST_DCSU_0003", "Data with checksum", test_data_with_checksum,
                    timeout=timedelta(seconds=60)),
    _make_dcsu_test("RSE_TEST_DCSU_0004", "Data without checksum", test_data_without_checksum,
                    timeout=timedelta(seconds=60)),
    _make_dcsu_test("RSE_TEST_DCSU_0005", "Data without checksum overwrite buffer",
                    test_data_without_checksum_outside_buffer),
    _make_dcsu_test("RSE_TEST_DCSU_0006", "Data without checksum offset UINT32_MAX",
                    test_data_without_checksum_offset_max_size),
    _make_dcsu_test("RSE_TEST_DCSU_0007", "Data without checksum data too large", test_data_without_checksum_too_large,
                    timeout=timedelta(seconds=60)),
    _make_dcsu_test(
        "RSE_TEST_DCSU_0009",
        "Import and complete flow",
        test_import_and_complete_flow,
        is_lcs_state_valid_fn=_is_valid_soc_id_dcsu_state,
        setup_fn=setup_soc_uid_import_and_complete_flow,
        reset_on_success=True,
    ),
    _make_dcsu_test(
        "RSE_TEST_DCSU_0010",
        "Invalid command",
        test_invalid_command,
        is_lcs_state_valid_fn=_is_valid_invalid_command_state,
    ),
    _make_dcsu_test("RSE_TEST_DCSU_0011", "Invalid checksum",
                    test_invalid_checksum),
]


DCSU_SUITES = [
    framework.TestSuite(
        name="DCSU",
        suite_execution_setup=setup_dcsu_suite,
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=DCSU_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in DCSU_TESTS}

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in DCSU_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown DCSU tests: {
                         ', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in DCSU_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
