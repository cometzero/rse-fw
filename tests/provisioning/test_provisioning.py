#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import sys
import copy
import logging
import time

from dataclasses import dataclass, replace
from datetime import timedelta

import test_framework.axf as axf_helpers
import test_framework.framework as framework
import test_framework.helpers.error_codes as error_codes
import test_framework.probe as probe_module
import test_framework.helpers.execution as execution_helpers
from test_framework.helpers import keys as key_helpers, known_issues as known_issue_helpers
import test_framework.helpers.otp as otp_helpers
from test_framework.helpers import persistent_data as persistent_data_helpers
import test_framework.helpers.provisioning as provisioning_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed
from tests.dcsu import dcsu_test_helpers
from tests.dcsu import dcsu_protocol
from tests.dcsu.dcsu_protocol import dcsu_tx_message_error, import_ready
from tests.provisioning import provisioning_test_helpers

logger = logging.getLogger(__name__)

VALID_TP_MODE_STATES = [
    framework.LCSState(framework.LCS.LCM_LCS_CM,
                       framework.TP_MODE.LCM_TP_MODE_VIRGIN),
]
VALID_CM_PROVISIONING_STATES = [
    framework.LCSState(framework.LCS.LCM_LCS_CM,
                       framework.TP_MODE.LCM_TP_MODE_TCI),
    framework.LCSState(framework.LCS.LCM_LCS_CM,
                       framework.TP_MODE.LCM_TP_MODE_PCI),
]

LCM_BASE_S = 0x500A0000
LCM_OTP_OFFSET = 0x1000
LCM_TP_MODE_CONFIG_OFFSET = 0xE0
LCM_TP_MODE_CONFIG_ADDR = LCM_BASE_S + LCM_OTP_OFFSET + LCM_TP_MODE_CONFIG_OFFSET
LCM_CM_CONFIG_2_SP_ENABLED_MASK = 0x800


@dataclass
class TestState(framework.TestState):
    fuzz_input: int | None = None


provisioning_test_state: TestState | None = None


def _soc_id_area(otp_state):
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def _get_soc_uid_from_otp_state(otp_state) -> bytes:
    return _soc_id_area(otp_state).unique_id.to_bytes()


def _soc_id_fields_are_set(otp_state) -> bool:
    soc_id_area = _soc_id_area(otp_state)
    return (
        any(soc_id_area.unique_id.to_bytes())
        and any(soc_id_area.family_id.to_bytes())
        and any(soc_id_area.ieee_ecid.to_bytes())
    )


def _ensure_soc_id_fields(otp_state):
    if not _soc_id_fields_are_set(otp_state):
        otp_helpers.populate_soc_id(otp_state)

    return otp_state


def _get_cm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(
        framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def _get_dm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(
        framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_dm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "DM",
        tp_mode.name,
    )


def _bind_provisioning_blob_to_soc_uid(
    blob,
    tp_mode: framework.TP_MODE,
    soc_uid: bytes,
    key_owner: str,
):
    blob = copy.deepcopy(blob)
    blob.blob.header.soc_uid.set_value_from_bytes(soc_uid)
    blob = _set_blob_personalization_config(blob, personalized=True)

    return _sign_provisioning_blob_for_key_owner(blob, tp_mode, key_owner)


def _sign_provisioning_blob_for_key_owner(
    blob,
    tp_mode: framework.TP_MODE,
    key_owner: str,
):
    blob = copy.deepcopy(blob)

    if key_owner == "CM":
        return provisioning_helpers.sign_blob(
            blob,
            _get_cm_provisioning_signing_key(),
            _get_cm_provisioning_encryption_key(tp_mode),
        )

    return provisioning_helpers.sign_blob(
        blob,
        _get_dm_provisioning_signing_key(),
        _get_dm_provisioning_encryption_key(tp_mode),
    )


def _get_provisioning_blob_for_state(state: framework.BeforeState):
    blob = copy.deepcopy(state.provisioning_message)

    if blob is None:
        return None, None

    if state.lcs == framework.LCS.LCM_LCS_CM:
        return blob, "CM"

    if state.lcs == framework.LCS.LCM_LCS_DM:
        return blob, "DM"

    return blob, None


def _get_preloaded_provisioning_state(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
) -> tuple[framework.BeforeState, bytes | None]:
    requested_state = state
    blob, key_owner = _get_provisioning_blob_for_state(requested_state)
    requested_state.provisioning_message = None

    if _dcsu_provisioning_comms_enabled(requested_state.config):
        requested_state.otp_state = _ensure_soc_id_fields(
            requested_state.otp_state)

    if requested_state.persistent_data_state is not None:
        staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE
        if _dcsu_provisioning_comms_enabled(requested_state.config):
            staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_NO_MESSAGE
        requested_state.persistent_data_state = (
            persistent_data_helpers.set_provisioning_staging_status(
                requested_state.persistent_data_state,
                staging_status,
            )
        )

    if blob is None:
        return requested_state, None

    soc_uid = None
    if bind_soc_uid:
        requested_state.otp_state = _ensure_soc_id_fields(
            requested_state.otp_state)
        soc_uid = _get_soc_uid_from_otp_state(requested_state.otp_state)
        blob = _bind_provisioning_blob_to_soc_uid(
            blob,
            requested_state.tp_mode,
            soc_uid,
            key_owner,
        )

    requested_state.provisioning_message = blob
    return requested_state, soc_uid


def _get_cod_reply_from_persistent_data(after_state: framework.AfterState) -> bytes | None:
    if after_state.persistent_data_state is None:
        return None

    persistent_data = after_state.persistent_data_state.data
    try:
        valid = persistent_data.get_field(
            "bl1_data.cod_reply_is_valid").get_value()
        cod_reply = persistent_data.get_field("bl1_data.cod_reply").to_bytes()
    except Exception:
        return None

    if not valid:
        return None

    return cod_reply[:provisioning_helpers.chip_output_data_reply_size(after_state.otp_state)]


def set_tp_mode_with_probe(target_tp_mode: framework.TP_MODE):
    probe = framework.get_probe()
    test_assert(probe is not None,
                "Probe was not configured for TP-mode provisioning")
    # FIXME: IRIS/FVP rejects writes to the LCM TP_MODE register with
    # E_error_writing_resource, so program the backing OTP field directly
    # until the model supports the register write path.
    probe.write_memory(
        LCM_TP_MODE_CONFIG_ADDR,
        otp_helpers.lcm_tp_mode_register_value(
            target_tp_mode).to_bytes(4, "little"),
    )


def _target_lcs_state(test_state: TestState) -> framework.LCSState:
    test_assert(test_state.after_state_lcs is not None,
                "Target LCS state was not configured")
    test_assert(test_state.after_state_tp_mode is not None,
                "Target TP mode was not configured")
    return framework.LCSState(test_state.after_state_lcs, test_state.after_state_tp_mode)


def run_tp_mode_provisioning(test_state: TestState):
    target_lcs_state = _target_lcs_state(test_state)
    set_tp_mode_with_probe(target_lcs_state.tp_mode)
    probe = framework.get_probe()
    test_assert(probe is not None,
                "Probe was not configured for TP-mode provisioning")
    probe.trigger_reset(probe_module.ResetType.COLD)
    execution_helpers.run_until_lcs_state(target_lcs_state)
    return test_passed()


def validate_tp_mode_transition_only(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(hasattr(test_state, "target_tp_mode"),
                "Target TP mode was not configured")

    actual_tp_mode = after_state.otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    expected_tp_mode = otp_helpers.lcm_tp_mode_register_value(
        test_state.target_tp_mode)
    test_assert(
        actual_tp_mode == expected_tp_mode,
        "Provisioning comms TP-mode transition did not update TP mode to "
        f"{test_state.target_tp_mode.name}: expected 0x{expected_tp_mode:08x}, "
        f"got 0x{actual_tp_mode:08x}",
    )

    return test_passed()


def validate_tp_mode_unchanged_only(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")

    actual_tp_mode = after_state.otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    expected_tp_mode = otp_helpers.lcm_tp_mode_register_value(
        test_state.before_state_tp_mode)
    test_assert(
        actual_tp_mode == expected_tp_mode,
        "Provisioning comms invalid TP mode changed TP mode unexpectedly: "
        f"expected 0x{expected_tp_mode:08x}, got 0x{actual_tp_mode:08x}",
    )

    return test_passed()


def validate_sp_mode_enabled_only(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")

    actual_tp_mode = after_state.otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    expected_tp_mode = otp_helpers.lcm_tp_mode_register_value(
        test_state.before_state_tp_mode)
    test_assert(
        actual_tp_mode == expected_tp_mode,
        "Provisioning comms SP-mode entry changed TP mode unexpectedly: "
        f"expected 0x{expected_tp_mode:08x}, got 0x{actual_tp_mode:08x}",
    )

    actual_sp_mode = after_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
    test_assert(
        (actual_sp_mode & LCM_CM_CONFIG_2_SP_ENABLED_MASK) != 0,
        "Provisioning comms SP-mode entry did not enable SP mode in CM config 2: "
        f"got 0x{actual_sp_mode:08x}",
    )

    return test_passed()


def validate_sp_mode_disabled_only(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")

    actual_tp_mode = after_state.otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    expected_tp_mode = otp_helpers.lcm_tp_mode_register_value(
        test_state.before_state_tp_mode)
    test_assert(
        actual_tp_mode == expected_tp_mode,
        "Provisioning comms SP-mode rejection changed TP mode unexpectedly: "
        f"expected 0x{expected_tp_mode:08x}, got 0x{actual_tp_mode:08x}",
    )

    actual_sp_mode = after_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
    test_assert(
        (actual_sp_mode & LCM_CM_CONFIG_2_SP_ENABLED_MASK) == 0,
        "Provisioning comms SP-mode rejection enabled SP mode unexpectedly in CM config 2: "
        f"got 0x{actual_sp_mode:08x}",
    )

    return test_passed()


def validate_cm_provisioning(
    test_state: TestState,
    after_state: framework.AfterState,
):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    _validate_cod_from_persistent_data(
        after_state, test_state, "CM provisioning")
    return test_passed()


def validate_cm_provisioning_without_cod(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    errors = otp_helpers.get_otp_state_validation_errors(
        after_state.otp_state,
        framework.LCS.LCM_LCS_DM,
        test_state.before_state_tp_mode,
    )
    non_cod_errors = [
        error for error in errors
        if not (
            error.startswith("cm.cod.rak_pub:")
            or error.startswith("cm.cod.cod_cmac:")
        )
    ]
    test_assert(
        not non_cod_errors,
        "CM provisioning comms OTP state did not match DM/"
        f"{test_state.before_state_tp_mode.name} except for COD fields:\n"
        + "\n".join(non_cod_errors),
    )
    return test_passed()


def validate_sp_mode_disabled_only(
    test_state: TestState,
    after_state: framework.AfterState,
):
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")

    actual_tp_mode = after_state.otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    expected_tp_mode = otp_helpers.lcm_tp_mode_register_value(
        test_state.before_state_tp_mode)
    test_assert(
        actual_tp_mode == expected_tp_mode,
        "Provisioning comms SP-mode rejection changed TP mode unexpectedly: "
        f"expected 0x{expected_tp_mode:08x}, got 0x{actual_tp_mode:08x}",
    )

    actual_sp_mode = after_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
    test_assert(
        (actual_sp_mode & LCM_CM_CONFIG_2_SP_ENABLED_MASK) == 0,
        "Provisioning comms SP-mode rejection enabled SP mode unexpectedly in CM config 2: "
        f"got 0x{actual_sp_mode:08x}",
    )

    return test_passed()


def _make_test_state(
    state: framework.BeforeState,
    *,
    target_lcs_state: framework.LCSState | None = None,
    fuzz_input: int | None = None,
) -> TestState:
    resolved_target_lcs_state = (
        framework.LCSState(state.lcs, state.tp_mode)
        if target_lcs_state is None else target_lcs_state
    )
    test_state = TestState.from_before_state(
        state,
        after_state_lcs=resolved_target_lcs_state.lcs,
        after_state_tp_mode=resolved_target_lcs_state.tp_mode,
        fuzz_input=fuzz_input,
    )
    test_state.before_state_lcs = state.lcs
    test_state.before_state_tp_mode = state.tp_mode
    return test_state


def _setup_tp_mode_test(target_tp_mode: framework.TP_MODE):
    def _setup(state: framework.BeforeState):
        requested_state = state
        requested_state.provisioning_message = None

        return requested_state, _make_test_state(
            requested_state,
            target_lcs_state=framework.LCSState(
                requested_state.lcs, target_tp_mode),
        )

    return _setup


def _setup_provisioning_with_soc_uid_test(state: framework.BeforeState):
    requested_state, _ = _get_preloaded_provisioning_state(
        state,
        bind_soc_uid=False,
    )
    requested_state.provisioning_message = None
    requested_state.otp_state = _ensure_soc_id_fields(
        requested_state.otp_state)
    test_state = _make_test_state(requested_state)
    test_state.otp_state = requested_state.otp_state
    test_state.soc_uid = _get_soc_uid_from_otp_state(requested_state.otp_state)
    return requested_state, test_state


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


def _get_valid_top_level_message_types():
    return {
        enum_value.get_value()
        for name, enum_value in framework.get_args().provisioning_message_config.enums[
            "rse_provisioning_message_type_t"
        ].dict.items()
        if not name.startswith("_")
    }


def _next_fuzzed_invalid_top_level_message_type(rng) -> int:
    valid_types = _get_valid_top_level_message_types()
    while True:
        candidate = int.from_bytes(rng.randbytes(4), "little")
        if candidate not in valid_types:
            return candidate


def _setup_provisioning_shared_test(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
    return_test_state: bool = False,
    target_lcs_state: framework.LCSState | None = None,
    provisioning_message_transform=None,
    fuzz_random=None,
):
    global provisioning_test_state

    requested_state, _ = _get_preloaded_provisioning_state(
        state,
        bind_soc_uid=bind_soc_uid,
    )
    test_assert(
        requested_state.provisioning_message is not None,
        f"No provisioning message is available for {
            state.lcs.name}/{state.tp_mode.name}",
    )
    fuzz_input = None
    if provisioning_message_transform is not None:
        transformed_message = (
            provisioning_message_transform(
                copy.deepcopy(requested_state.provisioning_message),
                fuzz_random,
            )
            if fuzz_random is not None
            else provisioning_message_transform(copy.deepcopy(requested_state.provisioning_message))
        )
        if isinstance(transformed_message, tuple):
            requested_state.provisioning_message, fuzz_input = transformed_message
        else:
            requested_state.provisioning_message = transformed_message

    provisioning_test_state = _make_test_state(
        requested_state,
        target_lcs_state=target_lcs_state,
        fuzz_input=fuzz_input,
    )
    provisioning_test_state.provisioning_message = requested_state.provisioning_message
    if return_test_state:
        return requested_state, provisioning_test_state
    return requested_state


def _setup_provisioning_tp_mode_transition_test(target_tp_mode: framework.TP_MODE):
    def _setup(state: framework.BeforeState):
        requested_state = state
        requested_state.provisioning_message = None
        requested_state.otp_state = _ensure_soc_id_fields(
            requested_state.otp_state)

        test_state = _make_test_state(
            requested_state,
            target_lcs_state=framework.LCSState(
                requested_state.lcs, target_tp_mode),
        )
        test_state.otp_state = requested_state.otp_state
        test_state.soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(
            requested_state.otp_state)
        test_state.target_tp_mode = target_tp_mode
        test_state.before_state_lcs = requested_state.lcs
        test_state.before_state_tp_mode = requested_state.tp_mode
        return requested_state, test_state

    return _setup


def _setup_provisioning_with_soc_uid_test(state: framework.BeforeState):
    if (
        state.lcs == framework.LCS.LCM_LCS_CM
        and state.tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN
    ):
        requested_state = state
        requested_state.provisioning_message = None
        requested_state.otp_state = _ensure_soc_id_fields(
            requested_state.otp_state)

        test_state = _make_test_state(requested_state)
        test_state.otp_state = requested_state.otp_state
        test_state.soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(
            requested_state.otp_state)
        test_state.before_state_lcs = requested_state.lcs
        test_state.before_state_tp_mode = requested_state.tp_mode
        return requested_state, test_state

    state, test_state = _setup_provisioning_shared_test(
        state, return_test_state=True)
    state.otp_state = _ensure_soc_id_fields(state.otp_state)
    test_state.otp_state = state.otp_state
    test_state.soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(
        state.otp_state)
    test_state.before_state_lcs = state.lcs
    test_state.before_state_tp_mode = state.tp_mode
    return state, test_state


def _setup_personalized_blob_with_matching_uid_test(state: framework.BeforeState):
    state, test_state = _setup_provisioning_shared_test(
        state,
        bind_soc_uid=True,
        return_test_state=True,
    )
    state.otp_state = _ensure_soc_id_fields(state.otp_state)
    test_state.otp_state = state.otp_state
    test_state.soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(state.otp_state)
    test_state.before_state_lcs = state.lcs
    test_state.before_state_tp_mode = state.tp_mode
    return state, test_state


def setup_provisioning_suite():
    framework.release_target_execution()
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "Provisioning TP-mode initial IMPORT_READY failed")
    return test_passed()


def setup_provisioning_dcsu_suite():
    framework.release_target_execution()
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "Provisioning initial IMPORT_READY failed")
    return test_passed()


def _submit_blob_with_tp_mode_transition(
        blob, expected_report: dcsu_protocol.provisioning_message_report):
    status = import_ready()
    test_assert(
        status == 0, "Provisioning TP-mode transition IMPORT_READY failed")

    status = dcsu_protocol.import_data(
        provisioning_helpers.provisioning_blob_to_bytes(blob),
        offset=0,
        checksum=False,
    )
    if status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    status = dcsu_protocol.tx_command_send(
        dcsu_protocol.dcsu_tx_command.DCSU_TX_COMMAND_COMPLETE_IMPORT_DATA
    )
    if status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    saw_expected_report = False
    while True:
        command = dcsu_protocol.rx_wait_for_any_command()

        if command == dcsu_protocol.dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS:
            data = dcsu_protocol.rx_command_receive(command)
            test_assert(
                data is not None,
                "Provisioning TP-mode transition returned an empty status report")

            provisioning_status = dcsu_protocol.provisioning_message_status(
                int.from_bytes(data[0:4], "little"))
            report = dcsu_protocol.provisioning_message_report(
                int.from_bytes(data[4:8], "little"))

            if (
                provisioning_status
                == dcsu_protocol.provisioning_message_status.PROVISIONING_STATUS_ERROR
            ):
                return int.from_bytes(data[8:12], "little")

            if report == expected_report:
                saw_expected_report = True

            if (
                provisioning_status
                == dcsu_protocol.provisioning_message_status.PROVISIONING_STATUS_SUCCESS_COMPLETE
            ):
                return dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS

            continue

        if command == dcsu_protocol.dcsu_rx_command.DCSU_RX_COMMAND_IMPORT_READY:
            dcsu_protocol.rx_command_receive(command)
            test_assert(
                saw_expected_report,
                f"Provisioning TP-mode transition reset before reporting {
                    expected_report.name}",
            )
            return dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS

        test_assert(
            False, f"Unexpected DCSU command {
                command.name} during provisioning TP-mode transition")


def _get_fuzz_input(test_state: TestState, stage_name: str) -> int:
    test_assert(test_state.fuzz_input is not None, f"{
                stage_name} fuzz input was not configured")
    return test_state.fuzz_input


def _set_blob_raw_tp_mode(blob, raw_tp_mode: int):
    args = framework.get_args()
    purpose = blob.blob.header.purpose.get_value()
    tp_mode_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_OFFSET,
        0,
    )
    tp_mode_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_MASK,
        0,
    )
    purpose &= ~(tp_mode_mask << tp_mode_offset)
    purpose |= (raw_tp_mode & tp_mode_mask) << tp_mode_offset
    blob.blob.header.purpose.set_value(purpose)
    return blob


def _set_blob_raw_signature_type(blob, raw_signature_type: int):
    args = framework.get_args()
    metadata = blob.blob.header.metadata.get_value()
    signature_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_OFFSET,
        0,
    )
    signature_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_MASK,
        0,
    )
    metadata &= ~(signature_mask << signature_offset)
    metadata |= (raw_signature_type & signature_mask) << signature_offset
    blob.blob.header.metadata.set_value(metadata)
    return blob


def _set_blob_signature_config(blob, signature_config_name: str):
    args = framework.get_args()
    metadata = blob.blob.header.metadata.get_value()
    signature_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_OFFSET,
        0,
    )
    signature_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_MASK,
        0,
    )
    signature_config = args.provisioning_message_config.enums[
        "rse_provisioning_auth_msg_signature_config_t"
    ].dict[signature_config_name]
    metadata &= ~(signature_mask << signature_offset)
    metadata |= (signature_config.get_value() & signature_mask) << signature_offset
    blob.blob.header.metadata.set_value(metadata)
    return blob


def _set_blob_non_rom_pk_config(blob, non_rom_pk_config_name: str):
    args = framework.get_args()
    metadata = blob.blob.header.metadata.get_value()
    non_rom_pk_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_OFFSET,
        0,
    )
    non_rom_pk_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_MASK,
        0,
    )
    non_rom_pk_config = args.provisioning_message_config.enums[
        "rse_provisioning_auth_msg_non_rom_pk_type_config_t"
    ].dict[non_rom_pk_config_name]
    metadata &= ~(non_rom_pk_mask << non_rom_pk_offset)
    metadata |= (non_rom_pk_config.get_value() & non_rom_pk_mask) << non_rom_pk_offset
    blob.blob.header.metadata.set_value(metadata)
    return blob


def _set_blob_personalization_config(blob, personalized: bool):
    args = framework.get_args()
    metadata = blob.blob.header.metadata.get_value()
    personalization_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_PERSONALIZATION_OFFSET,
        0,
    )
    personalization_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_PERSONALIZATION_MASK,
        0,
    )
    personalization_name = "RSE_PROVISIONING_AUTH_MSG_TYPE_STATIC"
    if personalized:
        personalization_name = "RSE_PROVISIONING_AUTH_MSG_TYPE_PERSONALIZED"
    personalization_config = args.provisioning_message_config.enums[
        "rse_provisioning_auth_msg_personalization_config_t"
    ].dict[personalization_name]
    metadata &= ~(personalization_mask << personalization_offset)
    metadata |= (
        personalization_config.get_value() & personalization_mask
    ) << personalization_offset
    blob.blob.header.metadata.set_value(metadata)
    return blob


def _get_cm_non_rom_rotpk_provisioning_blob(tp_mode: framework.TP_MODE):
    blob = provisioning_test_helpers.get_cm_provisioning_blob(tp_mode)
    blob.blob.header.soc_uid.set_value_from_bytes(bytes(len(blob.blob.header.soc_uid.to_bytes())))
    blob = _set_blob_personalization_config(blob, personalized=False)
    blob = _set_blob_signature_config(
        blob,
        "RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM",
    )
    blob = _set_blob_non_rom_pk_config(
        blob,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK",
    )
    source_encryption_key = key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        key_helpers.get_source_tp_mode_name(framework.get_args().provisioning_cmake_cache),
    )
    return provisioning_helpers.sign_blob(
        blob,
        _get_cm_provisioning_signing_key(),
        _get_cm_provisioning_encryption_key(tp_mode),
        source_encryption_key=source_encryption_key,
    )


def _get_blob_signature_config(blob):
    return provisioning_helpers._extract_blob_details_field(
        framework.get_args().provisioning_message_config,
        blob.blob.header.metadata.get_value(),
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE",
        "rse_provisioning_auth_msg_signature_config_t",
    )


def _get_blob_non_rom_pk_config(blob):
    return provisioning_helpers._extract_blob_details_field(
        framework.get_args().provisioning_message_config,
        blob.blob.header.metadata.get_value(),
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE",
        "rse_provisioning_auth_msg_non_rom_pk_type_config_t",
    )


def run_cm_provisioning_until_dm(test_state: TestState):
    _complete_preloaded_dcsu_provisioning_if_needed(
        test_state, "CM provisioning")
    execution_helpers.run_until_lcs_state(_target_lcs_state(test_state))
    return test_passed()


def _chip_output_data_enabled(config: object | None) -> bool:
    if config is None or not hasattr(config, "RSE_ENABLE_CHIP_OUTPUT_DATA"):
        return False

    value = getattr(config, "RSE_ENABLE_CHIP_OUTPUT_DATA")
    if isinstance(value, bool):
        return value

    normalized = str(value).strip('"').upper()
    return normalized in {"1", "ON", "TRUE", "YES"}


def _dcsu_provisioning_comms_enabled(config: object | None) -> bool:
    return config is not None and hasattr(config, "RSE_ENABLE_DCSU_PROVISIONING_COMMS")


def _dcsu_import_ready_if_needed(test_state: TestState, stage_name: str):
    if not _dcsu_provisioning_comms_enabled(test_state.config):
        return

    status = import_ready()
    test_assert(status == 0, f"{stage_name} IMPORT_READY failed with {
                _format_status(status)}")


def _complete_preloaded_dcsu_provisioning_if_needed(test_state: TestState, stage_name: str):
    if not _dcsu_provisioning_comms_enabled(test_state.config):
        return

    status = _submit_preloaded_dcsu_provisioning_if_needed(
        test_state, stage_name)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"{stage_name} COMPLETE_IMPORT failed with {_format_status(status)}",
    )


def _submit_preloaded_dcsu_provisioning_if_needed(test_state: TestState, stage_name: str):
    if not _dcsu_provisioning_comms_enabled(test_state.config):
        return None

    _dcsu_import_ready_if_needed(test_state, stage_name)
    return dcsu_test_helpers.submit_blob(None)


def _config_value(config: object, name: str) -> str | None:
    if not hasattr(config, name):
        return None

    value = getattr(config, name)
    if value is None:
        return None

    return str(value).strip('"')


def _tp_mode_config_name(config: object) -> str | None:
    tp_mode = _config_value(config, "RSE_TP_MODE")
    if tp_mode is None:
        return None

    return tp_mode.removeprefix("LCM_TP_MODE_")


def _key_derivation_config(config: object) -> dict[str, str]:
    key_config = {}

    tp_mode = _tp_mode_config_name(config)
    if tp_mode is not None:
        key_config["RSE_TP_MODE"] = tp_mode

    for name in ("LCM_VERSION", "RSE_BATCH_NUMBER", "RSE_DM_NUMBER", "RSE_RTL_KEY_PATH"):
        value = _config_value(config, name)
        if value is not None:
            key_config[name] = value

    return key_config


def _validate_cod_from_persistent_data(
    after_state: framework.AfterState,
    test_state: TestState,
    stage_name: str,
):
    target_lcs_state = _target_lcs_state(test_state)
    if not _chip_output_data_enabled(test_state.config):
        return None

    cod_reply = _get_cod_reply_from_persistent_data(after_state)
    test_assert(cod_reply is not None, f"{
                stage_name} COD reply was not present in persistent data")

    test_assert(test_state.config is not None,
                "Before-state config was not captured")
    cod_errors = provisioning_helpers.validate_chip_output_data(
        cod_reply,
        after_state.otp_state,
        _key_derivation_config(test_state.config),
        target_lcs_state.tp_mode.name,
    )
    test_assert(
        not cod_errors,
        f"{stage_name} COD output did not validate:\n" + "\n".join(cod_errors),
    )

    return test_passed()


def run_fuzzed_invalid_top_level_message_type_is_rejected(test_state: TestState):
    stage_name = "Provisioning comms invalid top-level message type fuzz"
    invalid_type = _get_fuzz_input(test_state, stage_name)
    return _run_invalid_provisioning_message(
        test_state,
        f"{stage_name} ({hex(invalid_type)})",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"),
    )


def _xor_first_and_last_byte(data: bytes) -> bytes:
    mutated = bytearray(data)
    mutated[0] ^= 0x01
    if len(mutated) > 1:
        mutated[-1] ^= 0x01
    return bytes(mutated)


def _get_authenticated_data_tamper_cases(blob) -> list[tuple[str, object]]:
    cases = []

    for field_name in [
        "metadata",
        "purpose",
        "version",
        "iv",
        "soc_uid",
        "batch_id",
        "dm_number",
        "public_key",
    ]:
        mutated_blob = copy.deepcopy(blob)
        field = getattr(mutated_blob.blob.header, field_name)
        field.set_value_from_bytes(_xor_first_and_last_byte(field.to_bytes()))
        cases.append((f"blob.blob.header.{field_name}", mutated_blob))

    blob_header = blob.blob.header
    code_size = blob_header.code_size.get_value()
    data_size = blob_header.data_size.get_value()
    secret_values_size = blob_header.secret_values_size.get_value()
    payload_regions = [
        ("payload.code", 0, code_size),
        ("payload.data", code_size, data_size),
        ("payload.secret_values", code_size + data_size, secret_values_size),
    ]

    for region_name, offset, size in payload_regions:
        if size == 0:
            continue

        mutated_blob = copy.deepcopy(blob)
        payload = bytearray(mutated_blob.payload)
        payload[offset:offset + size] = _xor_first_and_last_byte(
            bytes(payload[offset:offset + size])
        )
        mutated_blob.payload = bytes(payload)
        cases.append((region_name, mutated_blob))

    return cases


def _reset_and_reenter_provisioning_after_rejected_blob(case_name: str, timeout_seconds: int = 10):
    recovery_settle_seconds = 0.2
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")
    logger.info("%s: triggering cold reset after rejected blob", case_name)
    time.sleep(recovery_settle_seconds)
    probe.trigger_reset(probe_module.ResetType.COLD)

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        raw_diag_tx_command = dcsu_protocol._read_register(
            probe, "DIAG_TX_COMMAND")
        received_command = raw_diag_tx_command & 0xFF
        logger.info(
            "%s: recovery observed DIAG_TX_COMMAND=%s",
            case_name,
            hex(raw_diag_tx_command),
        )
        if received_command == 0:
            time.sleep(0.1)
            continue

        command = dcsu_protocol.dcsu_rx_command(received_command)
        if command == dcsu_protocol.dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS:
            logger.info(
                "%s: consuming REPORT_STATUS during recovery", case_name)
            report_status = dcsu_protocol.report_status()
            test_assert(
                report_status != 0,
                f"{case_name}: REPORT_STATUS unexpectedly indicated success "
                "while recovering between tamper cases",
            )
            logger.info(
                "%s: waiting %.1fs for REPORT_STATUS cleanup",
                case_name,
                recovery_settle_seconds,
            )
            time.sleep(recovery_settle_seconds)
            continue

        if command == dcsu_protocol.dcsu_rx_command.DCSU_RX_COMMAND_IMPORT_READY:
            logger.info(
                "%s: consuming IMPORT_READY during recovery", case_name)
            dcsu_protocol.rx_command_receive(command)
            logger.info(
                "%s: IMPORT_READY acknowledged; waiting %.1fs before next provisioning interaction",
                case_name,
                recovery_settle_seconds,
            )
            time.sleep(recovery_settle_seconds)
            return True

        test_assert(
            False,
            f"{case_name}: after reset observed unexpected DCSU command "
            f"{command.name} while attempting to re-enter provisioning",
        )

    test_assert(
        False,
        f"{case_name}: timed out waiting to re-enter provisioning after rejected blob; "
        "platform remained in failure/report state instead of returning to IMPORT_READY",
    )


def test_blob_with_altered_authenticated_data_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(
        test_state.before_state_tp_mode is not None,
        "Before-state TP mode was not configured",
    )
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms altered authenticated data requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms altered authenticated data requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms altered authenticated data setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        )
        == 0,
        "Provisioning comms altered authenticated data test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    tamper_cases = _get_authenticated_data_tamper_cases(blob)
    test_assert(
        tamper_cases, "No authenticated data tamper cases were generated")

    recovery_consumed_import_ready = False

    for index, (field_name, tampered_blob) in enumerate(tamper_cases):
        logger.info(
            "Provisioning comms altered authenticated data: submitting %s "
            "(recovery_consumed_import_ready=%s)",
            field_name,
            recovery_consumed_import_ready,
        )
        status = dcsu_test_helpers.submit_blob(
            tampered_blob,
            wait_for_import_ready=not recovery_consumed_import_ready,
        )
        recovery_consumed_import_ready = False
        test_assert(
            status
            != dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            f"Blob with altered authenticated field {
                field_name} should be rejected",
        )

        error_code_name = error_codes.get_error_code_name(status)
        if error_code_name is not None:
            test_assert(
                error_code_name in {
                    "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                    "TFM_PLAT_ERR_SYSTEM_ERR",
                },
                f"Blob with altered authenticated field {
                    field_name} failed with "
                f"{_format_status(
                    status)} instead of an expected signature/authentication error",
            )

        if index != len(tamper_cases) - 1:
            recovery_consumed_import_ready = _reset_and_reenter_provisioning_after_rejected_blob(
                f"Provisioning comms altered authenticated data ({field_name})"
            )

    return test_passed()


def _xor_bytes_at_offsets(data: bytes, offsets: list[int], mask: int) -> bytes:
    mutated = bytearray(data)
    for offset in offsets:
        if 0 <= offset < len(mutated):
            mutated[offset] ^= mask
    return bytes(mutated)


def _get_authenticated_data_fuzz_cases(blob) -> list[tuple[str, object]]:
    blob_header = blob.blob.header
    code_size = blob_header.code_size.get_value()
    data_size = blob_header.data_size.get_value()
    secret_values_size = blob_header.secret_values_size.get_value()

    def region_offsets(size: int) -> list[int]:
        if size <= 0:
            return []
        offsets = {
            0,
            size - 1,
            size // 2,
            size // 3,
            (2 * size) // 3,
        }
        return sorted(offset for offset in offsets if 0 <= offset < size)

    cases = []
    field_mutations = [
        ("blob.blob.header.metadata/fuzz_a5", "metadata", 0xA5),
        ("blob.blob.header.purpose/fuzz_5a", "purpose", 0x5A),
        ("blob.blob.header.version/fuzz_3c", "version", 0x3C),
        ("blob.blob.header.iv/fuzz_c3", "iv", 0xC3),
        ("blob.blob.header.soc_uid/fuzz_96", "soc_uid", 0x96),
        ("blob.blob.header.public_key/fuzz_69", "public_key", 0x69),
    ]

    for case_name, field_name, mask in field_mutations:
        mutated_blob = copy.deepcopy(blob)
        field = getattr(mutated_blob.blob.header, field_name)
        field_bytes = field.to_bytes()
        field.set_value_from_bytes(
            _xor_bytes_at_offsets(
                field_bytes, region_offsets(len(field_bytes)), mask)
        )
        cases.append((case_name, mutated_blob))

    payload_regions = [
        ("payload.code/fuzz_1f", 0, code_size, 0x1F),
        ("payload.data/fuzz_e1", code_size, data_size, 0xE1),
        ("payload.secret_values/fuzz_77", code_size +
         data_size, secret_values_size, 0x77),
    ]

    for case_name, offset, size, mask in payload_regions:
        if size == 0:
            continue

        mutated_blob = copy.deepcopy(blob)
        payload = bytearray(mutated_blob.payload)
        offsets = region_offsets(size)
        for relative_offset in offsets:
            payload[offset + relative_offset] ^= mask
        mutated_blob.payload = bytes(payload)
        cases.append((case_name, mutated_blob))

    return cases


def _get_fuzz_case_failure_context(
    test_state: TestState,
    case_name: str,
    blob,
    tampered_blob,
    error_code_name: str | None = None,
) -> str:
    context = (
        f"start_tp_mode={test_state.before_state_tp_mode.name}, "
        f"fuzz_case={case_name}"
    )

    if "blob.blob.header.purpose/" in case_name:
        context += (
            ", purpose_before="
            f"{hex(blob.blob.header.purpose.get_value())}, "
            "purpose_after="
            f"{hex(tampered_blob.blob.header.purpose.get_value())}"
        )

    if error_code_name is not None:
        context += f", mapped_error={error_code_name}"

    return context


def test_blob_with_fuzzed_authenticated_data_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(
        test_state.before_state_tp_mode is not None,
        "Before-state TP mode was not configured",
    )
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms fuzzed authenticated data requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms fuzzed authenticated data requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms fuzzed authenticated data setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        )
        == 0,
        "Provisioning comms fuzzed authenticated data test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    fuzz_cases = _get_authenticated_data_fuzz_cases(blob)
    test_assert(fuzz_cases, "No authenticated-data fuzz cases were generated")

    recovery_consumed_import_ready = False

    for index, (case_name, tampered_blob) in enumerate(fuzz_cases):
        failure_context = _get_fuzz_case_failure_context(
            test_state,
            case_name,
            blob,
            tampered_blob,
        )
        logger.info(
            "Provisioning comms fuzzed authenticated data: submitting %s "
            "(recovery_consumed_import_ready=%s)",
            case_name,
            recovery_consumed_import_ready,
        )
        status = dcsu_test_helpers.submit_blob(
            tampered_blob,
            wait_for_import_ready=not recovery_consumed_import_ready,
        )
        recovery_consumed_import_ready = False
        test_assert(
            status
            != dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            "Blob with fuzzed authenticated-data case "
            f"{case_name} should be rejected ({failure_context})",
        )

        error_code_name = error_codes.get_error_code_name(status)
        if error_code_name is not None:
            failure_context = _get_fuzz_case_failure_context(
                test_state,
                case_name,
                blob,
                tampered_blob,
                error_code_name=error_code_name,
            )
            test_assert(
                error_code_name in {
                    "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                    "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE",
                    "TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE",
                    "TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED",
                    "TFM_PLAT_ERR_SYSTEM_ERR",
                },
                f"Blob with fuzzed authenticated-data case {
                    case_name} failed with "
                f"{_format_status(status)} instead of an expected "
                f"signature/authentication error ({failure_context})",
            )

        if index != len(fuzz_cases) - 1:
            recovery_consumed_import_ready = _reset_and_reenter_provisioning_after_rejected_blob(
                f"Provisioning comms fuzzed authenticated data ({case_name})"
            )

    return test_passed()


def test_blob_transitions_tp_mode_automatically(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms TP-mode transition requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        "Provisioning comms TP-mode transition requires VIRGIN TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(test_state.soc_uid is not None and any(test_state.soc_uid),
                "Provisioning comms TP-mode transition setup did not provide a SoC UID")

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.target_tp_mode)

    expected_report = {
        framework.TP_MODE.LCM_TP_MODE_PCI:
            dcsu_protocol.provisioning_message_report.PROVISIONING_REPORT_SET_TP_MODE_PCI,
        framework.TP_MODE.LCM_TP_MODE_TCI:
            dcsu_protocol.provisioning_message_report.PROVISIONING_REPORT_SET_TP_MODE_TCI,
    }[test_state.target_tp_mode]

    status = _submit_blob_with_tp_mode_transition(
        blob,
        expected_report,
    )
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Provisioning TP-mode transition blob submit failed with {
            _format_status(status)}",
    )

    return test_passed()


def test_blob_with_invalid_tp_mode_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms invalid TP mode requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        "Provisioning comms invalid TP mode requires VIRGIN TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(test_state.soc_uid is not None and any(test_state.soc_uid),
                "Provisioning comms invalid TP mode setup did not provide a SoC UID")

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.target_tp_mode)
    blob = _set_blob_raw_tp_mode(blob, 0b11)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with invalid TP mode 0b11 should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name == "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE",
            "Blob with invalid TP mode 0b11 failed with "
            f"{_format_status(status)} instead of "
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE",
        )

    return test_passed()


def test_blob_without_tp_mode_transition_does_not_change_tp_mode(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms TP mode unset requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        "Provisioning comms TP mode unset requires VIRGIN TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(test_state.soc_uid is not None and any(test_state.soc_uid),
                "Provisioning comms TP mode unset setup did not provide a SoC UID")

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.target_tp_mode)
    blob = _set_blob_raw_tp_mode(blob, 0b00)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with TP mode unset unexpectedly succeeded",
    )

    return test_passed()


def test_blob_with_tp_mode_transition_is_rejected_outside_virgin(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms non-VIRGIN TP-mode transition requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms non-VIRGIN TP-mode transition requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.target_tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI,
        "Provisioning comms non-VIRGIN TP-mode transition must request PCI, got "
        f"{test_state.target_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms non-VIRGIN TP-mode transition setup did not provide a SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.target_tp_mode)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with TP mode set outside VIRGIN should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name == "TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE",
            "Blob with TP mode set outside VIRGIN failed with "
            f"{_format_status(
                status)} instead of TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE",
        )

    return test_passed()


def test_blob_with_non_matching_tp_mode_but_correct_key_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms TP-mode mismatch requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms TP-mode mismatch requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.target_tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI,
        "Provisioning comms TP-mode mismatch must encode PCI in the blob, got "
        f"{test_state.target_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms TP-mode mismatch setup did not provide a SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    blob = _set_blob_raw_tp_mode(
        blob,
        framework.get_args().provisioning_message_config.enums[
            "rse_provisioning_auth_msg_required_tp_mode_config_t"
        ].dict["RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI"].get_value(),
    )

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with non-matching TP mode and correct key should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE",
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
            },
            "Blob with non-matching TP mode and correct key failed with "
            f"{_format_status(
                status)} instead of an expected TP-mode/signature validation error",
        )

    return test_passed()


def test_blob_with_non_matching_tp_mode_and_key_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(test_state.target_tp_mode is not None,
                "Target TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms TP-mode/key mismatch requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms TP-mode/key mismatch requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.target_tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI,
        "Provisioning comms TP-mode/key mismatch must target PCI, got "
        f"{test_state.target_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms TP-mode/key mismatch setup did not provide a SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.target_tp_mode)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with non-matching TP mode and non-matching key should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE",
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
            },
            "Blob with non-matching TP mode and non-matching key failed with "
            f"{_format_status(
                status)} instead of an expected TP-mode/signature validation error",
        )

    return test_passed()


def test_blob_with_non_matching_lcs_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_DM,
        f"Provisioning comms LCS mismatch requires DM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms LCS mismatch requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms LCS mismatch setup did not provide a SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "CM provisioning blob should be rejected in non-matching DM LCS",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name == "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE",
            "CM provisioning blob with non-matching LCS failed with "
            f"{_format_status(status)} instead of "
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE",
        )

    return test_passed()


def test_blob_sp_bit_enters_sp_mode(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms SP-mode entry requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms SP-mode entry requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms SP-mode entry setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms SP-mode entry test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode,
        sp_required=True,
    )

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Blob with SP bit set should enable SP mode, failed with {
            _format_status(status)}",
    )

    return test_passed()


def test_blob_sp_mode_when_tp_mode_does_not_allow_it(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms SP-mode negative test requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        "Provisioning comms SP-mode negative test requires VIRGIN TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms SP-mode negative setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms SP-mode negative test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode,
        sp_required=True,
    )

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with SP bit set in VIRGIN TP mode should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "LCM_ERROR_SET_LCS_INVALID_TP_MODE",
                "TFM_PLAT_ERR_PROVISIONING_INVALID_SP_MODE",
            },
            "Blob with SP bit set in VIRGIN TP mode failed with "
            f"{_format_status(
                status)} instead of an expected SP/TP validation error",
        )

    return test_passed()


def test_blob_with_valid_signature_is_accepted(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms valid signature requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms valid signature requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms valid signature setup did not provide a SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Provisioning comms valid signature blob submit failed with {status}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(
        status == 0,
        "Provisioning comms valid signature post-completion IMPORT_READY failed",
    )

    return test_passed()


def test_static_blob_is_accepted(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms static blob requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms static blob requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )

    status = _submit_preloaded_dcsu_provisioning_if_needed(
        test_state,
        "Provisioning comms static blob",
    )
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Provisioning comms static blob submit failed with "
        f"{_format_status(status)}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(
        status == 0,
        "Provisioning comms static blob post-completion IMPORT_READY failed",
    )

    return test_passed()


def test_personalized_blob_with_matching_uid_is_accepted(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.soc_uid is not None and any(test_state.soc_uid),
                "Provisioning comms personalized blob setup did not provide a SoC UID")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms personalized blob requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms personalized blob requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.provisioning_message is not None,
        "Provisioning comms personalized blob setup did not provide a provisioning message",
    )
    test_assert(
        test_state.provisioning_message.blob.header.soc_uid.to_bytes() == test_state.soc_uid,
        "Provisioning comms personalized blob did not match the test SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    status = dcsu_test_helpers.submit_blob(test_state.provisioning_message)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Provisioning comms personalized blob submit failed with "
        f"{_format_status(status)}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(
        status == 0,
        "Provisioning comms personalized blob post-completion IMPORT_READY failed",
    )

    return test_passed()


def test_personalized_blob_with_non_matching_uid_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.soc_uid is not None and any(test_state.soc_uid),
                "Provisioning comms personalized blob setup did not provide a SoC UID")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms personalized blob mismatch requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms personalized blob mismatch requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.provisioning_message is not None,
        "Provisioning comms personalized blob mismatch setup did not provide a "
        "provisioning message",
    )

    blob = copy.deepcopy(test_state.provisioning_message)
    blob_soc_uid = bytearray(blob.blob.header.soc_uid.to_bytes())
    blob_soc_uid[0] ^= 0x01
    blob.blob.header.soc_uid.set_value_from_bytes(bytes(blob_soc_uid))
    blob = _sign_provisioning_blob_for_key_owner(
        blob,
        test_state.before_state_tp_mode,
        "CM",
    )
    test_assert(
        blob.blob.header.soc_uid.to_bytes() != test_state.soc_uid,
        "Provisioning comms personalized blob mismatch setup did not change the blob SoC UID",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == _get_expected_error_code(
            "TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION"
        ),
        "Provisioning comms personalized blob mismatch failed with "
        f"{_format_status(status)} instead of "
        "TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION",
    )

    return test_passed()


def test_cm_validates_blob_signed_by_key_in_rom(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms ROM-key blob requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms ROM-key blob requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.provisioning_message is not None,
        "Provisioning comms ROM-key blob setup did not provide a provisioning message",
    )

    signature_config = _get_blob_signature_config(test_state.provisioning_message)
    test_assert(
        signature_config.name == "RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM",
        "Provisioning comms ROM-key blob did not use the expected ROM signing configuration: "
        f"got {signature_config.name}",
    )

    status = _submit_preloaded_dcsu_provisioning_if_needed(
        test_state,
        "Provisioning comms ROM-key blob",
    )
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Provisioning comms ROM-key blob submit failed with "
        f"{_format_status(status)}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(
        status == 0,
        "Provisioning comms ROM-key blob post-completion IMPORT_READY failed",
    )

    return test_passed()


def test_all_invalid_blob_types_are_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms invalid blob types require CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms invalid blob types require TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.provisioning_message is not None,
        "Provisioning comms invalid blob types setup did not provide a provisioning message",
    )

    invalid_blob_type_cases = [
        (
            "plain data",
            "RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA",
            _get_expected_error_codes(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_PLAIN_DATA_HANDLER",
            ),
        ),
        (
            "authenticated plain data",
            "RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA",
            _get_expected_error_codes(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_AUTH_PLAIN_DATA_HANDLER",
            ),
        ),
        (
            "certificate",
            "RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE",
            _get_expected_error_codes(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_CERT_HANDLER",
            ),
        ),
    ]

    axf_helpers.resolve_symbol("bl1_main", "main")
    initial_lcs_state = framework.LCSState(
        test_state.before_state_lcs,
        test_state.before_state_tp_mode,
    )

    for case_index, (case_name, message_type_name, expected_statuses) in enumerate(
        invalid_blob_type_cases
    ):
        if case_index != 0:
            execution_helpers.trigger_reset(probe_module.ResetType.COLD)
            execution_helpers.run_until_lcs_state(initial_lcs_state)

        blob = _set_message_type(copy.deepcopy(test_state.provisioning_message), message_type_name)
        status = dcsu_test_helpers.submit_blob(blob)
        test_assert(
            status in expected_statuses,
            "Provisioning comms invalid blob type "
            f"{case_name} failed with {_format_status(status)} instead of one of "
            + ", ".join(error_codes.get_error_code_name(code) or hex(code)
                        for code in expected_statuses),
        )

    return test_passed()


def test_cm_rejects_blob_signed_by_public_key_not_in_rom(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms CM non-ROM-key blob requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms CM non-ROM-key blob requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = _get_cm_non_rom_rotpk_provisioning_blob(test_state.before_state_tp_mode)

    signature_config = _get_blob_signature_config(blob)
    test_assert(
        signature_config.name == "RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM",
        "Provisioning comms CM non-ROM-key blob did not use the expected non-ROM signing "
        f"configuration: got {signature_config.name}",
    )
    non_rom_pk_config = _get_blob_non_rom_pk_config(blob)
    test_assert(
        non_rom_pk_config.name == "RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK",
        "Provisioning comms CM non-ROM-key blob did not use the expected CM non-ROM key type: "
        f"got {non_rom_pk_config.name}",
    )

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == _get_expected_error_code(
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK_LCS"
        ),
        "Provisioning comms CM non-ROM-key blob failed with "
        f"{_format_status(status)} instead of "
        "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK_LCS",
    )

    return test_passed()


def test_blob_with_signature_type_0b00_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None, "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms invalid signature type requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms invalid signature type requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms invalid signature type setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms invalid signature type test requires SP mode disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode,
    )
    blob = _set_blob_raw_signature_type(blob, 0b00)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == _get_expected_error_code(
            "TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED"
        ),
        "Blob with signature type 0b00 failed with "
        f"{_format_status(status)} instead of "
        "TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED",
    )

    return test_passed()


def test_blob_with_invalid_signature_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        "Provisioning comms invalid signature requires CM start state, got "
        f"{test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms invalid signature requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms invalid signature setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms invalid signature test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    signature = bytearray(blob.blob.header.signature.to_bytes())
    signature[0] ^= 0x01
    blob.blob.header.signature.set_value_from_bytes(bytes(signature))

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with corrupted signature should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                "TFM_PLAT_ERR_SYSTEM_ERR",
            },
            "Blob with corrupted signature failed with "
            f"{_format_status(
                status)} instead of an expected signature/authentication error",
        )

    return test_passed()


def test_blob_with_zero_code_size_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms zero code_size requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms zero code_size requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms zero code_size setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms zero code_size test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    blob.blob.header.code_size.set_value(0)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with code_size == 0 should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_BLOB_ZERO_CODE_SIZE",
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                "TFM_PLAT_ERR_SYSTEM_ERR",
            },
            "Blob with code_size == 0 failed with "
            f"{_format_status(
                status)} instead of an expected size/signature validation error",
        )

    return test_passed()


def test_blob_with_overflowing_combined_sizes_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms overflowing combined sizes requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode in {
            framework.TP_MODE.LCM_TP_MODE_TCI,
            framework.TP_MODE.LCM_TP_MODE_PCI,
        },
        "Provisioning comms overflowing combined sizes requires TCI or PCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms overflowing combined sizes setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms overflowing combined sizes test requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode)
    blob_header = blob.blob.header
    data_size = blob_header.data_size.get_value()
    secret_values_size = blob_header.secret_values_size.get_value()
    public_key_size = blob_header.public_key.get_size()
    overflow_code_size = (
        (1 << 32)
        - data_size
        - secret_values_size
        - public_key_size
    )
    test_assert(
        overflow_code_size > 0,
        "Overflowing combined sizes test produced a non-positive code_size overflow value",
    )
    blob_header.code_size.set_value(overflow_code_size)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with overflowing combined sizes should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
                "TFM_PLAT_ERR_SYSTEM_ERR",
            },
            "Blob with overflowing combined sizes failed with "
            f"{_format_status(
                status)} instead of an expected size/signature validation error",
        )

    return test_passed()


def run_dm_provisioning(test_state: TestState):
    _complete_preloaded_dcsu_provisioning_if_needed(
        test_state, "DM provisioning")

    execution_helpers.run_until_idle_state()

    return test_passed()


def _set_message_type(blob, message_type_name: str):
    message_type = getattr(
        framework.get_args().provisioning_message_config,
        message_type_name,
    )
    blob.header.type.set_value(message_type.get_value())
    return blob


def _get_expected_error_code(error_name: str):
    error_code = error_codes.get_error_code_value(error_name)
    test_assert(error_code is not None,
                f"Failed to resolve error code {error_name}")
    return error_code


def _get_expected_error_codes(*error_names: str):
    return [_get_expected_error_code(error_name) for error_name in error_names]


def _run_invalid_provisioning_message(
    test_state: TestState,
    stage_name: str,
    expected_status: int | list[int],
):
    status = _submit_preloaded_dcsu_provisioning_if_needed(
        test_state, stage_name)

    expected_statuses = (
        expected_status if isinstance(expected_status, list) else [
            expected_status]
    )
    test_assert(
        status in expected_statuses,
        f"{stage_name} failed with unexpected status "
        f"{hex(status) if isinstance(status, int)
           else status}, expected one of "
        + ", ".join(hex(s) for s in expected_statuses),
    )
    return test_passed()


def run_authenticated_plain_data_type_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms authenticated-plain invalid type",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_AUTH_PLAIN_DATA_HANDLER",
        ),
    )


def run_plain_data_type_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms plain-data invalid type",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_PLAIN_DATA_HANDLER",
        ),
    )


def run_certificate_type_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms certificate invalid type",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_CERT_HANDLER",
        ),
    )


def run_blob_size_less_than_header_is_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning invalid top-level message size",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
    )


def run_blob_signature_size_exceeds_max_is_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning oversized signature size",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
            "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
        ),
    )


def run_blob_signature_size_at_least_blob_size_is_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning signature size >= blob size",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
            "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
        ),
    )


def run_blob_size_at_least_buffer_size_is_rejected(test_state: TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning blob size >= buffer size",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_MESSAGE_DATA_LENGTH_EXCEEDS_MESSAGE",
        ),
    )


def test_blob_with_chained_blob_sequencing_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_lcs is not None,
                "Before-state LCS was not configured")
    test_assert(test_state.before_state_tp_mode is not None,
                "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None,
                "Before-state OTP was not captured")
    test_assert(
        test_state.before_state_lcs == framework.LCS.LCM_LCS_CM,
        f"Provisioning comms chained sequencing requires CM start state, got {
            test_state.before_state_lcs.name}",
    )
    test_assert(
        test_state.before_state_tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI,
        "Provisioning comms chained sequencing requires TCI TP mode, got "
        f"{test_state.before_state_tp_mode.name}",
    )
    test_assert(
        test_state.soc_uid is not None and any(test_state.soc_uid),
        "Provisioning comms chained sequencing setup did not provide a SoC UID",
    )
    test_assert(
        (
            test_state.otp_state.header.lcm_hardware_area.cm_config_2.get_value()
            & LCM_CM_CONFIG_2_SP_ENABLED_MASK
        ) == 0,
        "Provisioning comms chained sequencing requires SP mode to start disabled",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        test_state.before_state_tp_mode,
        chained=True,
    )
    test_assert(
        provisioning_test_helpers.get_blob_sequencing(blob).name
        == "RSE_PROVISIONING_AUTH_MSG_CHAINED",
        "Provisioning comms chained sequencing test did not submit a chained blob",
    )

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Blob with chained sequencing should be rejected, got {
            _format_status(status)}",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING",
                "TFM_PLAT_ERR_SYSTEM_ERR",
            },
            "Blob with chained sequencing failed with "
            f"{_format_status(
                status)} instead of an expected sequencing/system validation error",
        )

    return test_passed()


def _setup_cm_provisioning_comms_test(
    provisioning_message_transform=None,
):
    return lambda state: _setup_provisioning_shared_test(
        state,
        return_test_state=True,
        provisioning_message_transform=provisioning_message_transform,
    )


def _setup_fuzz_cm_provisioning_comms_test(
    provisioning_message_transform,
):
    return lambda state, rng: _setup_provisioning_shared_test(
        state,
        return_test_state=True,
        provisioning_message_transform=provisioning_message_transform,
        fuzz_random=rng,
    )


def _setup_plain_data_type_rejected_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: _set_message_type(
            blob, "RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA")
    )


def _setup_authenticated_plain_data_type_rejected_test():
    return _setup_cm_provisioning_comms_test(lambda blob: _set_message_type(
        blob, "RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA"))


def _setup_certificate_type_rejected_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: _set_message_type(
            blob, "RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE")
    )


def _set_fuzzed_invalid_top_level_message_type(blob, rng):
    invalid_type = _next_fuzzed_invalid_top_level_message_type(rng)
    logger.info(
        "Submitting fuzzed invalid provisioning message type %s", hex(invalid_type))
    blob.header.type.set_value(invalid_type)
    return blob, invalid_type


def _setup_invalid_top_level_message_types_fuzz_test():
    return _setup_fuzz_cm_provisioning_comms_test(
        _set_fuzzed_invalid_top_level_message_type,
    )


def _setup_blob_size_less_than_header_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: blob.header.data_length.set_value(4) or blob
    )


def _setup_blob_signature_size_exceeds_max_test():
    def _transform(blob):
        blob.blob.header.signature_size.set_value(
            blob.blob.header.signature.get_size() + 1)
        return blob

    return _setup_cm_provisioning_comms_test(_transform)


def _setup_blob_signature_size_at_least_blob_size_test():
    def _transform(blob):
        blob_size = blob.blob.header.signature_size.get_value()
        blob.header.data_length.set_value(blob_size)
        blob.blob.header.signature_size.set_value(blob_size)
        return blob

    return _setup_cm_provisioning_comms_test(_transform)


def _setup_blob_size_at_least_buffer_size_test():
    def _setup(state: framework.BeforeState):
        test_assert(state.config is not None, "Config macros were not configured for COMMS_008")
        message_buffer_size = _config_value(state.config, "RSE_PROVISIONING_MESSAGE_MAX_SIZE")
        test_assert(
            message_buffer_size is not None,
            "RSE_PROVISIONING_MESSAGE_MAX_SIZE was not configured for COMMS_008",
        )

        requested_state, test_state = _setup_provisioning_shared_test(
            state,
            return_test_state=True,
        )
        requested_state.provisioning_message.header.data_length.set_value(
            int(message_buffer_size, 0)
        )
        return requested_state, test_state

    return _setup


def _dm_provisioning_known_issue(state: framework.BeforeState) -> tuple[bool, str]:
    has_known_issue, known_issue_message = known_issue_helpers.has_known_issue(
        state)
    if has_known_issue:
        return has_known_issue, known_issue_message

    if state.tp_mode == framework.TP_MODE.LCM_TP_MODE_PCI:
        return True, known_issue_helpers.format_known_issue(
            "IOTPSW-7993",
            "Boot in SE/PCI fails",
        )

    return False, ""


PROVISIONING_TESTS = [
    framework.Test(
        id="RSE_TEST_PROVISIONING_0001",
        name="Set TP mode to TCI",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_tp_mode_test(framework.TP_MODE.LCM_TP_MODE_TCI),
        companion_function=run_tp_mode_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0002",
        name="Set TP mode to PCI",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_tp_mode_test(framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=run_tp_mode_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0003",
        name="CM provisioning",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
            target_lcs_state=framework.LCSState(
                framework.LCS.LCM_LCS_DM, state.tp_mode),
        ),
        companion_function=run_cm_provisioning_until_dm,
        validate_final_state=validate_cm_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0004",
        name="CM provisioning with SoC UID binding",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            bind_soc_uid=True,
            return_test_state=True,
            target_lcs_state=framework.LCSState(
                framework.LCS.LCM_LCS_DM, state.tp_mode),
        ),
        companion_function=run_cm_provisioning_until_dm,
        validate_final_state=validate_cm_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0005",
        name="DM provisioning",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
        has_known_issue=_dm_provisioning_known_issue,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
            target_lcs_state=framework.LCSState(
                framework.LCS.LCM_LCS_SE, state.tp_mode),
        ),
        companion_function=run_dm_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0006",
        name="DM provisioning with SoC UID binding",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
        has_known_issue=_dm_provisioning_known_issue,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            bind_soc_uid=True,
            return_test_state=True,
            target_lcs_state=framework.LCSState(
                framework.LCS.LCM_LCS_SE, state.tp_mode),
        ),
        companion_function=run_dm_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
]

PROVISIONING_COMMS_TESTS = [
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_001",
        name="Reject plain-data message type",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_plain_data_type_rejected_test(),
        companion_function=run_plain_data_type_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_002",
        name="Reject authenticated-plain message type",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_authenticated_plain_data_type_rejected_test(),
        companion_function=run_authenticated_plain_data_type_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_003",
        name="Reject certificate message type",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_certificate_type_rejected_test(),
        companion_function=run_certificate_type_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.FuzzTest(
        id="RSE_TEST_PROVISIONING_COMMS_004",
        name="Fuzz invalid top-level message types are rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_invalid_top_level_message_types_fuzz_test(),
        companion_function=run_fuzzed_invalid_top_level_message_type_is_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_005",
        name="Test blob size < header size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_blob_size_less_than_header_test(),
        companion_function=run_blob_size_less_than_header_is_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_006",
        name="Test blob signature size > max value is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_blob_signature_size_exceeds_max_test(),
        companion_function=run_blob_signature_size_exceeds_max_is_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_007",
        name="Test blob signature size >= blob size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_blob_signature_size_at_least_blob_size_test(),
        companion_function=run_blob_signature_size_at_least_blob_size_is_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_008",
        name="Test blob size >= buffer size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_blob_size_at_least_buffer_size_test(),
        companion_function=run_blob_size_at_least_buffer_size_is_rejected,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_009",
        name="Test static blob is accepted",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
        ),
        companion_function=test_static_blob_is_accepted,
        validate_final_state=validate_cm_provisioning_without_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_010",
        name="Test personalized blob with matching UID is accepted",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_personalized_blob_with_matching_uid_test,
        companion_function=test_personalized_blob_with_matching_uid_is_accepted,
        validate_final_state=validate_cm_provisioning_without_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_011",
        name="Test personalized blob with non-matching UID is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_personalized_blob_with_matching_uid_test,
        companion_function=test_personalized_blob_with_non_matching_uid_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_012",
        name="Test all invalid blob types are rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
        ),
        companion_function=test_all_invalid_blob_types_are_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=3),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_013",
        name="Test CM validates blob signed by key in ROM",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
        ),
        companion_function=test_cm_validates_blob_signed_by_key_in_rom,
        validate_final_state=validate_cm_provisioning_without_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_014",
        name="Test CM rejects blob signed by public key not in ROM",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            return_test_state=True,
        ),
        companion_function=test_cm_rejects_blob_signed_by_public_key_not_in_rom,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_015",
        name="Test blob with signature type 0b00 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_signature_type_0b00_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_028",
        name="Test blob transitions TP mode automatically",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_transitions_tp_mode_automatically,
        validate_final_state=validate_tp_mode_transition_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_029",
        name="Test blob with TP mode 0b11 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_with_invalid_tp_mode_is_rejected,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_030",
        name="Test blob with TP mode unset does not set TP mode",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_without_tp_mode_transition_does_not_change_tp_mode,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_031",
        name="Test blob with TP mode set is rejected outside of Virgin",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_with_tp_mode_transition_is_rejected_outside_virgin,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_032",
        name="Test blob with non-matching TP mode but correct key is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_with_non_matching_tp_mode_but_correct_key_is_rejected,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_033",
        name="Test blob with non-matching TP mode and non-matching key is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_tp_mode_transition_test(
            framework.TP_MODE.LCM_TP_MODE_PCI),
        companion_function=test_blob_with_non_matching_tp_mode_and_key_is_rejected,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_034",
        name="Test blob with non-matching LCS",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_DM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_non_matching_lcs_is_rejected,
        validate_final_state=validate_tp_mode_unchanged_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_035",
        name="Test blob with chained blob sequencing is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_chained_blob_sequencing_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_036",
        name="Test blob SP bit enters SP mode when set_sp is set",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_sp_bit_enters_sp_mode,
        validate_final_state=validate_sp_mode_enabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_037",
        name="Test blob SP mode when LCS does not allow it",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        ),
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_sp_mode_when_tp_mode_does_not_allow_it,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_038",
        name="Test blob with valid signature is accepted",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_valid_signature_is_accepted,
        validate_final_state=validate_cm_provisioning_without_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_039",
        name="Test blob with invalid signature is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_invalid_signature_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_040",
        name=(
            "Test with altered authenticated data is rejected "
            "(all fields xor first and last byte)"
        ),
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_altered_authenticated_data_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.FuzzTest(
        id="RSE_TEST_PROVISIONING_COMMS_041",
        name="Test with altered authenticated data is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state, _rng: _setup_provisioning_with_soc_uid_test(state),
        companion_function=test_blob_with_fuzzed_authenticated_data_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_042",
        name="Test blob with code size == 0 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_zero_code_size_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_043",
        name=(
            "Test blob with code size + data size + secret size + pubkey_size "
            "overflow is rejected"
        ),
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=_setup_provisioning_with_soc_uid_test,
        companion_function=test_blob_with_overflowing_combined_sizes_is_rejected,
        validate_final_state=validate_sp_mode_disabled_only,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
]

PROVISIONING_SUITES = [
    framework.TestSuite(
        name="Provisioning",
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=PROVISIONING_TESTS,
    ),
    framework.TestSuite(
        name="Provisioning Comms",
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=PROVISIONING_COMMS_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {
        test.id
        for test_suite in PROVISIONING_SUITES
        for test in test_suite.tests
    }

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests))
                for test_suite in PROVISIONING_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(
            f"Unknown provisioning tests: {', '.join(sorted(unknown_tests))}"
        )

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in PROVISIONING_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
