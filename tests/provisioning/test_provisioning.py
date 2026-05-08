#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import types
import copy
import logging

from dataclasses import dataclass, replace
from datetime import timedelta

TESTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")
DCSU_DIR = os.path.join(TESTS_DIR, "dcsu")
for path in [TESTS_DIR, DCSU_DIR]:
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import test_framework.flash_image as flash_image_helpers
import test_framework.framework as framework
import test_framework.helpers.error_codes as error_codes
import test_framework.probe as probe_module
import test_framework.helpers.execution as probe_execution_helpers
from test_framework.helpers import keys as key_helpers
import test_framework.helpers.otp as otp_helpers
from test_framework.helpers import persistent_data as persistent_data_helpers
import test_framework.helpers.provisioning as provisioning_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed
import dcsu_protocol
import dcsu_test_helpers
import provisioning_test_helpers

logger = logging.getLogger(__name__)

VALID_TP_MODE_STATES = [
    framework.LCSState(framework.LCS.LCM_LCS_CM, framework.TP_MODE.LCM_TP_MODE_VIRGIN),
]
VALID_CM_PROVISIONING_STATES = [
    framework.LCSState(framework.LCS.LCM_LCS_CM, framework.TP_MODE.LCM_TP_MODE_TCI),
    framework.LCSState(framework.LCS.LCM_LCS_CM, framework.TP_MODE.LCM_TP_MODE_PCI),
]

PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME = "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"
PROVISIONING_MESSAGE_PLAIN_DATA_REJECTED_ERROR_NAME = "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_PLAIN_DATA_HANDLER"
PROVISIONING_MESSAGE_AUTH_PLAIN_REJECTED_ERROR_NAME = "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_AUTH_PLAIN_DATA_HANDLER"
PROVISIONING_MESSAGE_CERT_REJECTED_ERROR_NAME = "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_CERT_HANDLER"

LCM_BASE_S = 0x500A0000
LCM_OTP_OFFSET = 0x1000
LCM_TP_MODE_CONFIG_OFFSET = 0xE0
LCM_TP_MODE_CONFIG_ADDR = LCM_BASE_S + LCM_OTP_OFFSET + LCM_TP_MODE_CONFIG_OFFSET

@dataclass
class TestState:
    lcs_state: framework.LCSState | None = None
    config: object | None = None
    target_tp_mode: framework.TP_MODE | None = None
    otp_state: object | None = None
    flash_state: bytes | None = None
    provisioning_message: object | None = None
    base_provisioning_message: object | None = None
    before_state_lcs: framework.LCS | None = None
    before_state_tp_mode: framework.TP_MODE | None = None
    bind_soc_uid: bool = False
    soc_uid: bytes | None = None
    fuzz_input: int | None = None


provisioning_test_state: TestState | None = None


def _test_lcs_state(test_state: TestState) -> framework.LCSState:
    test_assert(test_state.lcs_state is not None, "Test LCS state was not configured")
    return test_state.lcs_state


def _validate_otp_state_for_lcs_state(
    otp_state,
    expected_lcs_state: framework.LCSState,
    stage_name: str,
    config: object | None = None,
):
    test_assert(
        otp_helpers.is_otp_valid_for_state(
            otp_state,
            expected_lcs_state.lcs,
            expected_lcs_state.tp_mode,
            config,
        ),
        f"{stage_name} OTP state did not match "
        f"{expected_lcs_state.lcs.name}/{expected_lcs_state.tp_mode.name} start state:"
        f"{otp_helpers.describe_otp_state_validation_errors(otp_state, expected_lcs_state.lcs, expected_lcs_state.tp_mode, config)}",
    )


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
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def _get_dm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_dm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "DM",
        tp_mode.name,
    )


def _get_cm_provisioning_blob(tp_mode: framework.TP_MODE):
    return provisioning_test_helpers.get_cm_provisioning_blob(tp_mode)


def _get_dm_provisioning_blob(tp_mode: framework.TP_MODE):
    return provisioning_test_helpers.get_dm_provisioning_blob(tp_mode)


def _bind_provisioning_blob_to_soc_uid(
    blob,
    tp_mode: framework.TP_MODE,
    soc_uid: bytes,
    key_owner: str,
):
    blob = copy.deepcopy(blob)
    blob.blob.header.soc_uid.set_value_from_bytes(soc_uid)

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
    if state.lcs == framework.LCS.LCM_LCS_CM:
        return _get_cm_provisioning_blob(state.tp_mode), "CM"

    if state.lcs == framework.LCS.LCM_LCS_DM:
        return _get_dm_provisioning_blob(state.tp_mode), "DM"

    return None, None


def _get_preloaded_provisioning_state(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
) -> tuple[framework.BeforeState, bytes | None]:
    requested_state = state
    requested_state.provisioning_message = None

    if _dcsu_provisioning_comms_enabled(requested_state.config):
        requested_state.otp_state = _ensure_soc_id_fields(requested_state.otp_state)

    if requested_state.persistent_data_state is not None:
        staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE
        if _dcsu_provisioning_comms_enabled(requested_state.config):
            staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_NO_MESSAGE
        requested_state.persistent_data_state = persistent_data_helpers.set_provisioning_staging_status(
            requested_state.persistent_data_state,
            staging_status,
        )

    blob, key_owner = _get_provisioning_blob_for_state(requested_state)
    if blob is None:
        return requested_state, None

    soc_uid = None
    if bind_soc_uid:
        requested_state.otp_state = _ensure_soc_id_fields(requested_state.otp_state)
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
        valid = persistent_data.get_field("bl1_data.cod_reply_is_valid").get_value()
        cod_reply = persistent_data.get_field("bl1_data.cod_reply").to_bytes()
    except Exception:
        return None

    if not valid:
        return None

    return cod_reply[:provisioning_helpers.chip_output_data_reply_size(after_state.otp_state)]


def set_tp_mode_with_probe(target_tp_mode: framework.TP_MODE):
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe was not configured for TP-mode provisioning")
    # FIXME: IRIS/FVP rejects writes to the LCM TP_MODE register with
    # E_error_writing_resource, so program the backing OTP field directly
    # until the model supports the register write path.
    probe.write_memory(
        LCM_TP_MODE_CONFIG_ADDR,
        otp_helpers.lcm_tp_mode_register_value(target_tp_mode).to_bytes(4, "little"),
    )


def run_tp_mode_provisioning(test_state: TestState):
    test_assert(test_state.target_tp_mode is not None, "Target TP mode was not configured")
    set_tp_mode_with_probe(test_state.target_tp_mode)
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe was not configured for TP-mode provisioning")
    probe.trigger_reset(probe_module.ResetType.COLD)
    lcs_state = _test_lcs_state(test_state)
    probe_execution_helpers.run_until_lcs_state(
        framework.LCSState(lcs_state.lcs, test_state.target_tp_mode)
    )
    return test_passed()


def validate_tp_mode_provisioning(
    after_state: framework.AfterState,
    test_state: TestState,
):
    test_assert(test_state.target_tp_mode is not None, "Target TP mode was not configured")
    lcs_state = _test_lcs_state(test_state)
    _validate_otp_state_for_lcs_state(
        after_state.otp_state,
        framework.LCSState(lcs_state.lcs, test_state.target_tp_mode),
        "TP-mode provisioning",
        test_state.config,
    )
    return test_passed()


def validate_cm_provisioning(
    after_state: framework.AfterState,
    test_state: TestState | None = None,
):
    test_state = _get_provisioning_test_state(test_state)
    lcs_state = _test_lcs_state(test_state)
    _validate_otp_state_for_lcs_state(
        after_state.otp_state,
        framework.LCSState(framework.LCS.LCM_LCS_DM, lcs_state.tp_mode),
        "CM provisioning",
        test_state.config,
    )
    _validate_cod_from_persistent_data(after_state, test_state, "CM provisioning")
    return test_passed()


def validate_dm_provisioning(
    after_state: framework.AfterState,
    test_state: TestState | None = None,
):
    test_state = _get_provisioning_test_state(test_state)
    lcs_state = _test_lcs_state(test_state)
    _validate_otp_state_for_lcs_state(
        after_state.otp_state,
        framework.LCSState(framework.LCS.LCM_LCS_SE, lcs_state.tp_mode),
        "DM provisioning",
        test_state.config,
    )
    return test_passed()


def _make_test_state(
    state: framework.BeforeState,
    *,
    target_tp_mode: framework.TP_MODE | None = None,
    bind_soc_uid: bool = False,
    soc_uid: bytes | None = None,
    base_provisioning_message: object | None = None,
    fuzz_input: int | None = None,
) -> TestState:
    return TestState(
        lcs_state=framework.LCSState(state.lcs, state.tp_mode),
        config=state.config,
        target_tp_mode=target_tp_mode,
        otp_state=copy.deepcopy(state.otp_state),
        flash_state=flash_image_helpers.materialize_flash_state(
            state.flash_state,
            state.bl2_image,
            state.rse_runtime_image,
        ),
        provisioning_message=copy.deepcopy(state.provisioning_message),
        base_provisioning_message=copy.deepcopy(
            state.provisioning_message if base_provisioning_message is None else base_provisioning_message
        ),
        before_state_lcs=state.lcs,
        before_state_tp_mode=state.tp_mode,
        bind_soc_uid=bind_soc_uid,
        soc_uid=soc_uid,
        fuzz_input=fuzz_input,
    )


def _validate_otp_before_state(
    otp_state,
    lcs: framework.LCS,
    tp_mode: framework.TP_MODE,
    stage_name: str,
    config: object | None = None,
):
    _validate_otp_state_for_lcs_state(
        otp_state,
        framework.LCSState(lcs, tp_mode),
        stage_name,
        config,
    )


def _validate_provisioning_comms_before_state(test_state: TestState, stage_name: str):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    if _dcsu_provisioning_comms_enabled(test_state.config):
        test_assert(
            _soc_id_fields_are_set(test_state.otp_state),
            f"{stage_name} expected SoC ID fields to be preseeded in OTP for DCSU provisioning comms",
        )
        return

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        stage_name,
    )


def _setup_tp_mode_test(target_tp_mode: framework.TP_MODE):
    def _setup(state: framework.BeforeState):
        requested_state = state
        requested_state.provisioning_message = None

        return requested_state, _make_test_state(
            requested_state,
            target_tp_mode=target_tp_mode,
        )

    return _setup


def _make_tp_mode_test(test_id: str, name: str, target_tp_mode: framework.TP_MODE):
    return framework.Test(
        id=test_id,
        name=name,
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=_setup_tp_mode_test(target_tp_mode),
        companion_function=run_tp_mode_provisioning,
        validate_final_state=validate_tp_mode_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    )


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


def _next_fuzzed_invalid_top_level_message_type(drbg) -> int:
    valid_types = _get_valid_top_level_message_types()
    while True:
        candidate = drbg.rand_u32()
        if candidate not in valid_types:
            return candidate


def _setup_provisioning_shared_test(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
    return_test_state: bool = False,
    provisioning_message_transform=None,
    fuzz_drbg=None,
):
    global provisioning_test_state

    requested_state, soc_uid = _get_preloaded_provisioning_state(
        state,
        bind_soc_uid=bind_soc_uid,
    )
    test_assert(
        requested_state.provisioning_message is not None,
        f"No provisioning message is available for {state.lcs.name}/{state.tp_mode.name}",
    )
    base_provisioning_message = copy.deepcopy(requested_state.provisioning_message)
    fuzz_input = None
    if provisioning_message_transform is not None:
        transformed_message = (
            provisioning_message_transform(
                copy.deepcopy(requested_state.provisioning_message),
                fuzz_drbg,
            )
            if fuzz_drbg is not None
            else provisioning_message_transform(copy.deepcopy(requested_state.provisioning_message))
        )
        if isinstance(transformed_message, tuple):
            requested_state.provisioning_message, fuzz_input = transformed_message
        else:
            requested_state.provisioning_message = transformed_message

    provisioning_test_state = _make_test_state(
        requested_state,
        bind_soc_uid=bind_soc_uid,
        soc_uid=soc_uid,
        base_provisioning_message=base_provisioning_message,
        fuzz_input=fuzz_input,
    )
    if return_test_state:
        return requested_state, provisioning_test_state
    return requested_state


def _get_provisioning_test_state(test_state: TestState | None) -> TestState:
    if test_state is not None:
        return test_state

    test_assert(provisioning_test_state is not None, "Provisioning test state was not configured")
    return provisioning_test_state


def _get_base_test_provisioning_message(test_state: TestState, stage_name: str):
    test_assert(
        test_state.base_provisioning_message is not None,
        f"{stage_name} base provisioning message was not configured",
    )
    return copy.deepcopy(test_state.base_provisioning_message)


def _get_fuzz_input(test_state: TestState, stage_name: str) -> int:
    test_assert(test_state.fuzz_input is not None, f"{stage_name} fuzz input was not configured")
    return test_state.fuzz_input


def run_cm_provisioning_until_dm(test_state: TestState):
    _complete_preloaded_dcsu_provisioning_if_needed(test_state, "CM provisioning")
    lcs_state = _test_lcs_state(test_state)
    probe_execution_helpers.run_until_lcs_state(
        framework.LCSState(framework.LCS.LCM_LCS_DM, lcs_state.tp_mode)
    )
    return test_passed()


def setup_provisioning_suite(_execution_context):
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

    status = dcsu_protocol.import_ready()
    test_assert(status == 0, f"{stage_name} IMPORT_READY failed with {_format_status(status)}")


def _complete_preloaded_dcsu_provisioning_if_needed(test_state: TestState, stage_name: str):
    if not _dcsu_provisioning_comms_enabled(test_state.config):
        return

    status = _submit_preloaded_dcsu_provisioning_if_needed(test_state, stage_name)
    test_assert(
        status == dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"{stage_name} COMPLETE_IMPORT failed with {_format_status(status)}",
    )


def _submit_preloaded_dcsu_provisioning_if_needed(test_state: TestState, stage_name: str):
    if not _dcsu_provisioning_comms_enabled(test_state.config):
        return None

    _dcsu_import_ready_if_needed(test_state, stage_name)
    return dcsu_test_helpers.submit_blob(None, stage_name)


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
    lcs_state = _test_lcs_state(test_state)
    if not _chip_output_data_enabled(test_state.config):
        return None

    cod_reply = _get_cod_reply_from_persistent_data(after_state)
    test_assert(cod_reply is not None, f"{stage_name} COD reply was not present in persistent data")

    test_assert(test_state.config is not None, "Before-state config was not captured")
    cod_errors = provisioning_helpers.validate_chip_output_data(
        cod_reply,
        after_state.otp_state,
        _key_derivation_config(test_state.config),
        lcs_state.tp_mode.name,
    )
    test_assert(
        not cod_errors,
        f"{stage_name} COD output did not validate:\n" + "\n".join(cod_errors),
    )

    return test_passed()


def run_fuzzed_invalid_top_level_message_type_is_rejected(test_state: TestState):
    stage_name = "Provisioning comms invalid top-level message type fuzz"
    _validate_provisioning_comms_before_state(test_state, stage_name)
    invalid_type = _get_fuzz_input(test_state, stage_name)
    return _run_rejected_cm_provisioning(
        test_state,
        f"{stage_name} ({hex(invalid_type)})",
        _get_expected_error_codes(PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME),
    )


def run_dm_provisioning(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_DM,
        test_state.before_state_tp_mode,
        "DM provisioning",
    )
    _complete_preloaded_dcsu_provisioning_if_needed(test_state, "DM provisioning")

    soc_uid = test_state.soc_uid if test_state.bind_soc_uid else None
    if test_state.bind_soc_uid:
        test_assert(soc_uid is not None, "SoC UID was not captured for UID-bound provisioning")
        test_assert(
            soc_uid == test_state.soc_uid,
            f"COD SoC UID mismatch: expected {test_state.soc_uid.hex()}, got {soc_uid.hex()}",
        )

    lcs_state = _test_lcs_state(test_state)
    probe_execution_helpers.run_until_lcs_state(
        framework.LCSState(framework.LCS.LCM_LCS_SE, lcs_state.tp_mode)
    )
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
    test_assert(error_code is not None, f"Failed to resolve error code {error_name}")
    return error_code

def _get_expected_error_codes(*error_names: str):
    return [_get_expected_error_code(error_name) for error_name in error_names]

def _run_rejected_cm_provisioning(
    test_state: TestState,
    stage_name: str,
    expected_status: int | list[int],
):
    _validate_provisioning_comms_before_state(test_state, stage_name)
    status = _submit_preloaded_dcsu_provisioning_if_needed(test_state, stage_name)
    test_assert(status is not None, f"{stage_name} requires DCSU provisioning comms")
    expected_statuses = (
        expected_status if isinstance(expected_status, list) else [expected_status]
    )
    test_assert(
        status in expected_statuses,
        f"{stage_name} failed with unexpected status "
        f"{hex(status) if isinstance(status, int) else status}, expected one of "
        + ", ".join(hex(s) for s in expected_statuses),
    )
    return test_passed()

def validate_rejected_provisioning(
    after_state: framework.AfterState,
    test_state: TestState,
):
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")
    test_assert(
        after_state.flash_state == test_state.flash_state,
        "Rejected provisioning changed flash contents unexpectedly",
    )
    test_assert(
        after_state.otp_state.to_bytes() == test_state.otp_state.to_bytes(),
        "Rejected provisioning changed OTP contents unexpectedly",
    )
    return test_passed()

def run_authenticated_plain_data_type_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning(
        test_state,
        "Provisioning comms authenticated-plain invalid type",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_AUTH_PLAIN_REJECTED_ERROR_NAME,
        ),
    )

def run_plain_data_type_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning(
        test_state,
        "Provisioning comms plain-data invalid type",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_PLAIN_DATA_REJECTED_ERROR_NAME,
        ),
    )

def run_certificate_type_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning(
        test_state,
        "Provisioning comms certificate invalid type",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_CERT_REJECTED_ERROR_NAME,
        ),
    )
def run_blob_size_less_than_header_is_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning(
        test_state,
        "Provisioning invalid top-level message size",
        _get_expected_error_codes("TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
    )


def run_blob_signature_size_exceeds_max_is_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning(
        test_state,
        "Provisioning oversized signature size",
        _get_expected_error_codes(
            "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
            "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
        ),
    )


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
    return lambda state, drbg: _setup_provisioning_shared_test(
        state,
        return_test_state=True,
        provisioning_message_transform=provisioning_message_transform,
        fuzz_drbg=drbg,
    )


def _setup_plain_data_type_rejected_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: _set_message_type(blob, "RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA")
    )


def _setup_authenticated_plain_data_type_rejected_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: _set_message_type(blob, "RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA")
    )


def _setup_certificate_type_rejected_test():
    return _setup_cm_provisioning_comms_test(
        lambda blob: _set_message_type(blob, "RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE")
    )


def _set_fuzzed_invalid_top_level_message_type(blob, drbg):
    invalid_type = _next_fuzzed_invalid_top_level_message_type(drbg)
    logger.info("Submitting fuzzed invalid provisioning message type %s", hex(invalid_type))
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
        blob.blob.header.signature_size.set_value(blob.blob.header.signature.get_size() + 1)
        return blob

    return _setup_cm_provisioning_comms_test(_transform)

def _set_first_invalid_top_level_message_type(blob):
    invalid_types = _get_invalid_top_level_message_types()
    test_assert(invalid_types, "No invalid top-level provisioning message types were found")
    blob.header.type.set_value(invalid_types[0])
    return blob


PROVISIONING_TESTS = [
    framework.Test(
        id="RSE_TEST_PROVISIONING_0003",
        name="CM provisioning",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=lambda state: _setup_provisioning_shared_test(state, return_test_state=True),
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
            state, bind_soc_uid=True, return_test_state=True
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
        state_setup=lambda state: _setup_provisioning_shared_test(state, return_test_state=True),
        companion_function=run_dm_provisioning,
        validate_final_state=validate_dm_provisioning,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0006",
        name="DM provisioning with SoC UID binding",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
        state_setup=lambda state: _setup_provisioning_shared_test(
            state,
            bind_soc_uid=True,
            return_test_state=True,
        ),
        companion_function=run_dm_provisioning,
        validate_final_state=validate_dm_provisioning,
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
        validate_final_state=validate_rejected_provisioning,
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
        validate_final_state=validate_rejected_provisioning,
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
        validate_final_state=validate_rejected_provisioning,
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
]

PROVISIONING_SUITES = [
    framework.TestSuite(
        name="Provisioning",
        suite_execution_setup=setup_provisioning_suite,
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=PROVISIONING_TESTS,
    ),
    framework.TestSuite(
        name="Provisioning Comms",
        suite_execution_setup=setup_provisioning_suite,
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=PROVISIONING_COMMS_TESTS,
    ),
]


def get_provisioning_suites(test_names: list[str] | None = None):
    available_tests = {
        test.id
        for test_suite in PROVISIONING_SUITES
        for test in test_suite.tests
    }

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in PROVISIONING_SUITES]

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
    for test_suite in get_provisioning_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
