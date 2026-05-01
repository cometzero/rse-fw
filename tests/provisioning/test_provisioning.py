#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import sys
import time
import types
import logging
import copy

from dataclasses import dataclass
from datetime import timedelta

TESTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
DCSU_DIR = os.path.join(TESTS_DIR, "dcsu")
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")
for path in [TESTS_DIR, DCSU_DIR]:
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import dcsu_test_helpers
import dcsu_protocol
import test_framework.axf as axf_helpers
import test_framework.execution as execution_helpers
import test_framework.framework as framework
import test_framework.helpers.error_codes as error_codes
import test_framework.helpers.execution as probe_execution_helpers
import test_framework.probe as probe_module
import test_framework.helpers.otp as otp_helpers
import test_framework.helpers.provisioning as provisioning_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed, test_skipped

from provisioning import provisioning_test_helpers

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
    flash_state: bytes
    otp_state: object | None = None
    before_state_lcs: framework.LCS | None = None
    before_state_tp_mode: framework.TP_MODE | None = None
    target_tp_mode: framework.TP_MODE | None = None
    bind_soc_uid: bool = False
    soc_uid: bytes | None = None


@dataclass
class PersonalizedBootArtifact:
    flash_state: bytes
    otp_state: object


@dataclass
class PersonalizedBootTestState:
    artifact: PersonalizedBootArtifact | None


personalized_boot_artifacts: dict[framework.TP_MODE, PersonalizedBootArtifact] = {}


def _validate_otp_before_state(
    expected_otp_state,
    expected_lcs: framework.LCS,
    expected_tp_mode: framework.TP_MODE,
    stage_name: str,
):
    current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)
    test_assert(
        current_state.otp_state.to_bytes() == expected_otp_state.to_bytes(),
        f"{stage_name}: live OTP before DCSU did not match "
        f"{expected_lcs.name}/{expected_tp_mode.name} start state:"
        f"{otp_helpers.describe_otp_state_validation_errors(current_state.otp_state, expected_lcs, expected_tp_mode)}",
    )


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
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "TP-mode provisioning post-reset IMPORT_READY failed")
    return test_passed()


def validate_tp_mode_provisioning(
    after_state: framework.AfterState,
    test_state: TestState,
):
    test_assert(test_state.target_tp_mode is not None, "Target TP mode was not configured")
    test_assert(
        after_state.flash_state == test_state.flash_state,
        f"Setting TP mode to {test_state.target_tp_mode.name} changed flash contents unexpectedly",
    )
    test_assert(
        otp_helpers.is_otp_valid_for_state(
            after_state.otp_state,
            framework.LCS.LCM_LCS_CM,
            test_state.target_tp_mode,
        ),
        "TP-mode provisioning OTP state did not match "
        f"CM/{test_state.target_tp_mode.name} start state:"
        f"{otp_helpers.describe_otp_state_validation_errors(after_state.otp_state, framework.LCS.LCM_LCS_CM, test_state.target_tp_mode)}",
    )
    return test_passed()


def validate_cm_provisioning(
    after_state: framework.AfterState,
    test_state: TestState,
):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(
        otp_helpers.is_otp_valid_for_state(
            after_state.otp_state,
            framework.LCS.LCM_LCS_DM,
            test_state.before_state_tp_mode,
        ),
        "CM provisioning OTP state did not match "
        f"DM/{test_state.before_state_tp_mode.name} start state:"
        f"{otp_helpers.describe_otp_state_validation_errors(after_state.otp_state, framework.LCS.LCM_LCS_DM, test_state.before_state_tp_mode)}",
    )
    return test_passed()


def validate_dm_provisioning(
    after_state: framework.AfterState,
    test_state: TestState,
):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(
        otp_helpers.is_otp_valid_for_state(
            after_state.otp_state,
            framework.LCS.LCM_LCS_SE,
            test_state.before_state_tp_mode,
        ),
        "DM provisioning OTP state did not match "
        f"SE/{test_state.before_state_tp_mode.name} start state:"
        f"{otp_helpers.describe_otp_state_validation_errors(after_state.otp_state, framework.LCS.LCM_LCS_SE, test_state.before_state_tp_mode)}",
    )
    return test_passed()


def _wait_for_otp_state(
    expected_lcs: framework.LCS,
    expected_tp_mode: framework.TP_MODE,
    stage_name: str,
    timeout_seconds: float = 30.0,
):
    deadline = time.monotonic() + timeout_seconds
    current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)

    while not otp_helpers.is_otp_valid_for_state(
        current_state.otp_state,
        expected_lcs,
        expected_tp_mode,
    ):
        if time.monotonic() >= deadline:
            test_assert(
                False,
                f"{stage_name} OTP state did not reach "
                f"{expected_lcs.name}/{expected_tp_mode.name}:"
                f"{otp_helpers.describe_otp_state_validation_errors(current_state.otp_state, expected_lcs, expected_tp_mode)}",
            )

        time.sleep(0.1)
        current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)

    return current_state


def _setup_tp_mode_test(target_tp_mode: framework.TP_MODE):
    def _setup(state: framework.BeforeState):
        return state, TestState(
            target_tp_mode=target_tp_mode,
            flash_state=state.flash_state,
        )

    return _setup


def _make_tp_mode_test(test_id: str, name: str, target_tp_mode: framework.TP_MODE):
    return framework.Test(
        id=test_id,
        name=name,
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        setup_test=_setup_tp_mode_test(target_tp_mode),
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


def _get_invalid_top_level_message_types():
    message_type_enum = framework.get_args().provisioning_message_config.enums[
        "rse_provisioning_message_type_t"
    ]
    valid_types = _get_valid_top_level_message_types()
    invalid_types = {
        enum_value.get_value()
        for name, enum_value in message_type_enum.dict.items()
        if name.startswith("_")
    }
    invalid_types.add(0)

    for valid_type in valid_types:
        if valid_type > 0:
            invalid_types.add(valid_type - 1)
        if valid_type < 0xFFFFFFFF:
            invalid_types.add(valid_type + 1)

    return sorted(invalid_type for invalid_type in invalid_types if invalid_type not in valid_types)


def _setup_provisioning_shared_test(state: framework.BeforeState, bind_soc_uid: bool = False):
    soc_uid = None
    if bind_soc_uid:
        soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(state.otp_state)

    return state, TestState(
        flash_state=state.flash_state,
        otp_state=state.otp_state,
        before_state_lcs=state.lcs,
        before_state_tp_mode=state.tp_mode,
        bind_soc_uid=bind_soc_uid,
        soc_uid=soc_uid,
    )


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


def run_cm_provisioning(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        "CM provisioning",
    )

    status, generated_soc_uid = dcsu_test_helpers.generate_soc_uid()
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Generate SoC UID failed with {status}",
    )
    test_assert(generated_soc_uid is not None and any(generated_soc_uid), "Generated SoC UID remained zero in OTP")

    status = dcsu_test_helpers.write_soc_identity_fields(
        otp_helpers.SOC_FAMILY_ID_DUMMY,
        otp_helpers.IEEE_ECID_DUMMY,
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Write SoC identity fields failed with {status}",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode)

    if test_state.bind_soc_uid:
        blob.blob.header.soc_uid.set_value_from_bytes(generated_soc_uid)
        blob = provisioning_helpers.sign_blob(
            blob,
            provisioning_test_helpers.get_cm_provisioning_signing_key(),
            provisioning_test_helpers.get_cm_provisioning_encryption_key(test_state.before_state_tp_mode),
        )

    status = dcsu_test_helpers.submit_blob(
        blob,
        "CM provisioning",
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"CM provisioning blob submit failed with {status}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "CM provisioning post-completion IMPORT_READY failed")

    current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)
    status, cod_reply = provisioning_test_helpers.output_cod(current_state.otp_state)
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"CM provisioning output_cod failed with {status}",
    )
    cod_errors = provisioning_helpers.validate_chip_output_data(
        cod_reply,
        current_state.otp_state,
        framework.get_args().provisioning_cmake_cache,
        test_state.before_state_tp_mode.name,
    )
    test_assert(
        not cod_errors,
        "CM provisioning COD output did not validate:\n" + "\n".join(cod_errors),
    )

    return test_passed()


def test_all_invalid_top_level_message_types_are_rejected(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        "Provisioning comms invalid top-level message type",
    )

    status, generated_soc_uid = dcsu_test_helpers.generate_soc_uid()
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Generate SoC UID failed with {_format_status(status)}",
    )
    test_assert(generated_soc_uid is not None and any(generated_soc_uid), "Generated SoC UID remained zero in OTP")

    status = dcsu_test_helpers.write_soc_identity_fields(
        otp_helpers.SOC_FAMILY_ID_DUMMY,
        otp_helpers.IEEE_ECID_DUMMY,
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Write SoC identity fields failed with {_format_status(status)}",
    )

    invalid_types = _get_invalid_top_level_message_types()
    test_assert(invalid_types, "No invalid top-level provisioning message types were found")

    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")

    axf_helpers.resolve_symbol("bl1_main", "main")

    for index, invalid_type in enumerate(invalid_types):
        if index != 0:
            probe.trigger_reset(probe_module.ResetType.COLD)
            status = dcsu_protocol.import_ready()
            test_assert(status == 0, "Provisioning invalid-type retry IMPORT_READY failed")

        blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode)
        blob = provisioning_helpers.sign_blob(
            blob,
            provisioning_test_helpers.get_cm_provisioning_signing_key(),
            provisioning_test_helpers.get_cm_provisioning_encryption_key(
                test_state.before_state_tp_mode
            ),
        )
        blob.header.type.set_value(invalid_type)

        status = dcsu_test_helpers.submit_blob(
            blob,
            "Provisioning invalid top-level message type",
        )
        test_assert(
            status != dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            f"Invalid top-level message type {hex(invalid_type)} was accepted",
        )

        error_code_name = error_codes.get_error_code_name(status)
        if error_code_name is not None:
            test_assert(
                error_code_name == "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
                f"Invalid top-level message type {hex(invalid_type)} failed with "
                f"{_format_status(status)} instead of TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE",
            )

    return test_passed()


def test_blob_size_less_than_header_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        "Provisioning comms invalid top-level message size",
    )

    status, generated_soc_uid = dcsu_test_helpers.generate_soc_uid()
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Generate SoC UID failed with {_format_status(status)}",
    )
    test_assert(generated_soc_uid is not None and any(generated_soc_uid), "Generated SoC UID remained zero in OTP")

    status = dcsu_test_helpers.write_soc_identity_fields(
        otp_helpers.SOC_FAMILY_ID_DUMMY,
        otp_helpers.IEEE_ECID_DUMMY,
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Write SoC identity fields failed with {_format_status(status)}",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode)
    blob = provisioning_helpers.sign_blob(
        blob,
        provisioning_test_helpers.get_cm_provisioning_signing_key(),
        provisioning_test_helpers.get_cm_provisioning_encryption_key(
            test_state.before_state_tp_mode
        ),
    )
    blob.header.data_length.set_value(4)

    status = dcsu_test_helpers.submit_blob(
        blob,
        "Provisioning invalid top-level message size",
    )
    test_assert(
        status != dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with size smaller than header should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        test_assert(
            error_code_name == "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
            "Blob with size smaller than header failed with "
            f"{_format_status(status)} instead of TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
        )

    return test_passed()


def test_blob_signature_size_exceeds_max_is_rejected(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        "Provisioning comms oversized signature size",
    )

    status, generated_soc_uid = dcsu_test_helpers.generate_soc_uid()
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Generate SoC UID failed with {_format_status(status)}",
    )
    test_assert(generated_soc_uid is not None and any(generated_soc_uid), "Generated SoC UID remained zero in OTP")

    status = dcsu_test_helpers.write_soc_identity_fields(
        otp_helpers.SOC_FAMILY_ID_DUMMY,
        otp_helpers.IEEE_ECID_DUMMY,
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Write SoC identity fields failed with {_format_status(status)}",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode)
    blob = provisioning_helpers.sign_blob(
        blob,
        provisioning_test_helpers.get_cm_provisioning_signing_key(),
        provisioning_test_helpers.get_cm_provisioning_encryption_key(
            test_state.before_state_tp_mode
        ),
    )
    blob.blob.header.signature_size.set_value(blob.blob.header.signature.get_size() + 1)

    status = dcsu_test_helpers.submit_blob(
        blob,
        "Provisioning oversized signature size",
    )
    test_assert(
        status != dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with signature size > max should be rejected",
    )

    error_code_name = error_codes.get_error_code_name(status)
    if error_code_name is not None:
        # Current firmware may surface an oversized signature size as an ECDSA
        # signature verification failure rather than a generic auth-message
        # size error, because the declared size no longer matches the actual
        # signature buffer.
        test_assert(
            error_code_name in {
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE",
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID",
            },
            "Blob with oversized signature size failed with "
            f"{_format_status(status)} instead of an expected size/signature validation error",
        )

    return test_passed()


def run_dm_provisioning(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_DM,
        test_state.before_state_tp_mode,
        "DM provisioning",
    )

    soc_uid = test_state.soc_uid if test_state.bind_soc_uid else None
    if test_state.bind_soc_uid:
        test_assert(soc_uid is not None, "SoC UID was not captured for personalized DM provisioning")

    axf_helpers.resolve_symbol("bl1_main", "main")
    blob = provisioning_test_helpers.get_dm_provisioning_blob(test_state.before_state_tp_mode)

    if test_state.bind_soc_uid:
        blob.blob.header.soc_uid.set_value_from_bytes(soc_uid)
        blob = provisioning_helpers.sign_blob(
            blob,
            provisioning_test_helpers.get_dm_provisioning_signing_key(),
            provisioning_test_helpers.get_dm_provisioning_encryption_key(test_state.before_state_tp_mode),
        )

    status = dcsu_test_helpers.submit_blob(
        blob,
        "DM provisioning",
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"DM provisioning blob submit failed with {status}",
    )

    _wait_for_otp_state(
        framework.LCS.LCM_LCS_SE,
        test_state.before_state_tp_mode,
        "DM provisioning",
    )

    return test_passed()


def run_prepare_personalized_bl2_boot(test_state: TestState):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    framework.release_target_execution()
    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "Combined provisioning initial IMPORT_READY failed")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        "Combined provisioning",
    )

    status, generated_soc_uid = dcsu_test_helpers.generate_soc_uid()
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Generate SoC UID failed with {status}",
    )
    test_assert(generated_soc_uid is not None and any(generated_soc_uid), "Generated SoC UID remained zero in OTP")

    status = dcsu_test_helpers.write_soc_identity_fields(
        otp_helpers.SOC_FAMILY_ID_DUMMY,
        otp_helpers.IEEE_ECID_DUMMY,
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Write SoC identity fields failed with {status}",
    )

    axf_helpers.resolve_symbol("bl1_main", "main")
    status = dcsu_test_helpers.submit_blob(
        provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode),
        "Combined CM provisioning",
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"CM provisioning blob submit failed with {status}",
    )

    status = dcsu_protocol.import_ready()
    test_assert(status == 0, "Combined provisioning post-CM IMPORT_READY failed")

    current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)
    status, cod_reply = provisioning_test_helpers.output_cod(current_state.otp_state)
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"CM provisioning output_cod failed with {status}",
    )
    cod_errors = provisioning_helpers.validate_chip_output_data(
        cod_reply,
        current_state.otp_state,
        framework.get_args().provisioning_cmake_cache,
        test_state.before_state_tp_mode.name,
    )
    test_assert(
        not cod_errors,
        "CM provisioning COD output did not validate:\n" + "\n".join(cod_errors),
    )

    cod = provisioning_helpers.parse_chip_output_data(cod_reply, current_state.otp_state)
    test_assert(
        cod.soc_uid == generated_soc_uid,
        f"COD SoC UID mismatch: expected {generated_soc_uid.hex()}, got {cod.soc_uid.hex()}",
    )

    status = dcsu_test_helpers.submit_blob(
        provisioning_test_helpers.get_dm_provisioning_blob(test_state.before_state_tp_mode),
        "Combined DM provisioning",
    )
    test_assert(
        status == dcsu_test_helpers.dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"DM provisioning blob submit failed with {status}",
    )

    current_state = _wait_for_otp_state(
        framework.LCS.LCM_LCS_SE,
        test_state.before_state_tp_mode,
        "Combined provisioning",
    )

    personalized_boot_artifacts[test_state.before_state_tp_mode] = PersonalizedBootArtifact(
        flash_state=provisioning_test_helpers.build_personalized_flash_image(
            test_state.flash_state,
            cod.soc_uid,
        ),
        otp_state=current_state.otp_state,
    )

    return test_passed()


def setup_personalized_bl2_boot_test(state: framework.BeforeState):
    artifact = personalized_boot_artifacts.get(state.tp_mode)
    if artifact is None:
        return state, PersonalizedBootTestState(artifact=None)

    personalized_state = copy.deepcopy(state)
    personalized_state.flash_state = artifact.flash_state
    personalized_state.otp_state = artifact.otp_state
    personalized_state.lcs = framework.LCS.LCM_LCS_SE
    return personalized_state, PersonalizedBootTestState(artifact=artifact)


def run_personalized_bl2_boot_test(test_state: PersonalizedBootTestState):
    if test_state.artifact is None:
        return test_skipped("Personalized BL2 image was not prepared")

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
        current_pc = probe_execution_helpers.read_program_counter(probe)
        pc_message = "" if current_pc is None else f" Last PC was 0x{current_pc:08X}."
        test_assert(False, f"Execution did not halt at the end of BL1 main.{pc_message}")

    current_pc = probe_execution_helpers.read_program_counter(probe)
    if current_pc is not None:
        test_assert(
            current_pc in (breakpoint_addr, breakpoint_addr | 1),
            f"Execution halted at unexpected PC 0x{current_pc:08X}, expected 0x{breakpoint_addr:08X}",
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

def _run_rejected_cm_provisioning_message_type(
    test_state: TestState,
    stage_name: str,
    message_type_name: str,
    expected_status: int | list[int],
):
    test_assert(test_state.before_state_tp_mode is not None, "Before-state TP mode was not configured")
    test_assert(test_state.otp_state is not None, "Before-state OTP was not captured")

    _validate_otp_before_state(
        test_state.otp_state,
        framework.LCS.LCM_LCS_CM,
        test_state.before_state_tp_mode,
        stage_name,
    )

    blob = provisioning_test_helpers.get_cm_provisioning_blob(test_state.before_state_tp_mode)
    blob = _set_message_type(blob, message_type_name)

    status = dcsu_test_helpers.submit_blob(blob, stage_name)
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
    return _run_rejected_cm_provisioning_message_type(
        test_state,
        "Provisioning comms authenticated-plain invalid type",
        "RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_AUTH_PLAIN_REJECTED_ERROR_NAME,
        ),
    )

def run_plain_data_type_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning_message_type(
        test_state,
        "Provisioning comms plain-data invalid type",
        "RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_PLAIN_DATA_REJECTED_ERROR_NAME,
        ),
    )

def run_certificate_type_rejected(test_state: TestState):
    return _run_rejected_cm_provisioning_message_type(
        test_state,
        "Provisioning comms certificate invalid type",
        "RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE",
        _get_expected_error_codes(
            PROVISIONING_MESSAGE_INVALID_TYPE_ERROR_NAME,
            PROVISIONING_MESSAGE_CERT_REJECTED_ERROR_NAME,
        ),
    )

def add_tests_to_suite():
    framework.add_test_suite(
        framework.TestSuite(
            name="Provisioning TP Mode",
            setup_function=setup_provisioning_suite,
            tests=[
                _make_tp_mode_test("RSE_TEST_PROVISIONING_0001", "Set TP mode to TCI", framework.TP_MODE.LCM_TP_MODE_TCI),
                _make_tp_mode_test("RSE_TEST_PROVISIONING_0002", "Set TP mode to PCI", framework.TP_MODE.LCM_TP_MODE_PCI),
            ],
        )
    )
    framework.add_test_suite(
        framework.TestSuite(
            name="Provisioning",
            setup_function=setup_provisioning_dcsu_suite,
            setup_timeout=timedelta(seconds=30),
            tests=[
                framework.Test(
                    id="RSE_TEST_PROVISIONING_0003",
                    name="CM provisioning",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=run_cm_provisioning,
                    validate_final_state=validate_cm_provisioning,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_0004",
                    name="CM provisioning with SoC UID binding",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=lambda state: _setup_provisioning_shared_test(state, bind_soc_uid=True),
                    companion_function=run_cm_provisioning,
                    validate_final_state=validate_cm_provisioning,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_0005",
                    name="DM provisioning",
                    is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
                    setup_test=_setup_provisioning_shared_test,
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
                    setup_test=lambda state: _setup_provisioning_shared_test(state, bind_soc_uid=True),
                    companion_function=run_dm_provisioning,
                    validate_final_state=validate_dm_provisioning,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
            ],
        )
    )
    framework.add_test_suite(
        framework.TestSuite(
            name="Provisioning Personalized BL2 Boot",
            tests=[
                framework.Test(
                    id="RSE_TEST_PROVISIONING_0007",
                    name="Prepare personalized BL2 image from COD SoC UID",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=run_prepare_personalized_bl2_boot,
                    timeout=timedelta(minutes=2),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_0008",
                    name="Boot personalized BL2 image",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=setup_personalized_bl2_boot_test,
                    companion_function=run_personalized_bl2_boot_test,
                    timeout=timedelta(seconds=30),
                ),
            ],
        )
    )
    framework.add_test_suite(
        framework.TestSuite(
            name="Provisioning Comms",
            setup_function=setup_provisioning_dcsu_suite,
            setup_timeout=timedelta(seconds=30),
            tests=[
                framework.Test(
                    id="RSE_TEST_PROVISIONING_COMMS_001",
                    name="Reject plain-data message type",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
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
                    setup_test=_setup_provisioning_shared_test,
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
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=run_certificate_type_rejected,
                    validate_final_state=validate_rejected_provisioning,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_COMMS_004",
                    name="Test all invalid types are rejected",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=test_all_invalid_top_level_message_types_are_rejected,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(minutes=2),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_COMMS_005",
                    name="Test blob size < header size is rejected",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=test_blob_size_less_than_header_is_rejected,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
                framework.Test(
                    id="RSE_TEST_PROVISIONING_COMMS_006",
                    name="Test blob signature size > max value is rejected",
                    is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
                    setup_test=_setup_provisioning_shared_test,
                    companion_function=test_blob_signature_size_exceeds_max_is_rejected,
                    reset_on_success=True,
                    reset_on_failure=True,
                    timeout=timedelta(seconds=30),
                ),
            ],
        )
    )


# Future provisioning coverage is intentionally disabled for now while the
# reusable provisioning helper module is introduced and the TP-mode path is
# being established first.


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
