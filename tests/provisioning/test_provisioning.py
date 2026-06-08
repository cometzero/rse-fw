#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import sys
import copy
import logging
import time

from dataclasses import replace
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
import test_framework.registers as registers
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

LCM_SP_ENABLE_ENABLED_VALUE = 0xFFFFFFFF
LCM_CM_CONFIG_2_SP_ENABLED_MASK = 0x800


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


def provisioning_tp_mode_run(test_state: framework.TestState):
    target_lcs_state = framework.LCSState(
        test_state.after_state_lcs, test_state.after_state_tp_mode)
    probe = framework.get_probe()
    test_assert(probe is not None,
                "Probe was not configured for TP-mode provisioning")
    # FIXME: IRIS/FVP rejects writes to the LCM TP_MODE register with
    # E_error_writing_resource, so program the backing OTP field directly
    # until the model supports the register write path.
    probe.write_memory(
        registers.LCM_TP_MODE_CONFIG_ADDR,
        otp_helpers.lcm_tp_mode_register_value(
            target_lcs_state.tp_mode).to_bytes(4, "little"),
    )
    probe.trigger_reset(probe_module.ResetType.COLD)
    execution_helpers.run_until_lcs_state(target_lcs_state)
    return test_passed()


def validate_otp_and_cod(
    test_state: framework.TestState,
    after_state: framework.AfterState,
):
    result = framework.default_validate_final_state(test_state, after_state)
    if result.result != framework.Result.TEST_PASSED:
        return result

    _validate_cod_from_persistent_data(
        after_state, test_state, "CM provisioning")
    return test_passed()


def _make_test_state(
    state: framework.BeforeState,
    target_lcs_state: framework.LCSState,
) -> framework.TestState:
    return framework.TestState.from_before_state(
        state,
        after_state_lcs=target_lcs_state.lcs,
        after_state_tp_mode=target_lcs_state.tp_mode,
    )


def _prepare_preloaded_noop_provisioning_message(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
    return_value: int = 0,
) -> framework.BeforeState:
    requested_state = _prepare_preloaded_provisioning_message(
        state, bind_soc_uid=bind_soc_uid)
    requested_state.provisioning_message = (
        provisioning_helpers.make_noop_provisioning_blob(
            requested_state.provisioning_message,
            provisioning_helpers.provisioning_key_owner_for_lcs(
                requested_state.lcs,
            ),
            requested_state.tp_mode,
            return_value,
        )
    )
    return requested_state


def _get_noop_cm_provisioning_blob(
    tp_mode: framework.TP_MODE,
    return_value: int = 0,
    sp_required: bool = False,
    chained: bool = False,
):
    blob = provisioning_test_helpers.get_cm_provisioning_blob(
        tp_mode,
        sp_required=sp_required,
        chained=chained,
    )
    return provisioning_helpers.make_noop_provisioning_blob(
        blob, "CM", tp_mode, return_value)


def _get_noop_cm_non_rom_rotpk_provisioning_blob(
    tp_mode: framework.TP_MODE,
    return_value: int = 0,
    sp_required: bool = False,
):
    blob = provisioning_test_helpers.get_cm_non_rom_rotpk_provisioning_blob(
        tp_mode,
        sp_required=sp_required,
    )
    return provisioning_helpers.make_noop_provisioning_blob(
        blob, "CM", tp_mode, return_value)


def provisioning_0001_setup(state: framework.BeforeState):
    requested_state = state
    requested_state.provisioning_message = None
    target_lcs_state = framework.LCSState(
        requested_state.lcs,
        framework.TP_MODE.LCM_TP_MODE_TCI,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
    )


def provisioning_0002_setup(state: framework.BeforeState):
    requested_state = state
    requested_state.provisioning_message = None
    target_lcs_state = framework.LCSState(
        requested_state.lcs,
        framework.TP_MODE.LCM_TP_MODE_PCI,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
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


def _next_fuzzed_invalid_top_level_message_type(rng) -> int:
    valid_types = {
        enum_value.get_value()
        for name, enum_value in framework.get_args().provisioning_message_config.enums[
            "rse_provisioning_message_type_t"
        ].dict.items()
        if not name.startswith("_")
    }
    while True:
        candidate = int.from_bytes(rng.randbytes(4), "little")
        if candidate not in valid_types:
            return candidate


def _prepare_preloaded_provisioning_message(
    state: framework.BeforeState,
    bind_soc_uid: bool = False,
) -> framework.BeforeState:
    requested_state = state
    blob = copy.deepcopy(requested_state.provisioning_message)
    key_owner = "CM" if requested_state.lcs == framework.LCS.LCM_LCS_CM else "DM"
    requested_state.provisioning_message = None

    dcsu_provisioning_comms_enabled = (
        requested_state.config is not None
        and hasattr(requested_state.config, "RSE_ENABLE_DCSU_PROVISIONING_COMMS")
    )
    if dcsu_provisioning_comms_enabled:
        otp_helpers.populate_soc_id(requested_state.otp_state)

    if requested_state.persistent_data_state is not None:
        staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE
        if dcsu_provisioning_comms_enabled:
            staging_status = persistent_data_helpers.PROVISIONING_STAGING_STATUS_NO_MESSAGE
        requested_state.persistent_data_state = (
            persistent_data_helpers.set_provisioning_staging_status(
                requested_state.persistent_data_state,
                staging_status,
            )
        )

    if bind_soc_uid:
        otp_helpers.populate_soc_id(requested_state.otp_state)
        blob = copy.deepcopy(blob)
        blob.blob.header.soc_uid.set_value_from_bytes(
            provisioning_test_helpers.get_soc_uid_from_otp_state(
                requested_state.otp_state)
        )
        blob = provisioning_helpers.sign_blob(
            blob,
            key_helpers.get_build_keys(
                framework.get_args().provisioning_cmake_cache
            ).cm_provisioning_signing_key,
            key_helpers.derive_provisioning_key(
                framework.get_args().provisioning_cmake_cache,
                key_owner,
                requested_state.tp_mode.name,
            ),
        )

    requested_state.provisioning_message = blob
    return requested_state


def provisioning_0003_setup(state: framework.BeforeState):
    requested_state = _prepare_preloaded_provisioning_message(state)
    target_lcs_state = framework.LCSState(
        framework.LCS.LCM_LCS_DM,
        requested_state.tp_mode,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
    )


def provisioning_0004_setup(state: framework.BeforeState):
    requested_state = _prepare_preloaded_provisioning_message(
        state, bind_soc_uid=True)
    target_lcs_state = framework.LCSState(
        framework.LCS.LCM_LCS_DM,
        requested_state.tp_mode,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
    )


def provisioning_0005_setup(state: framework.BeforeState):
    requested_state = _prepare_preloaded_provisioning_message(state)
    target_lcs_state = framework.LCSState(
        framework.LCS.LCM_LCS_SE,
        requested_state.tp_mode,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
    )


def provisioning_0006_setup(state: framework.BeforeState):
    requested_state = _prepare_preloaded_provisioning_message(
        state, bind_soc_uid=True)
    target_lcs_state = framework.LCSState(
        framework.LCS.LCM_LCS_SE,
        requested_state.tp_mode,
    )
    return requested_state, _make_test_state(
        requested_state,
        target_lcs_state,
    )


def provisioning_comms_028_setup(state: framework.BeforeState):
    requested_state = state
    requested_state.provisioning_message = None
    return requested_state, _make_test_state(
        requested_state,
        framework.LCSState(
            requested_state.lcs, framework.TP_MODE.LCM_TP_MODE_PCI),
    )


def provisioning_comms_tp_mode_rejection_setup(state: framework.BeforeState):
    requested_state = state
    requested_state.provisioning_message = None
    return requested_state


def provisioning_comms_with_soc_uid_setup(state: framework.BeforeState):
    if (
        state.lcs == framework.LCS.LCM_LCS_CM
        and state.tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN
    ):
        requested_state = state
        requested_state.provisioning_message = None
        otp_helpers.populate_soc_id(requested_state.otp_state)

        return requested_state

    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    otp_helpers.populate_soc_id(requested_state.otp_state)
    return requested_state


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


def _sign_cm_provisioning_blob(blob, tp_mode: framework.TP_MODE):
    return provisioning_helpers.sign_blob(
        blob,
        provisioning_test_helpers.get_cm_provisioning_signing_key(),
        provisioning_test_helpers.get_cm_provisioning_encryption_key(tp_mode),
    )


def _bind_cm_provisioning_blob_to_soc_uid(
    blob,
    tp_mode: framework.TP_MODE,
    soc_uid: bytes,
):
    blob = copy.deepcopy(blob)
    blob.blob.header.soc_uid.set_value_from_bytes(soc_uid)
    blob = _set_blob_personalization_config(blob, personalized=True)
    return _sign_cm_provisioning_blob(blob, tp_mode)


def _setup_personalized_blob_test(
    state: framework.BeforeState,
    target_lcs_state: framework.LCSState,
):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    otp_helpers.populate_soc_id(requested_state.otp_state)
    soc_uid = provisioning_test_helpers.get_soc_uid_from_otp_state(
        requested_state.otp_state)
    requested_state.provisioning_message = _bind_cm_provisioning_blob_to_soc_uid(
        requested_state.provisioning_message,
        requested_state.tp_mode,
        soc_uid,
    )

    test_state = _make_test_state(requested_state, target_lcs_state)
    test_state.provisioning_message = requested_state.provisioning_message
    test_state.soc_uid = soc_uid
    return requested_state, test_state


def provisioning_cm_until_dm_run(test_state: framework.TestState):
    _complete_preloaded_dcsu_provisioning_if_needed(
        test_state, "CM provisioning")
    execution_helpers.run_until_lcs_state(
        framework.LCSState(test_state.after_state_lcs, test_state.after_state_tp_mode))
    return test_passed()


def _chip_output_data_enabled(config: object | None) -> bool:
    if config is None or not hasattr(config, "RSE_ENABLE_CHIP_OUTPUT_DATA"):
        return False

    value = getattr(config, "RSE_ENABLE_CHIP_OUTPUT_DATA")
    if isinstance(value, bool):
        return value

    normalized = str(value).strip('"').upper()
    return normalized in {"1", "ON", "TRUE", "YES"}


def _complete_preloaded_dcsu_provisioning_if_needed(
    test_state: framework.TestState,
    stage_name: str,
):
    if (
        not hasattr(test_state.config, "RSE_ENABLE_DCSU_PROVISIONING_COMMS")
    ):
        return

    status = _submit_preloaded_dcsu_provisioning(stage_name)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"{stage_name} COMPLETE_IMPORT failed with {_format_status(status)}",
    )


def _submit_preloaded_dcsu_provisioning(stage_name: str):
    status = import_ready()
    test_assert(status == 0, f"{stage_name} IMPORT_READY failed with {
                _format_status(status)}")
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
    test_state: framework.TestState,
    stage_name: str,
):
    if not _chip_output_data_enabled(test_state.config):
        return None

    cod_reply = _get_cod_reply_from_persistent_data(after_state)
    test_assert(cod_reply is not None, f"{
                stage_name} COD reply was not present in persistent data")

    cod_errors = provisioning_helpers.validate_chip_output_data(
        cod_reply,
        after_state.otp_state,
        _key_derivation_config(test_state.config),
        test_state.after_state_tp_mode.name,
    )
    test_assert(
        not cod_errors,
        f"{stage_name} COD output did not validate:\n" + "\n".join(cod_errors),
    )

    return test_passed()


def provisioning_comms_004_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms invalid top-level message type fuzz",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"),
        ],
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


def provisioning_comms_040_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
    tamper_cases = _get_authenticated_data_tamper_cases(blob)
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


def provisioning_comms_041_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms fuzzed authenticated data",
        [
            _get_expected_error_code(
                "CC3XX_ERR_ECDSA_SIGNATURE_INVALID"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_INVALID_SP_MODE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED"),
            _get_expected_error_code("TFM_PLAT_ERR_SYSTEM_ERR"),
        ],
    )


def provisioning_comms_028_run(_test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        framework.TP_MODE.LCM_TP_MODE_PCI)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        f"Provisioning TP-mode transition blob submit failed with {
            _format_status(status)}",
    )

    return test_passed()


def provisioning_comms_029_run(_test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        framework.TP_MODE.LCM_TP_MODE_PCI)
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


def provisioning_comms_030_run(_test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        framework.TP_MODE.LCM_TP_MODE_PCI)
    blob = _set_blob_raw_tp_mode(blob, 0b00)

    status = dcsu_test_helpers.submit_blob(blob)
    test_assert(
        status != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
        "Blob with TP mode unset unexpectedly succeeded",
    )

    return test_passed()


def provisioning_comms_031_run(_test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        framework.TP_MODE.LCM_TP_MODE_PCI)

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


def provisioning_comms_032_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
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


def provisioning_comms_033_run(_test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        framework.TP_MODE.LCM_TP_MODE_PCI)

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


def provisioning_comms_034_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)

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


def provisioning_comms_036_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode,
        sp_required=True,
    )

    probe = framework.get_probe()
    test_assert(probe is not None, "Probe was not configured for SP-mode validation")
    reset_after_blob = execution_helpers.FunctionDefinition(
        "bl1_main",
        "tfm_hal_system_reset",
    )
    reset_bp = execution_helpers.add_breakpoint_from_func_name(reset_after_blob)
    test_assert(
        reset_bp is not None,
        "Failed to set reset breakpoint for SP-mode validation",
    )

    try:
        status = dcsu_test_helpers.submit_blob(blob)
        test_assert(
            status == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS,
            f"Blob with SP bit set should enable SP mode, failed with {
                _format_status(status)}",
        )

        if probe.is_executing():
            execution_helpers.run_until_breakpoint(reset_bp)
            reset_bp = None

        pc = execution_helpers.read_program_counter()
        expected_pc = axf_helpers.resolve_symbol("bl1_main", "tfm_hal_system_reset")
        pc_function_name = (
            axf_helpers.resolve_function_name_for_address_any_axf(pc)
            if pc is not None
            else None
        )
        test_assert(
            pc == expected_pc,
            "Provisioning comms SP-mode validation did not halt before the "
            "post-blob reset: "
            f"got {hex(pc) if pc is not None else pc} "
            f"({pc_function_name})",
        )

        sp_enabled = probe.read_register("lcm", "SP_ENABLE")
        test_assert(
            sp_enabled == LCM_SP_ENABLE_ENABLED_VALUE,
            "Provisioning comms SP-mode flow did not enable the LCM SP_ENABLE "
            f"register before reset: got 0x{sp_enabled:08x}",
        )
    finally:
        if reset_bp is not None:
            probe.remove_breakpoint(reset_bp)
    return test_passed()


def provisioning_comms_037_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode,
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


def provisioning_comms_038_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)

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


def provisioning_comms_039_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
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


def provisioning_comms_042_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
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


def provisioning_comms_043_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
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


def provisioning_dm_run(test_state: framework.TestState):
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


def _run_invalid_provisioning_message(
    _test_state: framework.TestState,
    stage_name: str,
    expected_statuses: list[int],
):
    status = _submit_preloaded_dcsu_provisioning(stage_name)

    test_assert(
        status in expected_statuses,
        f"{stage_name} failed with unexpected status "
        f"{hex(status) if isinstance(status, int)
           else status}, expected one of "
        + ", ".join(hex(s) for s in expected_statuses),
    )
    return test_passed()


def provisioning_comms_002_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms authenticated-plain invalid type",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_AUTH_PLAIN_DATA_HANDLER"),
        ],
    )


def provisioning_comms_001_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms plain-data invalid type",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_PLAIN_DATA_HANDLER"),
        ],
    )


def provisioning_comms_003_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning comms certificate invalid type",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_TYPE"),
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_NO_CERT_HANDLER"),
        ],
    )


def provisioning_comms_005_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning invalid top-level message size",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
        ],
    )


def provisioning_comms_006_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning oversized signature size",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
            _get_expected_error_code("CC3XX_ERR_ECDSA_SIGNATURE_INVALID"),
        ],
    )


def provisioning_comms_007_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning signature size >= blob size",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE"),
            _get_expected_error_code("CC3XX_ERR_ECDSA_SIGNATURE_INVALID"),
        ],
    )


def provisioning_comms_008_run(test_state: framework.TestState):
    return _run_invalid_provisioning_message(
        test_state,
        "Provisioning blob size >= buffer size",
        [
            _get_expected_error_code(
                "TFM_PLAT_ERR_PROVISIONING_MESSAGE_DATA_LENGTH_EXCEEDS_MESSAGE"),
        ],
    )


def provisioning_comms_010_run(test_state: framework.TestState):
    test_assert(
        test_state.provisioning_message.blob.header.soc_uid.to_bytes()
        == test_state.soc_uid,
        "Provisioning comms personalized blob did not match the test SoC UID",
    )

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


def provisioning_comms_011_run(test_state: framework.TestState):
    blob = copy.deepcopy(test_state.provisioning_message)
    blob_soc_uid = bytearray(blob.blob.header.soc_uid.to_bytes())
    blob_soc_uid[0] ^= 0x01
    blob.blob.header.soc_uid.set_value_from_bytes(bytes(blob_soc_uid))
    blob = _sign_cm_provisioning_blob(blob, test_state.after_state_tp_mode)
    test_assert(
        blob.blob.header.soc_uid.to_bytes() != test_state.soc_uid,
        "Provisioning comms personalized blob mismatch setup did not change the blob SoC UID",
    )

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


def provisioning_comms_014_run(test_state: framework.TestState):
    blob = _get_noop_cm_non_rom_rotpk_provisioning_blob(
        test_state.after_state_tp_mode)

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


def provisioning_comms_015_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode)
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


def provisioning_comms_035_run(test_state: framework.TestState):
    blob = _get_noop_cm_provisioning_blob(
        test_state.after_state_tp_mode,
        chained=True,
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


def provisioning_comms_001_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    _set_message_type(requested_state.provisioning_message,
                      "RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA")
    return requested_state


def provisioning_comms_002_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    _set_message_type(requested_state.provisioning_message,
                      "RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA")
    return requested_state


def provisioning_comms_003_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    _set_message_type(requested_state.provisioning_message,
                      "RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE")
    return requested_state


def provisioning_comms_004_setup(state, rng):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    invalid_type = _next_fuzzed_invalid_top_level_message_type(rng)
    requested_state.provisioning_message.header.type.set_value(invalid_type)
    return requested_state


def provisioning_comms_041_setup(state, rng):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    blob = requested_state.provisioning_message
    field = rng.choice([
        f for f in blob.blob.header._fields
        if f.name not in {"signature", "signature_size"}
    ])
    field_bytes = bytearray(field.to_bytes())
    byte_idx = rng.randrange(len(field_bytes))
    byte_val = rng.randrange(255)
    if byte_val >= field_bytes[byte_idx]:
        byte_val += 1

    field_bytes[byte_idx] = byte_val
    field.set_value_from_bytes(bytes(field_bytes))
    return requested_state


def provisioning_comms_005_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    requested_state.provisioning_message.header.data_length.set_value(4)
    return requested_state


def provisioning_comms_006_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    blob = requested_state.provisioning_message
    blob.blob.header.signature_size.set_value(
        blob.blob.header.signature.get_size() + 1)
    return requested_state


def provisioning_comms_007_setup(state):
    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    blob = requested_state.provisioning_message
    blob_size = blob.blob.header.signature_size.get_value()
    blob.header.data_length.set_value(blob_size)
    blob.blob.header.signature_size.set_value(blob_size)
    return requested_state


def provisioning_comms_008_setup(state):
    test_assert(state.config is not None,
                "Config macros were not configured for COMMS_008")
    message_buffer_size = _config_value(
        state.config, "RSE_PROVISIONING_MESSAGE_MAX_SIZE")
    test_assert(
        message_buffer_size is not None,
        "RSE_PROVISIONING_MESSAGE_MAX_SIZE was not configured for COMMS_008",
    )

    requested_state = _prepare_preloaded_noop_provisioning_message(state)
    requested_state.provisioning_message.header.data_length.set_value(
        int(message_buffer_size, 0)
    )
    return requested_state


def provisioning_comms_010_setup(state):
    return _setup_personalized_blob_test(
        state,
        framework.LCSState(
            state.lcs,
            state.tp_mode,
        ),
    )


def provisioning_comms_011_setup(state):
    return _setup_personalized_blob_test(
        state,
        framework.LCSState(
            state.lcs,
            state.tp_mode,
        ),
    )


def provisioning_comms_038_setup(state):
    return provisioning_comms_with_soc_uid_setup(state)


def _dm_provisioning_known_issue(state: framework.BeforeState) -> tuple[bool, str]:
    return known_issue_helpers.has_known_issue(state)


PROVISIONING_TESTS = [
    framework.Test(
        id="RSE_TEST_PROVISIONING_0001",
        name="Set TP mode to TCI",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=provisioning_0001_setup,
        companion_function=provisioning_tp_mode_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0002",
        name="Set TP mode to PCI",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=provisioning_0002_setup,
        companion_function=provisioning_tp_mode_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0003",
        name="CM provisioning",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_0003_setup,
        companion_function=provisioning_cm_until_dm_run,
        validate_final_state=validate_otp_and_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0004",
        name="CM provisioning with SoC UID binding",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_0004_setup,
        companion_function=provisioning_cm_until_dm_run,
        validate_final_state=validate_otp_and_cod,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0005",
        name="DM provisioning",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
        enablement_flags=["RSE_HAS_CALIPTRA"],
        has_known_issue=_dm_provisioning_known_issue,
        state_setup=provisioning_0005_setup,
        companion_function=provisioning_dm_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_0006",
        name="DM provisioning with SoC UID binding",
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_DM,
        has_known_issue=_dm_provisioning_known_issue,
        state_setup=provisioning_0006_setup,
        companion_function=provisioning_dm_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
]

PROVISIONING_COMMS_TESTS = [
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0001",
        name="Test plain data type message is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_001_setup,
        companion_function=provisioning_comms_001_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0002",
        name="Test authenticated plain data type message is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_002_setup,
        companion_function=provisioning_comms_002_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0003",
        name="Test certificate type message is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_003_setup,
        companion_function=provisioning_comms_003_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.FuzzTest(
        id="RSE_TEST_PROVISIONING_COMMS_0004",
        name="Test all invalid types are rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_004_setup,
        companion_function=provisioning_comms_004_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0005",
        name="Test blob size < header size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_005_setup,
        companion_function=provisioning_comms_005_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0006",
        name="Test blob signature size > max value is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_006_setup,
        companion_function=provisioning_comms_006_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0007",
        name="Test blob signature size >= blob size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_007_setup,
        companion_function=provisioning_comms_007_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0008",
        name="Test blob size >= buffer size is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_008_setup,
        companion_function=provisioning_comms_008_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0010",
        name="Test personalized blob with matching UID is accepted",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_010_setup,
        companion_function=provisioning_comms_010_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0011",
        name="Test personalized blob with non-matching UID is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_011_setup,
        companion_function=provisioning_comms_011_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0014",
        name="Test CM rejects blob signed by public key not in ROM",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_014_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0015",
        name="Test blob with signature type 0b00 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_015_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0028",
        name="Test blob transitions TP mode automatically",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=provisioning_comms_028_setup,
        companion_function=provisioning_comms_028_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0029",
        name="Test blob with set TP mode 0b11 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_029_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0030",
        name="Test blob with TP mode should not be set does not net TP mode",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_TP_MODE_STATES,
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_030_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0031",
        name="Test blob with TP mode set is rejected outside of Virgin",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_031_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0032",
        name="Test blob with non-matching TP mode but correct key is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_032_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0033",
        name="Test blob with non-matching TP mode and non-matching key is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_033_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0034",
        name="Test blob with non-matching LCS",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_DM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_034_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0035",
        name="Test blob with chained blob sequencing is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_035_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0036",
        name="Test blob SP bit enters SP mode when set_sp is set",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_TCI,
        ),
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_036_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0037",
        name="Test blob SP mode when LCS does not allow it",
        is_lcs_state_valid=lambda lcs_state: lcs_state == framework.LCSState(
            framework.LCS.LCM_LCS_CM,
            framework.TP_MODE.LCM_TP_MODE_VIRGIN,
        ),
        state_setup=provisioning_comms_tp_mode_rejection_setup,
        companion_function=provisioning_comms_037_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0038",
        name="Test blob with valid signature is accepted",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_038_setup,
        companion_function=provisioning_comms_038_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=90),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0039",
        name="Test blob with invalid signature is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_039_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0040",
        name=(
            "Test with altered authenticated data is rejected "
            "(all fields xor first and last byte)"
        ),
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_040_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.FuzzTest(
        id="RSE_TEST_PROVISIONING_COMMS_0041",
        name="Test with altered authenticated data is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_041_setup,
        companion_function=provisioning_comms_041_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=2),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0042",
        name="Test blob with code size == 0 is rejected",
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_042_run,
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(seconds=30),
    ),
    framework.Test(
        id="RSE_TEST_PROVISIONING_COMMS_0043",
        name=(
            "Test blob with code size + data size + secret size + pubkey_size "
            "overflow is rejected"
        ),
        is_lcs_state_valid=lambda lcs_state: lcs_state in VALID_CM_PROVISIONING_STATES,
        state_setup=provisioning_comms_with_soc_uid_setup,
        companion_function=provisioning_comms_043_run,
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
