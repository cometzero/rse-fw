#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------
import copy

import dcsu_protocol
import test_framework.framework as framework
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import provisioning as provisioning_helpers


def _soc_id_area(otp_state):
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def get_soc_uid_from_otp_state(otp_state) -> bytes:
    return _soc_id_area(otp_state).unique_id.to_bytes()


def _tp_mode_enum(target_tp_mode: framework.TP_MODE):
    tp_mode_enum_name = {
        framework.TP_MODE.LCM_TP_MODE_TCI: "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_TCI",
        framework.TP_MODE.LCM_TP_MODE_PCI: "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI",
    }[target_tp_mode]
    return framework.get_args().provisioning_message_config.enums[
        "rse_provisioning_auth_msg_required_tp_mode_config_t"
    ].dict[tp_mode_enum_name]


def _set_blob_tp_mode(blob, target_tp_mode: framework.TP_MODE):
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
    purpose |= _tp_mode_enum(target_tp_mode).get_value() << tp_mode_offset
    blob.blob.header.purpose.set_value(purpose)
    return blob


def get_cm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def get_dm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def get_dm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "DM",
        tp_mode.name,
    )


def _get_retargeted_provisioning_blob(blob, target_tp_mode: framework.TP_MODE, signing_key: str, encryption_key: bytes, key_owner: str):
    blob = _set_blob_tp_mode(copy.deepcopy(blob), target_tp_mode)
    source_encryption_key = key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        key_owner,
        key_helpers.get_source_tp_mode_name(framework.get_args().provisioning_cmake_cache),
    )
    return provisioning_helpers.sign_blob(
        blob,
        signing_key,
        encryption_key,
        source_encryption_key=source_encryption_key,
    )


def get_cm_provisioning_blob(tp_mode: framework.TP_MODE):
    return _get_retargeted_provisioning_blob(
        framework.get_args().cm_provisioning_blob,
        tp_mode,
        get_cm_provisioning_signing_key(),
        get_cm_provisioning_encryption_key(tp_mode),
        "CM",
    )


def get_dm_provisioning_blob(tp_mode: framework.TP_MODE):
    return _get_retargeted_provisioning_blob(
        framework.get_args().dm_provisioning_blob,
        tp_mode,
        get_dm_provisioning_signing_key(),
        get_dm_provisioning_encryption_key(tp_mode),
        "DM",
    )


def output_cod(otp_state):
    reply_size = provisioning_helpers.chip_output_data_reply_size(otp_state)
    total_words = (reply_size + 3) // 4
    reply = bytearray()

    for offset in range(0, total_words, 4):
        size = min(4, total_words - offset)
        status, data = dcsu_protocol.read_cod_data(offset, size)
        if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return status, None
        reply.extend(data)

    return dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS, bytes(reply[:reply_size])
