#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import test_framework.framework as framework
import test_framework.synthetic_states as synthetic_states
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import provisioning as provisioning_helpers


def _sequencing_enum(chained: bool):
    sequencing_enum_name = (
        "RSE_PROVISIONING_AUTH_MSG_CHAINED"
        if chained
        else "RSE_PROVISIONING_AUTH_MSG_NON_CHAINED"
    )
    return framework.get_args().provisioning_message_config.enums[
        "rse_provisioning_auth_msg_sequencing_config_t"
    ].dict[sequencing_enum_name]


def _set_blob_details_enum_field(metadata: int, field_name: str, enum_value) -> int:
    args = framework.get_args()
    offset = int(
        getattr(args.provisioning_message_config, f"{field_name}_OFFSET"),
        0,
    )
    mask = int(
        getattr(args.provisioning_message_config, f"{field_name}_MASK"),
        0,
    )
    metadata &= ~(mask << offset)
    metadata |= (enum_value.get_value() & mask) << offset
    return metadata


def _set_blob_chained_metadata(blob):
    args = framework.get_args()
    metadata = blob.blob.header.metadata.get_value()
    metadata = _set_blob_details_enum_field(
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE",
        args.provisioning_message_config.enums[
            "rse_provisioning_auth_msg_signature_config_t"
        ].dict["RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM"],
    )
    metadata = _set_blob_details_enum_field(
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE",
        args.provisioning_message_config.enums[
            "rse_provisioning_auth_msg_non_rom_pk_type_config_t"
        ].dict["RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_PREVIOUS_MESSAGE"],
    )
    blob.blob.header.metadata.set_value(metadata)
    return blob


def _get_cm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def get_cm_provisioning_blob(tp_mode: framework.TP_MODE, chained: bool = False):
    blob = synthetic_states.get_provisioning_blob_for_state(
        framework.LCS.LCM_LCS_CM,
        tp_mode,
    )

    if not chained:
        return blob

    encryption_tp_mode = (
        framework.TP_MODE.LCM_TP_MODE_TCI
        if tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN
        else tp_mode
    )
    source_encryption_key = key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        key_helpers.get_source_tp_mode_name(framework.get_args().provisioning_cmake_cache),
    )
    return provisioning_helpers.sign_blob(
        _set_blob_chained_metadata(blob),
        _get_cm_provisioning_signing_key(),
        _get_cm_provisioning_encryption_key(encryption_tp_mode),
        source_encryption_key=source_encryption_key,
    )


def get_blob_sequencing(blob):
    return provisioning_helpers._extract_blob_purpose_field(
        framework.get_args().provisioning_message_config,
        blob.blob.header.purpose.get_value(),
        "RSE_PROVISIONING_AUTH_MSG_PURPOSE_SEQUENCING",
        "rse_provisioning_auth_msg_sequencing_config_t",
    )


def get_dm_provisioning_blob(tp_mode: framework.TP_MODE):
    return synthetic_states.get_provisioning_blob_for_state(
        framework.LCS.LCM_LCS_DM,
        tp_mode,
    )
