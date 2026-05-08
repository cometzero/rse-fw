#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import time

import dcsu_protocol
import test_framework.execution as execution_helpers
import test_framework.probe as probe_module
from test_framework.helpers import provisioning as provisioning_helpers


def _soc_id_area(otp_state):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def get_soc_uid_from_otp_state(otp_state) -> bytes:
    return _soc_id_area(otp_state).unique_id.to_bytes()


def generate_soc_uid() -> tuple[object, bytes | None]:
    status = dcsu_protocol.generate_soc_unique_id()
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status, None

    probe = probe_module.get_probe()
    if probe is not None:
        # The deferred SoC UID generation response arrives after a reset. Issue
        # a further cold reset so BL1 re-enters provisioning cleanly before the
        # remaining SoC-ID commands are sent.
        probe.trigger_reset(probe_module.ResetType.COLD)
        dcsu_protocol.import_ready()

    # FIXME: On the FVP/IRIS path the OTP output image can lag behind a
    # successful DCSU generate_soc_unique_id response for several seconds.
    # Delay the state readback until the OTP write has propagated to the
    # execution-state file the framework consumes.
    time.sleep(5)
    current_state = execution_helpers.get_current_state(execution_helpers.execution_ctx)
    return status, get_soc_uid_from_otp_state(current_state.otp_state)


def write_soc_identity_fields(family_id: bytes, ieee_ecid: bytes):
    status = dcsu_protocol.write_family_id(family_id)
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    status = dcsu_protocol.write_ieee_ecid(ieee_ecid)
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    return dcsu_protocol.compute_zc_soc_id()


def submit_blob(blob, stage_name: str):
    if blob is not None:
        status = dcsu_protocol.import_data(
            provisioning_helpers.provisioning_blob_to_bytes(blob),
            offset=0,
            checksum=False,
        )
        if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return status

    status = dcsu_protocol.complete_import()
    return status
