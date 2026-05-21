#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import logging

import test_framework.execution as execution
import test_framework.helpers.execution as execution_helpers
import test_framework.probe as probe_module
from tests.dcsu import dcsu_protocol
from test_framework.helpers import provisioning as provisioning_helpers


logger = logging.getLogger(__name__)


def _soc_id_area(otp_state):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def get_soc_uid_from_otp_state(otp_state) -> bytes:
    return _soc_id_area(otp_state).unique_id.to_bytes()


def generate_soc_uid() -> tuple[object, bytes | None]:
    probe = probe_module.get_probe()

    status = dcsu_protocol.generate_soc_unique_id()
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        if probe is not None:
            probe.remove_breakpoint(breakpoint_handle)
        return status, None

    execution_helpers.run_until_idle_state()

    current_state = execution.get_current_state(execution.execution_ctx)

    execution_helpers.resume_execution()

    return status, get_soc_uid_from_otp_state(current_state.otp_state)


def write_soc_identity_fields(family_id: bytes, ieee_ecid: bytes):
    status = dcsu_protocol.write_family_id(family_id)
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    status = dcsu_protocol.write_ieee_ecid(ieee_ecid)
    if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return status

    return dcsu_protocol.compute_zc_soc_id()


def submit_blob(blob, wait_for_import_ready: bool = True):
    logger.info(
        "submit_blob: begin blob_present=%s wait_for_import_ready=%s",
        blob is not None,
        wait_for_import_ready,
    )

    if blob is not None:
        if wait_for_import_ready:
            logger.info(
                "submit_blob: waiting for IMPORT_READY before IMPORT_DATA")
            status = dcsu_protocol.import_ready()
            if status != 0:
                return status
        else:
            logger.info(
                "submit_blob: skipping IMPORT_READY wait because caller already consumed it"
            )

        status = dcsu_protocol.import_data(
            provisioning_helpers.provisioning_blob_to_bytes(blob),
            offset=0,
            checksum=False,
        )
        if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return status

    status = dcsu_protocol.complete_import()
    return status
