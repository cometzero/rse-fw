#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy

from rse.otp_config import OTP_config

from test_framework.execution import BeforeState
from test_framework.lcs import LCS, LCSState, TP_MODE
from test_framework.helpers import bl1_image as bl1_image_helpers
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import mcuboot_image as mcuboot_image_helpers
from test_framework.helpers import otp as otp_helpers
from test_framework.helpers import provisioning as provisioning_helpers


_args = None
_persistent_data_state = None
_region_defines_config = None
_otp_states: dict[LCSState, OTP_config] = {}
_reference_start_states: dict[LCSState, BeforeState] = {}
_provisioning_blobs: dict[LCSState, object | None] = {}


def _clone_bl1_image(image):
    if image is None:
        return None

    image_bytes = bl1_image_helpers.to_bytes(image)
    return bl1_image_helpers.extract_bl1_image(
        image_bytes,
        0,
        len(image_bytes),
        image._tfm_bl1_layout,
    )


def _clone_mcuboot_image(image):
    if image is None:
        return None

    image_bytes = mcuboot_image_helpers.to_bytes(image)
    return mcuboot_image_helpers.extract_mcuboot_image(
        image_bytes,
        0,
        len(image_bytes),
        image._tfm_mcuboot_layout,
    )


def _clone_before_state(state: BeforeState) -> BeforeState:
    return BeforeState(
        otp_state=copy.deepcopy(state.otp_state),
        flash_state=state.flash_state,
        bl2_image=_clone_bl1_image(state.bl2_image),
        rse_runtime_image=_clone_mcuboot_image(state.rse_runtime_image),
        provisioning_message=copy.deepcopy(state.provisioning_message),
        config=copy.deepcopy(state.config),
        lcs=state.lcs,
        tp_mode=state.tp_mode,
        persistent_data_state=copy.deepcopy(state.persistent_data_state),
    )


def _lcs_state(lcs: LCS, tp_mode: TP_MODE) -> LCSState:
    return LCSState(lcs, tp_mode)


def _boot_in_dm_lcs_enabled() -> bool:
    return hasattr(_region_defines_config, "RSE_BOOT_IN_DM_LCS")


def get_otp_state_for_state(lcs: LCS, tp_mode: TP_MODE) -> OTP_config:
    return copy.deepcopy(_otp_states[_lcs_state(lcs, tp_mode)])


def get_flash_state_for_state(lcs: LCS, tp_mode: TP_MODE) -> bytes | None:
    if lcs == LCS.LCM_LCS_CM:
        return None

    if lcs == LCS.LCM_LCS_DM and not _boot_in_dm_lcs_enabled():
        return None

    return _args.flash_state


def get_bl2_image_for_state(lcs: LCS, tp_mode: TP_MODE):
    if get_flash_state_for_state(lcs, tp_mode) is None:
        return None

    return _clone_bl1_image(_args.bl2_image)


def get_rse_runtime_image_for_state(lcs: LCS, tp_mode: TP_MODE):
    if get_flash_state_for_state(lcs, tp_mode) is None:
        return None

    return _clone_mcuboot_image(_args.rse_runtime_image)


def get_config_for_state(lcs: LCS, tp_mode: TP_MODE):
    return copy.deepcopy(_region_defines_config)


def get_lcs_for_state(lcs: LCS, tp_mode: TP_MODE) -> LCS:
    return lcs


def get_tp_mode_for_state(lcs: LCS, tp_mode: TP_MODE) -> TP_MODE:
    return tp_mode


def get_persistent_data_state_for_state(lcs: LCS, tp_mode: TP_MODE):
    return copy.deepcopy(_persistent_data_state)


def get_provisioning_blob_for_state(lcs: LCS, tp_mode: TP_MODE):
    return copy.deepcopy(_provisioning_blobs.get(_lcs_state(lcs, tp_mode)))


def get_before_state_for_state(lcs: LCS, tp_mode: TP_MODE) -> BeforeState:
    return BeforeState(
        otp_state=get_otp_state_for_state(lcs, tp_mode),
        flash_state=get_flash_state_for_state(lcs, tp_mode),
        bl2_image=get_bl2_image_for_state(lcs, tp_mode),
        rse_runtime_image=get_rse_runtime_image_for_state(lcs, tp_mode),
        provisioning_message=get_provisioning_blob_for_state(lcs, tp_mode),
        config=get_config_for_state(lcs, tp_mode),
        lcs=get_lcs_for_state(lcs, tp_mode),
        tp_mode=get_tp_mode_for_state(lcs, tp_mode),
        persistent_data_state=get_persistent_data_state_for_state(
            lcs, tp_mode),
    )


def build_start_states(
    args,
    default_otp_state: OTP_config,
    persistent_data_state,
    provisioning_message_config,
    provisioning_config,
    region_defines_config,
    skip_provisioning: bool = False,
) -> dict[LCSState, BeforeState]:
    global _args
    global _persistent_data_state
    global _region_defines_config
    global _otp_states
    global _reference_start_states
    global _provisioning_blobs

    _args = args
    _persistent_data_state = None if skip_provisioning else persistent_data_state
    _region_defines_config = region_defines_config

    if skip_provisioning:
        lcs_state = LCSState(LCS.LCM_LCS_CM, TP_MODE.LCM_TP_MODE_VIRGIN)
        _otp_states = {lcs_state: default_otp_state}
        _provisioning_blobs = {lcs_state: None}
        _reference_start_states = {
            lcs_state: BeforeState(
                otp_state=copy.deepcopy(default_otp_state),
                flash_state=args.flash_state,
                bl2_image=_clone_bl1_image(args.bl2_image),
                rse_runtime_image=_clone_mcuboot_image(args.rse_runtime_image),
                provisioning_message=None,
                config=copy.deepcopy(region_defines_config),
                lcs=lcs_state.lcs,
                tp_mode=lcs_state.tp_mode,
                persistent_data_state=None,
            ),
        }
        otp_helpers.set_reference_start_states(_reference_start_states)

        return {
            lcs_state: _clone_before_state(before_state)
            for lcs_state, before_state in _reference_start_states.items()
        }

    cm_message = provisioning_helpers.extract_provisioning_message(
        args.cm_provisioning_blob,
        provisioning_message_config,
        provisioning_config,
        args.cm_provisioning_key,
    )
    dm_message = provisioning_helpers.extract_provisioning_message(
        args.dm_provisioning_blob,
        provisioning_message_config,
        provisioning_config,
        args.dm_provisioning_key,
    )

    cm_virgin = default_otp_state
    cm_tci = otp_helpers.set_tp_mode(cm_virgin, TP_MODE.LCM_TP_MODE_TCI)
    cm_pci = otp_helpers.set_tp_mode(cm_virgin, TP_MODE.LCM_TP_MODE_PCI)
    dm_tci = otp_helpers.apply_provisioning_message(
        cm_tci, cm_message, region_defines_config)
    dm_pci = otp_helpers.apply_provisioning_message(
        cm_pci, cm_message, region_defines_config)
    se_tci = otp_helpers.apply_provisioning_message(
        dm_tci, dm_message, region_defines_config)
    se_pci = otp_helpers.apply_provisioning_message(
        dm_pci, dm_message, region_defines_config)
    rma_tci = otp_helpers.generate_rma_state(se_tci)
    rma_pci = otp_helpers.generate_rma_state(se_pci)

    _otp_states = {
        LCSState(LCS.LCM_LCS_CM, TP_MODE.LCM_TP_MODE_VIRGIN): cm_virgin,
        LCSState(LCS.LCM_LCS_CM, TP_MODE.LCM_TP_MODE_TCI): cm_tci,
        LCSState(LCS.LCM_LCS_CM, TP_MODE.LCM_TP_MODE_PCI): cm_pci,
        LCSState(LCS.LCM_LCS_DM, TP_MODE.LCM_TP_MODE_TCI): dm_tci,
        LCSState(LCS.LCM_LCS_DM, TP_MODE.LCM_TP_MODE_PCI): dm_pci,
        LCSState(LCS.LCM_LCS_SE, TP_MODE.LCM_TP_MODE_TCI): se_tci,
        LCSState(LCS.LCM_LCS_SE, TP_MODE.LCM_TP_MODE_PCI): se_pci,
        LCSState(LCS.LCM_LCS_RMA, TP_MODE.LCM_TP_MODE_TCI): rma_tci,
        LCSState(LCS.LCM_LCS_RMA, TP_MODE.LCM_TP_MODE_PCI): rma_pci,
    }

    build_keys = key_helpers.get_build_keys(args.provisioning_cmake_cache)

    cm_tci_provisioning_blob = provisioning_helpers.retarget_provisioning_blob(
        args.cm_provisioning_blob,
        TP_MODE.LCM_TP_MODE_TCI,
        build_keys.cm_provisioning_signing_key,
        key_helpers.derive_provisioning_key(
            args.provisioning_cmake_cache,
            "CM",
            TP_MODE.LCM_TP_MODE_TCI.name,
        ),
        "CM",
    )
    cm_pci_provisioning_blob = provisioning_helpers.retarget_provisioning_blob(
        args.cm_provisioning_blob,
        TP_MODE.LCM_TP_MODE_PCI,
        build_keys.cm_provisioning_signing_key,
        key_helpers.derive_provisioning_key(
            args.provisioning_cmake_cache,
            "CM",
            TP_MODE.LCM_TP_MODE_PCI.name,
        ),
        "CM",
    )
    dm_tci_provisioning_blob = provisioning_helpers.retarget_provisioning_blob(
        args.dm_provisioning_blob,
        TP_MODE.LCM_TP_MODE_TCI,
        build_keys.cm_provisioning_signing_key,
        key_helpers.derive_provisioning_key(
            args.provisioning_cmake_cache,
            "DM",
            TP_MODE.LCM_TP_MODE_TCI.name,
        ),
        "DM",
    )
    dm_pci_provisioning_blob = provisioning_helpers.retarget_provisioning_blob(
        args.dm_provisioning_blob,
        TP_MODE.LCM_TP_MODE_PCI,
        build_keys.cm_provisioning_signing_key,
        key_helpers.derive_provisioning_key(
            args.provisioning_cmake_cache,
            "DM",
            TP_MODE.LCM_TP_MODE_PCI.name,
        ),
        "DM",
    )

    _provisioning_blobs = {
        LCSState(
            LCS.LCM_LCS_CM,
            TP_MODE.LCM_TP_MODE_VIRGIN,
        ): copy.deepcopy(args.tp_mode_provisioning_blob),
        LCSState(
            LCS.LCM_LCS_CM,
            TP_MODE.LCM_TP_MODE_TCI,
        ): cm_tci_provisioning_blob,
        LCSState(
            LCS.LCM_LCS_CM,
            TP_MODE.LCM_TP_MODE_PCI,
        ): cm_pci_provisioning_blob,
        LCSState(
            LCS.LCM_LCS_DM,
            TP_MODE.LCM_TP_MODE_TCI,
        ): dm_tci_provisioning_blob,
        LCSState(
            LCS.LCM_LCS_DM,
            TP_MODE.LCM_TP_MODE_PCI,
        ): dm_pci_provisioning_blob,
    }

    _reference_start_states = {
        lcs_state: get_before_state_for_state(lcs_state.lcs, lcs_state.tp_mode)
        for lcs_state in _otp_states.keys()
    }
    otp_helpers.set_reference_start_states(_reference_start_states)

    return {
        lcs_state: _clone_before_state(before_state)
        for lcs_state, before_state in _reference_start_states.items()
    }
