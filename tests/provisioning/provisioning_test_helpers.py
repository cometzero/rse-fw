#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import test_framework.framework as framework
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import provisioning as provisioning_helpers


def _get_cm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def get_cm_provisioning_blob(tp_mode: framework.TP_MODE):
    return provisioning_helpers.retarget_provisioning_blob(
        framework.get_args().cm_provisioning_blob,
        tp_mode,
        _get_cm_provisioning_signing_key(),
        _get_cm_provisioning_encryption_key(tp_mode),
        "CM",
    )
