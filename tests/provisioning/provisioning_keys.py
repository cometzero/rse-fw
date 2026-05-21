#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import test_framework.framework as framework
from test_framework.helpers import keys as key_helpers


def _cmake_cache() -> dict[str, str]:
    return framework.get_args().provisioning_cmake_cache


def get_build_keys() -> key_helpers.BuildKeys:
    return key_helpers.get_build_keys(_cmake_cache())


def get_source_tp_mode_name() -> str:
    return key_helpers.get_source_tp_mode_name(_cmake_cache())


def derive_build_provisioning_key(key_owner: str, tp_mode_name: str) -> bytes:
    return key_helpers.derive_provisioning_key(_cmake_cache(), key_owner, tp_mode_name)
