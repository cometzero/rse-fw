#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy
import pickle

from tfm_tools.c_struct import C_struct, C_enum


PERSISTENT_DATA_STRUCT_NAME = "rse_persistent_data"
PROVISIONING_STAGING_STATUS_ENUM_NAME = "provisioning_staging_status"
PROVISIONING_STAGING_STATUS_FIELD = "bl1_data.provisioning_staging_status"
DEFAULT_PROVISIONING_STAGING_STATUS = "PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE"


_REQUIRED_PARSE_DEFINES = (
    "__ARM_ACLE=200",
    "__ARM_ARCH_PROFILE='M'",
)


def add_required_parse_defines(defines: list[str]) -> list[str]:
    parse_defines = [define.replace('\\"', '"') for define in defines]

    for required_define in _REQUIRED_PARSE_DEFINES:
        define_name = required_define.split("=", 1)[0]
        if not any(define.startswith(f"{define_name}=") for define in parse_defines):
            parse_defines.append(required_define)

    return parse_defines


def create_persistent_data_struct(
    layout_h_file: str,
    compiler: str,
    includes: list[str],
    defines: list[str],
):
    return C_struct.from_h_file(
        layout_h_file,
        PERSISTENT_DATA_STRUCT_NAME,
        compiler,
        includes,
        add_required_parse_defines(defines),
    )


class Persistent_data_config:
    def __init__(self, persistent_data, enums):
        self.persistent_data = persistent_data
        self.enums = enums
        for enum in self.enums.values():
            self.__dict__ |= enum.dict

    @staticmethod
    def from_h_file(
        layout_h_file: str,
        provisioning_message_status_h_file: str,
        compiler: str,
        includes: list[str],
        defines: list[str],
    ):
        parse_defines = add_required_parse_defines(defines)
        persistent_data = create_persistent_data_struct(
            layout_h_file,
            compiler,
            includes,
            defines,
        )
        enums = {
            PROVISIONING_STAGING_STATUS_ENUM_NAME: C_enum.from_h_file(
                provisioning_message_status_h_file,
                PROVISIONING_STAGING_STATUS_ENUM_NAME,
                compiler,
                includes,
                parse_defines,
            ),
        }

        return Persistent_data_config(persistent_data, enums)

    @staticmethod
    def from_config_file(file_path: str):
        with open(file_path, "rb") as config_file:
            return pickle.load(config_file)

    def to_config_file(self, file_path: str) -> None:
        with open(file_path, "wb") as config_file:
            pickle.dump(self, config_file)

    def create_persistent_data_preload(
        self,
        provisioning_staging_status: str = DEFAULT_PROVISIONING_STAGING_STATUS,
    ):
        persistent_data = copy.deepcopy(self.persistent_data)
        staging_status = self.enums[PROVISIONING_STAGING_STATUS_ENUM_NAME].dict[
            provisioning_staging_status
        ]
        persistent_data.get_field(PROVISIONING_STAGING_STATUS_FIELD).set_value(
            staging_status.get_value()
        )
        return persistent_data
