#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sys

from tfm_tools.c_macro import C_macro

try:
    from rse.persistent_data_config import create_persistent_data_struct
except ModuleNotFoundError:
    source_dir = Path(os.environ.get(
        "SOURCE_DIR", Path(__file__).resolve().parents[3]))
    sys.path.insert(
        0, str(source_dir / "platform/ext/target/arm/rse/common/scripts/modules"))
    from persistent_data_config import create_persistent_data_struct

PERSISTENT_DATA_INITIALIZED_BIT = 31
PROVISIONING_STAGING_STATUS_FIELD = "bl1_data.provisioning_staging_status"
PROVISIONING_STAGING_STATUS_NO_MESSAGE = 0
PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE = 1


@dataclass(eq=False)
class PersistentDataState:
    base_address: int
    data: object
    sram_target: str
    sram_offset: int
    flag_register_address: int | None = None

    def __eq__(self, other):
        if not isinstance(other, PersistentDataState):
            return NotImplemented

        return (
            self.base_address == other.base_address
            and self.sram_target == other.sram_target
            and self.sram_offset == other.sram_offset
            and self.flag_register_address == other.flag_register_address
            and self.to_bytes() == other.to_bytes()
        )

    def to_bytes(self) -> bytes:
        return self.data.to_bytes()

    def get_flag_register_init_value(self) -> int | None:
        if self.flag_register_address is None:
            return None

        if self.to_bytes() == bytes(len(self.to_bytes())):
            return None

        return 1 << PERSISTENT_DATA_INITIALIZED_BIT

    def get_reset_syndrome_init_value(self) -> int | None:
        if self.flag_register_address is not None:
            return None

        if self.to_bytes() == bytes(len(self.to_bytes())):
            return None

        return 1 << PERSISTENT_DATA_INITIALIZED_BIT


def set_provisioning_staging_status(
    persistent_data_state: PersistentDataState,
    status: int = PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE,
) -> PersistentDataState:
    persistent_data_state.data.get_field(
        PROVISIONING_STAGING_STATUS_FIELD).set_value(status)
    return persistent_data_state


def create_persistent_data_state(
    layout_h_file: str,
    config_tfm_target_h_file: str,
    compiler: str,
    includes: list[str],
    defines: list[str],
    region_defines_config,
) -> PersistentDataState:
    parse_defines = list(defines)

    if not any(define.startswith("__ARM_ACLE=") for define in parse_defines):
        parse_defines.append("__ARM_ACLE=200")

    if not any(define.startswith("__ARM_ARCH_PROFILE=") for define in parse_defines):
        parse_defines.append("__ARM_ARCH_PROFILE='M'")

    persistent_data = create_persistent_data_struct(
        layout_h_file,
        compiler,
        includes,
        parse_defines,
    )

    config = C_macro.from_h_file(config_tfm_target_h_file, includes, defines)
    flag_register_address = None
    if hasattr(config, "RSE_PERSISTENT_DATA_FLAG_REG_ADDR"):
        flag_register_address = int(
            config.RSE_PERSISTENT_DATA_FLAG_REG_ADDR, 0)

    return PersistentDataState(
        base_address=int(region_defines_config.PERSISTENT_DATA_BASE, 0),
        data=persistent_data,
        sram_target="sram1",
        sram_offset=int(region_defines_config.PERSISTENT_DATA_BASE,
                        0) - int(region_defines_config.VM1_BASE_S, 0),
        flag_register_address=flag_register_address,
    )
