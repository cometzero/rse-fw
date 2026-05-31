#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from dataclasses import dataclass


@dataclass(frozen=True)
class RegisterBlock:
    component: str
    base_address: int

    def register(self, name: str, offset: int) -> "RegisterInfo":
        return RegisterInfo(self, name, offset)

    def register_array(
        self,
        name: str,
        offset: int,
        word_count: int,
        word_size: int = 4,
    ) -> "RegisterArrayInfo":
        return RegisterArrayInfo(self, name, offset, word_count, word_size)


@dataclass(frozen=True)
class RegisterInfo:
    block: RegisterBlock
    name: str
    offset: int

    @property
    def component(self) -> str:
        return self.block.component

    @property
    def base_address(self) -> int:
        return self.block.base_address

    @property
    def address(self) -> int:
        return self.base_address + self.offset

    @property
    def size(self) -> int:
        return 4


@dataclass(frozen=True)
class RegisterArrayInfo(RegisterInfo):
    word_count: int
    word_size: int = 4

    def element(self, index: int) -> RegisterInfo:
        if index < 0 or index >= self.word_count:
            raise IndexError(f"{self.name} register index {index} out of range")

        return RegisterInfo(
            self.block,
            f"{self.name}{index}",
            self.offset + (index * self.word_size),
        )

    @property
    def size(self) -> int:
        return self.word_count * self.word_size


@dataclass(frozen=True)
class MemoryRegion:
    component: str
    base_address: int
    size: int

    @property
    def limit_address(self) -> int:
        return self.base_address + self.size - 1

    def contains(self, address: int) -> bool:
        return self.base_address <= address <= self.limit_address

    def offset_of(self, address: int) -> int:
        return address - self.base_address


LCM_BASE_S = 0x500A0000
LCM = RegisterBlock("lcm", LCM_BASE_S)

LCM_LCS_VALUE_OFFSET = 0x000
LCM_KEY_ERR_OFFSET = 0x004
LCM_TP_MODE_OFFSET = 0x008
LCM_FATAL_ERR_OFFSET = 0x00C
LCM_SP_ENABLE_OFFSET = 0x014
LCM_OTP_OFFSET = 0x1000
LCM_TP_MODE_CONFIG_OFFSET = 0xE0
LCM_OTP_SIZE_IN_BYTES_OFFSET = 0x01C
LCM_DCU_EN_OFFSET = 0x100
LCM_DCU_LOCK_OFFSET = 0x110
LCM_DCU_SP_DISABLE_MASK_OFFSET = 0x120
LCM_DCU_DISABLE_MASK_OFFSET = 0x130
LCM_DCU_WORD_COUNT = 4

LCM_LCS_VALUE = LCM.register("LCS_VALUE", LCM_LCS_VALUE_OFFSET)
LCM_KEY_ERR = LCM.register("KEY_ERR", LCM_KEY_ERR_OFFSET)
LCM_TP_MODE = LCM.register("TP_MODE", LCM_TP_MODE_OFFSET)
LCM_FATAL_ERR = LCM.register("FATAL_ERR", LCM_FATAL_ERR_OFFSET)
LCM_SP_ENABLE = LCM.register("SP_ENABLE", LCM_SP_ENABLE_OFFSET)
LCM_OTP_SIZE_IN_BYTES = LCM.register(
    "OTP_SIZE_IN_BYTES",
    LCM_OTP_SIZE_IN_BYTES_OFFSET,
)
LCM_DCU_EN = LCM.register_array("DCU_EN", LCM_DCU_EN_OFFSET, LCM_DCU_WORD_COUNT)
LCM_DCU_LOCK = LCM.register_array("DCU_LOCK", LCM_DCU_LOCK_OFFSET, LCM_DCU_WORD_COUNT)
LCM_DCU_SP_DISABLE_MASK = LCM.register_array(
    "DCU_SP_DISABLE_MASK",
    LCM_DCU_SP_DISABLE_MASK_OFFSET,
    LCM_DCU_WORD_COUNT,
)
LCM_DCU_DISABLE_MASK = LCM.register_array(
    "DCU_DISABLE_MASK",
    LCM_DCU_DISABLE_MASK_OFFSET,
    LCM_DCU_WORD_COUNT,
)

KMU_BASE_S = 0x5009E000
KMU = RegisterBlock("kmu", KMU_BASE_S)

KMU_KMUBC_OFFSET = 0x000
KMU_KMUIS_OFFSET = 0x004
KMU_KMUKSC_OFFSET = 0x030
KMU_SLOT_COUNT = 32

KMU_KMUBC = KMU.register("KMUBC", KMU_KMUBC_OFFSET)
KMU_KMUIS = KMU.register("KMUIS", KMU_KMUIS_OFFSET)
KMU_KMUKSC = KMU.register_array("KMUKSC", KMU_KMUKSC_OFFSET, KMU_SLOT_COUNT)

ATU_BASE_S = 0x50150000
ATU = RegisterBlock("atu", ATU_BASE_S)

ATU_ATUBC_OFFSET = 0x000
ATU_ATUC_OFFSET = 0x004

ATU_ATUBC = ATU.register("ATUBC", ATU_ATUBC_OFFSET)
ATU_ATUC = ATU.register("ATUC", ATU_ATUC_OFFSET)

INTCHECKER_BASE_S = 0x5015C000
INTCHECKER = RegisterBlock("intchecker", INTCHECKER_BASE_S)

INTCHECKER_ICBC_OFFSET = 0x000
INTCHECKER_ICC_OFFSET = 0x004
INTCHECKER_ICIS_OFFSET = 0x008

INTCHECKER_ICBC = INTCHECKER.register("ICBC", INTCHECKER_ICBC_OFFSET)
INTCHECKER_ICC = INTCHECKER.register("ICC", INTCHECKER_ICC_OFFSET)
INTCHECKER_ICIS = INTCHECKER.register("ICIS", INTCHECKER_ICIS_OFFSET)

OTP_BASE_S = LCM_BASE_S + LCM_OTP_OFFSET
OTP_SIZE = 63 * 1024
OTP_LIMIT_S = OTP_BASE_S + OTP_SIZE - 1
OTP = MemoryRegion("lcm_nvm", OTP_BASE_S, OTP_SIZE)

LCM_TP_MODE_CONFIG_ADDR = OTP_BASE_S + LCM_TP_MODE_CONFIG_OFFSET

RSE_SYSCTRL_BASE_S = 0x58021000
SYSCTRL = RegisterBlock("", RSE_SYSCTRL_BASE_S)
SYSCTRL_RESET_MASK_OFFSET = 0x104
SYSCTRL_SWRESET_OFFSET = 0x108
SYSCTRL_SWRESET_SWRESETREQ_MASK = 1 << 5
SYSCTRL_SWRESET_SWSYN_MASK = 0xFF << 24
PERSISTENT_DATA_INITIALIZED_RESET_SYNDROME_MASK = 1 << 31
ENABLE_CPU0_SYSTEM_RESET_REQUEST = 1 << 8

SYSCTRL_SWRESET = SYSCTRL.register("SWRESET", SYSCTRL_SWRESET_OFFSET)

DCSU_BASE_S = 0x58112000
DCSU = RegisterBlock("dcsu", DCSU_BASE_S)

DCSU_SOC_FAMILY_ID_OFFSET = 0x00C

DCSU_SOC_FAMILY_ID = DCSU.register("SOC_FAMILY_ID1", DCSU_SOC_FAMILY_ID_OFFSET)
