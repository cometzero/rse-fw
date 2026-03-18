#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from dataclasses import dataclass
from enum import IntEnum

class LCS(IntEnum):
    LCM_LCS_CM      = 0xCCCC3C3C
    LCM_LCS_DM      = 0xDDDD5A5A
    LCM_LCS_SE      = 0xEEEEA5A5
    LCM_LCS_RMA     = 0xFFFFC3C3

class TP_MODE(IntEnum):
    LCM_TP_MODE_VIRGIN  = 0x000033CC
    LCM_TP_MODE_TCI     = 0x111155AA
    LCM_TP_MODE_PCI     = 0x2222AA55

@dataclass(frozen=True)
class LCSState:
    lcs : LCS
    tp_mode : TP_MODE

invalid_lcs_states = [
    *[LCSState(lcs=x, tp_mode=TP_MODE.LCM_TP_MODE_VIRGIN) for x in LCS if x != LCS.LCM_LCS_CM],
]
