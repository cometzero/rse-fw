#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from ..lcs import LCSState

import test_framework.probe as probe_module

def _state_matches(probe, lcs_state: LCSState) -> bool:
    lcs = probe.read_register("lcm", "LCS_VALUE")
    tp_mode = probe.read_register("lcm", "TP_MODE")
    return lcs == lcs_state.lcs and tp_mode == lcs_state.tp_mode

def run_until_lcs_state(lcs_state: LCSState):
    breakpoints = []
    probe = probe_module.get_probe()
    breakpoints.append(probe.register_watchpoint("lcm", "LCS_VALUE", on_read=False, on_write=True))
    breakpoints.append(probe.register_watchpoint("lcm", "TP_MODE", on_read=False, on_write=True))

    while(1):
        hit_bp = probe.continue_execution()
        if hit_bp in breakpoints and _state_matches(probe, lcs_state):
            for bp in breakpoints:
                probe.remove_breakpoint(bp)
                return


def finish_current_function():
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    return probe.finish_current_function()


def read_program_counter(probe) -> int | None:
    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None
