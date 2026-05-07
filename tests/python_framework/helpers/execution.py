#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import time
from ..lcs import LCSState

import test_framework.execution as execution
import test_framework.probe as probe_module

def _state_matches(probe, lcs_state: LCSState) -> bool:
    lcs = probe.read_register("lcm", "LCS_VALUE")
    tp_mode = probe.read_register("lcm", "TP_MODE")
    return lcs == lcs_state.lcs and tp_mode == lcs_state.tp_mode

def release_target_execution(block_until_breakpoint: bool = False):
    return execution.release_target_execution(block_until_breakpoint)


def run_until_lcs_state(lcs_state: LCSState, timeout: timedelta = timedelta(seconds=30)):
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    deadline = datetime.now() + timeout
    while datetime.now() < deadline:
        if _state_matches(probe, lcs_state):
            return

        release_target_execution()
        time.sleep(0.05)

    raise TimeoutError(f"Timed out waiting for {lcs_state.lcs.name}/{lcs_state.tp_mode.name}")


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
