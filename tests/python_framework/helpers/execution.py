#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
import time
import os
from ..lcs import LCSState
from .. import framework

import test_framework.axf as axf_helpers
import test_framework.execution as execution
import test_framework.probe as probe_module
from .output_helpers import test_assert

logger = logging.getLogger(__name__)

FunctionRange = tuple[str, str, int, int]

@dataclass(frozen=True)
class FunctionDefinition:
    axf : str
    function_name : str

def _state_matches(probe, lcs_state: LCSState) -> bool:
    lcs = probe.read_register("lcm", "LCS_VALUE")
    tp_mode = probe.read_register("lcm", "TP_MODE")
    return lcs == lcs_state.lcs and tp_mode == lcs_state.tp_mode

def resume_execution(block_until_breakpoint: bool = False):
    return execution.resume_execution(block_until_breakpoint)

def add_breakpoint_from_func_name(f : FunctionDefinition):
    probe = probe_module.get_probe()
    try:
        bp = add_breakpoint(axf_helpers.resolve_symbol(f.axf, f.function_name))
    except (ValueError, FileNotFoundError) as e:
        logger.info(e)
        bp = None
    return bp

def add_breakpoint(breakpoint_addr : int):
    probe = probe_module.get_probe()
    return probe.breakpoint(breakpoint_addr)

def trigger_reset(reset_type : probe_module.reset_type):
    probe = probe_module.get_probe()
    return probe.trigger_reset(reset_type)

def run_until_lcs_state(lcs_state: LCSState, timeout: timedelta = timedelta(seconds=30)):
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    deadline = datetime.now() + timeout
    while datetime.now() < deadline:
        if _state_matches(probe, lcs_state):
            return

        resume_execution()
        time.sleep(0.05)

    raise TimeoutError(f"Timed out waiting for {lcs_state.lcs.name}/{lcs_state.tp_mode.name}")

def finish_current_function():
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    return probe.finish_current_function()


def read_program_counter() -> int | None:
    probe = probe_module.get_probe()

    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None

def get_function_range(f : FunctionDefinition):
    return range(axf_helpers.resolve_symbol(f.axf, f.function_name),
                 axf_helpers.resolve_function_final_instruction(f.axf, f.function_name) + 1)

def pc_is_within_function(f : FunctionDefinition):
    pc = read_program_counter()
    return f if pc in get_function_range(f) else False

def pc_is_within_functions(fs : list[FunctionDefinition]):
    for f in fs:
        try:
            if pc_is_within_function(f):
                return f
        except (ValueError, FileNotFoundError) as e:
            logger.info(e)
    return False

error_functions = [
    FunctionDefinition("bl1_loader", "bl1_loader_panic"),

    FunctionDefinition("bl1_main", "rse_bl1_main_error_state"),
    FunctionDefinition("bl1_main", "boot_platform_error_state"),
    FunctionDefinition("bl1_main", "bl1_panic"),

    FunctionDefinition("bl2", "boot_platform_error_state"),
]

def run_until_idle_state():
    idle_functions = [
        FunctionDefinition("bl1_main", "get_provisioning_message"),

        FunctionDefinition("tfm_s", "tfm_idle_thread"),

        FunctionDefinition("tfm_ns.axf", "osRtxIdleThread"),
    ]

    args = framework.get_args()
    if args is not None and getattr(args, "stop_at_fmc", False):
        idle_functions.append(FunctionDefinition("bl2", "Reset_Handler"))

    idle_subfunctions = [
        FunctionDefinition("bl1_main", "provisioning_comms_receive_command_non_blocking"),
        FunctionDefinition("bl1_main", "dcsu_poll_for_tx_response"),
        FunctionDefinition("bl1_main", "dcsu_poll_for_any_rx_command"),
    ]

    run_until_functions(idle_functions, idle_subfunctions)

def print_bp_list(bps: List[probe_module.Breakpoint]) -> str:
    return ", ".join(["{} ({})".format(bp.address,
                                       axf_helpers.resolve_function_name_for_address_any_axf(bp.address)) for bp in bps if bp])

def run_until_error_state():
    run_until_functions(error_functions, [], [])

def run_until_breakpoint(bp : probe_module.Breakpoint):
    return run_until_breakpoints([bp])

def run_until_breakpoints(bps : list[probe_module.Breakpoint]):
    probe = probe_module.get_probe()

    hit_breakpoints = []
    try:
        hit_breakpoints : list[probe_module.Breakpoint] = resume_execution(block_until_breakpoint=True)
    finally:
        for bp in bps:
            probe.remove_breakpoint(bp)

    test_assert(hit_breakpoints and set(hit_breakpoints) & set(bps), "Execution did not halt at any Breakpoint of {}".format(print_bp_list(bps)))

def run_until_functions(fs: list[FunctionDefinition], subfunctions : list[FunctionDefinition] = [],
                       error_functions : list[FunctionDefinition] = error_functions):
    probe = probe_module.get_probe()
    was_running = probe.is_executing()
    if was_running:
        probe.halt_execution()

    bps = [add_breakpoint_from_func_name(f) for f in fs]
    error_bps = [add_breakpoint_from_func_name(ef) for ef in error_functions]

    if pc_is_within_functions(fs + subfunctions):
        for bp in error_bps + bps:
            probe.remove_breakpoint(bp)
        return

    test_assert(not pc_is_within_functions(error_functions),
                "PC {} is within error function(s) {}".format(read_program_counter(),
                                                              axf_helpers.resolve_function_name_for_address_any_axf(read_program_counter())))

    try:
        run_until_breakpoints(bps)
    except framework.TestAssertionError as e:
        if pc_is_within_functions(fs + subfunctions):
            return

        pc = read_program_counter()
        test_assert(not pc_is_within_functions(error_functions),
                    "PC {} is within error function(s) {}".format(hex(pc), axf_helpers.resolve_function_name_for_address_any_axf(pc)))

        logger.error("PC {} is within function(s) {}".format(hex(pc),
                                                             axf_helpers.resolve_function_name_for_address_any_axf(pc)))
        raise e
    finally:
        for ebp in error_bps:
            probe.remove_breakpoint(ebp)

def run_until_function(f: FunctionDefinition, subfunctions : list[FunctionDefinition] = [],
                       error_functions : list[FunctionDefinition] = error_functions):
    return run_until_functions([f], subfunctions, error_functions)
