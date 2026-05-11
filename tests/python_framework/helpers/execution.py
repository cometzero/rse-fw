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
from ..lcs import LCSState

import test_framework.axf as axf_helpers
import test_framework.execution as execution
import test_framework.probe as probe_module
from .output_helpers import test_assert

logger = logging.getLogger(__name__)

FunctionRange = tuple[str, str, int, int]

def _state_matches(probe, lcs_state: LCSState) -> bool:
    lcs = probe.read_register("lcm", "LCS_VALUE")
    tp_mode = probe.read_register("lcm", "TP_MODE")
    return lcs == lcs_state.lcs and tp_mode == lcs_state.tp_mode

def resume_execution(block_until_breakpoint: bool = False):
    return execution.resume_execution(block_until_breakpoint)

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


def read_program_counter(probe) -> int | None:
    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None


def resolve_function_ranges(axf_name: str, symbol_names: tuple[str, ...]) -> list[FunctionRange]:
    ranges = []
    for symbol_name in symbol_names:
        try:
            function_start = axf_helpers.resolve_symbol(axf_name, symbol_name)
            function_end = axf_helpers.resolve_function_final_instruction(axf_name, symbol_name)
        except ValueError:
            continue
        ranges.append((axf_name, symbol_name, function_start, function_end))
    return ranges


def pc_in_range_set(pc: int | None, ranges: list[tuple[int, int]]) -> bool:
    return pc is not None and any(start <= pc <= end for start, end in ranges)


def pc_in_named_range_set(
    pc: int | None,
    ranges: list[FunctionRange],
) -> tuple[str, str] | None:
    if pc is None:
        return None

    for axf_name, symbol_name, function_start, function_end in ranges:
        if function_start <= pc <= function_end:
            return axf_name, symbol_name

    return None


def halt_at_function_ranges(
    breakpoint_ranges: list[FunctionRange],
    timeout_description: str,
    permitted_ranges: list[FunctionRange] | None = None,
) -> tuple[str, str, int | None]:
    probe = probe_module.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")
    test_assert(bool(breakpoint_ranges), f"No function ranges were resolved for {timeout_description}")
    was_running = probe.is_executing()
    if was_running:
        probe.halt_execution()

    seen_breakpoints = set()
    breakpoint_handles = []
    try:
        for _, _, breakpoint_addr, _ in breakpoint_ranges:
            if breakpoint_addr in seen_breakpoints:
                continue
            seen_breakpoints.add(breakpoint_addr)
            breakpoint_handles.append(probe.breakpoint(breakpoint_addr))

        if was_running:
            probe.trigger_reset(probe_module.ResetType.COLD)
        permitted = breakpoint_ranges if permitted_ranges is None else permitted_ranges
        deadline = datetime.now() + timedelta(seconds=30)
        resume_execution()

        while probe.is_executing() and datetime.now() < deadline:
            time.sleep(0.05)

        if probe.is_executing():
            probe.halt_execution()
            current_pc = read_program_counter(probe)
            pc_message = "" if current_pc is None else f" Last PC was 0x{current_pc:08X}."
            test_assert(
                False,
                f"Execution did not halt at {timeout_description}.{pc_message}",
            )

        current_pc = read_program_counter(probe)
        matched_handler = pc_in_named_range_set(current_pc, permitted)
        if matched_handler is not None:
            return matched_handler[0], matched_handler[1], current_pc

        pc_message = "PC was unavailable" if current_pc is None else f"PC was 0x{current_pc:08X}"
        test_assert(
            False,
            f"Execution halted at unexpected {pc_message}, expected {timeout_description}",
        )
    finally:
        for breakpoint_handle in breakpoint_handles:
            try:
                probe.remove_breakpoint(breakpoint_handle)
            except Exception:
                logger.debug("Failed to remove breakpoint after halting at %s", timeout_description, exc_info=True)


def wait_for_error_state(
    error_ranges: list[FunctionRange],
    error_description: str,
) -> tuple[str, str, int | None]:
    return halt_at_function_ranges(
        error_ranges,
        error_description,
        permitted_ranges=error_ranges,
    )


def breakpoint_was_hit(hit_breakpoints, expected_breakpoint) -> bool:
    if hit_breakpoints is None:
        return False
    if not isinstance(hit_breakpoints, (list, tuple, set)):
        hit_breakpoints = [hit_breakpoints]

    expected_number = getattr(expected_breakpoint, "number", None)
    for hit_breakpoint in hit_breakpoints:
        if hit_breakpoint == expected_breakpoint:
            return True
        if expected_number is not None and hit_breakpoint == expected_number:
            return True
        if expected_number is not None and getattr(hit_breakpoint, "number", None) == expected_number:
            return True

    return False


def resume_to_symbol(axf_name: str, symbol_name: str) -> tuple[int, int | None, bool]:
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    breakpoint_addr = axf_helpers.resolve_symbol(axf_name, symbol_name)
    breakpoint_handle = probe.breakpoint(breakpoint_addr)
    try:
        hit_breakpoints = resume_execution(block_until_breakpoint=True)
    finally:
        probe.remove_breakpoint(breakpoint_handle)

    return (
        breakpoint_addr,
        read_program_counter(probe),
        breakpoint_was_hit(hit_breakpoints, breakpoint_handle),
    )
