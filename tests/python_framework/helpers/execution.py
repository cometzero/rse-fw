#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
import logging
import os
import re
import subprocess
import time
from ..lcs import LCSState
from .. import framework

import test_framework.axf as axf_helpers
import test_framework.execution as execution
import test_framework.probe as probe_module
from .output_helpers import test_assert

logger = logging.getLogger(__name__)

FunctionRange = tuple[str, str, int, int]

_AXF_BACKTRACE_ORDER = [
    "bl1_loader",
    "bl1_main",
    "bl2",
    "tfm_s",
    "tfm_ns",
    "cm_provisioning_code",
    "dm_provisioning_code",
]

_REGISTER_RULE_SAME = "same"
_REGISTER_RULE_OFFSET = "offset"

_DWARF_CIE_RE = re.compile(r"^([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+ffffffff CIE")
_DWARF_FDE_RE = re.compile(
    r"^([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+) FDE cie=[0-9a-fA-F]+ "
    r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)"
)
_DWARF_RA_COLUMN_RE = re.compile(r"^\s*Return address column:\s+(\d+)")
_DWARF_DEF_CFA_RE = re.compile(r"^\s*DW_CFA_def_cfa: r(\d+) ofs (-?\d+)")
_DWARF_DEF_CFA_OFFSET_RE = re.compile(r"^\s*DW_CFA_def_cfa_offset: (-?\d+)")
_DWARF_DEF_CFA_REGISTER_RE = re.compile(r"^\s*DW_CFA_def_cfa_register: r(\d+)")
_DWARF_OFFSET_RE = re.compile(r"^\s*DW_CFA_offset: r(\d+) at cfa(-?\d+)")
_DWARF_RESTORE_RE = re.compile(r"^\s*DW_CFA_restore: r(\d+)")
_DWARF_ADVANCE_RE = re.compile(
    r"^\s*DW_CFA_advance_loc(?:[12])?: \d+ to ([0-9a-fA-F]+)")

_EXC_RETURN_PREFIX = 0xFF000000


@dataclass(frozen=True)
class _RegisterRule:
    kind: str
    offset: int | None = None


@dataclass
class _DwarfState:
    cfa_reg: int
    cfa_offset: int
    return_address_reg: int
    reg_rules: dict[int, _RegisterRule]

    def clone(self) -> "_DwarfState":
        return _DwarfState(
            cfa_reg=self.cfa_reg,
            cfa_offset=self.cfa_offset,
            return_address_reg=self.return_address_reg,
            reg_rules=dict(self.reg_rules),
        )


@dataclass(frozen=True)
class _DwarfStateRow:
    pc: int
    cfa_reg: int
    cfa_offset: int
    return_address_reg: int
    reg_rules: dict[int, _RegisterRule]


@dataclass(frozen=True)
class _FrameDescriptionEntry:
    start: int
    end: int
    rows: tuple[_DwarfStateRow, ...]


@dataclass(frozen=True)
class _RegisterContext:
    regs: dict[int, int]


@dataclass(frozen=True)
class FunctionDefinition:
    axf: str
    function_name: str


def _state_matches(probe, lcs_state: LCSState) -> bool:
    lcs = probe.read_register("lcm", "LCS_VALUE")
    tp_mode = probe.read_register("lcm", "TP_MODE")
    return lcs == lcs_state.lcs and tp_mode == lcs_state.tp_mode


def resume_execution(block_until_breakpoint: bool = False):
    return execution.resume_execution(block_until_breakpoint)


def add_breakpoint_from_func_name(f: FunctionDefinition):
    probe = probe_module.get_probe()
    try:
        bp = add_breakpoint(axf_helpers.resolve_symbol(f.axf, f.function_name))
    except (ValueError, FileNotFoundError) as e:
        logger.info(e)
        bp = None
    return bp


def add_breakpoint(breakpoint_addr: int):
    probe = probe_module.get_probe()
    return probe.breakpoint(breakpoint_addr)


def trigger_reset(reset_type: probe_module.reset_type):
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

    raise TimeoutError(f"Timed out waiting for {
                       lcs_state.lcs.name}/{lcs_state.tp_mode.name}")


def finish_current_function():
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    return probe.finish_current_function()


def _read_cpu_register(register_names: tuple[str, ...]) -> int | None:
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    for register_name in register_names:
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None


def _read_stack_word(address: int) -> int:
    probe = probe_module.get_probe()
    if probe is None:
        raise RuntimeError("Probe backend was not configured")

    value = probe.read_memory(address, 4)
    return int.from_bytes(value, byteorder="little")


def _normalize_return_address(address: int) -> int:
    return address & ~1 if address not in (0, 0xFFFFFFFF) else address


def _register_names(register_number: int) -> tuple[str, ...]:
    if register_number == 13:
        return ("SP", "sp", "R13", "r13")
    if register_number == 14:
        return ("LR", "lr", "R14", "r14")
    if register_number == 15:
        return ("PC", "pc", "R15", "r15")

    return (f"R{register_number}", f"r{register_number}")


def _read_core_register_context() -> _RegisterContext:
    regs = {}
    for register_number in range(16):
        register_value = _read_cpu_register(_register_names(register_number))
        if register_value is not None:
            regs[register_number] = register_value

    if 13 not in regs or 14 not in regs or 15 not in regs:
        raise ValueError(
            "Could not read the core CPU registers required for backtracing")

    return _RegisterContext(regs=regs)


def _state_row_from_state(pc: int, state: _DwarfState) -> _DwarfStateRow:
    return _DwarfStateRow(
        pc=pc,
        cfa_reg=state.cfa_reg,
        cfa_offset=state.cfa_offset,
        return_address_reg=state.return_address_reg,
        reg_rules=dict(state.reg_rules),
    )


@lru_cache(maxsize=None)
def _load_dwarf_frame_descriptions(axf_path: str) -> tuple[_FrameDescriptionEntry, ...]:
    output = subprocess.check_output(
        ["arm-none-eabi-readelf", "--debug-dump=frames", axf_path],
        text=True,
    )

    cies: dict[str, _DwarfState] = {}
    fdes: list[_FrameDescriptionEntry] = []

    lines = output.splitlines()
    line_index = 0
    while line_index < len(lines):
        line = lines[line_index]

        cie_match = _DWARF_CIE_RE.match(line)
        if cie_match:
            cie_offset = cie_match.group(1).lower()
            line_index += 1

            return_address_reg = 14
            cfa_reg = 13
            cfa_offset = 0

            while line_index < len(lines) and lines[line_index].strip():
                ra_match = _DWARF_RA_COLUMN_RE.match(lines[line_index])
                if ra_match:
                    return_address_reg = int(ra_match.group(1))

                def_cfa_match = _DWARF_DEF_CFA_RE.match(lines[line_index])
                if def_cfa_match:
                    cfa_reg = int(def_cfa_match.group(1))
                    cfa_offset = int(def_cfa_match.group(2))

                line_index += 1

            cies[cie_offset] = _DwarfState(
                cfa_reg=cfa_reg,
                cfa_offset=cfa_offset,
                return_address_reg=return_address_reg,
                reg_rules={},
            )
            continue

        fde_match = _DWARF_FDE_RE.match(line)
        if fde_match:
            cie_offset = fde_match.group(2).lower()
            start = int(fde_match.group(3), 16)
            end = int(fde_match.group(4), 16)

            try:
                state = cies[cie_offset].clone()
            except KeyError as exc:
                raise ValueError(
                    f"Could not find CIE {cie_offset} while parsing {axf_path}") from exc

            state_stack: list[_DwarfState] = []
            current_pc = start
            dirty = False
            rows = [_state_row_from_state(current_pc, state)]

            line_index += 1
            while (
                line_index < len(lines)
                and not _DWARF_CIE_RE.match(lines[line_index])
                and not _DWARF_FDE_RE.match(lines[line_index])
            ):
                current_line = lines[line_index]
                if not current_line.strip():
                    line_index += 1
                    break

                advance_match = _DWARF_ADVANCE_RE.match(current_line)
                if advance_match:
                    if dirty and rows[-1].pc != current_pc:
                        rows.append(_state_row_from_state(current_pc, state))
                    current_pc = int(advance_match.group(1), 16)
                    dirty = False
                    line_index += 1
                    continue

                def_cfa_offset_match = _DWARF_DEF_CFA_OFFSET_RE.match(
                    current_line)
                if def_cfa_offset_match:
                    state.cfa_offset = int(def_cfa_offset_match.group(1))
                    dirty = True
                    line_index += 1
                    continue

                def_cfa_register_match = _DWARF_DEF_CFA_REGISTER_RE.match(
                    current_line)
                if def_cfa_register_match:
                    state.cfa_reg = int(def_cfa_register_match.group(1))
                    dirty = True
                    line_index += 1
                    continue

                offset_match = _DWARF_OFFSET_RE.match(current_line)
                if offset_match:
                    state.reg_rules[int(offset_match.group(1))] = _RegisterRule(
                        kind=_REGISTER_RULE_OFFSET,
                        offset=int(offset_match.group(2)),
                    )
                    dirty = True
                    line_index += 1
                    continue

                restore_match = _DWARF_RESTORE_RE.match(current_line)
                if restore_match:
                    state.reg_rules.pop(int(restore_match.group(1)), None)
                    dirty = True
                    line_index += 1
                    continue

                if "DW_CFA_remember_state" in current_line:
                    state_stack.append(state.clone())
                    line_index += 1
                    continue

                if "DW_CFA_restore_state" in current_line:
                    state = state_stack.pop().clone()
                    dirty = True
                    line_index += 1
                    continue

                if "DW_CFA_nop" in current_line:
                    line_index += 1
                    continue

                line_index += 1

            if dirty and rows[-1].pc != current_pc:
                rows.append(_state_row_from_state(current_pc, state))

            fdes.append(
                _FrameDescriptionEntry(
                    start=start,
                    end=end,
                    rows=tuple(rows),
                )
            )
            continue

        line_index += 1

    return tuple(fdes)


def _resolve_axf_for_address(address: int) -> str | None:
    for axf_name in _AXF_BACKTRACE_ORDER:
        try:
            if axf_helpers.resolve_function_name_for_address(axf_name, address) is not None:
                return axf_name
        except (ValueError, FileNotFoundError):
            continue

    return None


def _find_dwarf_state_row(axf_name: str, pc: int) -> _DwarfStateRow | None:
    try:
        axf_path = axf_helpers.get_axf_path(axf_name)
    except ValueError:
        return None

    if not os.path.exists(axf_path):
        return None

    normalized_pc = pc & ~1
    for fde in _load_dwarf_frame_descriptions(axf_path):
        if not (fde.start <= normalized_pc < fde.end):
            continue

        active_row = fde.rows[0]
        for row in fde.rows[1:]:
            if row.pc > normalized_pc:
                break
            active_row = row
        return active_row

    return None


def _read_rule_value(context: _RegisterContext, cfa: int, rule: _RegisterRule) -> int | None:
    if rule.kind == _REGISTER_RULE_SAME:
        return None

    if rule.kind == _REGISTER_RULE_OFFSET and rule.offset is not None:
        return _read_stack_word(cfa + rule.offset)

    return None


def _rule_for_register(row: _DwarfStateRow, register_number: int) -> _RegisterRule:
    return row.reg_rules.get(register_number, _RegisterRule(kind=_REGISTER_RULE_SAME))


def _is_exc_return(address: int) -> bool:
    return (address & _EXC_RETURN_PREFIX) == _EXC_RETURN_PREFIX


def _unwind_one_frame(context: _RegisterContext) -> _RegisterContext | None:
    current_pc = _normalize_return_address(context.regs[15])
    current_lr = context.regs[14]

    if _is_exc_return(current_lr):
        return None

    axf_name = _resolve_axf_for_address(current_pc)
    if axf_name is None:
        return None

    row = _find_dwarf_state_row(axf_name, current_pc)
    if row is None:
        return None

    try:
        cfa_register_value = context.regs[row.cfa_reg]
    except KeyError:
        return None

    cfa = cfa_register_value + row.cfa_offset
    caller_regs = dict(context.regs)

    for register_number, rule in row.reg_rules.items():
        restored_value = _read_rule_value(context, cfa, rule)
        if restored_value is not None:
            caller_regs[register_number] = restored_value

    return_address_rule = _rule_for_register(row, row.return_address_reg)
    if return_address_rule.kind == _REGISTER_RULE_OFFSET:
        caller_pc = _read_rule_value(context, cfa, return_address_rule)
    else:
        caller_pc = caller_regs.get(row.return_address_reg)

    if caller_pc is None or caller_pc in (0, 0xFFFFFFFF):
        return None

    caller_regs[13] = cfa
    caller_regs[15] = _normalize_return_address(caller_pc)
    caller_regs[14] = caller_regs.get(row.return_address_reg, caller_pc)

    return _RegisterContext(regs=caller_regs)


def _backtrace(max_depth: int = 16) -> list[int]:
    if max_depth <= 0:
        return []

    context = _read_core_register_context()
    frames = [_normalize_return_address(context.regs[15])]
    seen_program_counters = {frames[0]}

    while len(frames) < max_depth:
        next_context = _unwind_one_frame(context)
        if next_context is None:
            break

        next_pc = _normalize_return_address(next_context.regs[15])
        if next_pc in seen_program_counters:
            break

        seen_program_counters.add(next_pc)
        frames.append(next_pc)
        context = next_context

    return frames


def backtrace(max_depth: int = 16, axf: str | None = None) -> list[str | None]:
    addresses = _backtrace(max_depth)

    if axf is None:
        return [
            axf_helpers.resolve_function_name_for_address_any_axf(address)
            for address in addresses
        ]

    return [
        axf_helpers.resolve_function_name_for_address(axf, address)
        for address in addresses
    ]


def _function_in_backtrace(fs: list[FunctionDefinition], max_depth: int = 16):
    backtraces_by_axf: dict[str, set[str]] = {}

    for f in fs:
        if f.axf in backtraces_by_axf:
            continue

        try:
            backtraces_by_axf[f.axf] = {
                function_name
                for function_name in backtrace(max_depth=max_depth, axf=f.axf)
                if function_name is not None
            }
        except (ValueError, FileNotFoundError) as e:
            logger.info(e)
            backtraces_by_axf[f.axf] = set()

    for f in fs:
        if f.function_name in backtraces_by_axf[f.axf]:
            return f

    return False


def _backtrace_and_invalid_functions(
    fs: list[FunctionDefinition],
    max_depth: int = 16,
) -> tuple[list[str | None], list[str]]:
    full_backtrace = backtrace(max_depth=max_depth)
    invalid_functions: list[str] = []
    backtraces_by_axf: dict[str, set[str]] = {}

    for f in fs:
        if f.axf not in backtraces_by_axf:
            try:
                backtraces_by_axf[f.axf] = {
                    function_name
                    for function_name in backtrace(max_depth=max_depth, axf=f.axf)
                    if function_name is not None
                }
            except (ValueError, FileNotFoundError) as e:
                logger.info(e)
                backtraces_by_axf[f.axf] = set()

        if f.function_name in backtraces_by_axf[f.axf]:
            invalid_functions.append(f"{f.axf}:{f.function_name}")

    return full_backtrace, invalid_functions


def _format_invalid_backtrace_message(
    fs: list[FunctionDefinition],
    max_depth: int = 16,
) -> str:
    full_backtrace, invalid_functions = _backtrace_and_invalid_functions(
        fs,
        max_depth=max_depth,
    )
    return "Backtrace {} contains invalid function(s) {}".format(
        full_backtrace,
        invalid_functions,
    )


def read_program_counter() -> int | None:
    probe = probe_module.get_probe()

    for register_name in ("PC", "pc", "R15", "r15"):
        try:
            return probe.read_register("cpu", register_name)
        except Exception:
            continue

    return None


error_functions = [
    FunctionDefinition("bl1_loader", "bl1_loader_panic"),
    FunctionDefinition("bl1_loader", "exception_handler"),

    FunctionDefinition("bl1_main", "rse_bl1_main_error_state"),
    FunctionDefinition("bl1_main", "boot_platform_error_state"),
    FunctionDefinition("bl1_main", "bl1_panic"),
    FunctionDefinition("bl1_main", "exception_handler"),

    FunctionDefinition("bl2", "boot_platform_error_state"),
]

idle_functions = [
    FunctionDefinition("bl1_main", "get_provisioning_message"),

    FunctionDefinition("tfm_s", "tfm_idle_thread"),

    FunctionDefinition("tfm_ns.axf", "osRtxIdleThread"),
]


def run_until_idle_state():
    args = framework.get_args()

    extra_functions = []
    if args is not None and getattr(args, "stop_at_fmc", False):
        extra_functions.append(FunctionDefinition("bl2", "Reset_Handler"))

    run_until_functions(idle_functions + extra_functions)


def print_bp_list(bps: list[probe_module.Breakpoint]) -> str:
    return ", ".join(
        [
            "{} ({})".format(
                bp.address,
                axf_helpers.resolve_function_name_for_address_any_axf(
                    bp.address),
            )
            for bp in bps
            if bp
        ]
    )


def run_until_error_state():

    # This can't go in the usual error functions because it is part of the path to the idle state
    # when performing provisioning
    extra_functions = [
        FunctionDefinition("bl1_main", "rse_bl1_main_initiate_recovery_mode"),
    ]

    run_until_functions(error_functions + extra_functions, idle_functions)


def run_until_breakpoint(bp: probe_module.Breakpoint):
    return run_until_breakpoints([bp])


def run_until_breakpoints(bps: list[probe_module.Breakpoint]):
    probe = probe_module.get_probe()

    hit_breakpoints = []
    try:
        hit_breakpoints: list[probe_module.Breakpoint] = resume_execution(
            block_until_breakpoint=True)
    finally:
        for bp in bps:
            probe.remove_breakpoint(bp)

    test_assert(hit_breakpoints and set(hit_breakpoints) & set(bps),
                "Execution did not halt at any Breakpoint of {}".format(print_bp_list(bps)))


def run_until_functions(fs: list[FunctionDefinition],
                        error_functions: list[FunctionDefinition] = error_functions):
    probe = probe_module.get_probe()
    was_running = probe.is_executing()
    if was_running:
        probe.halt_execution()

    bps = [add_breakpoint_from_func_name(f) for f in fs]
    error_bps = [add_breakpoint_from_func_name(ef) for ef in error_functions]

    if _function_in_backtrace(fs):
        for bp in error_bps + bps:
            probe.remove_breakpoint(bp)
        return

    test_assert(not _function_in_backtrace(error_functions),
                _format_invalid_backtrace_message(error_functions))

    try:
        run_until_breakpoints(bps)
    except framework.TestAssertionError as e:
        if _function_in_backtrace(fs):
            return

        pc = read_program_counter()
        test_assert(not _function_in_backtrace(error_functions),
                    _format_invalid_backtrace_message(error_functions))

        logger.error(
            "PC {} is within function(s) {}".format(
                hex(pc),
                axf_helpers.resolve_function_name_for_address_any_axf(pc),
            )
        )
        raise e
    finally:
        for ebp in error_bps:
            probe.remove_breakpoint(ebp)


def run_until_function(f: FunctionDefinition,
                       error_functions: list[FunctionDefinition] = error_functions):
    return run_until_functions([f], error_functions)
