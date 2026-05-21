#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import os
import re
import subprocess

_NS_ADDRESS_ALIAS_OFFSET = 0x10000000
_axf_paths: dict[str, str] = {}


def _normalize_axf_name(axf_name: str) -> str:
    return axf_name.removesuffix(".axf")


def configure_axf_paths(args):
    global _axf_paths
    _axf_paths = {
        "tfm_s": args.tfm_s_axf_file,
        "tfm_ns": args.tfm_ns_axf_file,
        "bl2": args.bl2_axf_file,
        "bl1_main": args.bl1_main_axf_file,
        "bl1_loader": args.bl1_loader_axf_file,
        "cm_provisioning_code": args.cm_provisioning_axf_file,
        "dm_provisioning_code": args.dm_provisioning_axf_file,
    }


def configure_axf_path(axf_name: str, axf_path: str):
    """Configure one AXF path used for symbol lookup."""
    _axf_paths[_normalize_axf_name(axf_name)] = axf_path


def get_axf_path(axf_name: str) -> str:
    normalized_name = _normalize_axf_name(axf_name)
    try:
        return _axf_paths[normalized_name]
    except KeyError as exc:
        raise ValueError(f"AXF path for '{
                         axf_name}' has not been configured") from exc


@dataclass(frozen=True)
class SymbolInfo:
    address: int
    size: int | None


@lru_cache(maxsize=None)
def _load_symbols(
    axf_path: str,
) -> tuple[dict[str, SymbolInfo], list[tuple[int, int, str]]]:
    from elftools.elf.elffile import ELFFile

    with open(axf_path, "rb") as axf_file:
        elf = ELFFile(axf_file)
        symbol_section = elf.get_section_by_name(".symtab")
        if symbol_section is None:
            raise ValueError(f"Symbol table was not found in {axf_path}")

        symbols_by_name = {}
        function_ranges = []
        for symbol in symbol_section.iter_symbols():
            if not symbol.name:
                continue

            symbol_value = int(symbol["st_value"])
            symbol_size = int(symbol["st_size"])
            if symbol["st_info"]["type"] == "STT_FUNC":
                symbol_value &= ~1
            symbols_by_name.setdefault(
                symbol.name,
                SymbolInfo(
                    address=symbol_value,
                    size=symbol_size if symbol_size > 0 else None,
                ),
            )

            if symbol["st_info"]["type"] != "STT_FUNC" or symbol_size <= 0:
                continue

            function_ranges.append(
                (symbol_value, symbol_value + symbol_size, symbol.name)
            )

    function_ranges.sort()
    return symbols_by_name, function_ranges


def resolve_symbol_info(axf_name: str, symbol_name: str) -> SymbolInfo:
    axf_path = get_axf_path(axf_name)
    symbols_by_name, _ = _load_symbols(axf_path)
    try:
        return symbols_by_name[symbol_name]
    except KeyError as exc:
        raise ValueError(f"Symbol {symbol_name} was not found in {
                         axf_path}") from exc


def resolve_symbol(axf_name: str, symbol_name: str) -> int:
    return resolve_symbol_info(axf_name, symbol_name).address


def resolve_function_final_instruction(axf_name: str, function_name: str) -> int:
    axf_path = get_axf_path(axf_name)
    output = subprocess.check_output(
        ["arm-none-eabi-objdump", "-d", axf_path],
        text=True,
    )

    function_header = re.compile(
        rf"^\s*([0-9a-fA-F]+)\s+<{re.escape(function_name)}>:\s*$"
    )
    any_function_header = re.compile(r"^\s*[0-9a-fA-F]+\s+<[^>]+>:\s*$")
    instruction_line = re.compile(
        r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F ]+)\s+([^\s]+)")

    in_function = False
    last_instruction_addr = None

    for line in output.splitlines():
        if not in_function:
            if function_header.match(line):
                in_function = True
            continue

        if any_function_header.match(line):
            break

        instruction_match = instruction_line.match(line)
        if instruction_match and not instruction_match.group(3).startswith("."):
            last_instruction_addr = int(instruction_match.group(1), 16)

    if last_instruction_addr is None:
        raise ValueError(
            f"Could not resolve final instruction for function {
                function_name} in {axf_path}"
        )

    return last_instruction_addr


def resolve_function_name_for_address_any_axf(address: int) -> str | None:
    resolved = []
    for axf in _axf_paths.keys():
        function_name = resolve_function_name_for_address(axf, address)
        if function_name:
            resolved.append(axf + ":" + function_name)
    return " or ".join(resolved) or None


def resolve_function_name_for_address(axf_name: str, address: int) -> str | None:
    axf_path = get_axf_path(axf_name)
    if not os.path.exists(axf_path):
        return None

    _, function_ranges = _load_symbols(axf_path)
    normalized_addresses = [address & ~1]

    if (
        _normalize_axf_name(axf_name) == "tfm_ns"
        and normalized_addresses[0] >= _NS_ADDRESS_ALIAS_OFFSET
    ):
        normalized_addresses.append(
            normalized_addresses[0] - _NS_ADDRESS_ALIAS_OFFSET)

    for normalized_address in normalized_addresses:
        for function_start, function_end, function_name in function_ranges:
            if function_start <= normalized_address < function_end:
                return function_name

    return None


def resolve_function_name_for_address_in_order(
    axf_names: list[str],
    address: int,
) -> tuple[str, str] | None:
    for axf_name in axf_names:
        function_name = resolve_function_name_for_address(axf_name, address)
        if function_name is not None:
            return axf_name, function_name

    return None
