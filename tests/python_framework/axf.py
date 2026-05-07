#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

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


def get_axf_path(axf_name: str) -> str:
    normalized_name = _normalize_axf_name(axf_name)
    try:
        return _axf_paths[normalized_name]
    except KeyError as exc:
        raise ValueError(f"AXF path for '{axf_name}' has not been configured") from exc


def resolve_symbol(axf_name: str, symbol_name: str) -> int:
    axf_path = get_axf_path(axf_name)
    output = subprocess.check_output(
        ["arm-none-eabi-nm", axf_path],
        text=True,
    )
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == symbol_name:
            return int(parts[0], 16)
    raise ValueError(f"Symbol {symbol_name} was not found in {axf_path}")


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
    instruction_line = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F ]+)\s+([^\s]+)")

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
            f"Could not resolve final instruction for function {function_name} in {axf_path}"
        )

    return last_instruction_addr


def resolve_function_name_for_address(axf_name: str, address: int) -> str | None:
    axf_path = get_axf_path(axf_name)
    if not os.path.exists(axf_path):
        return None

    normalized_addresses = [address & ~1]

    if _normalize_axf_name(axf_name) == "tfm_ns" and normalized_addresses[0] >= _NS_ADDRESS_ALIAS_OFFSET:
        normalized_addresses.append(normalized_addresses[0] - _NS_ADDRESS_ALIAS_OFFSET)

    for normalized_address in normalized_addresses:
        output = subprocess.check_output(
            ["arm-none-eabi-addr2line", "-f", "-C", "-e", axf_path, f"0x{normalized_address:08X}"],
            text=True,
        )
        function_name = output.splitlines()[0].strip()
        if function_name and function_name != "??":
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
