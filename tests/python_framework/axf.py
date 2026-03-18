#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

import os
import re
import subprocess


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return candidates[0]


def get_axf_path(axf_name: str) -> str:
    source_dir = os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))
    build_dir = os.path.realpath(os.environ.get("BUILD_DIR", os.path.join(source_dir, "build")))
    filename = axf_name if axf_name.endswith(".axf") else f"{axf_name}.axf"
    return _first_existing_path(
        os.path.join(build_dir, "bin", filename),
        os.path.join(build_dir, "build-spe", "bin", filename),
        os.path.join(build_dir, "api_ns", "bin", filename),
    )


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
