#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

import argparse
import json
import pathlib
import re
import shlex
import sys

from clang import cindex


SENTINEL = "rse_rom_layout_value"
BL1_MAIN_SOURCE_SUFFIX = "/bl1/bl1_main/main.c"


def parse_args():
    """Parse CLI arguments for the ROM layout macro lookup helper."""
    example = (
        "Example:\n"
        "  scripts/build/get_rse_rom_layout_value.py "
        "build/build-spe/compile_commands.json "
        "ROM_BL1_LOADER_CODE_SIZE\n\n"
        "The compile_commands.json file must come from a configured "
        "build tree for the target/platform you want to inspect."
    )
    parser = argparse.ArgumentParser(
        description=(
            "Resolve an RSE ROM layout macro using the real BL1 main compile "
            "command from compile_commands.json."
        ),
        epilog=example,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "compile_commands",
        help="Path to compile_commands.json",
    )
    parser.add_argument("macro", help="Macro name to resolve")
    return parser.parse_args()


def load_compile_command(path):
    """Load the BL1 main compile command entry from compile_commands.json."""
    with open(path, encoding="utf-8") as f:
        entries = json.load(f)

    matches = [
        entry
        for entry in entries
        if entry.get("file", "").endswith(BL1_MAIN_SOURCE_SUFFIX)
    ]
    if not matches:
        raise RuntimeError(
            f"Unable to find {BL1_MAIN_SOURCE_SUFFIX} in {path}"
        )

    preferred = [
        entry
        for entry in matches
        if entry.get("directory", "").endswith("/build-spe/bl1/bl1_main")
    ]
    if preferred:
        return preferred[0]

    return matches[0]


def remap_path(path, compile_commands_path):
    """Map container-style paths back to the local source/build tree."""
    resolved_compile_commands = compile_commands_path.resolve()
    source_root = resolved_compile_commands.parents[2]
    build_root = resolved_compile_commands.parents[1]

    if path.startswith("/workspace/"):
        remapped = source_root / path.removeprefix("/workspace/")
        if remapped.exists():
            return str(remapped)

    if path == "/workspace":
        return str(source_root)

    if path.startswith("/build/"):
        remapped = build_root / path.removeprefix("/build/")
        if remapped.exists():
            return str(remapped)

    if path == "/build":
        return str(build_root)

    return path


def get_command_args(entry):
    """Return the compile command as a tokenized argument list."""
    if "arguments" in entry:
        return list(entry["arguments"])
    if "command" in entry:
        return shlex.split(entry["command"])
    raise RuntimeError(
        "Compile command entry has neither 'arguments' nor 'command'"
    )


def get_compiler_target(args):
    """Derive the clang target triple from the original compiler command."""
    if not args:
        return None

    compiler = pathlib.Path(args[0]).name
    if compiler.startswith("arm-none-eabi-"):
        return "arm-none-eabi"

    return None


def strip_output_and_dependency_args(args, source_file):
    """Remove compile-only flags before reusing args with libclang."""
    filtered = []
    skip_next = False
    # Compiler-driver configuration files are not supported by libclang's
    # parsing API. They are not needed to evaluate the platform layout macros.
    skip_next_for = {
        "-o", "-MF", "-MT", "-MQ", "-MJ", "-x", "--config"
    }
    drop_flags = {"-c", "-S", "-MMD", "-MD", "-MP", "-MM", "-M", "-MG"}

    for arg in args:
        if skip_next:
            skip_next = False
            continue

        if arg in skip_next_for:
            skip_next = True
            continue

        if arg in drop_flags:
            continue

        if arg == source_file:
            continue

        if any(
            arg.startswith(prefix)
            for prefix in (
                "-o", "-MF", "-MT", "-MQ", "-MJ", "--config="
            )
        ):
            continue

        filtered.append(arg)

    return filtered


def remap_arg(arg, compile_commands_path):
    """Remap compiler arguments that embed container-style paths."""
    for prefix in ("-I", "-isystem", "-include", "-imacros", "--sysroot="):
        if arg.startswith(prefix):
            suffix = arg[len(prefix):]
            return prefix + remap_path(suffix, compile_commands_path)
    return remap_path(arg, compile_commands_path)


def get_clang_args(entry, compile_commands_path):
    """Build the libclang argument list from the BL1 main compile command."""
    command_args = get_command_args(entry)
    target = get_compiler_target(command_args)

    args = list(command_args[1:])
    if target:
        args.insert(
            0,
            f"--target={target}",
        )

    source_file = remap_path(entry["file"], compile_commands_path)
    args = [remap_arg(arg, compile_commands_path) for arg in args]
    args = strip_output_and_dependency_args(args, source_file)
    return args


def parse_macro_value(entry, compile_commands_path, macro):
    """Parse a probe TU and read back the evaluated macro value."""
    probe_path = str(
        compile_commands_path.resolve().parents[2]
        / "scripts"
        / "build"
        / "__rse_rom_layout_probe__.c"
    )
    translation_unit = (
        '#include "region_defs.h"\n'
        f"enum {{ {SENTINEL} = {macro} }};\n"
    )

    index = cindex.Index.create()
    tu = index.parse(
        path=probe_path,
        args=get_clang_args(entry, compile_commands_path),
        unsaved_files=[(probe_path, translation_unit)],
        options=cindex.TranslationUnit.PARSE_INCOMPLETE,
    )

    diagnostics = [
        diag
        for diag in tu.diagnostics
        if diag.severity >= cindex.Diagnostic.Error
    ]
    if diagnostics:
        raise RuntimeError("; ".join(str(diag) for diag in diagnostics))

    for cursor in tu.cursor.walk_preorder():
        if (
            cursor.kind == cindex.CursorKind.ENUM_CONSTANT_DECL
            and cursor.spelling == SENTINEL
        ):
            return cursor.enum_value

    raise RuntimeError(f"Unable to evaluate {macro} via libclang")


def main():
    """Resolve the requested macro and print its numeric value."""
    args = parse_args()
    compile_commands = pathlib.Path(args.compile_commands)
    entry = load_compile_command(compile_commands)
    value = parse_macro_value(entry, compile_commands, args.macro)
    print(value)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
